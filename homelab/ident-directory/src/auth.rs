//! Multi-factor and scoped app-token authentication for `ident-directory`.
//!
//! Security invariant: there is **no password-alone login**. Every human
//! authentication requires both a password and a fresh, single-use TOTP code
//! (verified via `ident_factor::Totp` and guarded by `ident_factor::Throttle`).
//! Service/application binds authenticate via a scoped `at+jwt` access token
//! verified by `ident_jose` (algorithm pinned to the trusted key).

use core::fmt;
use std::collections::BTreeMap;

use hmac::{Hmac, KeyInit as _, Mac as _};
use ident_base::{Entropy, Row, SecretBytes, UnixTime, Version};
use ident_expose::Expose as _;
use ident_factor::{
    Attempts, Backoff, Cap, Digits, FreeAttempts, OtpCode, Record as FactorRecord, Throttle, Totp,
    TotpStep, Wait,
};
use ident_jose::{AnyVerifyKey, Audience, Issuer, Jwt, Leeway, Policy, TokenKind, Typ};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq as _;

use crate::{Error, ErrorKind};

const MAX_PASSWORD_LEN: usize = 4_096;
const MAX_TOKEN_LEN: usize = 16_384;

/// Verified identity returned by [`DirectoryAuthenticator::authenticate`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthenticatedIdentity {
    User {
        username: String,
        display_name: String,
        email: String,
        groups: Vec<String>,
    },
    App {
        client_id: String,
        scope: String,
    },
}

/// Credentials accepted by this helper.
///
/// Intentionally has **no** bare-password variant.
pub enum Credential {
    /// Human password paired with a trailing RFC 6238 TOTP code.
    PasswordAndTotp {
        password: SecretBytes,
        code: OtpCode,
    },
    /// Scoped `at+jwt` application access token verified with `ident_jose`.
    AppToken(SecretBytes),
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PasswordAndTotp { .. } => f.write_str("Credential::PasswordAndTotp(redacted)"),
            Self::AppToken(_) => f.write_str("Credential::AppToken(redacted)"),
        }
    }
}

/// Splits a legacy client password field (`<password><totp-digits>`) into a
/// [`Credential::PasswordAndTotp`].
///
/// Rejects empty inputs, inputs without at least one password byte before the
/// code, inputs longer than `MAX_PASSWORD_LEN`, and non-ASCII-digit codes.
pub fn split_password_and_totp(
    raw: &SecretBytes,
    code_digits: Digits,
) -> Result<Credential, Error> {
    let bytes = raw.expose();
    let width = match code_digits {
        Digits::Six => 6usize,
        Digits::Eight => 8usize,
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    if bytes.len() > MAX_PASSWORD_LEN {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let split = bytes
        .len()
        .checked_sub(width)
        .filter(|&n| n > 0)
        .ok_or_else(|| Error::new(ErrorKind::InvalidCredentials))?;
    let (pw_bytes, code_bytes) = bytes
        .split_at_checked(split)
        .ok_or_else(|| Error::new(ErrorKind::InvalidCredentials))?;
    let code_str =
        core::str::from_utf8(code_bytes).map_err(|_| Error::new(ErrorKind::InvalidCredentials))?;
    let code = OtpCode::parse(code_str).map_err(|_| Error::new(ErrorKind::InvalidCredentials))?;
    Ok(Credential::PasswordAndTotp {
        password: SecretBytes::new(pw_bytes.to_vec()),
        code,
    })
}

/// Abstraction for password verification.
///
/// Production deployments should delegate to ident's own password verification
/// endpoint (Argon2id runs in ident's password worker) instead of storing hashes
/// inside the sidecar process.
pub trait PasswordVerifier: Send + Sync {
    fn verify(&self, password: &SecretBytes) -> bool;
}

/// Salted HMAC-SHA256 password verifier for embedded/test directories.
///
/// Never stores the plaintext password; compares tags in constant time via
/// `subtle::ConstantTimeEq`.
pub struct HmacPasswordVerifier {
    salt: [u8; 32],
    tag: [u8; 32],
}

impl HmacPasswordVerifier {
    pub fn from_password(salt: [u8; 32], password: &SecretBytes) -> Result<Self, Error> {
        let tag = compute_pw_tag(&salt, password)?;
        Ok(Self { salt, tag })
    }
}

fn compute_pw_tag(salt: &[u8; 32], password: &SecretBytes) -> Result<[u8; 32], Error> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(salt).map_err(|_| Error::new(ErrorKind::Malformed))?;
    mac.update(password.expose());
    let bytes = mac.finalize().into_bytes();
    let arr =
        <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| Error::new(ErrorKind::Malformed))?;
    Ok(arr)
}

impl PasswordVerifier for HmacPasswordVerifier {
    fn verify(&self, password: &SecretBytes) -> bool {
        compute_pw_tag(&self.salt, password).is_ok_and(|got| bool::from(got.ct_eq(&self.tag)))
    }
}

impl fmt::Debug for HmacPasswordVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacPasswordVerifier(redacted)")
    }
}

/// Directory user profile shown in authorized LDAP searches. Contains no secrets.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserProfile {
    pub username: String,
    pub display_name: String,
    pub email: String,
    pub groups: Vec<String>,
}

/// Stored authentication record for a human user.
pub struct DirectoryUser {
    pub profile: UserProfile,
    password: Box<dyn PasswordVerifier>,
    totp: Totp,
    last_step: Option<Row<TotpStep>>,
    attempts: Option<Row<Attempts>>,
}

impl DirectoryUser {
    pub fn new(profile: UserProfile, password: Box<dyn PasswordVerifier>, totp: Totp) -> Self {
        Self {
            profile,
            password,
            totp,
            last_step: None,
            attempts: None,
        }
    }
}

impl fmt::Debug for DirectoryUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DirectoryUser")
            .field("profile", &self.profile)
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
struct AccessTokenClaims {
    sub: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    scope: String,
}

struct AccessTokenKind;

impl TokenKind for AccessTokenKind {
    const TYP: Typ = Typ::ACCESS_TOKEN;
    type Claims = AccessTokenClaims;
}

/// Verifier for scoped `at+jwt` application tokens issued by ident.
pub struct AppTokenVerifier {
    key: AnyVerifyKey,
    policy: Policy<AccessTokenKind>,
    required_scope: String,
}

impl AppTokenVerifier {
    pub fn new(
        key: AnyVerifyKey,
        issuer: Issuer,
        audience: Audience,
        leeway: Leeway,
        required_scope: String,
    ) -> Result<Self, Error> {
        if required_scope.is_empty() || required_scope.contains(char::is_whitespace) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let policy =
            Policy::new(issuer, audience, leeway).map_err(|_| Error::new(ErrorKind::Malformed))?;
        Ok(Self {
            key,
            policy,
            required_scope,
        })
    }

    /// Verifies token signature (key-pinned alg), `typ: at+jwt`, `iss`, `aud`,
    /// `exp`, required scope, and that the token subject/client matches `identity`.
    pub fn verify(
        &self,
        identity: &str,
        token: &SecretBytes,
        now: UnixTime,
    ) -> Result<AuthenticatedIdentity, Error> {
        let bytes = token.expose();
        if bytes.is_empty() || bytes.len() > MAX_TOKEN_LEN {
            return Err(Error::new(ErrorKind::InvalidCredentials));
        }
        let compact =
            core::str::from_utf8(bytes).map_err(|_| Error::new(ErrorKind::InvalidCredentials))?;
        let claims = Jwt::parse(compact)
            .and_then(|jwt| jwt.verify_any(&self.key))
            .and_then(|verified| verified.claims(&self.policy, now))
            .map_err(|_| Error::new(ErrorKind::InvalidCredentials))?;

        let has_scope = claims
            .scope
            .split_ascii_whitespace()
            .any(|s| s == self.required_scope);
        if !has_scope {
            return Err(Error::new(ErrorKind::InvalidCredentials));
        }

        let token_id = claims.client_id.as_deref().unwrap_or(&claims.sub);
        if !bool::from(token_id.as_bytes().ct_eq(identity.as_bytes())) {
            return Err(Error::new(ErrorKind::InvalidCredentials));
        }

        Ok(AuthenticatedIdentity::App {
            client_id: token_id.to_owned(),
            scope: claims.scope,
        })
    }
}

impl fmt::Debug for AppTokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppTokenVerifier")
            .field("required_scope", &self.required_scope)
            .finish_non_exhaustive()
    }
}

/// Stateful authenticator backing the LDAP and RADIUS handlers.
pub struct DirectoryAuthenticator {
    users: BTreeMap<String, DirectoryUser>,
    app_verifier: Option<AppTokenVerifier>,
    throttle: Throttle,
    code_digits: Digits,
}

impl DirectoryAuthenticator {
    /// Creates an authenticator with ident's default backoff policy
    /// (5 free attempts, 2s initial wait doubling up to 1h).
    pub fn new(code_digits: Digits) -> Result<Self, Error> {
        let free = FreeAttempts::new(5).map_err(|_| Error::new(ErrorKind::Malformed))?;
        let wait = Wait::new(2).map_err(|_| Error::new(ErrorKind::Malformed))?;
        let cap = Cap::new(3_600).map_err(|_| Error::new(ErrorKind::Malformed))?;
        Ok(Self {
            users: BTreeMap::new(),
            app_verifier: None,
            throttle: Throttle::new(Backoff::new(free, wait, cap)),
            code_digits,
        })
    }

    pub fn with_throttle(mut self, throttle: Throttle) -> Self {
        self.throttle = throttle;
        self
    }

    pub fn with_app_token_verifier(mut self, verifier: AppTokenVerifier) -> Self {
        self.app_verifier = Some(verifier);
        self
    }

    pub fn insert_user(&mut self, user: DirectoryUser) {
        self.users.insert(user.profile.username.clone(), user);
    }

    pub const fn code_digits(&self) -> Digits {
        self.code_digits
    }

    /// Returns user profiles visible to an authenticated search request.
    pub fn profiles(&self) -> impl Iterator<Item = &UserProfile> {
        self.users.values().map(|u| &u.profile)
    }

    /// Parses a raw bind/RADIUS credential string.
    ///
    /// Identities matching `app_prefix` (if configured) are verified as scoped
    /// `at+jwt` tokens; every other identity **must** supply password + TOTP.
    pub fn parse_raw_credential(
        &self,
        identity: &str,
        raw: &SecretBytes,
        app_prefix: Option<&str>,
    ) -> Result<Credential, Error> {
        if let Some(prefix) = app_prefix
            && identity.starts_with(prefix)
        {
            return Ok(Credential::AppToken(SecretBytes::new(
                raw.expose().to_vec(),
            )));
        }
        split_password_and_totp(raw, self.code_digits)
    }

    /// Authenticates `identity` using either a password + TOTP pair or a scoped app token.
    ///
    /// On human logins, both factors are always evaluated and the TOTP step is
    /// only consumed when **both** succeed (matching `ident_factor::verdict::spent`).
    /// Failed attempts advance the user's exponential backoff throttle.
    pub fn authenticate(
        &mut self,
        identity: &str,
        credential: &Credential,
        now: UnixTime,
        entropy: &mut impl Entropy,
    ) -> Result<AuthenticatedIdentity, Error> {
        match credential {
            Credential::AppToken(token) => {
                let verifier = self
                    .app_verifier
                    .as_ref()
                    .ok_or_else(|| Error::new(ErrorKind::InvalidCredentials))?;
                verifier.verify(identity, token, now)
            }
            Credential::PasswordAndTotp { password, code } => {
                let user = self
                    .users
                    .get_mut(identity)
                    .ok_or_else(|| Error::new(ErrorKind::InvalidCredentials))?;

                let attempts_row = user
                    .attempts
                    .as_ref()
                    .map(|r| Row::new(r.record(), r.version()));
                let permit = self
                    .throttle
                    .check(attempts_row, now)
                    .map_err(|_| Error::new(ErrorKind::Throttled))?;

                // Always evaluate both factors so timing does not reveal which failed.
                let pw_ok = user.password.verify(password);
                let step_row = user
                    .last_step
                    .as_ref()
                    .map(|r| Row::new(r.record(), r.version()));
                let pending = user
                    .totp
                    .verify(permit, code, step_row, entropy)
                    .map_err(|_| Error::new(ErrorKind::InvalidCredentials))?;
                let receipt = mint_local_receipt(pending.effect());
                let otp_verdict = pending
                    .settle(receipt)
                    .map_err(|_| Error::new(ErrorKind::InvalidCredentials))?;

                match (pw_ok, otp_verdict) {
                    (true, Ok(matched)) => {
                        let next_ver = user
                            .last_step
                            .as_ref()
                            .map_or(1u64, |r| r.version().get().saturating_add(1));
                        let encoded = encode_totp_step_record(matched.step())?;
                        user.last_step = Some(Row::new(encoded, Version::new(next_ver)));
                        user.attempts = None;
                        Ok(AuthenticatedIdentity::User {
                            username: user.profile.username.clone(),
                            display_name: user.profile.display_name.clone(),
                            email: user.profile.email.clone(),
                            groups: user.profile.groups.clone(),
                        })
                    }
                    _ => {
                        let (prev_count, next_ver) =
                            user.attempts.as_ref().map_or((0u32, 1u64), |r| {
                                let c = decode_attempt_count(r.record()).unwrap_or(0);
                                (c, r.version().get().saturating_add(1))
                            });
                        let next_attempts =
                            encode_attempts_record(prev_count.saturating_add(1), now)?;
                        user.attempts = Some(Row::new(next_attempts, Version::new(next_ver)));
                        Err(Error::new(ErrorKind::InvalidCredentials))
                    }
                }
            }
        }
    }
}

#[allow(clippy::disallowed_methods)]
const fn mint_local_receipt(
    effect: &ident_base::Effect<ident_factor::Key, FactorRecord>,
) -> ident_base::Receipt {
    effect.host_applied()
}

fn encode_totp_step_record(step: u64) -> Result<TotpStep, Error> {
    let mut bytes = [0u8; 10];
    if let Some(hdr) = bytes.get_mut(..2) {
        hdr.copy_from_slice(&[1, 1]);
    }
    if let Some(body) = bytes.get_mut(2..) {
        body.copy_from_slice(&step.to_be_bytes());
    }
    match FactorRecord::decode(&bytes) {
        Ok(FactorRecord::TotpStep(s)) => Ok(s),
        _ => Err(Error::new(ErrorKind::Malformed)),
    }
}

fn encode_attempts_record(count: u32, now: UnixTime) -> Result<Attempts, Error> {
    let mut bytes = [0u8; 14];
    if let Some(hdr) = bytes.get_mut(..2) {
        hdr.copy_from_slice(&[1, 0]);
    }
    if let Some(c) = bytes.get_mut(2..6) {
        c.copy_from_slice(&count.to_be_bytes());
    }
    if let Some(t) = bytes.get_mut(6..14) {
        t.copy_from_slice(&now.secs().to_be_bytes());
    }
    match FactorRecord::decode(&bytes) {
        Ok(FactorRecord::Attempts(a)) => Ok(a),
        _ => Err(Error::new(ErrorKind::Malformed)),
    }
}

fn decode_attempt_count(attempts: &Attempts) -> Option<u32> {
    let encoded = FactorRecord::Attempts(*attempts).encode();
    let count_bytes = encoded.get(2..6)?.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*count_bytes))
}

#[cfg(test)]
mod tests {
    use super::{
        AppTokenVerifier, Credential, DirectoryAuthenticator, DirectoryUser, HmacPasswordVerifier,
        UserProfile, split_password_and_totp,
    };
    use crate::ErrorKind;
    use ident_base::{SecretBytes, UnixTime};
    use ident_expose::Expose as _;
    use ident_factor::{Digits, OtpAlg, OtpCode, OtpKey, Period, Skew, Totp};
    use ident_jose::{
        AnyVerifyKey, Audience, EdDsa, Header, Issuer, Jwk, Leeway, SecretJwk, TokenKind, Typ,
        Unsigned,
    };
    use serde::{Deserialize, Serialize};

    // RFC 6238 SHA-1 test secret ("12345678901234567890")
    const TOTP_SECRET: &[u8] = b"12345678901234567890";
    // At Unix time 59s, RFC 6238 SHA-1 6-digit TOTP is "287082" (8-digit: 94287082).
    const TOTP_TIME_SECS: u64 = 59;
    const TOTP_CODE_6: &str = "287082";

    fn make_auth() -> Result<DirectoryAuthenticator, crate::Error> {
        let mut auth = DirectoryAuthenticator::new(Digits::Six)?;
        let pw = SecretBytes::new(b"correct-horse-battery".to_vec());
        let verifier = Box::new(HmacPasswordVerifier::from_password([0x5a; 32], &pw)?);
        let key = OtpKey::import(TOTP_SECRET.to_vec())
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let period = Period::new(30).map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let totp = Totp::new(key, OtpAlg::Sha1, Digits::Six, period, Skew::Exact);
        auth.insert_user(DirectoryUser::new(
            UserProfile {
                username: "alice".to_owned(),
                display_name: "Alice".to_owned(),
                email: "alice@example.org".to_owned(),
                groups: vec!["family".to_owned()],
            },
            verifier,
            totp,
        ));
        Ok(auth)
    }

    #[test]
    fn rejects_bare_password_and_empty_password_with_code() -> Result<(), crate::Error> {
        // Bare password (no trailing 6-digit TOTP) cannot parse into PasswordAndTotp.
        let bare = SecretBytes::new(b"correct-horse-battery".to_vec());
        assert_eq!(
            split_password_and_totp(&bare, Digits::Six)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );
        // Only a 6-digit code with empty password is rejected.
        let only_code = SecretBytes::new(b"287082".to_vec());
        assert_eq!(
            split_password_and_totp(&only_code, Digits::Six)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );
        // Valid password + code splits cleanly.
        let combined = SecretBytes::new(b"correct-horse-battery287082".to_vec());
        let Credential::PasswordAndTotp { password, .. } =
            split_password_and_totp(&combined, Digits::Six)?
        else {
            return Err(crate::Error::new(ErrorKind::Malformed));
        };
        assert_eq!(password.expose(), b"correct-horse-battery");
        Ok(())
    }

    #[test]
    fn enforces_password_plus_totp_and_single_use_replay_protection() -> Result<(), crate::Error> {
        let mut auth = make_auth()?;
        let mut rng = ident_testkit::seeded(1);
        let now = UnixTime::new(TOTP_TIME_SECS);

        // Wrong password with VALID TOTP fails and must NOT burn the TOTP step.
        let bad_pw = split_password_and_totp(
            &SecretBytes::new(format!("wrong-password{TOTP_CODE_6}").into_bytes()),
            Digits::Six,
        )?;
        assert_eq!(
            auth.authenticate("alice", &bad_pw, now, &mut rng)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );

        // Correct password with WRONG TOTP fails.
        let bad_code = split_password_and_totp(
            &SecretBytes::new(b"correct-horse-battery000000".to_vec()),
            Digits::Six,
        )?;
        assert_eq!(
            auth.authenticate("alice", &bad_code, now, &mut rng)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );

        // Correct password + VALID TOTP succeeds (step was NOT burned by failed attempt).
        let good = split_password_and_totp(
            &SecretBytes::new(format!("correct-horse-battery{TOTP_CODE_6}").into_bytes()),
            Digits::Six,
        )?;
        let authed = auth.authenticate("alice", &good, now, &mut rng)?;
        assert_eq!(
            authed,
            super::AuthenticatedIdentity::User {
                username: "alice".to_owned(),
                display_name: "Alice".to_owned(),
                email: "alice@example.org".to_owned(),
                groups: vec!["family".to_owned()],
            }
        );

        // Replaying the same TOTP code in the same step is rejected.
        assert_eq!(
            auth.authenticate("alice", &good, now, &mut rng)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );

        // Unknown user gets the exact same error kind.
        assert_eq!(
            auth.authenticate("nobody", &good, now, &mut rng)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );
        Ok(())
    }

    #[test]
    fn throttles_after_repeated_failures() -> Result<(), crate::Error> {
        let mut auth = make_auth()?;
        let mut rng = ident_testkit::seeded(2);
        let now = UnixTime::new(TOTP_TIME_SECS);
        let bad = Credential::PasswordAndTotp {
            password: SecretBytes::new(b"wrong".to_vec()),
            code: OtpCode::parse("000000").map_err(|_| crate::Error::new(ErrorKind::Malformed))?,
        };
        for _ in 0..5 {
            assert_eq!(
                auth.authenticate("alice", &bad, now, &mut rng)
                    .err()
                    .map(|e| e.kind()),
                Some(ErrorKind::InvalidCredentials)
            );
        }
        // 6th attempt within backoff window is throttled.
        assert_eq!(
            auth.authenticate("alice", &bad, now, &mut rng)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Throttled)
        );
        Ok(())
    }

    #[test]
    fn verifies_scoped_app_token_and_rejects_wrong_scope_or_identity() -> Result<(), crate::Error> {
        #[derive(Serialize, Deserialize)]
        struct TestClaims {
            iss: String,
            aud: String,
            sub: String,
            client_id: String,
            scope: String,
            exp: u64,
        }

        struct TestAccessToken;

        impl TokenKind for TestAccessToken {
            const TYP: Typ = Typ::ACCESS_TOKEN;
            type Claims = TestClaims;
        }

        let jwk_json = r#"{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A"}"#;
        let secret_jwk = SecretJwk::decode(jwk_json.as_bytes())
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let public_jwk = Jwk::decode(
            br#"{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","kid":"k1","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#,
        )
        .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let signer = secret_jwk
            .signing_key::<EdDsa>()
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
        let verify_key = AnyVerifyKey::from_jwk(&public_jwk)
            .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;

        let sign = |scope: &str, client_id: &str| -> Result<SecretBytes, crate::Error> {
            let claims = TestClaims {
                iss: "https://id.example.org".to_owned(),
                aud: "directory".to_owned(),
                sub: client_id.to_owned(),
                client_id: client_id.to_owned(),
                scope: scope.to_owned(),
                exp: 2_000,
            };
            let compact = Unsigned::<EdDsa>::jwt::<TestAccessToken>(Header::new(), &claims)
                .map_err(|_| crate::Error::new(ErrorKind::Malformed))?
                .sign(&signer)
                .map_err(|_| crate::Error::new(ErrorKind::Malformed))?;
            Ok(SecretBytes::new(compact.as_str().as_bytes().to_vec()))
        };

        let verifier = AppTokenVerifier::new(
            verify_key,
            Issuer::new("https://id.example.org")
                .map_err(|_| crate::Error::new(ErrorKind::Malformed))?,
            Audience::new("directory").map_err(|_| crate::Error::new(ErrorKind::Malformed))?,
            Leeway::new(30).map_err(|_| crate::Error::new(ErrorKind::Malformed))?,
            "directory:bind".to_owned(),
        )?;
        let mut auth = make_auth()?.with_app_token_verifier(verifier);
        let mut rng = ident_testkit::seeded(3);
        let now = UnixTime::new(1_000);

        // Valid scoped token succeeds.
        let good = Credential::AppToken(sign("directory:bind", "app-sync")?);
        let authed = auth.authenticate("app-sync", &good, now, &mut rng)?;
        assert_eq!(
            authed,
            super::AuthenticatedIdentity::App {
                client_id: "app-sync".to_owned(),
                scope: "directory:bind".to_owned(),
            }
        );

        // Missing required scope rejected.
        let wrong_scope = Credential::AppToken(sign("openid profile", "app-sync")?);
        assert_eq!(
            auth.authenticate("app-sync", &wrong_scope, now, &mut rng)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );

        // Token bound to another client_id rejected.
        assert_eq!(
            auth.authenticate("other-app", &good, now, &mut rng)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );
        Ok(())
    }
}
