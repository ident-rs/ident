use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ident_base::UnixTime;

use crate::claims::check;
use crate::{Alg, AnyVerifyKey, Error, Jws, Kid, Policy, TokenKind, VerifyKey};

pub struct Jwt<'a> {
    pub(crate) jws: Jws<'a>,
}

pub struct VerifiedJwt {
    pub(crate) kid: Option<Kid>,
    pub(crate) typ: Option<String>,
    pub(crate) cty: Option<String>,
    pub(crate) payload: Vec<u8>,
}

impl<'a> Jwt<'a> {
    pub fn parse(compact: &'a str) -> Result<Self, Error> {
        Jws::parse(compact).map(|jws| Self { jws })
    }

    /// The header's `kid`, a hint.
    pub fn kid(&self) -> Option<&Kid> {
        self.jws.kids().first()
    }

    pub fn verify<A: Alg>(self, key: &VerifyKey<A>) -> Result<VerifiedJwt, Error> {
        let (payload, header) = self.jws.verify_parsed(key)?;
        Ok(VerifiedJwt {
            kid: header.kid,
            typ: header.typ,
            cty: header.cty,
            payload: payload.0,
        })
    }

    pub fn verify_any(self, key: &AnyVerifyKey) -> Result<VerifiedJwt, Error> {
        let (payload, header) = self.jws.verify_any_parsed(key)?;
        Ok(VerifiedJwt {
            kid: header.kid,
            typ: header.typ,
            cty: header.cty,
            payload: payload.0,
        })
    }
}

impl VerifiedJwt {
    /// That the key is the issuer's, or a `jti` new, is the caller's to check.
    pub fn claims<K: TokenKind>(
        self,
        policy: &Policy<K>,
        now: UnixTime,
    ) -> Result<K::Claims, Error> {
        check(
            policy,
            now,
            self.typ.as_deref(),
            self.cty.as_deref(),
            &self.payload,
        )
    }
}

impl fmt::Debug for Jwt<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jwt").field("kid", &self.kid()).finish()
    }
}

impl fmt::Debug for VerifiedJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedJwt")
            .field("kid", &self.kid)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned as _;
    use alloc::format;
    use alloc::string::String;

    use hmac::{Hmac, KeyInit as _, Mac as _};
    use ident_base::{SecretBytes, UnixTime, b64url_encode};
    use serde::Deserialize;
    use sha2::Sha256;

    use super::Jwt;
    use crate::{
        Audience, ErrorKind, Header, Hs256, Issuer, Kid, Leeway, Policy, SecretJwk, TokenKind, Typ,
        Unsigned,
    };

    #[derive(Deserialize)]
    struct Anything {}

    struct Generic;

    impl TokenKind for Generic {
        const TYP: Typ = Typ::Generic;
        type Claims = Anything;
    }

    const KEY: [u8; 32] = [9; 32];

    fn signed(header: &str, payload: &str) -> String {
        let input = alloc::format!(
            "{}.{}",
            b64url_encode(header.as_bytes()),
            b64url_encode(payload.as_bytes())
        );
        let mut mac = Hmac::<Sha256>::new_from_slice(&KEY).ok();
        let tag = mac.as_mut().map(|mac| {
            mac.update(input.as_bytes());
            mac.clone().finalize().into_bytes()
        });
        alloc::format!(
            "{input}.{}",
            b64url_encode(tag.as_deref().unwrap_or_default())
        )
    }

    fn claims_kind(header: &str) -> Option<ErrorKind> {
        let jwk = SecretJwk::from_oct(SecretBytes::new(alloc::vec![9; 32]));
        let policy = Policy::<Generic>::new(
            Issuer::new("i").ok()?,
            Audience::new("a").ok()?,
            Leeway::new(0).ok()?,
        )
        .ok()?;
        let token = signed(header, r#"{"iss":"i","aud":"a","exp":2000}"#);
        let verified = Jwt::parse(&token)
            .and_then(|j| j.verify(&jwk.verify_key::<Hs256>()?))
            .ok()?;
        verified
            .claims(&policy, UnixTime::new(1000))
            .err()
            .map(|e| e.kind())
    }

    #[test]
    fn a_nested_token_yields_no_claims() {
        assert_eq!(
            claims_kind(r#"{"alg":"HS256","cty":"JWT"}"#),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(
            claims_kind(r#"{"alg":"HS256","cty":"application/jwt"}"#),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(claims_kind(r#"{"alg":"HS256","cty":"other"}"#), None);
        assert_eq!(claims_kind(r#"{"alg":"HS256"}"#), None);
    }

    #[test]
    fn debug_shows_the_kid_and_neither_token_nor_claims() {
        let jwk = SecretJwk::from_oct(SecretBytes::new(alloc::vec![9; 32]));
        let (signer, verifier) = (
            jwk.signing_key::<Hs256>().ok(),
            jwk.verify_key::<Hs256>().ok(),
        );
        let header = Header::<Hs256>::new()
            .with_kid(Kid::new("the-kid").unwrap_or_else(|_| Kid(alloc::string::String::new())));
        let token = signer.and_then(|k| {
            Unsigned::<Hs256>::jws(header, b"{\"hidden\":1}")
                .ok()?
                .sign(&k)
                .ok()
        });
        let text = token
            .as_ref()
            .map(|t| t.as_str().to_owned())
            .unwrap_or_default();
        let jwt = Jwt::parse(&text).ok();
        assert_eq!(
            jwt.as_ref().and_then(Jwt::kid).map(Kid::as_str),
            Some("the-kid")
        );
        let shown = format!("{jwt:?}");
        assert!(
            shown.contains("the-kid") && !shown.contains(&text),
            "{shown}"
        );
        let verified = jwt.and_then(|j| verifier.and_then(|k| j.verify(&k).ok()));
        let shown = format!("{verified:?}");
        assert!(
            shown.contains("the-kid") && !shown.contains("hidden"),
            "{shown}"
        );
    }
}
