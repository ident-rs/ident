use crate::common;

use common::member::joined;
use common::passkey::run;
use common::ring::{es, jwk, seeded_ring, thumbprint_kid, wrapped};
use common::setup::{OWN, served};
use common::site::Site;
use common::{Check, ok, request};
use http::header::{AUTHORIZATION, CACHE_CONTROL};
use http::{HeaderValue, Request, Response};
use ident_accounts::{
    AccountId, Delivery, Email, FullName, Group, Groups, Invitee, Role, Username,
};
use ident_base::{UnixTime, b64url_encode};
use ident_host::{Generated, RingEntry};
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};
use ident_testkit::seeded;
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use serde::{Deserialize, Serialize};

const ROSTER_AUD: &str = "https://example.org/api/v1/directory";
const ACCESS_SEED: u8 = 0x42;
const ID_SEED: u8 = 0x43;

#[derive(Serialize)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nbf: Option<u64>,
    client_id: String,
    scope: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct RosterReply {
    users: Vec<RosterEntry>,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct RosterEntry {
    username: String,
    name: String,
    email: String,
    active: bool,
    groups: Vec<String>,
}

fn sign_at_jwt(seed: u8, claims: &Claims) -> Result<String, String> {
    let kid = thumbprint_kid(seed)?;
    let header = format!(r#"{{"alg":"ES256","typ":"at+jwt","kid":"{kid}"}}"#);
    let payload = ok(serde_json::to_vec(claims))?;
    let input = format!(
        "{}.{}",
        b64url_encode(header.as_bytes()),
        b64url_encode(&payload)
    );
    let key = ok(SigningKey::from_slice(&[seed; 32]))?;
    let sig: Signature = key.sign(input.as_bytes());
    Ok(format!("{input}.{}", b64url_encode(&sig.to_bytes())))
}

fn roster_req(bearer: Option<&str>) -> Result<Request<Vec<u8>>, String> {
    let mut req = request("GET", &format!("{OWN}/api/v1/directory/roster"), &[])?;
    if let Some(token) = bearer {
        let val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| e.to_string())?;
        req.headers_mut().insert(AUTHORIZATION, val);
    }
    Ok(req)
}

fn ask(site: &Site, bearer: Option<&str>) -> Result<Response<Vec<u8>>, String> {
    served(&site.rig.mem, &site.rig.core, roster_req(bearer)?)
}

fn base_claims(now: u64) -> Claims {
    Claims {
        iss: OWN.to_owned(),
        sub: "directory-sync".to_owned(),
        aud: ROSTER_AUD.to_owned(),
        exp: now + 300,
        iat: now,
        nbf: None,
        client_id: "directory-sync".to_owned(),
        scope: "directory:read".to_owned(),
    }
}

fn site_with_users() -> Result<Site, String> {
    let site = Site::new()?;
    let now = site.rig.mem.clock();

    // Seed an ES256 AccessToken key and an ES256 IdToken key (different seeds).
    let access_entry = ok(RingEntry::new(
        Generated::new(jwk(ACCESS_SEED)?, wrapped(1)),
        KeyPurpose::AccessToken,
        TokenAlg::Es256,
        KeyLead::Standard,
        UnixTime::new(1_000),
    ))?;
    let id_entry = es(ID_SEED)?;
    seeded_ring(&site.rig.mem, &[id_entry, access_entry])?;

    // Member bob is joined and then disabled.
    let (bob_id, _, _) = joined(&site.rig, site.first.token())?;
    let step = site.rig.core.disable(site.first.token(), &bob_id, now);
    ok(run(&site.rig.mem, step, &mut seeded(801))?)?;

    // Member carol is invited with a past last_day (ended).
    let carol_id = AccountId::generate(&mut seeded(802));
    let family = ok(Group::parse("family"))?;
    let carol = Invitee::new(
        ok(Username::parse("carol"))?,
        ok(Email::parse("carol@example.org"))?,
        ok(FullName::parse("Carol"))?,
        Role::Member,
        ok(Groups::new(vec![family]))?,
    )
    .until(UnixTime::new(now.secs() - 60))
    .ok_or("failed to set end time")?;
    let step = site
        .rig
        .core
        .invite(site.first.token(), &carol_id, carol, Delivery::Copy, now);
    ok(run(&site.rig.mem, step, &mut seeded(803))?)?;

    site.rig.mem.forget();
    Ok(site)
}

#[test]
fn directory_roster_returns_minimal_users_and_marks_inactive() -> Check {
    let site = site_with_users()?;
    let now = site.rig.mem.now.get();
    let tok = sign_at_jwt(ACCESS_SEED, &base_claims(now))?;
    let resp = ask(&site, Some(&tok))?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).map(HeaderValue::as_bytes),
        Some(b"no-store".as_slice())
    );
    let body_text = std::str::from_utf8(resp.body()).map_err(|e| e.to_string())?;
    // Ensure only minimal directory fields appear (no secret/session/role/id keys).
    for forbidden in [
        "\"id\"",
        "\"role\"",
        "\"sessions\"",
        "\"passkeys\"",
        "\"pair\"",
    ] {
        assert!(
            !body_text.contains(forbidden),
            "unexpected field {forbidden} in {body_text}"
        );
    }
    let parsed: RosterReply = ok(serde_json::from_slice(resp.body()))?;
    assert_eq!(parsed.users.len(), 3);

    let find = |u: &str| {
        parsed
            .users
            .iter()
            .find(|e| e.username == u)
            .ok_or_else(|| format!("missing user {u}"))
    };
    assert!(find("ada")?.active);
    assert!(!find("bob")?.active);
    let carol = find("carol")?;
    assert!(!carol.active);
    assert_eq!(carol.groups, vec!["family".to_owned()]);
    Ok(())
}

#[test]
fn directory_roster_refuses_missing_invalid_expired_wrong_aud_scope_or_user_token() -> Check {
    let site = site_with_users()?;
    let now = site.rig.mem.now.get();

    // Missing -> 401
    let resp = ask(&site, None)?;
    assert_eq!(resp.status().as_u16(), 401);
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).map(HeaderValue::as_bytes),
        Some(b"no-store".as_slice())
    );

    // Malformed -> 401
    assert_eq!(ask(&site, Some("not-a-jwt"))?.status().as_u16(), 401);

    // Expired -> 401
    let mut expired = base_claims(now);
    expired.exp = now - 60;
    expired.iat = now - 120;
    assert_eq!(
        ask(&site, Some(&sign_at_jwt(ACCESS_SEED, &expired)?))?
            .status()
            .as_u16(),
        401
    );

    // Wrong aud -> 401
    let mut wrong_aud = base_claims(now);
    wrong_aud.aud = "https://other.example.org".to_owned();
    assert_eq!(
        ask(&site, Some(&sign_at_jwt(ACCESS_SEED, &wrong_aud)?))?
            .status()
            .as_u16(),
        401
    );

    // Wrong issuer -> 401
    let mut wrong_iss = base_claims(now);
    wrong_iss.iss = "https://evil.example.org".to_owned();
    assert_eq!(
        ask(&site, Some(&sign_at_jwt(ACCESS_SEED, &wrong_iss)?))?
            .status()
            .as_u16(),
        401
    );

    // Signed with IdToken key (not AccessToken key) -> 401
    assert_eq!(
        ask(&site, Some(&sign_at_jwt(ID_SEED, &base_claims(now))?))?
            .status()
            .as_u16(),
        401
    );

    // Future nbf -> 401
    let mut future_nbf = base_claims(now);
    future_nbf.nbf = Some(now + 120);
    assert_eq!(
        ask(&site, Some(&sign_at_jwt(ACCESS_SEED, &future_nbf)?))?
            .status()
            .as_u16(),
        401
    );

    // Wrong scope -> 403
    let mut wrong_scope = base_claims(now);
    wrong_scope.scope = "openid profile".to_owned();
    assert_eq!(
        ask(&site, Some(&sign_at_jwt(ACCESS_SEED, &wrong_scope)?))?
            .status()
            .as_u16(),
        403
    );

    // User token (sub != client_id) -> 403
    let mut user_tok = base_claims(now);
    user_tok.sub = "user-account-id".to_owned();
    assert_eq!(
        ask(&site, Some(&sign_at_jwt(ACCESS_SEED, &user_tok)?))?
            .status()
            .as_u16(),
        403
    );
    Ok(())
}

#[test]
fn directory_roster_fails_when_account_load_halts() -> Check {
    use common::Script;
    use ident_host::RpcError;

    let site = site_with_users()?;
    let now = site.rig.mem.now.get();
    let tok = sign_at_jwt(ACCESS_SEED, &base_claims(now))?;

    // Calls 0..=1 load the ring; call 2 loads the roster; call 3 loads an account view.
    site.rig.mem.script(3, Script::Fail(RpcError::Store));
    let resp = ask(&site, Some(&tok))?;
    assert_eq!(resp.status().as_u16(), 503);
    Ok(())
}
