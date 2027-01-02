use crate::common;

use common::member::joined;
use common::passkey::run;
use common::ring::{access, es, id_token, jwk, seeded_ring, thumbprint_kid, wrapped};
use common::setup::{OWN, served};
use common::site::Site;
use common::{Check, ok, request};
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderValue, Request, Response};
use ident_accounts::{
    AccountId, AuditCursor, Core, Delivery, Email, FullName, Group, Groups, Invitee, Role, Username,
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
    seeded_ring(
        &site.rig.mem,
        &[id_entry, access_entry, access()?, id_token()?],
    )?;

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

fn dir_req(
    method: &str,
    path: &str,
    bearer: Option<&str>,
    body: &[u8],
) -> Result<Request<Vec<u8>>, String> {
    let mut req = request(method, &format!("{OWN}{path}"), &[])?;
    *req.body_mut() = body.to_vec();
    if let Some(token) = bearer {
        let val = HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| e.to_string())?;
        req.headers_mut().insert(AUTHORIZATION, val);
    }
    if !body.is_empty() {
        req.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    }
    Ok(req)
}

fn write_claims(now: u64, scope: &str) -> Claims {
    Claims {
        iss: OWN.to_owned(),
        sub: "group-sync".to_owned(),
        aud: ROSTER_AUD.to_owned(),
        exp: now + 300,
        iat: now,
        nbf: None,
        client_id: "group-sync".to_owned(),
        scope: scope.to_owned(),
    }
}

fn history_json(site: &Site) -> Result<String, String> {
    let (status, _, body) = site.get("/api/v1/admin/history", &site.first, 900)?;
    assert_eq!(status, 200);
    String::from_utf8(body).map_err(|e| e.to_string())
}

#[test]
fn directory_groups_write_creates_renames_removes_sets_memberships_and_audits() -> Check {
    let site = site_with_users()?;
    let now = site.rig.mem.now.get();
    let rw_tok = sign_at_jwt(
        ACCESS_SEED,
        &write_claims(now, "directory:read groups:write"),
    )?;

    // Create group "ops" -> 201
    let resp = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "POST",
            "/api/v1/directory/groups",
            Some(&rw_tok),
            br#"{"name":"ops"}"#,
        )?,
    )?;
    assert_eq!(resp.status().as_u16(), 201);
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).map(HeaderValue::as_bytes),
        Some(b"no-store".as_slice())
    );

    // Duplicate create -> 409
    let resp = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "POST",
            "/api/v1/directory/groups",
            Some(&rw_tok),
            br#"{"name":"ops"}"#,
        )?,
    )?;
    assert_eq!(resp.status().as_u16(), 409);

    // Set ada's memberships to ["ops"] -> 200
    let resp = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PUT",
            "/api/v1/directory/memberships/ada",
            Some(&rw_tok),
            br#"{"groups":["ops"]}"#,
        )?,
    )?;
    assert_eq!(resp.status().as_u16(), 200);
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).map(HeaderValue::as_bytes),
        Some(b"no-store".as_slice())
    );

    // Confirm via roster read
    let roster_resp = ask(&site, Some(&rw_tok))?;
    assert_eq!(roster_resp.status().as_u16(), 200);
    let parsed: RosterReply = ok(serde_json::from_slice(roster_resp.body()))?;
    let ada = parsed
        .users
        .iter()
        .find(|u| u.username == "ada")
        .ok_or("missing ada")?;
    assert_eq!(ada.groups, vec!["ops".to_owned()]);

    // Rename "ops" -> "infra" -> 200
    let resp = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PATCH",
            "/api/v1/directory/groups/ops",
            Some(&rw_tok),
            br#"{"name":"infra"}"#,
        )?,
    )?;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "rename failed: {}",
        String::from_utf8_lossy(resp.body())
    );

    // Remove "infra" -> 200
    let resp = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "DELETE",
            "/api/v1/directory/groups/infra",
            Some(&rw_tok),
            &[],
        )?,
    )?;
    assert_eq!(
        resp.status().as_u16(),
        200,
        "remove failed: {}",
        String::from_utf8_lossy(resp.body())
    );
    let hist = history_json(&site)?;
    assert!(
        hist.contains("\"kind\":\"machine\""),
        "missing machine actor in {hist}"
    );
    assert!(
        hist.contains("\"client_id\":\"group-sync\""),
        "missing client_id in {hist}"
    );
    assert!(
        hist.contains("\"act\":\"group-made\""),
        "missing group-made in {hist}"
    );
    assert!(
        hist.contains("\"act\":\"groups-changed\""),
        "missing groups-changed in {hist}"
    );
    assert!(
        hist.contains("\"act\":\"group-renamed\""),
        "missing group-renamed in {hist}"
    );
    assert!(
        hist.contains("\"act\":\"group-removed\""),
        "missing group-removed in {hist}"
    );
    Ok(())
}

#[test]
fn directory_groups_write_denies_unauthorized_readonly_user_invalid_and_unknown() -> Check {
    let site = site_with_users()?;
    let now = site.rig.mem.now.get();
    let ro_tok = sign_at_jwt(ACCESS_SEED, &write_claims(now, "directory:read"))?;
    let rw_tok = sign_at_jwt(ACCESS_SEED, &write_claims(now, "groups:write"))?;
    let mut user_claims = write_claims(now, "groups:write");
    user_claims.sub = "user-123".to_owned();
    let user_tok = sign_at_jwt(ACCESS_SEED, &user_claims)?;

    for (method, path, body) in [
        (
            "POST",
            "/api/v1/directory/groups",
            &br#"{"name":"ops"}"#[..],
        ),
        (
            "PATCH",
            "/api/v1/directory/groups/ops",
            br#"{"name":"infra"}"#,
        ),
        ("DELETE", "/api/v1/directory/groups/ops", b""),
        (
            "PUT",
            "/api/v1/directory/memberships/ada",
            br#"{"groups":["ops"]}"#,
        ),
    ] {
        // Missing token -> 401
        let r = served(
            &site.rig.mem,
            &site.rig.core,
            dir_req(method, path, None, body)?,
        )?;
        assert_eq!(r.status().as_u16(), 401, "{method} {path} missing token");
        assert_eq!(
            r.headers().get(CACHE_CONTROL).map(HeaderValue::as_bytes),
            Some(b"no-store".as_slice())
        );
        // Read-only token -> 403
        let r = served(
            &site.rig.mem,
            &site.rig.core,
            dir_req(method, path, Some(&ro_tok), body)?,
        )?;
        assert_eq!(r.status().as_u16(), 403, "{method} {path} readonly token");
        // User token -> 403
        let r = served(
            &site.rig.mem,
            &site.rig.core,
            dir_req(method, path, Some(&user_tok), body)?,
        )?;
        assert_eq!(r.status().as_u16(), 403, "{method} {path} user token");
    }

    // Invalid group name -> 400
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "POST",
            "/api/v1/directory/groups",
            Some(&rw_tok),
            br#"{"name":"BAD GROUP!"}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 400);

    // Extra JSON field -> 400
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "POST",
            "/api/v1/directory/groups",
            Some(&rw_tok),
            br#"{"name":"ops","extra":true}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 400);

    // Invalid username -> 400
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PUT",
            "/api/v1/directory/memberships/BAD!!USER",
            Some(&rw_tok),
            br#"{"groups":[]}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 400);

    // Unknown group on membership update -> 422
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PUT",
            "/api/v1/directory/memberships/ada",
            Some(&rw_tok),
            br#"{"groups":["does-not-exist"]}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 422);

    // Non-empty DELETE body -> 400
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "DELETE",
            "/api/v1/directory/groups/ops",
            Some(&rw_tok),
            br#"{"x":1}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 400);
    Ok(())
}

#[test]
fn directory_membership_updates_track_removed_groups_and_omit_synthetic_actor() -> Check {
    let site = site_with_users()?;
    let now = site.rig.mem.now.get();
    let rw_tok = sign_at_jwt(
        ACCESS_SEED,
        &write_claims(now, "directory:read groups:write"),
    )?;
    let ada_id = site.first.context().account().clone();

    // Create "ops" and add ada to it (addition only -> no untold entry yet).
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "POST",
            "/api/v1/directory/groups",
            Some(&rw_tok),
            br#"{"name":"ops"}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 201);
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PUT",
            "/api/v1/directory/memberships/ada",
            Some(&rw_tok),
            br#"{"groups":["ops"]}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 200);
    let at_now = UnixTime::new(now);
    let untold = ok(run(
        &site.rig.mem,
        Core::untold(&ada_id, at_now),
        &mut seeded(910),
    )?)?;
    assert!(untold.is_none(), "adding a group should not record untold");

    // Removing "ops" from ada must record an untold groups change.
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PUT",
            "/api/v1/directory/memberships/ada",
            Some(&rw_tok),
            br#"{"groups":[]}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 200);
    let untold = ok(run(
        &site.rig.mem,
        Core::untold(&ada_id, at_now),
        &mut seeded(911),
    )?)?;
    assert!(
        untold.is_some_and(|u| u
            .ended()
            .iter()
            .any(|e| matches!(e, ident_oidc_provider::Ended::Groups(_)))),
        "removing a group must record untold groups"
    );

    // Re-add, rename, and inspect per-account audit entries: no placeholder account id.
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PUT",
            "/api/v1/directory/memberships/ada",
            Some(&rw_tok),
            br#"{"groups":["ops"]}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 200);
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "PATCH",
            "/api/v1/directory/groups/ops",
            Some(&rw_tok),
            br#"{"name":"infra"}"#,
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 200);
    let r = served(
        &site.rig.mem,
        &site.rig.core,
        dir_req(
            "DELETE",
            "/api/v1/directory/groups/infra",
            Some(&rw_tok),
            &[],
        )?,
    )?;
    assert_eq!(r.status().as_u16(), 200);
    let step = site
        .rig
        .core
        .audit(site.first.token(), &ada_id, AuditCursor::newest(), at_now);
    let page = ok(run(&site.rig.mem, step, &mut seeded(912))?)?;
    for entry in page.entries() {
        if let Some(actor) = entry.actor() {
            assert_ne!(actor.as_bytes(), &[0; 16]);
        }
    }
    Ok(())
}
