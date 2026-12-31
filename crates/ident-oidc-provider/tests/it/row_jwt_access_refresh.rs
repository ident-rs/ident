use crate::common;
use crate::jwt_rig;
use crate::refresh_rig;
use crate::token_rig;

use common::Result;
use common::rig::NOW;
use http::Response;
use ident_oidc_provider::{ConsentPolicy, Key, Record, TokenAlg};
use jwt_rig::{API, BOUND, Bound, MCP, named, resource_key};
use refresh_rig::{LATER, refresh_key};
use token_rig::{
    Tokens, basic, commit_on, digest_of, error_of, guards, refused, request, secret_digest, text,
    tokens,
};

const GRANT: &str = "openid offline_access read write";

fn rig() -> Result<Bound> {
    Bound::new(TokenAlg::Rs256, ConsentPolicy::Preauthorized)
}

fn issue(b: &mut Bound, resource: &str) -> Result<(Tokens, String)> {
    let code = b.code(GRANT, resource)?;
    let t = tokens(&b.redeem(&code, &[resource])?)?;
    let refresh = t.refresh_token.clone().ok_or("no refresh_token")?;
    Ok((t, refresh))
}

fn rotation(
    b: &Bound,
    token: &str,
    scope: &str,
    resources: &[&str],
) -> Result<http::Request<Vec<u8>>> {
    let mut params = vec![("grant_type", "refresh_token"), ("refresh_token", token)];
    params.extend((!scope.is_empty()).then_some(("scope", scope)));
    params.extend(resources.iter().map(|r| ("resource", *r)));
    request(Some(&basic(BOUND, &b.secret)), &params)
}

fn rotate(
    b: &mut Bound,
    token: &str,
    scope: &str,
    resources: &[&str],
) -> Result<Response<Vec<u8>>> {
    let request = rotation(b, token, scope, resources)?;
    b.f.exchange(&request, LATER)
}

fn tail(jti: &str, rotation: u32) -> Vec<u8> {
    let mut out = vec![4];
    for scope in ["offline_access", "openid", "read", "write"] {
        out.extend(text(scope));
    }
    out.push(1);
    out.extend(text(API));
    out.extend_from_slice(&refresh_rig::DEADLINE.to_be_bytes());
    out.extend_from_slice(secret_digest(jti).as_bytes());
    out.extend_from_slice(&rotation.to_be_bytes());
    out
}

fn row(b: &Bound, token: &str) -> Result<Vec<u8>> {
    let rows = b.f.rows(LATER);
    Ok(rows
        .get(&refresh_key(token))
        .map(Record::encode)
        .ok_or("no refresh row")?)
}

#[test]
fn a_refresh_answers_a_jwt_for_the_resource_and_the_token_keeps_the_binding() -> Result {
    let mut b = rig()?;
    let (first, token) = issue(&mut b, API)?;
    let first = named(&first.access_token)?;
    assert!(row(&b, &token)?.ends_with(&tail(&first.jti, 0)));
    let request = rotation(&b, &token, "", &[API])?;
    let mut entropy = ident_testkit::seeded(9);
    let mut store = b.f.rig.store.clone();
    let commit = commit_on(&b.f.rig.provider, &mut store, &request, LATER, &mut entropy)?;
    let mut want = vec![
        (Key::Client(digest_of(BOUND)), "unchanged"),
        (refresh_key(&token), "unchanged"),
        (resource_key(API), "unchanged"),
    ];
    want.sort();
    assert_eq!(guards(&commit), want);
    let t = tokens(&rotate(&mut b, &token, "", &[API])?)?;
    let claims = named(&t.access_token)?;
    assert_eq!(
        (claims.aud.as_str(), claims.scope.as_str()),
        (API, "read write")
    );
    assert_eq!(t.scope, "read write");
    assert_ne!(claims.jti, first.jti);
    assert_eq!(t.refresh_token.as_deref(), Some(token.as_str()));
    assert!(row(&b, &token)?.ends_with(&tail(&first.jti, 0)));
    assert!(!b.f.rows(LATER).keys().any(|k| matches!(k, Key::Access(_))));
    Ok(())
}

#[test]
fn a_refresh_is_for_the_resource_it_is_bound_to_named_or_not_and_for_no_other() -> Result {
    let target = refused(400, "invalid_target");
    let mut b = rig()?;
    let (_, bound) = issue(&mut b, API)?;
    let (_, free) = issue(&mut b, "")?;
    let before = b.f.rows(LATER);
    for (token, resources) in [
        (&bound, &[MCP][..]),
        (&bound, &[API, API][..]),
        (&free, &[API][..]),
    ] {
        let answer = rotate(&mut b, token, "", resources)?;
        assert_eq!(error_of(&answer), target, "{resources:?}");
        assert_eq!(b.f.rows(LATER), before);
    }
    for resources in [&[API][..], &[]] {
        let t = tokens(&rotate(&mut b, &bound, "openid read", resources)?)?;
        let claims = named(&t.access_token)?;
        assert_eq!((claims.aud.as_str(), claims.scope.as_str()), (API, "read"));
    }
    let t = tokens(&rotate(&mut b, &free, "", &[])?)?;
    assert_eq!(t.access_token.len(), 43);
    Ok(())
}

#[test]
fn a_refused_subject_ends_the_family_on_the_rows_that_decide_it() -> Result {
    let mut b = rig()?;
    let (_, token) = issue(&mut b, API)?;
    let request = rotation(&b, &token, "", &[API])?;
    let keys = b.keys_when_refused(&request)?;
    assert_eq!(keys, [Key::Client(digest_of(BOUND)), refresh_key(&token)]);
    Ok(())
}

#[test]
fn a_narrowed_refresh_narrows_the_jwt_and_not_the_token() -> Result {
    let mut b = rig()?;
    let (_, token) = issue(&mut b, API)?;
    let before = b.f.rows(NOW);
    let none = rotate(&mut b, &token, "openid", &[API])?;
    assert_eq!(error_of(&none), refused(400, "invalid_scope"));
    assert_eq!(b.f.rows(NOW), before);
    let t = tokens(&rotate(&mut b, &token, "openid read nonsense", &[API])?)?;
    assert_eq!(t.scope, "read", "what nobody declares is ignored here too");
    assert_eq!(b.f.rows(NOW), before);
    Ok(())
}
