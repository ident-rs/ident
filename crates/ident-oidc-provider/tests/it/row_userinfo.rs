use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{CLIENT, NOW, response};
use http::{Method, Request};
use ident_base::{Secret, Store, UnixTime, b64url_decode, b64url_encode};
use ident_oidc_provider::{Key, Outcome, Record, Route, Step};
use serde::Deserialize;
use token_rig::{
    Fixture, Shape, access_bytes, bearer, digest_of, error_of, pairs, remove, secret_digest, shape,
    tokens,
};

const URL: &str = "https://op.example/userinfo";
const FORM: &str = "application/x-www-form-urlencoded";
const BOB: [u8; 32] = [7; 32];

#[derive(Deserialize)]
struct Claims {
    sub: String,
}

#[derive(Deserialize)]
struct Document {
    userinfo_endpoint: String,
}

fn served(sub: &str) -> Shape {
    (
        200,
        pairs(&[
            ("cache-control", "no-store"),
            ("content-type", "application/json"),
            ("pragma", "no-cache"),
        ]),
        format!(r#"{{"sub":"{sub}"}}"#).into_bytes(),
    )
}

fn challenged(status: u16, challenge: &str) -> Shape {
    (
        status,
        pairs(&[
            ("cache-control", "no-store"),
            ("pragma", "no-cache"),
            ("www-authenticate", challenge),
        ]),
        Vec::new(),
    )
}

fn no_credentials() -> Shape {
    challenged(401, r#"Bearer realm="userinfo""#)
}

fn invalid_request() -> Shape {
    challenged(400, r#"Bearer error="invalid_request""#)
}

fn invalid_token() -> Shape {
    challenged(401, r#"Bearer error="invalid_token""#)
}

fn build(
    method: Method,
    target: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> Result<Request<Vec<u8>>> {
    let mut builder = Request::builder().method(method).uri(target);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    Ok(builder.body(body.as_bytes().to_vec())?)
}

fn call(f: &mut Fixture, request: &Request<Vec<u8>>, now: UnixTime) -> Result<Shape> {
    let before = f.rows(now);
    let step = f.rig.provider.userinfo(request, now);
    let answer = response(f.rig.run(step, now)?)?;
    assert_eq!(f.rows(now), before, "the endpoint writes nothing");
    if answer.status() == 200 {
        common::assert_members(std::str::from_utf8(answer.body())?, &["sub"])?;
    }
    Ok(shape(&answer))
}

fn seed(
    f: &mut Fixture,
    bytes: [u8; 32],
    sub: &str,
    scopes: &[&str],
    expires: u64,
) -> Result<String> {
    let record = Record::decode(&access_bytes(CLIENT, sub, scopes, expires))?;
    let key = Key::Access(Secret::<32>::new(bytes).digest());
    f.rig.put(key, record)?;
    Ok(b64url_encode(&bytes))
}

fn issued(f: &mut Fixture) -> Result<String> {
    Ok(f.issue(&[])?.access_token)
}

#[test]
fn a_token_in_the_authorization_header_is_answered_with_its_sub_for_get_and_post() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    for method in [Method::GET, Method::POST] {
        let request = build(
            method,
            URL,
            &[("authorization", &format!("Bearer {token}"))],
            "",
        )?;
        assert_eq!(call(&mut f, &request, NOW)?, served("alice"));
    }
    Ok(())
}

#[test]
fn the_sub_is_the_one_the_id_token_of_the_same_exchange_carries() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    let payload = t.id_token.split('.').nth(1).ok_or("no payload")?;
    let claims: Claims = serde_json::from_slice(&b64url_decode(payload)?)?;
    let sub = claims.sub;
    assert_eq!(call(&mut f, &bearer(&t.access_token)?, NOW)?, served(&sub));
    Ok(())
}

#[test]
fn each_token_is_answered_with_the_sub_it_was_issued_for() -> Result {
    let mut f = Fixture::new()?;
    let bob = seed(&mut f, BOB, "bob", &["openid"], NOW.secs() + 60)?;
    let carol = seed(&mut f, [8; 32], "carol", &["openid"], NOW.secs() + 60)?;
    let alice = issued(&mut f)?;
    for (token, sub) in [(&bob, "bob"), (&carol, "carol"), (&alice, "alice")] {
        assert_eq!(call(&mut f, &bearer(token)?, NOW)?, served(sub), "{sub}");
    }
    Ok(())
}

#[test]
fn the_scheme_is_case_insensitive_and_one_or_more_spaces_separate_the_token() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    for header in [
        format!("bearer {token}"),
        format!("BEARER {token}"),
        format!("Bearer    {token}"),
    ] {
        let request = build(Method::GET, URL, &[("authorization", &header)], "")?;
        assert_eq!(call(&mut f, &request, NOW)?, served("alice"), "{header}");
    }
    Ok(())
}

#[test]
fn a_token_in_the_form_body_of_a_post_is_answered_and_other_fields_are_ignored() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    for (content_type, body) in [
        (FORM, format!("access_token={token}")),
        (FORM, format!("a=b&access_token={token}&c=d")),
        (
            "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
            format!("access_token={token}"),
        ),
        (
            FORM,
            format!("access_token=%{:02X}{}", token.as_bytes()[0], &token[1..]),
        ),
    ] {
        let request = build(Method::POST, URL, &[("content-type", content_type)], &body)?;
        assert_eq!(call(&mut f, &request, NOW)?, served("alice"), "{body}");
    }
    Ok(())
}

#[test]
fn a_token_in_the_query_is_refused_whatever_else_the_request_carries() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    let header = format!("Bearer {token}");
    for request in [
        build(Method::GET, &format!("{URL}?access_token={token}"), &[], "")?,
        build(
            Method::POST,
            &format!("{URL}?access_token={token}"),
            &[],
            "",
        )?,
        build(
            Method::GET,
            &format!("{URL}?x=1&access_token={token}"),
            &[("authorization", &header)],
            "",
        )?,
        build(
            Method::POST,
            &format!("{URL}?access_token={token}"),
            &[("content-type", FORM)],
            &format!("access_token={token}"),
        )?,
        build(
            Method::GET,
            &format!("{URL}?access_token=a&access_token=b"),
            &[],
            "",
        )?,
        build(Method::GET, &format!("{URL}?access_token=%zz"), &[], "")?,
        build(Method::GET, &format!("{URL}?access_token="), &[], "")?,
        build(Method::GET, &format!("{URL}?access_token"), &[], "")?,
        build(
            Method::GET,
            &format!("{URL}?access_token="),
            &[("authorization", &header)],
            "",
        )?,
        build(
            Method::POST,
            &format!("{URL}?access_token="),
            &[("content-type", FORM)],
            &format!("access_token={token}"),
        )?,
    ] {
        assert_eq!(
            call(&mut f, &request, NOW)?,
            invalid_request(),
            "{}",
            request.uri()
        );
    }
    let request = build(
        Method::GET,
        &format!("{URL}?x=1"),
        &[("authorization", &header)],
        "",
    )?;
    assert_eq!(call(&mut f, &request, NOW)?, served("alice"));
    Ok(())
}

#[test]
fn a_request_with_two_tokens_or_one_token_twice_is_invalid_request() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    let header = format!("Bearer {token}");
    let body = format!("access_token={token}");
    for request in [
        build(
            Method::POST,
            URL,
            &[("authorization", &header), ("content-type", FORM)],
            &body,
        )?,
        build(
            Method::POST,
            URL,
            &[("content-type", FORM)],
            &format!("{body}&{body}"),
        )?,
        build(
            Method::POST,
            URL,
            &[("content-type", FORM)],
            &format!("{body}&access_token=other"),
        )?,
        build(
            Method::GET,
            URL,
            &[("authorization", &header), ("authorization", &header)],
            "",
        )?,
        build(
            Method::POST,
            URL,
            &[("content-type", FORM)],
            "access_token=%zz",
        )?,
        build(
            Method::POST,
            URL,
            &[("content-type", FORM)],
            &format!("access_token=&{body}"),
        )?,
    ] {
        assert_eq!(call(&mut f, &request, NOW)?, invalid_request());
    }
    Ok(())
}

#[test]
fn a_bearer_header_that_is_not_a_b64token_is_invalid_request() -> Result {
    let mut f = Fixture::new()?;
    for header in [
        "Bearer",
        "Bearer ",
        "Bearer a b",
        "Bearer a,b",
        "Bearer a;b",
        "Bearer a\"b",
        "Bearer =",
        "Bearer a=b",
    ] {
        let request = build(Method::GET, URL, &[("authorization", header)], "")?;
        assert_eq!(call(&mut f, &request, NOW)?, invalid_request(), "{header}");
    }
    let body = build(
        Method::POST,
        URL,
        &[("content-type", FORM)],
        "access_token=a%20b",
    )?;
    assert_eq!(call(&mut f, &body, NOW)?, invalid_request());
    for body in ["access_token=", "access_token", "access_token=a%C3%A9b"] {
        let request = build(Method::POST, URL, &[("content-type", FORM)], body)?;
        assert_eq!(call(&mut f, &request, NOW)?, invalid_request(), "{body}");
    }
    let bytes = Request::builder()
        .uri(URL)
        .header(
            "authorization",
            http::HeaderValue::from_bytes(b"Bearer \xe9")?,
        )
        .body(Vec::new())?;
    assert_eq!(call(&mut f, &bytes, NOW)?, invalid_request());
    Ok(())
}

#[test]
fn a_request_with_no_bearer_credentials_gets_the_bare_challenge() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    let body = format!("access_token={token}");
    for request in [
        build(Method::GET, URL, &[], "")?,
        build(Method::POST, URL, &[], "")?,
        build(
            Method::GET,
            URL,
            &[("authorization", "Basic YWxpY2U6c2VjcmV0")],
            "",
        )?,
        build(Method::GET, URL, &[("authorization", "Bearertoken")], "")?,
        build(Method::GET, URL, &[("content-type", FORM)], &body)?,
        build(Method::POST, URL, &[("content-type", "text/plain")], &body)?,
        build(Method::POST, URL, &[], &body)?,
        build(Method::POST, URL, &[("content-type", FORM)], "other=1")?,
    ] {
        assert_eq!(call(&mut f, &request, NOW)?, no_credentials());
    }
    Ok(())
}

#[test]
fn a_method_other_than_get_and_post_is_invalid_request() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    for method in [Method::PUT, Method::DELETE, Method::HEAD] {
        let request = build(
            method,
            URL,
            &[("authorization", &format!("Bearer {token}"))],
            "",
        )?;
        assert_eq!(call(&mut f, &request, NOW)?, invalid_request());
    }
    Ok(())
}

#[test]
fn a_token_that_is_not_known_is_invalid_token() -> Result {
    let mut f = Fixture::new()?;
    issued(&mut f)?;
    let unseen = b64url_encode(&[1; 32]);
    let short = b64url_encode(&[1; 31]);
    let long = b64url_encode(&[1; 33]);
    for token in [
        unseen.as_str(),
        short.as_str(),
        long.as_str(),
        "x",
        "a=",
        "abc.def",
        "a+b/c~d==",
    ] {
        assert_eq!(
            call(&mut f, &bearer(token)?, NOW)?,
            invalid_token(),
            "{token}"
        );
    }
    let body = build(
        Method::POST,
        URL,
        &[("content-type", FORM)],
        &format!("access_token={unseen}"),
    )?;
    assert_eq!(call(&mut f, &body, NOW)?, invalid_token());
    Ok(())
}

#[test]
fn a_token_is_served_until_the_second_it_expires_and_not_from_it() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    let last = UnixTime::new(NOW.secs() + 3_599);
    let end = UnixTime::new(NOW.secs() + 3_600);
    let after = UnixTime::new(NOW.secs() + 86_400);
    assert_eq!(call(&mut f, &bearer(&token)?, last)?, served("alice"));
    assert_eq!(call(&mut f, &bearer(&token)?, end)?, invalid_token());
    assert_eq!(call(&mut f, &bearer(&token)?, after)?, invalid_token());
    Ok(())
}

#[test]
fn a_token_whose_client_is_no_longer_registered_is_invalid_token() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    assert_eq!(call(&mut f, &bearer(&token)?, NOW)?, served("alice"));
    remove(&mut f, Key::Client(digest_of(CLIENT)))?;
    assert_eq!(call(&mut f, &bearer(&token)?, NOW)?, invalid_token());
    Ok(())
}

#[test]
fn a_token_whose_code_was_used_twice_is_revoked_and_refused() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(
        call(&mut f, &bearer(&t.access_token)?, NOW)?,
        served("alice")
    );
    assert_eq!(
        error_of(&f.redeem(&code, NOW)?),
        (400, r#"{"error":"invalid_grant"}"#.to_owned())
    );
    assert_eq!(
        call(&mut f, &bearer(&t.access_token)?, NOW)?,
        invalid_token()
    );
    Ok(())
}

#[test]
fn a_token_without_the_openid_scope_is_forbidden_with_the_scope_it_needs() -> Result {
    let mut f = Fixture::new()?;
    let token = seed(&mut f, BOB, "bob", &["email", "profile"], NOW.secs() + 60)?;
    assert_eq!(
        call(&mut f, &bearer(&token)?, NOW)?,
        challenged(403, r#"Bearer error="insufficient_scope", scope="openid""#)
    );
    Ok(())
}

#[test]
fn the_step_loads_the_token_row_then_the_client_row_it_names_and_a_refusal_loads_none() -> Result {
    let mut f = Fixture::new()?;
    let token = issued(&mut f)?;
    let header = bearer(&token)?;
    let body = build(
        Method::POST,
        URL,
        &[("content-type", FORM)],
        &format!("access_token={token}"),
    )?;
    for request in [header, body] {
        let Step::Load(load) = f.rig.provider.userinfo(&request, NOW) else {
            return Err("not a load".into());
        };
        assert_eq!(load.keys(), &[Key::Access(secret_digest(&token))]);
        let rows = f
            .rig
            .store
            .load(load.keys(), NOW)
            .map_err(|e| format!("{e:?}"))?;
        let Step::Load(client) = load.resume(rows, &mut f.rig.entropy) else {
            return Err("not a second load".into());
        };
        assert_eq!(client.keys(), &[Key::Client(digest_of(CLIENT))]);
    }
    let Step::Done(Outcome::Respond(refused)) = f
        .rig
        .provider
        .userinfo(&build(Method::GET, URL, &[], "")?, NOW)
    else {
        return Err("not an answer".into());
    };
    assert_eq!(shape(&refused), no_credentials());
    Ok(())
}

#[test]
fn the_endpoint_routes_for_get_and_post_under_the_issuers_path_and_is_answered_through_the_store()
-> Result {
    for issuer in ["https://op.example", "https://op.example:8443/t/a"] {
        let p = common::provider(issuer)?;
        let doc: Document = serde_json::from_slice(p.metadata_json())?;
        let url = doc.userinfo_endpoint.as_str();
        assert_eq!(url, format!("{issuer}/userinfo"));
        let path = url
            .strip_prefix("https://op.example:8443")
            .or_else(|| url.strip_prefix("https://op.example"))
            .ok_or("path")?;
        for (method, want) in [
            (Method::GET, Route::Userinfo),
            (Method::POST, Route::Userinfo),
            (Method::PUT, Route::NotFound),
            (Method::DELETE, Route::NotFound),
        ] {
            let request = build(method.clone(), path, &[], "")?;
            assert_eq!(p.route(&request), want, "{method} {path}");
        }
        for target in [format!("{path}/"), path.to_uppercase()] {
            assert_eq!(
                p.route(&build(Method::GET, &target, &[], "")?),
                Route::NotFound,
                "{target}"
            );
        }
    }
    let p = common::provider("https://op.example")?;
    assert!(p.respond(Route::Userinfo).is_none());
    Ok(())
}
