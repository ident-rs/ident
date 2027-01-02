use crate::common;

use common::padded;
use common::pages::{ASSETS, PAGES, SCRIPT, STYLE};
use common::ring::{full, with_ring};
use common::setup::{JSON, OWN, SETUP, dressed, sent, served};
use common::table::{TABLE, path_of};
use common::{
    Check, DRESS, Rig, Script, authorize_request, bare, browser_cookie, ok, problem, provider,
    provider_at, shape, undressed,
};
use http::header::{
    ACCESS_CONTROL_ALLOW_ORIGIN, CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE,
    ORIGIN, SET_COOKIE, VARY,
};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use ident_host::{
    MAX_API_BODY, MAX_PICTURE_BODY, Object, PASSKEY_START_PATH, RESUME_PATH, RpcError,
    public_metadata, unanswered,
};
use ident_oidc_provider::{MAX_BODY, MAX_TARGET, Provider, Route};

const ROOT: &str = "https://example.org";
const TENANT: &str = "https://example.org/tenant";

const ORIGINS: &[&[&str]] = &[
    &[],
    &["https://rp.example"],
    &["null"],
    &["https://example.org"],
    &["https://rp.example", "https://other.example"],
];

type Case<'a> = (String, String, Vec<(HeaderName, &'a str)>, Vec<u8>);

const RP: &str = "https://rp.example";

fn build(
    method: &str,
    url: &str,
    lines: &[(HeaderName, &str)],
    body: Vec<u8>,
) -> Result<Request<Vec<u8>>, String> {
    let mut builder = Request::builder().method(method).uri(url);
    for (name, value) in lines {
        builder = builder.header(name, *value);
    }
    ok(builder.body(body))
}

fn holds(got: bool, what: &str) -> Check {
    if got { Ok(()) } else { Err(what.to_owned()) }
}

fn one_star(response: &Response<Vec<u8>>, what: &str) -> Check {
    let lines: Vec<&HeaderValue> = response
        .headers()
        .get_all(ACCESS_CONTROL_ALLOW_ORIGIN)
        .iter()
        .collect();
    if lines == [&HeaderValue::from_static("*")] {
        Ok(())
    } else {
        Err(format!("{what}: {lines:?}"))
    }
}

fn header_is(response: &Response<Vec<u8>>, name: HeaderName, want: &str, what: &str) -> Check {
    let got: Vec<&HeaderValue> = response.headers().get_all(&name).iter().collect();
    if got == [&HeaderValue::from_str(want).map_err(|e| format!("{e}"))?] {
        Ok(())
    } else {
        Err(format!("{what}: {name} is {got:?}"))
    }
}

fn read(provider: &Provider, url: &str, origins: &[&str], cookie: bool, jwks: bool) -> Check {
    let mut lines: Vec<(HeaderName, &str)> = origins.iter().map(|o| (ORIGIN, *o)).collect();
    if cookie {
        lines.push((COOKIE, "a=b"));
    }
    let request = build("GET", url, &lines, Vec::new())?;
    let got = public_metadata(provider, &request);
    let what = format!("{url} origins {origins:?} cookie {cookie}");
    let want = provider
        .respond(if jwks { Route::Jwks } else { Route::Metadata })
        .ok_or_else(|| format!("{what}: the provider gave no answer"))?;
    if got.status() != StatusCode::OK {
        return Err(format!("{what}: status {}", got.status()));
    }
    one_star(&got, &what)?;
    header_is(&got, CONTENT_TYPE, "application/json", &what)?;
    holds(!got.headers().contains_key(SET_COOKIE), &what)?;
    holds(!got.headers().contains_key(VARY), &what)?;
    if jwks {
        if got.headers().len() != 3 {
            return Err(format!("{what}: {} header lines", got.headers().len()));
        }
        header_is(&got, CACHE_CONTROL, "public, max-age=300", &what)?;
        holds(got.body().starts_with(b"{\"keys\":["), &what)?;
    } else {
        if got.headers().len() != 2 {
            return Err(format!("{what}: {} header lines", got.headers().len()));
        }
        holds(!got.headers().contains_key(CACHE_CONTROL), &what)?;
        holds(got.body() == provider.metadata_json(), &what)?;
        holds(
            got.body().starts_with(b"{\"issuer\":\"https://example.org"),
            &what,
        )?;
    }
    if got.status() != want.status() || got.body() != want.body() {
        return Err(format!("{what}: the provider's status or body moved"));
    }
    let mut rest: HeaderMap = got.headers().clone();
    rest.remove(ACCESS_CONTROL_ALLOW_ORIGIN);
    if &rest != want.headers() {
        return Err(format!(
            "{what}: the provider's header lines moved: {rest:?}"
        ));
    }
    Ok(())
}

#[test]
fn public_metadata_allows_any_origin() -> Check {
    let root = provider()?;
    let tenant = provider_at(TENANT)?;
    for (provider, base, server_path) in [
        (&root, ROOT, "/.well-known/oauth-authorization-server"),
        (
            &tenant,
            TENANT,
            "/.well-known/oauth-authorization-server/tenant",
        ),
    ] {
        for suffix in ["", "?x=1"] {
            let metadata = format!("{base}/.well-known/openid-configuration{suffix}");
            let server = format!("{ROOT}{server_path}{suffix}");
            let jwks = format!("{base}/jwks.json{suffix}");
            for origins in ORIGINS {
                for cookie in [false, true] {
                    read(provider, &metadata, origins, cookie, false)?;
                    read(provider, &server, origins, cookie, false)?;
                    read(provider, &jwks, origins, cookie, true)?;
                }
            }
        }
    }
    Ok(())
}

fn closed(provider: &Provider, request: &Request<Vec<u8>>, what: &str) -> Check {
    let got = public_metadata(provider, request);
    if got.status() != StatusCode::NOT_FOUND {
        return Err(format!("{what}: status {}", got.status()));
    }
    if !got.body().is_empty() {
        return Err(format!("{what}: a body of {} bytes", got.body().len()));
    }
    if !got.headers().is_empty() {
        return Err(format!("{what}: header lines {:?}", got.headers()));
    }
    Ok(())
}

#[test]
fn nothing_else_is_opened_to_another_origin() -> Check {
    let root = provider()?;
    let tenant = provider_at(TENANT)?;
    let origin = [(ORIGIN, RP)];

    let edge = build(
        "GET",
        &format!("{ROOT}/jwks.json"),
        &origin,
        vec![b'a'; MAX_BODY],
    )?;
    let got = public_metadata(&root, &edge);
    if got.status() != StatusCode::OK {
        return Err(format!("a body of MAX_BODY: status {}", got.status()));
    }
    one_star(&got, "a body of MAX_BODY")?;

    let mut cases: Vec<Case> = Vec::new();
    for method in ["POST", "PUT", "HEAD", "OPTIONS", "get"] {
        for path in [
            "/.well-known/openid-configuration",
            "/.well-known/oauth-authorization-server",
            "/jwks.json",
        ] {
            cases.push((
                method.to_owned(),
                path.to_owned(),
                origin.to_vec(),
                Vec::new(),
            ));
        }
    }
    let preflight = vec![
        (ORIGIN, RP),
        (
            HeaderName::from_static("access-control-request-method"),
            "GET",
        ),
    ];
    for path in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/jwks.json",
    ] {
        cases.push((
            "OPTIONS".to_owned(),
            path.to_owned(),
            preflight.clone(),
            Vec::new(),
        ));
    }
    for path in [
        "/jwks.json/",
        "/JWKS.json",
        "/jwks",
        "/.well-known/openid-configuration/",
        "/.well-known/OpenID-Configuration",
        "/.well-known/oauth-authorization-server/",
        "/.well-known/OAuth-Authorization-Server",
        "/.well-known/oauth-authorization-server/tenant",
        "/tenant/.well-known/oauth-authorization-server",
        "/.well-known/jwks.json",
        "/",
        "/authorize",
        "/userinfo",
        "/api/v1/account",
        "/login",
        "/tenant/jwks.json",
        "/tenant/.well-known/openid-configuration",
    ] {
        cases.push((
            "GET".to_owned(),
            path.to_owned(),
            origin.to_vec(),
            Vec::new(),
        ));
    }
    cases.push((
        "POST".to_owned(),
        "/token".to_owned(),
        origin.to_vec(),
        Vec::new(),
    ));
    cases.push((
        "GET".to_owned(),
        format!("/jwks.json?{}", "a".repeat(MAX_TARGET)),
        origin.to_vec(),
        Vec::new(),
    ));
    cases.push((
        "GET".to_owned(),
        "/jwks.json".to_owned(),
        origin.to_vec(),
        vec![b'a'; MAX_BODY + 1],
    ));
    for (method, path, lines, body) in cases {
        let request = build(&method, &format!("{ROOT}{path}"), &lines, body)?;
        closed(&root, &request, &format!("{method} {path}"))?;
    }

    for path in [
        "/jwks.json",
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
        "/tenant/.well-known/oauth-authorization-server",
        "/tenant",
    ] {
        let request = build("GET", &format!("{ROOT}{path}"), &origin, Vec::new())?;
        closed(&tenant, &request, &format!("tenant GET {path}"))?;
    }
    Ok(())
}

const LOGIN_APPLICATION: &str = "/api/v1/login/application";
const CONSENT: &str = "/api/v1/consent";
const CONSENT_QUESTION: &str = "/api/v1/consent/question";
const SIGN_OUT: &str = "/api/v1/sign-out";
const SIGN_OUT_QUESTION: &str = "/api/v1/sign-out/question";
const DEVICE_VERIFY: &str = "/api/v1/device/verify";
const DEVICE_APPROVE: &str = "/api/v1/device/approve";
const REVOKE: &str = "/api/v1/account/consents/x";
const MEDIA_TYPE: &str = r#"{"type":"https://ident.rs/problem/media-type","title":"The request is not JSON","status":415}"#;
const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const TOO_LARGE: &str = r#"{"type":"https://ident.rs/problem/too-large","title":"The request is too large","status":413}"#;
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;

#[test]
fn only_bounded_json_reaches_an_operation() -> Check {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    let answer = |method: &str, path: &str, types: &[&str], body: &[u8]| {
        let request = sent(method, path, &[OWN], types, body, &[])?;
        served(&rig.mem, &rig.core, request).map(|got| shape(&got))
    };
    let mut carrying: Vec<(&str, String)> = TABLE
        .iter()
        .filter(|(_, method, row)| {
            ["POST", "PUT", "PATCH"].contains(method) && !row.starts_with("/directory/")
        })
        .map(|&(_, method, row)| (method, path_of(row)))
        .collect();
    carrying.push(("POST", RESUME_PATH.to_owned()));
    for (method, path) in &carrying {
        let what = format!("{method} {path}");
        let most = if path.ends_with("/picture") {
            MAX_PICTURE_BODY
        } else {
            MAX_API_BODY
        };
        let others: [&[&str]; 6] = [
            &[],
            &[JSON, JSON],
            &["text/plain"],
            &["application/json; charset=utf-8"],
            &["Application/JSON"],
            &["application/problem+json"],
        ];
        for types in others {
            let got = answer(method, path, types, b"{}")?;
            assert_eq!(got, problem(415, MEDIA_TYPE), "{what} {types:?}");
        }
        let got = answer(method, path, &[JSON], &padded("{}", most + 1))?;
        assert_eq!(got, problem(413, TOO_LARGE), "{what}");
        assert_eq!(rig.mem.calls(), Vec::new(), "{what}");

        let want = problem(400, MALFORMED);
        let ring = if [
            RESUME_PATH,
            LOGIN_APPLICATION,
            CONSENT,
            CONSENT_QUESTION,
            SIGN_OUT,
            SIGN_OUT_QUESTION,
            DEVICE_VERIFY,
            DEVICE_APPROVE,
        ]
        .contains(&path.as_str())
        {
            3
        } else {
            0
        };
        for body in [padded("{}", most), b"{".to_vec()] {
            let got = answer(method, path, &[JSON], &body)?;
            assert_eq!(got, want, "{what} of {} bytes", body.len());
            assert_eq!(
                rig.mem.calls(),
                vec![(Object::Provider, "load"); ring],
                "{what}"
            );
            rig.mem.forget();
        }
    }

    let mut deletes = 0_usize;
    for &(_, method, row) in TABLE
        .iter()
        .filter(|(_, method, row)| *method == "DELETE" && !row.starts_with("/directory/"))
    {
        let path = path_of(row);
        let want = match path.as_str() {
            REVOKE
            | "/api/v1/account/sessions/x"
            | "/api/v1/account/passkeys/x"
            | "/api/v1/admin/services/x"
            | "/api/v1/admin/groups/x"
            | "/api/v1/admin/messages/x"
            | "/api/v1/reminders/x"
            | "/api/v1/admin/applications/x"
            | "/api/v1/admin/users/x"
            | "/api/v1/admin/users/x/sessions"
            | "/api/v1/admin/users/x/sessions/{session}" => problem(400, MALFORMED),
            "/api/v1/account/sessions" | "/api/v1/account/pair" => problem(403, ANONYMOUS),
            _ => bare(501),
        };
        assert_eq!(answer(method, &path, &[], b"")?, want, "{path}");
        let either: [&[&str]; 2] = [&[], &[JSON]];
        for types in either {
            let got = answer(method, &path, types, b"x")?;
            assert_eq!(got, problem(400, MALFORMED), "{path} {types:?}");
        }
        deletes += 1;
    }
    assert_eq!(deletes, 13);
    assert_eq!(rig.mem.calls(), Vec::new());
    Ok(())
}

type Dressed<'a> = (&'a str, Request<Vec<u8>>, u16, &'a [&'a str]);

fn dress_of(got: &Response<Vec<u8>>, what: &str) -> Result<(u16, Vec<String>), String> {
    for (name, value) in DRESS {
        let lines: Vec<&HeaderValue> = got.headers().get_all(name).iter().collect();
        if lines != [value] {
            return Err(format!("{what}: {name} is {lines:?}, not one {value}"));
        }
    }
    let cache = got.headers().get_all(CACHE_CONTROL).iter();
    let cache: Result<Vec<String>, String> = cache
        .map(|line| ok(line.to_str()).map(str::to_owned))
        .collect();
    Ok((got.status().as_u16(), cache?))
}

#[test]
fn every_response_carries_the_security_headers() -> Check {
    const NO_STORE: &[&str] = &["no-store"];
    const YEAR: &[&str] = &["public, max-age=31536000, immutable"];
    let rig = with_ring(&full()?)?;
    let none = Rig::new()?;
    let get = |path: &str| sent("GET", path, &[], &[], b"", &[]);
    let post = |path: &str, origin: &str, media: &str, body: &[u8]| {
        sent("POST", path, &[origin], &[media], body, &[])
    };
    let asks = |set: &[(&str, &str)]| authorize_request(set, &[browser_cookie(7)]);
    let long = format!("/jwks.json?{}", "a".repeat(MAX_TARGET));
    let large = vec![b'a'; MAX_BODY + 1];
    let ticket = common::ticket_body(&common::token_text(3));

    let provided: [Dressed; 10] = [
        (
            "the JWKS",
            get("/jwks.json")?,
            200,
            &["public, max-age=300"],
        ),
        (
            "the discovery document",
            get("/.well-known/openid-configuration")?,
            200,
            &[],
        ),
        ("no route", get("/nope")?, 404, &[]),
        ("a long target", get(&long)?, 414, &[]),
        ("a large body", post("/token", RP, JSON, &large)?, 413, &[]),
        (
            "a refused token",
            post("/token", RP, JSON, b"")?,
            400,
            NO_STORE,
        ),
        ("no access token", get("/userinfo")?, 401, NO_STORE),
        ("a redirect to the login", asks(&[])?, 302, NO_STORE),
        (
            "a redirect to the client",
            asks(&[("prompt", "none")])?,
            302,
            NO_STORE,
        ),
        (
            "the provider's page",
            asks(&[("client_id", "other")])?,
            400,
            &["no-store, no-transform"],
        ),
    ];
    let first_party = [
        (
            "another method",
            sent("PUT", RESUME_PATH, &[], &[], b"", &[])?,
            405,
        ),
        ("no path", get("/api/v1/nope")?, 404),
        ("a foreign origin", post(SETUP, RP, JSON, b"{}")?, 403),
        ("a media type", post(SETUP, OWN, "text/plain", b"{}")?, 415),
        (
            "a long body",
            post(SETUP, OWN, JSON, &padded("{}", MAX_API_BODY + 1))?,
            413,
        ),
        ("an unread body", post(SETUP, OWN, JSON, b"{")?, 400),
        ("a start", post(PASSKEY_START_PATH, OWN, JSON, b"{}")?, 200),
        ("a page with no file", get("/recover")?, 501),
        (
            "another method of an asset",
            sent("POST", STYLE.path, &[], &[], b"", &[])?,
            405,
        ),
        ("a route under GET", get("/api/v1/account")?, 403),
    ];
    let files: [Dressed; 3] = [
        ("a page", get("/login")?, 200, &["no-store, no-transform"]),
        ("a style sheet", get(STYLE.path)?, 200, YEAR),
        ("a script", get(SCRIPT.path)?, 200, YEAR),
    ];
    let first_party = first_party.map(|(what, request, status)| (what, request, status, NO_STORE));
    let ringless = [
        ("the JWKS of no ring", get("/jwks.json")?, 503, NO_STORE),
        (
            "a resume of no ring",
            post(RESUME_PATH, OWN, JSON, ticket.as_bytes())?,
            503,
            NO_STORE,
        ),
    ];
    let over = |rig: &Rig, what: &str, request, status: u16, cache: &[&str]| -> Check {
        let got = dressed(&rig.mem, &rig.core, request)?;
        let (code, lines) = dress_of(&got, what)?;
        assert_eq!(code, status, "{what}");
        assert_eq!(lines, cache, "{what}");
        Ok(())
    };
    for (what, request, status, cache) in provided.into_iter().chain(first_party).chain(files) {
        over(&rig, what, request, status, cache)?;
    }
    for (what, request, status, cache) in ringless {
        over(&none, what, request, status, cache)?;
    }
    for (what, request) in [
        ("UserInfo over no list", get("/userinfo")?),
        (
            "a resume over no list",
            post(RESUME_PATH, OWN, JSON, ticket.as_bytes())?,
        ),
    ] {
        rig.mem.forget();
        rig.mem.script(2, Script::Fail(RpcError::Store));
        over(&rig, what, request, 503, NO_STORE)?;
        assert_eq!(
            rig.mem.calls(),
            vec![(Object::Provider, "load"); 5],
            "{what}"
        );
        rig.mem.stuck.borrow_mut().clear();
    }

    let page = dressed(&rig.mem, &rig.core, asks(&[("client_id", "other")])?)?;
    header_is(
        &page,
        CONTENT_SECURITY_POLICY,
        POLICY,
        "the provider's page",
    )?;

    let alone = unanswered();
    assert_eq!(
        dress_of(&alone, "unanswered")?,
        (503, vec!["no-store".to_owned()])
    );
    assert_eq!(shape(&undressed(alone)?), bare(503));
    Ok(())
}

const POLICY: &str = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'";

#[test]
fn a_page_carries_its_policy() -> Check {
    let rig = with_ring(&full()?)?;
    let policies = |request: Request<Vec<u8>>| -> Result<(u16, Vec<String>), String> {
        let got = dressed(&rig.mem, &rig.core, request)?;
        let lines = got.headers().get_all(CONTENT_SECURITY_POLICY).iter();
        let lines: Result<Vec<String>, String> = lines
            .map(|line| ok(line.to_str()).map(str::to_owned))
            .collect();
        Ok((got.status().as_u16(), lines?))
    };
    let get = |path: &str| sent("GET", path, &[], &[], b"", &[]);
    let own = "default-src 'self';";
    let drawing = POLICY.replace(own, &format!("{own} img-src 'self' blob:;"));
    for page in PAGES {
        let got = policies(get(page.path)?)?;
        let want = match page.path {
            "/services" => &drawing,
            _ => POLICY,
        };
        assert_eq!(got, (200, vec![want.to_owned()]), "{}", page.path);
    }
    for asset in ASSETS {
        let got = policies(get(asset.path)?)?;
        assert_eq!(got, (200, Vec::new()), "{}", asset.path);
    }
    for (path, status) in [("/api/v1/nope", 404), ("/recover", 501)] {
        assert_eq!(policies(get(path)?)?, (status, Vec::new()), "{path}");
    }
    let refused = authorize_request(&[("client_id", "other")], &[browser_cookie(7)])?;
    assert_eq!(policies(refused)?, (400, vec![POLICY.to_owned()]));
    Ok(())
}
