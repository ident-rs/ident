use crate::common;

use common::Result;
use common::rig::{CB, CLIENT, NOW, Rig, browser, error, query, redirect, response};
use http::StatusCode;
use ident_base::UnixTime;
use ident_oidc_provider::{ConsentPolicy, Key, Pkce, Record, Refresh};

const UNREAD: [&str; 2] = [
    "The request that came to this service is not complete, or it is over.",
    "Go back to the application and start again. If this page comes back, tell the person who runs it.",
];
const UNKNOWN: [&str; 2] = [
    "The application that sent you here is not known to this service.",
    "Tell the person who runs the application: its client_id has to be the one registered here, letter for letter.",
];
const ELSEWHERE: [&str; 2] = [
    "The application wants you sent back to an address that this service does not have for it.",
    "Tell the person who runs the application: its redirect_uri has to be registered here, letter for letter.",
];

fn written([reason, advice]: [&str; 2]) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Sign-in cannot go on</title></head><body><main><h1>Sign-in cannot go on</h1><p>{reason}</p><p>{advice}</p></main></body></html>"
    )
}

fn rig() -> Result<Rig> {
    let mut rig = Rig::new()?;
    rig.confidential(
        CLIENT,
        &[CB, "https://app.example/other"],
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        Refresh::Allowed,
    )?;
    Ok(rig)
}

fn page(rig: &mut Rig, q: &str) -> Result<String> {
    let outcome = rig.get(q, &browser(None)?, NOW)?;
    let r = response(outcome)?;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{q}");
    assert_eq!(r.headers().get("location"), None, "{q}");
    let header = |name: &str| r.headers().get(name).and_then(|v| v.to_str().ok());
    assert_eq!(header("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(header("cache-control"), Some("no-store"));
    assert_eq!(
        header("content-security-policy"),
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    Ok(String::from_utf8(r.into_body())?)
}

#[test]
fn a_request_that_cannot_be_answered_to_its_client_is_a_page_that_says_why_and_echoes_nothing()
-> Result {
    let mut rig = rig()?;
    let cases = [
        (query(&[], &["client_id"])?, UNREAD),
        (query(&[("client_id", "")], &[])?, UNREAD),
        (query(&[("client_id", "nobody")], &[])?, UNKNOWN),
        (
            query(&[("client_id", CLIENT), ("client_id", CLIENT)], &[])?,
            UNREAD,
        ),
        (query(&[("client_id", "s6BhdRkqt3 ")], &[])?, UNREAD),
        (query(&[], &["redirect_uri"])?, UNREAD),
        (query(&[("redirect_uri", "")], &[])?, UNREAD),
        (
            query(&[("redirect_uri", CB), ("redirect_uri", CB)], &[])?,
            UNREAD,
        ),
        (query(&[("redirect_uri", "not a uri")], &[])?, UNREAD),
        (
            query(&[("redirect_uri", "https://app.example/cb/")], &[])?,
            ELSEWHERE,
        ),
        (
            query(&[("redirect_uri", "HTTPS://app.example/cb")], &[])?,
            ELSEWHERE,
        ),
        (
            query(&[("redirect_uri", "https://app.example:443/cb")], &[])?,
            ELSEWHERE,
        ),
        (
            query(&[("redirect_uri", "https://app.example/cb?x=1")], &[])?,
            ELSEWHERE,
        ),
        (
            query(&[("redirect_uri", "https://app.example/cb#f")], &[])?,
            UNREAD,
        ),
        (
            query(&[("redirect_uri", "https://evil.example/cb")], &[])?,
            ELSEWHERE,
        ),
        (
            query(&[("redirect_uri", "https://app.example/%63b")], &[])?,
            ELSEWHERE,
        ),
        ("%zz=1".to_owned(), UNREAD),
        (String::new(), UNREAD),
    ];
    for (q, want) in &cases {
        assert_eq!(page(&mut rig, q)?, written(*want), "{q}");
    }
    assert_eq!(rig.rows(NOW).len(), 1, "only the client is stored");
    Ok(())
}

#[test]
fn redirect_uri_is_compared_at_authorize() -> Result {
    let mut rig = rig()?;
    let alice = browser(Some(("alice", 1_699_999_990)))?;
    let rows = rig.rows(NOW);
    for uri in ["https://app.example/cb2", "https://app.example/CB"] {
        let q = query(&[("redirect_uri", uri)], &[])?;
        let r = response(rig.get(&q, &alice, NOW)?)?;
        assert_eq!(r.status(), StatusCode::BAD_REQUEST, "{uri}");
        assert_eq!(r.headers().get("location"), None, "{uri}");
        assert_eq!(r.body().as_slice(), written(ELSEWHERE).as_bytes(), "{uri}");
        assert_eq!(rig.rows(NOW), rows, "{uri}: nothing is written");
    }
    let q = query(&[("redirect_uri", "https://app.example/other")], &[])?;
    let r = redirect(rig.get(&q, &alice, NOW)?)?;
    assert_eq!(
        (r.status, r.to.as_str(), r.names()),
        (
            302,
            "https://app.example/other",
            vec!["code", "state", "iss"]
        )
    );
    Ok(())
}

#[test]
fn a_page_comes_first_even_when_the_rest_of_the_request_is_wrong() -> Result {
    let mut rig = rig()?;
    let q = query(
        &[
            ("redirect_uri", "https://evil.example/cb"),
            ("response_type", "token"),
            ("scope", "x"),
        ],
        &[],
    )?;
    assert_eq!(page(&mut rig, &q)?, written(ELSEWHERE));
    Ok(())
}

#[test]
fn every_other_error_is_a_redirect_with_its_code_state_and_iss() -> Result {
    let mut rig = rig()?;
    let long_state = "s".repeat(4_097);
    let long_hint = "h".repeat(1_025);
    type Case<'a> = (&'a [(&'a str, &'a str)], &'a [&'a str], &'a str);
    let stated: [Case; 27] = [
        (&[], &["response_type"], "invalid_request"),
        (
            &[("response_type", "token")],
            &[],
            "unsupported_response_type",
        ),
        (
            &[("response_type", "code token")],
            &[],
            "unsupported_response_type",
        ),
        (
            &[("response_type", "code"), ("response_type", "code")],
            &[],
            "invalid_request",
        ),
        (&[("response_mode", "fragment")], &[], "invalid_request"),
        (&[("response_mode", "form_post")], &[], "invalid_request"),
        (&[], &["scope"], "invalid_scope"),
        (&[("scope", "profile")], &[], "invalid_scope"),
        (&[("scope", "openid  profile")], &[], "invalid_scope"),
        (
            &[("scope", "openid"), ("scope", "openid")],
            &[],
            "invalid_request",
        ),
        (&[("request", "eyJ")], &[], "request_not_supported"),
        (
            &[("request_uri", "https://rp.example/r")],
            &[],
            "request_uri_not_supported",
        ),
        (&[("registration", "{}")], &[], "registration_not_supported"),
        (&[("prompt", "none login")], &[], "invalid_request"),
        (&[("prompt", "none consent")], &[], "invalid_request"),
        (&[("prompt", "none select_account")], &[], "invalid_request"),
        (&[("prompt", "bogus")], &[], "invalid_request"),
        (&[("prompt", "login ")], &[], "invalid_request"),
        (&[("max_age", "-1")], &[], "invalid_request"),
        (&[("max_age", "abc")], &[], "invalid_request"),
        (&[("max_age", "1.5")], &[], "invalid_request"),
        (&[("max_age", "+5")], &[], "invalid_request"),
        (
            &[("max_age", "99999999999999999999")],
            &[],
            "invalid_request",
        ),
        (&[("id_token_hint", "garbage")], &[], "invalid_request"),
        (&[("nonce", "n"), ("nonce", "n")], &[], "invalid_request"),
        (
            &[("login_hint", long_hint.as_str())],
            &[],
            "invalid_request",
        ),
        (&[], &["code_challenge"], "invalid_request"),
    ];
    let unstated: [Case; 2] = [
        (&[("state", "a"), ("state", "b")], &[], "invalid_request"),
        (&[("state", long_state.as_str())], &[], "invalid_request"),
    ];
    for (state, cases) in [(Some("xyz"), &stated[..]), (None, &unstated[..])] {
        for (set, drop, want) in cases {
            let q = query(set, drop)?;
            let outcome = rig.get(&q, &browser(None)?, NOW)?;
            assert_eq!(error(outcome, state)?, *want, "{q}");
        }
    }
    assert_eq!(rig.rows(NOW).len(), 1, "an error writes nothing");
    Ok(())
}

#[test]
fn a_success_redirect_carries_the_code_state_and_iss_and_is_not_cached() -> Result {
    let mut rig = rig()?;
    let outcome = rig.get(
        &query(&[], &[])?,
        &browser(Some(("alice", 1_699_999_990)))?,
        NOW,
    )?;
    let r = response(outcome)?;
    assert_eq!(r.status(), StatusCode::FOUND);
    let header = |name: &str| r.headers().get(name).and_then(|v| v.to_str().ok());
    assert_eq!(header("cache-control"), Some("no-store"));
    assert_eq!(header("pragma"), Some("no-cache"));
    assert!(r.body().is_empty());
    let location = header("location").ok_or("no Location")?.to_owned();
    let (to, q) = location.split_once('?').ok_or("no query")?;
    assert_eq!(to, CB);
    let parts: Vec<&str> = q.split('&').collect();
    assert_eq!(parts.len(), 3);
    let code = parts
        .first()
        .and_then(|p| p.strip_prefix("code="))
        .ok_or("code first")?;
    assert_eq!(code.len(), 43);
    assert_eq!(parts.get(1), Some(&"state=xyz"));
    assert_eq!(parts.get(2), Some(&"iss=https%3A%2F%2Fop.example"));
    let digest = ident_base::Secret::<32>::from_b64url(code)?.digest();
    let rows = rig.rows(NOW);
    assert_eq!(rows.len(), 2, "the client and the code");
    assert!(matches!(
        rows.get(&Key::Code(digest)),
        Some(Record::Code(_))
    ));
    Ok(())
}

#[test]
fn a_state_is_echoed_byte_for_byte_and_an_empty_one_is_absent() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", 1_699_999_990)))?;
    let state = "a b&c=d/e%f+g?h#i~j";
    let r = redirect(rig.get(&query(&[("state", state)], &[])?, &b, NOW)?)?;
    assert_eq!(r.names(), vec!["code", "state", "iss"]);
    assert_eq!(r.param("state"), Some(state));
    let longest = "s".repeat(4_096);
    let r = redirect(rig.get(&query(&[("state", &longest)], &[])?, &b, NOW)?)?;
    assert_eq!(r.param("state"), Some(longest.as_str()));
    let r = redirect(rig.get(&query(&[("state", "")], &[])?, &b, NOW)?)?;
    assert_eq!(r.names(), vec!["code", "iss"]);
    Ok(())
}

#[test]
fn get_and_post_answer_alike_and_unknown_parameters_are_ignored() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", 1_699_999_990)))?;
    let extra = [
        ("foo", "bar"),
        ("display", "page"),
        ("ui_locales", "en"),
        ("claims_locales", "fr"),
        ("acr_values", "1"),
        ("claims", "{}"),
        ("response_mode", "query"),
    ];
    let q = query(&extra, &[])?;
    let got = redirect(rig.get(&q, &b, NOW)?)?;
    let posted = redirect(rig.post(&q, &b, NOW)?)?;
    assert_eq!(got.names(), vec!["code", "state", "iss"]);
    assert_eq!(got.to, posted.to);
    assert_eq!(got.names(), posted.names());
    assert_eq!(
        (got.param("state"), got.param("iss")),
        (posted.param("state"), posted.param("iss"))
    );
    assert_ne!(got.param("code"), posted.param("code"));
    let bad = query(&[("response_type", "token")], &[])?;
    let (a, b) = (
        rig.get(&bad, &browser(None)?, NOW)?,
        rig.post(&bad, &browser(None)?, NOW)?,
    );
    assert_eq!(redirect(a)?, redirect(b)?);
    let q = query(&[], &["client_id"])?;
    assert_eq!(
        rig.post(&q, &browser(None)?, NOW)
            .map(|o| response(o).map(|r| r.status()))
            .ok()
            .and_then(Result::ok),
        Some(StatusCode::BAD_REQUEST)
    );
    Ok(())
}

#[test]
fn a_registered_query_is_kept_and_the_parameters_follow_it() -> Result {
    let mut rig = Rig::new()?;
    let uri = "https://app.example/cb?tenant=a";
    rig.confidential(
        CLIENT,
        &[uri],
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        Refresh::Allowed,
    )?;
    let b = browser(Some(("alice", 1_699_999_990)))?;
    let r = redirect(rig.get(&query(&[("redirect_uri", uri)], &[])?, &b, NOW)?)?;
    assert_eq!(r.to, "https://app.example/cb");
    assert_eq!(r.names(), vec!["tenant", "code", "state", "iss"]);
    assert_eq!(r.param("tenant"), Some("a"));
    Ok(())
}

#[test]
fn a_loopback_port_is_the_only_part_of_a_registered_uri_that_is_free() -> Result {
    let mut rig = Rig::new()?;
    rig.confidential(
        CLIENT,
        &[
            "http://127.0.0.1:8080/cb",
            "http://[::1]:8080/cb",
            "https://app.example:8443/cb",
        ],
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        Refresh::Allowed,
    )?;
    let b = browser(Some(("alice", 1_699_999_990)))?;
    for uri in [
        "http://127.0.0.1:8080/cb",
        "http://127.0.0.1:51734/cb",
        "http://127.0.0.1/cb",
        "http://[::1]:51734/cb",
        "http://[::1]/cb",
        "https://app.example:8443/cb",
    ] {
        let r = redirect(rig.get(&query(&[("redirect_uri", uri)], &[])?, &b, NOW)?)?;
        assert_eq!(
            (r.to.as_str(), r.names()),
            (uri, vec!["code", "state", "iss"]),
            "{uri}"
        );
    }
    for uri in [
        "http://127.0.0.1:8080/other",
        "http://127.0.0.1:8080/cb/",
        "http://127.0.0.1:8080/cb?x=1",
        "http://127.0.0.2:8080/cb",
        "http://localhost:8080/cb",
        "https://127.0.0.1:8080/cb",
        "HTTP://127.0.0.1:8080/cb",
        "http://127.0.0.1.evil.example:8080/cb",
        "http://user@127.0.0.1:8080/cb",
        "http://127.0.0.1:0/cb",
        "http://127.0.0.1:65536/cb",
        "http://127.0.0.1:/cb",
        "http://127.0.0.1:80a/cb",
        "http://127.0.0.1:+80/cb",
        "https://app.example:9443/cb",
        "https://app.example/cb",
        "http://app.example:8443/cb",
    ] {
        let outcome = rig.get(&query(&[("redirect_uri", uri)], &[])?, &b, NOW)?;
        assert_eq!(
            response(outcome)?.status(),
            StatusCode::BAD_REQUEST,
            "{uri}"
        );
    }
    Ok(())
}

#[test]
fn a_login_time_in_the_future_is_no_login() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", NOW.secs() + 1)))?;
    let outcome = rig.get(&query(&[], &[])?, &b, NOW)?;
    assert!(
        matches!(outcome, ident_oidc_provider::Outcome::NeedLogin(_)),
        "{outcome:?}"
    );
    let b = browser(Some(("alice", NOW.secs())))?;
    let r = redirect(rig.get(&query(&[], &[])?, &b, UnixTime::new(NOW.secs()))?)?;
    assert_eq!(r.names(), vec!["code", "state", "iss"]);
    Ok(())
}
