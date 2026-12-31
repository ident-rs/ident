use crate::common;

use common::{Result, provider};
use http::{Method, Request, StatusCode};
use ident_oidc_provider::{IssuerUrl, MAX_BODY, MAX_TARGET, Route};

fn req(method: Method, target: &str, body: usize) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri(target)
        .body(vec![0; body])
        .unwrap_or_default()
}

#[test]
fn method_and_path_pick_the_route_and_no_key_is_needed() -> Result {
    let long = format!("/t/authorize?{}", "a".repeat(MAX_TARGET));
    for (issuer, method, target, body, want) in [
        ("/t", Method::GET, "/t/authorize", 0, Route::Authorize),
        ("/t", Method::POST, "/t/authorize", 0, Route::Authorize),
        (
            "/t",
            Method::GET,
            "/t/authorize?client_id=x&state=y",
            0,
            Route::Authorize,
        ),
        ("/t", Method::PUT, "/t/authorize", 0, Route::NotFound),
        ("/t", Method::POST, "/t/token", 0, Route::Token),
        ("/t", Method::GET, "/t/token", 0, Route::NotFound),
        (
            "/t",
            Method::POST,
            "/t/device_authorization",
            0,
            Route::DeviceAuthorization,
        ),
        (
            "/t",
            Method::GET,
            "/t/device_authorization",
            0,
            Route::NotFound,
        ),
        (
            "/t",
            Method::GET,
            "/t/end_session?state=y",
            0,
            Route::EndSession,
        ),
        ("/t", Method::POST, "/t/end_session", 0, Route::EndSession),
        ("/t", Method::PUT, "/t/end_session", 0, Route::NotFound),
        ("/t", Method::GET, "/t/jwks.json", 0, Route::Jwks),
        ("/t", Method::POST, "/t/jwks.json", 0, Route::NotFound),
        (
            "/t",
            Method::GET,
            "/t/.well-known/openid-configuration",
            0,
            Route::Metadata,
        ),
        (
            "/t",
            Method::POST,
            "/t/.well-known/openid-configuration",
            0,
            Route::NotFound,
        ),
        (
            "/t",
            Method::GET,
            "/.well-known/oauth-authorization-server/t",
            0,
            Route::AuthorizationServer,
        ),
        (
            "/t",
            Method::GET,
            "/t/.well-known/oauth-authorization-server",
            0,
            Route::NotFound,
        ),
        ("/t", Method::GET, "/authorize", 0, Route::NotFound),
        (
            "/t",
            Method::GET,
            "/.well-known/openid-configuration",
            0,
            Route::NotFound,
        ),
        ("/t", Method::GET, "/t/authorize/", 0, Route::NotFound),
        ("/t", Method::GET, "/t/Authorize", 0, Route::NotFound),
        ("/t", Method::GET, "/t", 0, Route::NotFound),
        ("/t", Method::GET, "/", 0, Route::NotFound),
        ("/t", Method::POST, "/t/token", MAX_BODY, Route::Token),
        ("/t", Method::GET, "/t/userinfo", 0, Route::Userinfo),
        ("/t", Method::POST, "/t/userinfo", 0, Route::Userinfo),
        ("/t", Method::GET, "/t/end_session", 0, Route::EndSession),
        ("/t", Method::GET, long.as_str(), 0, Route::TargetTooLong),
        (
            "/t",
            Method::POST,
            "/t/token",
            MAX_BODY + 1,
            Route::BodyTooLarge,
        ),
        ("", Method::GET, "/authorize", 0, Route::Authorize),
        ("", Method::GET, "/t/authorize", 0, Route::NotFound),
    ] {
        let text = format!("https://op.example{issuer}");
        let request = req(method.clone(), target, body);
        let alone = Route::of(&IssuerUrl::parse(&text)?, &request);
        assert_eq!(alone, want, "{text} {method} {target}");
        assert_eq!(
            provider(&text)?.route(&request),
            alone,
            "{text} {method} {target}"
        );
    }
    Ok(())
}

#[test]
fn target_and_body_bounds_are_inclusive() -> Result {
    let p = provider("https://op.example")?;
    let target = |n: usize| format!("/authorize?{}", "a".repeat(n - "/authorize?".len()));
    assert_eq!(
        p.route(&req(Method::GET, &target(MAX_TARGET), 0)),
        Route::Authorize
    );
    assert_eq!(
        p.route(&req(Method::GET, &target(MAX_TARGET + 1), 0)),
        Route::TargetTooLong
    );
    assert_eq!(
        p.route(&req(Method::POST, "/token", MAX_BODY)),
        Route::Token
    );
    assert_eq!(
        p.route(&req(Method::POST, "/token", MAX_BODY + 1)),
        Route::BodyTooLarge
    );
    assert_eq!(
        p.route(&req(Method::POST, &target(MAX_TARGET + 1), MAX_BODY + 1)),
        Route::TargetTooLong
    );
    Ok(())
}

#[test]
fn respond_serves_only_what_this_crate_answers() -> Result {
    let p = provider("https://op.example")?;
    for (route, status) in [
        (Route::NotFound, StatusCode::NOT_FOUND),
        (Route::TargetTooLong, StatusCode::URI_TOO_LONG),
        (Route::BodyTooLarge, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let r = p.respond(route).ok_or("no response")?;
        assert_eq!(
            (r.status(), r.body().len(), r.headers().len()),
            (status, 0, 0),
            "{route:?}"
        );
    }
    assert!(p.respond(Route::Authorize).is_none());
    assert!(p.respond(Route::Token).is_none());
    assert!(p.respond(Route::DeviceAuthorization).is_none());
    assert!(p.respond(Route::EndSession).is_none());
    Ok(())
}

#[test]
fn the_provider_reads_back_what_it_was_given() -> Result {
    let p = provider("https://op.example/t")?;
    assert_eq!(p.issuer().as_str(), "https://op.example/t");
    assert_eq!(p.lifetimes(), common::lifetimes()?);
    Ok(())
}
