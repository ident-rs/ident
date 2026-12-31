use crate::common;

use common::{Result, provider, provider_with, rs256_keys};
use http::{Method, Request};
use ident_oidc_provider::{Provider, Route};

const WELL_KNOWN: &str = "/.well-known/oauth-authorization-server";
const ISSUERS: [(&str, &str); 3] = [
    ("https://op.example", ""),
    ("https://op.example/t", "/t"),
    ("https://op.example:8443/t/a", "/t/a"),
];

fn route(p: &Provider, method: Method, path: &str) -> Result<Route> {
    let request = Request::builder()
        .method(method)
        .uri(path)
        .body(Vec::new())?;
    Ok(p.route(&request))
}

fn served(p: &Provider, path: &str) -> Result<String> {
    let route = route(p, Method::GET, &format!("{WELL_KNOWN}{path}"))?;
    assert_eq!(route, Route::AuthorizationServer);
    let r = p.respond(route).ok_or("no response")?;
    assert_eq!((r.status().as_u16(), r.headers().len()), (200, 1));
    let kind = r.headers().get("content-type").map(|v| v.as_bytes());
    assert_eq!(kind, Some(&b"application/json"[..]));
    Ok(String::from_utf8(r.into_body())?)
}

#[test]
fn the_document_is_the_discovery_document_byte_for_byte() -> Result {
    for (issuer, path) in ISSUERS {
        for (device, sign_out) in [(false, false), (false, true), (true, false), (true, true)] {
            let mut p = provider(issuer)?;
            if device {
                p = p.with_device_authorization()?;
            }
            if sign_out {
                p = p.with_end_session()?;
            }
            let discovery = p.respond(Route::Metadata).ok_or("no response")?;
            let discovery = String::from_utf8(discovery.into_body())?;
            assert!(discovery.starts_with(&format!(r#"{{"issuer":"{issuer}","#)));
            assert_eq!(discovery.contains("device_"), device, "{issuer}");
            assert_eq!(discovery.contains("end_session"), sign_out, "{issuer}");
            assert_eq!(served(&p, path)?, discovery, "{issuer}");
            assert_eq!(p.metadata_json(), discovery.as_bytes(), "{issuer}");
        }
    }
    Ok(())
}

#[test]
fn the_well_known_path_stands_between_the_issuers_host_and_its_path() -> Result {
    for (issuer, path) in ISSUERS {
        let p = provider(issuer)?;
        let own = format!("{WELL_KNOWN}{path}");
        assert_eq!(route(&p, Method::GET, &own)?, Route::AuthorizationServer);
        assert_eq!(
            route(&p, Method::GET, &format!("{own}?x=1"))?,
            Route::AuthorizationServer
        );
        for method in [Method::POST, Method::HEAD, Method::PUT, Method::OPTIONS] {
            assert_eq!(route(&p, method, &own)?, Route::NotFound, "{issuer}");
        }
        for near in [
            format!("{own}/"),
            format!("{own}/x"),
            format!("{own}x"),
            format!("/x{own}"),
            own.to_uppercase(),
            format!("/.well-known/openid-configuration{path}/"),
        ] {
            assert_eq!(route(&p, Method::GET, &near)?, Route::NotFound, "{near}");
        }
        if !path.is_empty() {
            for other in [
                WELL_KNOWN.to_owned(),
                format!("{path}{WELL_KNOWN}"),
                format!("{WELL_KNOWN}/other"),
            ] {
                assert_eq!(route(&p, Method::GET, &other)?, Route::NotFound, "{other}");
            }
        }
    }
    Ok(())
}

#[test]
fn the_device_grant_and_its_endpoint_are_named_only_for_a_host_that_says_it_serves_it() -> Result {
    for (issuer, path) in ISSUERS {
        let without = served(&provider(issuer)?, path)?;
        assert_eq!(without.matches("device").count(), 0);
        let grants =
            r#""grant_types_supported":["authorization_code","refresh_token","client_credentials""#;
        let token = format!(r#""token_endpoint":"{issuer}/token","#);
        assert_eq!(without.matches(&format!("{grants}],")).count(), 1);
        assert_eq!(without.matches(&token).count(), 1);
        let endpoint =
            format!(r#"{token}"device_authorization_endpoint":"{issuer}/device_authorization","#);
        let device = format!(r#"{grants},"urn:ietf:params:oauth:grant-type:device_code"],"#);
        let named = without
            .replace(&token, &endpoint)
            .replace(&format!("{grants}],"), &device);
        let p = provider(issuer)?.with_device_authorization()?;
        assert_eq!(served(&p, path)?, named);
        assert_eq!(
            route(&p, Method::POST, &format!("{path}/device_authorization"))?,
            Route::DeviceAuthorization
        );

        let both = p.with_end_session()?;
        let reversed = provider(issuer)?
            .with_end_session()?
            .with_device_authorization()?;
        assert_eq!(both.metadata_json(), reversed.metadata_json());
    }
    Ok(())
}

#[test]
fn no_member_is_an_empty_list() -> Result {
    let p = provider_with("https://op.example", rs256_keys()?)?;
    for p in [
        provider("https://op.example")?,
        p.with_device_authorization()?.with_end_session()?,
    ] {
        let doc = served(&p, "")?;
        assert_eq!(doc.matches('[').count(), 10);
        assert_eq!(doc.matches("[]").count(), 0);
    }
    Ok(())
}
