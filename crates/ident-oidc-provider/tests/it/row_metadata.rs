use crate::common;

use common::{Members, Result, a2_pair, es_pair, provider, provider_with, rs256_keys, rsa_pair};
use http::{Method, Request};
use ident_oidc_provider::Route;
use serde::Deserialize;

const ROOT: &str = concat!(
    r#"{"issuer":"https://op.example","#,
    r#""authorization_endpoint":"https://op.example/authorize","#,
    r#""token_endpoint":"https://op.example/token","#,
    r#""userinfo_endpoint":"https://op.example/userinfo","#,
    r#""jwks_uri":"https://op.example/jwks.json","#,
    r#""scopes_supported":["openid","profile","email","groups","offline_access"],"#,
    r#""response_types_supported":["code"],"#,
    r#""response_modes_supported":["query"],"#,
    r#""grant_types_supported":["authorization_code","refresh_token","client_credentials"],"#,
    r#""subject_types_supported":["public"],"#,
    r#""id_token_signing_alg_values_supported":["RS256"],"#,
    r#""token_endpoint_auth_methods_supported":["private_key_jwt","client_secret_basic","client_secret_post","none"],"#,
    r#""token_endpoint_auth_signing_alg_values_supported":["ML-DSA-65","ES256","EdDSA"],"#,
    r#""code_challenge_methods_supported":["S256"],"#,
    r#""claims_supported":["iss","sub","aud","exp","iat","auth_time","nonce","at_hash","acr","amr","sid","email","email_verified","name","preferred_username","groups"],"#,
    r#""request_parameter_supported":false,"#,
    r#""request_uri_parameter_supported":false,"#,
    r#""claims_parameter_supported":false,"#,
    r#""authorization_response_iss_parameter_supported":true}"#,
);

fn get(path: &str) -> Request<Vec<u8>> {
    request(Method::GET, path)
}

fn request(method: Method, path: &str) -> Request<Vec<u8>> {
    Request::builder()
        .method(method)
        .uri(path)
        .body(Vec::new())
        .unwrap_or_default()
}

#[derive(Deserialize)]
struct Endpoints {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
    jwks_uri: String,
}

#[test]
fn the_document_is_exactly_this() -> Result {
    let p = provider_with("https://op.example", rs256_keys()?)?;
    assert_eq!(String::from_utf8(p.metadata_json().to_vec())?, ROOT);
    Ok(())
}

#[test]
fn the_logout_endpoint_is_named_only_for_a_host_that_says_it_serves_it() -> Result {
    for issuer in ["https://op.example", "https://op.example:8443/t/a"] {
        let p = provider_with(issuer, rs256_keys()?)?;
        let without = String::from_utf8(p.metadata_json().to_vec())?;
        assert_eq!(without.matches("end_session").count(), 0);
        assert_eq!(without.matches("logout").count(), 0);
        let p = p.with_end_session()?;
        let jwks = format!(r#""jwks_uri":"{issuer}/jwks.json","#);
        let named = format!(r#"{jwks}"end_session_endpoint":"{issuer}/end_session","#);
        assert_eq!(
            String::from_utf8(p.metadata_json().to_vec())?,
            without.replace(&jwks, &named)
        );
        for method in [Method::GET, Method::POST] {
            let path = issuer
                .strip_prefix("https://op.example")
                .unwrap_or_default();
            let path = path.strip_prefix(":8443").unwrap_or(path);
            let r = request(method, &format!("{path}/end_session"));
            assert_eq!(p.route(&r), Route::EndSession);
        }
    }
    Ok(())
}

#[test]
fn back_channel_logout_is_advertised_only_for_a_host_that_says_it_sends() -> Result {
    let p = provider_with("https://op.example", rs256_keys()?)?.with_backchannel_logout()?;
    let jwks = r#""jwks_uri":"https://op.example/jwks.json","#;
    let named = format!(
        r#"{jwks}"backchannel_logout_supported":true,"backchannel_logout_session_supported":true,"#
    );
    let want = ROOT.replace(jwks, &named);
    assert_eq!(String::from_utf8(p.metadata_json().to_vec())?, want);
    Ok(())
}

#[test]
fn a_path_issuer_prefixes_every_endpoint() -> Result {
    let p = provider_with("https://op.example:8443/t/a", rs256_keys()?)?;
    let want = ROOT.replace("https://op.example", "https://op.example:8443/t/a");
    assert_eq!(String::from_utf8(p.metadata_json().to_vec())?, want);
    Ok(())
}

#[test]
fn every_advertised_endpoint_routes() -> Result {
    for issuer in ["https://op.example", "https://op.example:8443/t/a"] {
        let p = provider(issuer)?;
        let doc: Endpoints = serde_json::from_slice(p.metadata_json())?;
        assert_eq!(doc.issuer, issuer);
        let path = |url: &str| {
            url.strip_prefix("https://op.example:8443")
                .or_else(|| url.strip_prefix("https://op.example"))
                .unwrap_or(url)
                .to_owned()
        };
        for (url, method, want) in [
            (&doc.authorization_endpoint, Method::GET, Route::Authorize),
            (&doc.authorization_endpoint, Method::POST, Route::Authorize),
            (&doc.token_endpoint, Method::POST, Route::Token),
            (&doc.userinfo_endpoint, Method::GET, Route::Userinfo),
            (&doc.userinfo_endpoint, Method::POST, Route::Userinfo),
            (&doc.jwks_uri, Method::GET, Route::Jwks),
            (
                &format!("{issuer}/.well-known/openid-configuration"),
                Method::GET,
                Route::Metadata,
            ),
        ] {
            assert_eq!(p.route(&request(method.clone(), &path(url))), want, "{url}");
        }
    }
    Ok(())
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Members>,
}

fn names(key: &Members) -> Vec<&str> {
    key.keys().map(String::as_str).collect()
}

#[test]
fn the_jwks_lists_each_public_key_with_kid_alg_and_use_in_order() -> Result {
    let p = provider("https://op.example")?;
    let served = p
        .respond(p.route(&get("/jwks.json")))
        .ok_or("no response")?;
    assert_eq!(served.status(), 200);
    assert_eq!(
        served.headers().get("content-type").map(|v| v.as_bytes()),
        Some(&b"application/json"[..])
    );
    let doc: Jwks = serde_json::from_slice(served.body())?;
    let pairs = [a2_pair()?, rsa_pair()?, es_pair()?];
    assert_eq!(doc.keys.len(), pairs.len());
    for ((key, pair), (kty, alg, members)) in doc.keys.iter().zip(&pairs).zip([
        ("RSA", "RS256", vec!["alg", "e", "kid", "kty", "n", "use"]),
        ("RSA", "RS256", vec!["alg", "e", "kid", "kty", "n", "use"]),
        (
            "EC",
            "ES256",
            vec!["alg", "crv", "kid", "kty", "use", "x", "y"],
        ),
    ]) {
        assert_eq!(names(key), members);
        assert_eq!(key.get("kid").map(String::as_str), Some(pair.kid.as_str()));
        assert_eq!(key.get("kty").map(String::as_str), Some(kty));
        assert_eq!(key.get("alg").map(String::as_str), Some(alg));
        assert_eq!(key.get("use").map(String::as_str), Some("sig"));
    }
    assert_eq!(
        doc.keys.first().and_then(|k| k.get("n")),
        Some(&common::modulus())
    );
    assert_eq!(p.jwks().entries().len(), 3);
    Ok(())
}

#[test]
fn the_discovery_document_lists_the_id_token_algorithms_of_the_set() -> Result {
    let p = provider("https://op.example")?;
    let want = ROOT.replace(
        r#""id_token_signing_alg_values_supported":["RS256"]"#,
        r#""id_token_signing_alg_values_supported":["ES256","RS256"]"#,
    );
    assert_eq!(String::from_utf8(p.metadata_json().to_vec())?, want);
    Ok(())
}

#[test]
fn the_metadata_route_serves_the_document_as_json() -> Result {
    let p = provider_with("https://op.example", rs256_keys()?)?;
    let served = p
        .respond(p.route(&get("/.well-known/openid-configuration")))
        .ok_or("no response")?;
    assert_eq!(served.status(), 200);
    assert_eq!(
        served.headers().get("content-type").map(|v| v.as_bytes()),
        Some(&b"application/json"[..])
    );
    assert_eq!(served.body().as_slice(), ROOT.as_bytes());
    Ok(())
}
