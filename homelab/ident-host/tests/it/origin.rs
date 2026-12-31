use crate::common;

use common::{Check, ok, pages};
use ident_host::{
    Address, Deployment, Disagreement, OriginVerdict, OwnOrigin, ProblemType, default_lifetimes,
};
use ident_oidc_provider::IssuerUrl;
use ident_webauthn_rp::RpId;

fn own(text: &str) -> Result<OwnOrigin, String> {
    OwnOrigin::parse(text).map_err(|e| format!("{text:?}: {e:?}"))
}

#[test]
fn only_the_deployments_own_origin_is_same() -> Check {
    let own_org = own("https://example.org")?;
    assert_eq!(own_org.judge(None), OriginVerdict::Absent);
    assert_eq!(
        own_org.judge(Some(b"https://example.org")),
        OriginVerdict::Same
    );
    let foreign: [&[u8]; 12] = [
        b"null",
        b"",
        b"https://example.org.evil.example",
        b"https://evil.example",
        b"https://example.org:443",
        b"https://example.org:8443",
        b"http://example.org",
        b"https://EXAMPLE.org",
        b"https://example.org/",
        b"https://example.or",
        b"https://example.org, https://example.org",
        b" https://example.org",
    ];
    for header in foreign {
        assert_eq!(
            own_org.judge(Some(header)),
            OriginVerdict::Foreign,
            "{header:?}"
        );
    }
    let local = own("http://localhost:8080")?;
    assert_eq!(
        local.judge(Some(b"http://localhost:8080")),
        OriginVerdict::Same
    );
    assert_eq!(
        local.judge(Some(b"http://localhost")),
        OriginVerdict::Foreign
    );
    assert_eq!(local.judge(None), OriginVerdict::Absent);
    assert_eq!(
        own_org.judge(Some(b"http://localhost:8080")),
        OriginVerdict::Foreign
    );
    Ok(())
}

#[test]
fn a_misspelt_own_origin_serves_nothing() -> Check {
    for text in [
        "",
        "null",
        "example.org",
        "https://example.org/",
        "https://example.org/login",
        "https://Example.org",
        "https://example.org:",
        "https://example.org:0443",
        "https://user@example.org",
        "http://example.org",
        "https://example.org ",
    ] {
        assert_eq!(OwnOrigin::parse(text), Err(ProblemType::Server), "{text:?}");
    }
    let id = own("https://id.example.org:8443")?;
    assert_eq!(
        id.judge(Some(b"https://id.example.org:8443")),
        OriginVerdict::Same
    );
    Ok(())
}

#[test]
fn an_origin_has_one_spelling() -> Check {
    for text in [
        "https://example.org:443",
        "http://localhost:80",
        "https://example.org:65536",
        "https://EXAMPLE.org",
        "https://example.org/",
        "https://example.org/a",
        "https://example.org?a=b",
        "https://example.org#a",
        "https://example.org:80:80",
        "https://",
        "https://[::1]",
        "HTTPS://example.org",
        "https://exa_mple.org",
        "https://-a.example",
        "https://192.0.2.1",
        "http://localhost.example.org",
        "android:apk-key-hash:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert_eq!(OwnOrigin::parse(text), Err(ProblemType::Server), "{text:?}");
    }
    for text in [
        "https://example.org",
        "https://example.org:80",
        "https://xn--bcher-kva.example:65535",
        "http://localhost",
        "http://localhost:443",
    ] {
        assert_eq!(own(text)?.as_str(), text);
    }
    for (issuer, want) in [
        ("https://id.example.org", "https://id.example.org"),
        ("https://id.example.org/a/b", "https://id.example.org"),
        (
            "https://id.example.org:8443/a",
            "https://id.example.org:8443",
        ),
    ] {
        let issuer = ok(IssuerUrl::parse(issuer))?;
        assert_eq!(OwnOrigin::of(&issuer), Ok(own(want)?), "{issuer:?}");
    }
    Ok(())
}

fn made(issuer: &str, at: &str, rp: &str) -> Result<Option<Disagreement>, String> {
    let address = Address::new(
        ok(IssuerUrl::parse(issuer))?,
        own(at)?,
        ok(RpId::parse(rp))?,
    );
    let lifetimes = ok(default_lifetimes().build())?;
    let pages = pages::none()?;
    Ok(address
        .map(|address| Deployment::new(address, lifetimes, pages))
        .err())
}

#[test]
fn a_deployment_whose_address_does_not_agree_is_not_made() -> Check {
    let (origin, rp_id) = (Some(Disagreement::OwnOrigin), Some(Disagreement::RpId));
    let id = "https://id.example.com";
    let with_port = "https://id.example.com:8443";
    let with_path = "https://id.example.com/a/b";
    for (issuer, at, rp, want) in [
        (id, id, "id.example.com", None),
        (id, id, "example.com", None),
        (with_path, id, "example.com", None),
        (with_port, with_port, "example.com", None),
        ("https://localhost", "https://localhost", "localhost", None),
        (with_port, id, "example.com", origin),
        (id, with_port, "example.com", origin),
        (with_path, with_port, "example.com", origin),
        (id, "https://id.example.co", "example.com", origin),
        (id, "https://example.com", "example.com", origin),
        (id, "http://localhost", "localhost", origin),
        ("https://localhost", "http://localhost", "localhost", origin),
        (id, id, "example.org", rp_id),
        (id, id, "a.id.example.com", rp_id),
        (id, id, "d.example.com", rp_id),
        (id, id, "com", rp_id),
        (
            "https://badexample.com",
            "https://badexample.com",
            "example.com",
            rp_id,
        ),
    ] {
        assert_eq!(made(issuer, at, rp)?, want, "{issuer} {at} {rp}");
    }
    Ok(())
}

#[test]
fn an_address_on_this_machine_is_at_http_localhost_alone() -> Check {
    let issuer = ok(IssuerUrl::parse("https://id.example"))?;
    for at in ["http://localhost", "http://localhost:49152"] {
        let made = ok(Address::on_this_machine(issuer.clone(), own(at)?))?;
        assert_eq!(made.own().as_str(), at);
        assert_eq!(
            Address::new(issuer.clone(), own(at)?, ok(RpId::parse("localhost"))?),
            Err(Disagreement::OwnOrigin),
            "{at}"
        );
    }
    for at in [
        "https://id.example",
        "https://localhost",
        "https://localhost:8443",
        "https://localhost.example",
    ] {
        assert_eq!(
            Address::on_this_machine(issuer.clone(), own(at)?),
            Err(Disagreement::OwnOrigin),
            "{at}"
        );
    }
    for at in ["http://localhost.example", "http://127.0.0.1"] {
        assert_eq!(OwnOrigin::parse(at), Err(ProblemType::Server), "{at}");
    }
    Ok(())
}
