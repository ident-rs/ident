use crate::common::Result;
use crate::common::rig::{CB, CLIENT, NOW, registration, response};
use crate::device_rig::Started;
use crate::token_rig::{
    Fixture, PUBLIC, basic, body, digest_of, error_of, redemption, redemption_with, request, shape,
    tokens,
};

use http::Request;
use ident_oidc_provider::{
    Client, ConsentPolicy, DeviceGrant, Pkce, Record, Refresh, SecretMethod,
};

const POST: &str = "post";
const SECRET: &str = "a text + drawn = at & random %";

fn fixture() -> Result<Fixture> {
    let mut f = Fixture::new()?;
    let r = registration(POST, &[CB], Refresh::Allowed)?.with_device_grant(DeviceGrant::Allowed);
    let client =
        Client::confidential_from_digest(r, Pkce::Required, ConsentPolicy::Ask, digest_of(SECRET));
    f.rig.add(client.with_secret_method(SecretMethod::Post)?)?;
    Ok(f)
}

fn device(
    f: &mut Fixture,
    auth: Option<&str>,
    params: &[(&str, &str)],
) -> Result<http::Response<Vec<u8>>> {
    let step = f
        .rig
        .provider
        .device_authorization(&request(auth, params)?, NOW);
    response(f.rig.run(step, NOW)?)
}

#[test]
fn a_secret_in_the_body_authenticates_every_grant_and_a_device_authorization() -> Result {
    let mut f = fixture()?;
    let own = [("client_id", POST), ("client_secret", SECRET)];
    let code = f.code(&[
        ("client_id", POST),
        ("scope", "openid offline_access"),
        ("prompt", "consent"),
    ])?;
    let issued = tokens(&f.exchange(&redemption_with(None, &code, &own)?, NOW)?)?;
    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    let grant = [("grant_type", "refresh_token"), ("refresh_token", &refresh)];
    let basic = basic(POST, SECRET);
    let refused = f.exchange(&request(Some(&basic), &grant)?, NOW)?;
    assert_eq!(
        error_of(&refused),
        (401, r#"{"error":"invalid_client"}"#.to_owned())
    );
    tokens(&f.exchange(&request(None, &[&grant[..], &own].concat())?, NOW)?)?;

    let scope = ("scope", "openid");
    let refused = device(&mut f, Some(&basic), &[scope])?;
    assert_eq!(refused.status(), 401);
    let started = device(&mut f, None, &[own[0], own[1], scope])?;
    assert_eq!(started.status(), 200);
    let started: Started = serde_json::from_slice(started.body())?;
    let poll = [
        ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
        ("device_code", started.device.as_str()),
    ];
    let refused = f.exchange(&request(Some(&basic), &poll)?, NOW)?;
    assert_eq!(refused.status(), 401);
    let later = NOW.saturating_add(6);
    let pending = f.exchange(&request(None, &[&poll[..], &own].concat())?, later)?;
    assert_eq!(
        error_of(&pending),
        (400, r#"{"error":"authorization_pending"}"#.to_owned())
    );
    for record in f.rows(NOW).values().map(Record::encode) {
        assert!(!record.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));
    }
    Ok(())
}

#[test]
fn each_client_authenticates_by_the_method_it_registered_and_no_other() -> Result {
    let mut f = fixture()?;
    let code = f.code(&[("client_id", POST)])?;
    let own = f.secret.clone();
    let id = ("client_id", POST);
    let secret = ("client_secret", SECRET);
    let header = basic(POST, SECRET);
    let unknown = f.redeem_as("nobody", SECRET, &code, NOW)?;
    assert_eq!(
        error_of(&unknown),
        (401, r#"{"error":"invalid_client"}"#.to_owned())
    );
    let mut in_query = redemption_with(None, &code, &[id])?;
    *in_query.uri_mut() = format!("https://op.example/token?{}", body(&[id, secret])).parse()?;
    let cases: Vec<(&str, Request<Vec<u8>>)> = vec![
        ("a header", redemption(POST, SECRET, &code)?),
        (
            "a header beside the body",
            redemption_with(Some(&header), &code, &[id, secret])?,
        ),
        (
            "a malformed header beside the body",
            redemption_with(Some("Basic !"), &code, &[id, secret])?,
        ),
        (
            "a wrong secret",
            redemption_with(None, &code, &[id, ("client_secret", "wrong")])?,
        ),
        (
            "an empty secret",
            redemption_with(None, &code, &[id, ("client_secret", "")])?,
        ),
        ("no secret", redemption_with(None, &code, &[id])?),
        ("no client_id", redemption_with(None, &code, &[secret])?),
        ("a secret in the query", in_query),
        (
            "a client of the header",
            redemption_with(
                None,
                &code,
                &[("client_id", CLIENT), ("client_secret", &own)],
            )?,
        ),
        (
            "a public client",
            redemption_with(None, &code, &[("client_id", PUBLIC), secret])?,
        ),
    ];
    for (name, request) in cases {
        let got = f.exchange(&request, NOW)?;
        assert_eq!(shape(&got), shape(&unknown), "{name}");
    }
    let twice = redemption_with(None, &code, &[id, secret, secret])?;
    assert_eq!(
        error_of(&f.exchange(&twice, NOW)?),
        (400, r#"{"error":"invalid_request"}"#.to_owned())
    );
    let good = redemption_with(None, &code, &[id, secret])?;
    tokens(&f.exchange(&good, NOW)?)?;
    Ok(())
}
