use http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use http::{Request, Response, StatusCode};
use ident_base::{Digest, SecretBytes};
use ident_testkit::Counting;

use super::{Client, Credentials, Proof, Registration, base64, basic};
use crate::admission::Admission;
use crate::alg::TokenAlg;
use crate::form::Form;
use crate::names::ClientId;
use crate::record::{ClientRecord, ConsentPolicy, Pkce, Refresh, SecretMethod};
use crate::uri::RedirectUri;

type Result<T = ()> = core::result::Result<T, Box<dyn core::error::Error>>;

/// OpenID Connect Core 3.1.3.1.
const EXAMPLE: &str = "czZCaGRSa3F0MzpnWDFmQmF0M2JW";
const CHALLENGE: &str = r#"Basic realm="token", charset="UTF-8""#;

fn registration() -> Result<Registration> {
    Ok(Registration::new(
        ClientId::parse("s6BhdRkqt3")?,
        vec![RedirectUri::parse("https://client.example.org/cb")?],
        Refresh::Allowed,
        TokenAlg::Es256,
        Admission::EVERYBODY,
    )?)
}

fn confidential() -> Result<ClientRecord> {
    let (client, _) = Client::confidential(
        registration()?,
        Pkce::Required,
        ConsentPolicy::Ask,
        &mut Counting,
    );
    Ok(client.record)
}

fn public() -> Result<ClientRecord> {
    Ok(Client::public(registration()?).record)
}

fn secret_text() -> Result<String> {
    let (_, secret) = Client::confidential(
        registration()?,
        Pkce::Required,
        ConsentPolicy::Ask,
        &mut Counting,
    );
    Ok(secret.to_text())
}

fn encode(raw: &str) -> String {
    ident_testkit::form::base64(raw.as_bytes())
}

fn token_request(authorization: Option<&str>, body: &str) -> Result<(Request<Vec<u8>>, Form)> {
    let mut request = Request::post("/token");
    if let Some(value) = authorization {
        request = request.header(AUTHORIZATION, value);
    }
    Ok((
        request.body(body.as_bytes().to_vec())?,
        Form::parse(body.as_bytes())?,
    ))
}

fn parsed(
    authorization: Option<&str>,
    body: &str,
) -> Result<core::result::Result<Credentials, Response<Vec<u8>>>> {
    let (request, form) = token_request(authorization, body)?;
    Ok(Credentials::parse(&request, &form))
}

fn denied() -> Response<Vec<u8>> {
    crate::error::ErrorCode::InvalidClient.response()
}

fn wire(r: &Response<Vec<u8>>) -> String {
    let mut headers: Vec<String> = r
        .headers()
        .iter()
        .map(|(k, v)| format!("{k}: {}", String::from_utf8_lossy(v.as_bytes())))
        .collect();
    headers.sort();
    format!(
        "{}\n{}\n\n{}",
        r.status(),
        headers.join("\n"),
        String::from_utf8_lossy(r.body())
    )
}

#[test]
fn the_spec_example_decodes_to_its_id_and_secret() -> Result {
    let (id, secret) = basic(&format!("Basic {EXAMPLE}")).ok_or("not decoded")?;
    assert_eq!(id.as_str(), "s6BhdRkqt3");
    assert_eq!(
        secret.digest(),
        SecretBytes::new(b"gX1fBat3bV".to_vec()).digest()
    );
    Ok(())
}

#[test]
fn base64_reads_what_it_writes_and_nothing_else() -> Result {
    for raw in ["", "f", "fo", "foo", "foob", "fooba", "foobar"] {
        assert_eq!(base64(&encode(raw)), Some(raw.as_bytes().to_vec()), "{raw}");
    }
    assert_eq!(encode("fo"), "Zm8=");
    assert_eq!(base64("+/+/"), Some(vec![0xfb, 0xff, 0xbf]));
    assert_eq!(base64("Zm9vYg=="), Some(b"foob".to_vec()));
    for bad in [
        "Zm9v!A==",
        "Zg",
        "Zg=",
        "Zg===",
        "Zg=A",
        "Zh==",
        "Zm9=",
        "Zm9v Zg==",
        "Zm-v",
        "Zm_v",
        "====",
        "=Zg=",
        "Zg==Zg==",
    ] {
        assert_eq!(base64(bad), None, "{bad}");
    }
    Ok(())
}

#[test]
fn the_basic_value_has_one_shape() -> Result {
    let id_secret = |value: &str| basic(value).map(|(id, s)| (id.as_str().to_owned(), s.digest()));
    let want = |id: &str, s: &str| {
        Some((
            id.to_owned(),
            SecretBytes::new(s.as_bytes().to_vec()).digest(),
        ))
    };
    let ok = format!("Basic {}", encode("a:b"));
    assert_eq!(id_secret(&ok), want("a", "b"));
    assert_eq!(id_secret(&ok.replace("Basic", "bAsIc")), want("a", "b"));
    assert_eq!(id_secret(&format!("Basic {}", encode("a:"))), want("a", ""));
    assert_eq!(
        id_secret(&format!("Basic {}", encode("a:b:c"))),
        want("a", "b:c")
    );
    assert_eq!(
        id_secret(&format!("Basic {}", encode("a%3Ab:c%2Bd+e"))),
        want("a:b", "c+d e")
    );
    assert_eq!(id_secret(&format!("Bearer {}", encode("a:b"))), None);
    assert_eq!(id_secret(&format!("Basic  {}", encode("a:b"))), None);
    assert_eq!(id_secret(&format!("Basic{}", encode("a:b"))), None);
    assert_eq!(id_secret(&format!("Basic {}", encode("ab"))), None);
    assert_eq!(id_secret(&format!("Basic {}", encode(":b"))), None);
    assert_eq!(id_secret(&format!("Basic {}", encode("a%zz:b"))), None);
    assert_eq!(id_secret(&format!("Basic {}", encode("a:b%zz"))), None);
    assert_eq!(id_secret("Basic !!!!"), None);
    Ok(())
}

fn presented(credentials: &Credentials) -> Option<Digest> {
    match &credentials.proof {
        Proof::Secret(_, secret) => Some(secret.digest()),
        Proof::None | Proof::Assertion(_) => None,
    }
}

#[test]
fn the_header_the_body_or_neither_names_the_client() -> Result {
    let basic_header = format!("Basic {}", encode("c1:s3cret"));
    let by_header = parsed(Some(&basic_header), "grant_type=authorization_code")?;
    let by_header = by_header.map_err(|r| wire(&r))?;
    assert_eq!(by_header.id().as_str(), "c1");
    assert_eq!(
        presented(&by_header),
        Some(SecretBytes::new(b"s3cret".to_vec()).digest())
    );
    let agreeing = parsed(Some(&basic_header), "client_id=c1")?.map_err(|r| wire(&r))?;
    assert_eq!(agreeing.id().as_str(), "c1");
    let by_body =
        parsed(None, "client_id=c2&grant_type=authorization_code")?.map_err(|r| wire(&r))?;
    assert_eq!(by_body.id().as_str(), "c2");
    assert!(matches!(by_body.proof, Proof::None));
    let empty = parsed(None, "client_id=c2&client_secret=")?.map_err(|r| wire(&r))?;
    assert!(matches!(empty.proof, Proof::None));
    let posted = parsed(None, "client_id=c1&client_secret=s%2B3+cret%25")?;
    let posted = posted.map_err(|r| wire(&r))?;
    assert_eq!(posted.id().as_str(), "c1");
    assert!(matches!(posted.proof, Proof::Secret(SecretMethod::Post, _)));
    assert_eq!(
        presented(&posted),
        Some(SecretBytes::new(b"s+3 cret%".to_vec()).digest())
    );
    Ok(())
}

#[test]
fn every_other_shape_is_invalid_client_with_the_challenge() -> Result {
    let basic_header = format!("Basic {}", encode("c1:s3cret"));
    let cases = [
        ("neither", None, "grant_type=authorization_code"),
        (
            "both",
            Some(basic_header.as_str()),
            "client_secret=s3cret&client_id=c1",
        ),
        ("a secret in the body alone", None, "client_secret=s3cret"),
        (
            "another client in the body",
            Some(basic_header.as_str()),
            "client_id=c2",
        ),
        ("another scheme", Some("Bearer abc"), "client_id=c1"),
        ("a malformed header", Some("Basic !!"), ""),
        ("a client_id past its grammar", None, "client_id=a%01b"),
    ];
    for (name, header, body) in cases {
        let response = parsed(header, body)?.err().ok_or(name)?;
        assert_eq!(wire(&response), wire(&denied()), "{name}");
    }
    let two = Request::post("/token")
        .header(AUTHORIZATION, &basic_header)
        .header(AUTHORIZATION, &basic_header)
        .body(Vec::new())?;
    let response = Credentials::parse(&two, &Form::parse(b"")?)
        .err()
        .ok_or("two headers")?;
    assert_eq!(wire(&response), wire(&denied()));
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get(WWW_AUTHENTICATE)
            .map(|v| v.as_bytes().to_vec()),
        Some(CHALLENGE.as_bytes().to_vec())
    );
    Ok(())
}

#[test]
fn a_repeated_client_id_is_invalid_request_not_invalid_client() -> Result {
    let response = parsed(None, "client_id=a&client_id=b")?
        .err()
        .ok_or("accepted")?;
    assert_eq!(
        wire(&response),
        wire(&crate::error::ErrorCode::InvalidRequest.response())
    );
    let response = parsed(None, "client_secret=a&client_secret=b")?
        .err()
        .ok_or("accepted")?;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    Ok(())
}

const HELD: u8 = 7;

fn credentials(id: &str, secret: Option<&str>) -> Result<Credentials> {
    Ok(Credentials {
        id: ClientId::parse(id)?,
        proof: secret.map_or(Proof::None, |s| {
            Proof::Secret(SecretMethod::Basic, SecretBytes::new(s.as_bytes().to_vec()))
        }),
    })
}

#[test]
fn an_unknown_client_and_a_wrong_secret_get_the_same_bytes() -> Result {
    let row = confidential()?;
    let unknown = credentials("nobody", Some(&secret_text()?))?
        .authenticate::<u8>(None)
        .err()
        .ok_or("unknown accepted")?;
    let wrong = credentials("s6BhdRkqt3", Some("wrong"))?
        .authenticate(Some((HELD, &row)))
        .err()
        .ok_or("wrong accepted")?;
    assert_eq!(wire(&unknown), wire(&wrong));
    assert_eq!(unknown.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(unknown.body(), br#"{"error":"invalid_client"}"#);
    let none = credentials("nobody", None)?
        .authenticate::<u8>(None)
        .err()
        .ok_or("accepted")?;
    assert_eq!(wire(&none), wire(&unknown));
    Ok(())
}

#[test]
fn a_client_declared_to_post_its_secret_does_not_send_it_in_the_header() -> Result {
    let (client, secret) = Client::confidential(
        registration()?,
        Pkce::Required,
        ConsentPolicy::Ask,
        &mut Counting,
    );
    let sent = credentials("s6BhdRkqt3", Some(&secret.to_text()))?;
    assert_eq!(
        sent.authenticate(Some((HELD, &client.record))).ok(),
        Some(HELD)
    );
    let posts = client.with_secret_method(SecretMethod::Post)?;
    assert_eq!(posts.record.secret_method(), Some(SecretMethod::Post));
    let refused = sent.authenticate(Some((HELD, &posts.record)));
    assert_eq!(refused.err().map(|r| wire(&r)), Some(wire(&denied())));
    let public = Client::public(registration()?).with_secret_method(SecretMethod::Post);
    assert_eq!(
        public.err().map(|e| e.kind()),
        Some(crate::error::ErrorKind::Missing)
    );
    Ok(())
}

#[test]
fn a_public_client_is_bound_to_pkce_and_to_asking() -> Result {
    let row = public()?;
    assert_eq!(
        (row.pkce(), row.consent()),
        (Pkce::Required, ConsentPolicy::Ask)
    );
    let (client, _) = Client::confidential(
        registration()?,
        Pkce::IfSent,
        ConsentPolicy::Preauthorized,
        &mut Counting,
    );
    assert_eq!(
        (client.record.pkce(), client.record.consent()),
        (Pkce::IfSent, ConsentPolicy::Preauthorized)
    );
    Ok(())
}
