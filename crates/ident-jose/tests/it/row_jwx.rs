use ident_base::UnixTime;
use ident_jose::{
    Alg, AnyVerifyKey, Audience, Error, ErrorKind, Hs256, Hs384, Hs512, Issuer, Jwk, Jws, Jwt, Kid,
    Leeway, Policy, SecretJwk, TokenKind, Typ, VerifiedJwt,
};
use ident_testkit::vector;
use ident_testkit::vectors::{Json, Outcome, run};
use serde::Deserialize;

#[derive(Deserialize)]
struct Case {
    id: String,
    jwk: Json,
    jws: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Claims {
    sub: String,
    nonce: String,
    name: String,
}

struct IdToken;

impl TokenKind for IdToken {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

fn hmac<A: Alg>(key: &SecretJwk, token: &str) -> Result<VerifiedJwt, Error> {
    Jwt::parse(token)?.verify(&key.verify_key::<A>()?)
}

fn read(alg: &str, jwk: &str, token: &str, now: u64) -> Result<(Claims, bool), Error> {
    let (verified, own) = if alg.starts_with("HS") {
        let key = SecretJwk::decode(jwk.as_bytes())?;
        let verified = match alg {
            "HS256" => hmac::<Hs256>(&key, token),
            "HS384" => hmac::<Hs384>(&key, token),
            _ => hmac::<Hs512>(&key, token),
        };
        let thumbprint = Kid::from_thumbprint(&key.thumbprint());
        (verified?, key.kid() == Some(&thumbprint))
    } else {
        let key = Jwk::decode(jwk.as_bytes())?;
        let verified = Jwt::parse(token)?.verify_any(&AnyVerifyKey::from_jwk(&key)?)?;
        let thumbprint = Kid::from_thumbprint(&key.thumbprint());
        (verified, key.kid() == Some(&thumbprint))
    };
    let (issuer, audience) = (Issuer::new("https://op.example")?, Audience::new("client")?);
    let policy = Policy::<IdToken>::new(issuer, audience, Leeway::new(0)?)?;
    let claims = verified.claims(&policy, UnixTime::new(now))?;
    Ok((claims, own))
}

fn general(jwk: &str, document: &str) -> Result<Vec<u8>, Error> {
    let key = AnyVerifyKey::from_jwk(&Jwk::decode(jwk.as_bytes())?)?;
    let payload = Jws::parse_json(document.as_bytes())?.verify_any(&key)?;
    Ok(payload.bytes().to_vec())
}

#[test]
fn tokens() {
    let mut ids = Vec::new();
    let tally = run::<Case>(vector!("jwx/tokens.json"), 15, |case| {
        let (id, jwk) = (case.id.as_str(), case.jwk.text());
        ids.push(id.to_owned());
        if id == "general" {
            let payload = general(jwk, &case.jws).ok();
            assert_eq!(
                payload.as_deref(),
                Some(br#"{"iss":"https://op.example"}"#.as_slice())
            );
            return Outcome::Checked;
        }
        let claims = Claims {
            sub: "248289761001".to_owned(),
            nonce: "n-0S6_WzA2Mj".to_owned(),
            name: "Zoë \"Z\" <z@example.com>".to_owned(),
        };
        let at = |token: &str, now| read(id, jwk, token, now).map_err(|e| e.kind());
        assert_eq!(at(&case.jws, 1_700_000_299), Ok((claims, true)), "{id}");
        assert_eq!(
            at(&case.jws, 1_700_000_300),
            Err(ErrorKind::Expired),
            "{id}"
        );
        assert_eq!(
            at(&case.jws, 1_699_999_999),
            Err(ErrorKind::NotYetValid),
            "{id}"
        );
        Outcome::Checked
    });
    assert_eq!(tally.checked(), tally.total());
    assert_eq!(
        ids,
        [
            "HS256",
            "HS384",
            "HS512",
            "RS256",
            "RS384",
            "RS512",
            "PS256",
            "PS384",
            "PS512",
            "ES256",
            "ES384",
            "ES512",
            "EdDSA",
            "ML-DSA-65",
            "general"
        ]
    );
}
