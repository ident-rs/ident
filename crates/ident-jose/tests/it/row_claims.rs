use ident_base::UnixTime;
use ident_jose::{Audience, Issuer, Jwt, Leeway, Policy, SecretJwk, TokenKind, Typ};
use ident_testkit::vector;
use ident_testkit::vectors::{Json, Outcome, run};
use serde::Deserialize;

#[derive(Deserialize)]
struct Claims {}

struct AccessToken;

impl TokenKind for AccessToken {
    const TYP: Typ = Typ::ACCESS_TOKEN;
    type Claims = Claims;
}

#[derive(Deserialize)]
struct Settings {
    iss: String,
    aud: String,
    leeway: u64,
}

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    kind: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    jwk: Json,
    jwt: String,
    policy: Settings,
    now: u64,
    expect: Expect,
}

#[test]
fn claims_cases() {
    let tally = run::<Case>(vector!("jose-derived/claims.json"), 25, |case| {
        let policy = Issuer::new(&case.policy.iss).and_then(|iss| {
            Policy::<AccessToken>::new(
                iss,
                Audience::new(&case.policy.aud)?,
                Leeway::new(case.policy.leeway)?,
            )
        });
        let outcome = SecretJwk::decode(case.jwk.text().as_bytes())
            .and_then(|key| key.verify_key::<ident_jose::Hs256>())
            .and_then(|key| Jwt::parse(&case.jwt)?.verify(&key))
            .and_then(|jwt| jwt.claims(&policy?, UnixTime::new(case.now)));
        ident_testkit::vectors::assert_verdict(
            &outcome,
            case.expect.ok,
            case.expect.kind.as_deref(),
            |e| e.kind(),
            &case.id,
        );
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (25, 25));
}

#[test]
fn claims_not_understood_are_ignored() {
    use hmac::{Hmac, KeyInit, Mac};
    use ident_base::b64url_encode;
    use sha2::Sha256;

    let key =
        "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";
    let sign = |claims: &str| {
        let input = format!(
            "{}.{}",
            b64url_encode(br#"{"alg":"HS256","typ":"at+jwt"}"#),
            b64url_encode(claims.as_bytes())
        );
        Hmac::<Sha256>::new_from_slice(&ident_base::b64url_decode(key).unwrap_or_default())
            .map(|mut mac| {
                mac.update(input.as_bytes());
                format!("{input}.{}", b64url_encode(&mac.finalize().into_bytes()))
            })
            .unwrap_or_default()
    };
    let verdict = |claims: &str| {
        let policy = Issuer::new("https://issuer.example").and_then(|iss| {
            Policy::<AccessToken>::new(iss, Audience::new("client-1")?, Leeway::new(60)?)
        });
        SecretJwk::decode(format!(r#"{{"kty":"oct","k":"{key}"}}"#).as_bytes())
            .and_then(|k| k.verify_key::<ident_jose::Hs256>())
            .and_then(|k| Jwt::parse(&sign(claims))?.verify(&k))
            .and_then(|jwt| jwt.claims(&policy?, UnixTime::new(1_700_000_000)))
            .map(|_| ())
            .map_err(|e| e.kind())
    };
    let base = r#""iss":"https://issuer.example","aud":"client-1","exp":1700000300"#;
    assert_eq!(verdict(&format!("{{{base}}}")), Ok(()));
    for extra in [
        r#""zz":1"#,
        r#""https://example.test/claim":{"a":[1,null,"x"]}"#,
        r#""zz":null,"yy":[true]"#,
    ] {
        assert_eq!(verdict(&format!("{{{base},{extra}}}")), Ok(()), "{extra}");
    }
    assert_eq!(
        verdict(r#"{"iss":"https://issuer.example","aud":"client-1","exp":1,"zz":1}"#),
        Err(ident_jose::ErrorKind::Expired)
    );
}
