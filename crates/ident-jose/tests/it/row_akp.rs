use ident_jose::{
    AnyVerifyKey, EdDsa, Error, Es256, Header, Hs256, Jwk, Jws, MlDsa65, Rs256, SecretJwk, Unsigned,
};
use ident_testkit::vector;
use ident_testkit::vectors::{Json, Outcome, assert_verdict, run};
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestRunner};
use serde::Deserialize;

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    kind: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    op: String,
    alg: Option<String>,
    jwk: Option<Json>,
    jwk_json: Option<String>,
    expect: Expect,
}

fn bind(alg: &str, jwk: &str) -> Result<(), Error> {
    macro_rules! bound {
        ($alg:ty) => {
            if jwk.contains(r#""priv""#) || jwk.contains(r#""oct""#) {
                SecretJwk::decode(jwk.as_bytes())?
                    .verify_key::<$alg>()
                    .map(|_| ())
            } else {
                Jwk::decode(jwk.as_bytes())?
                    .verify_key::<$alg>()
                    .map(|_| ())
            }
        };
    }
    match alg {
        "ML-DSA-65" => bound!(MlDsa65),
        "ES256" => bound!(Es256),
        "RS256" => bound!(Rs256),
        "EdDSA" => bound!(EdDsa),
        "HS256" => SecretJwk::decode(jwk.as_bytes())?
            .verify_key::<Hs256>()
            .map(|_| ()),
        _ => Err(ident_jose::ErrorKind::UnsupportedAlg.into()),
    }
}

#[test]
fn akp_cases() {
    let tally = run::<Case>(vector!("jose-derived/akp.json"), 44, |case| {
        let jwk = case
            .jwk
            .as_ref()
            .map(Json::text)
            .or(case.jwk_json.as_deref())
            .unwrap_or_default();
        let outcome = match case.op.as_str() {
            "jwk_decode" => Jwk::decode(jwk.as_bytes()).map(|_| ()),
            "secret_jwk_decode" => SecretJwk::decode(jwk.as_bytes()).map(|_| ()),
            "jwk_verify_key" => bind(case.alg.as_deref().unwrap_or_default(), jwk),
            "any_verify_key" => Jwk::decode(jwk.as_bytes())
                .and_then(|key| AnyVerifyKey::from_jwk(&key))
                .map(|_| ()),
            _ => return Outcome::NotApplicable,
        };
        let expect = &case.expect;
        assert_verdict(
            &outcome,
            expect.ok,
            expect.kind.as_deref(),
            |e| e.kind(),
            &case.id,
        );
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (44, 44));
}

#[derive(Deserialize)]
struct KeyGen {
    seed: String,
    pk: String,
}

fn b64url(hex: &str) -> String {
    ident_base::b64url_encode(&ident_testkit::unhex(hex))
}

fn keys() -> Vec<(String, String)> {
    let mut keys = Vec::new();
    let tally = run::<KeyGen>(vector!("acvp/ML-DSA-keyGen-FIPS204.json"), 25, |case| {
        keys.push((b64url(&case.pk), b64url(&case.seed)));
        Outcome::Checked
    });
    assert_eq!(tally.checked(), 25);
    keys
}

fn config(seed: u64) -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        rng_seed: RngSeed::Fixed(seed),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn akp_round_trip() {
    let keys = keys();
    let strategy = (
        0..keys.len(),
        "[a-zA-Z0-9 \"\\\\/-]{0,30}",
        prop::sample::select(vec!["", r#","use":"sig""#]),
        prop::sample::select(vec![
            "",
            r#","key_ops":["verify"]"#,
            r#","key_ops":["sign","verify"]"#,
        ]),
    );
    let outcome = TestRunner::new(config(0x5eed_00b1)).run(&strategy, |(at, kid, usage, ops)| {
        let (octets, seed) = keys.get(at).cloned().unwrap_or_default();
        let kid = if kid.is_empty() {
            String::new()
        } else {
            let text = serde_json::to_string(&kid).unwrap_or_default();
            format!(r#","kid":{text}"#)
        };
        let head = format!(r#""kty":"AKP","pub":"{octets}"{kid},"alg":"ML-DSA-65"{usage}"#);
        let secret = SecretJwk::decode(format!(r#"{{"priv":"{seed}",{head}{ops}}}"#).as_bytes());
        prop_assert_eq!(secret.as_ref().err().map(|e| e.kind()), None);
        let public = secret.as_ref().ok().and_then(SecretJwk::public);
        let written = serde_json::to_string(&public).unwrap_or_default();
        prop_assert_eq!(written, format!("{{{head}}}"));
        let text = format!("{{{head}{ops}}}");
        let again = Jwk::decode(text.as_bytes());
        prop_assert_eq!(
            again
                .as_ref()
                .ok()
                .and_then(|k| serde_json::to_string(k).ok()),
            Some(text)
        );
        let thumbprint = secret.ok().map(|k| k.thumbprint());
        prop_assert!(thumbprint.is_some());
        for key in [public, again.ok()] {
            prop_assert_eq!(key.map(|k| k.thumbprint()), thumbprint);
        }
        Ok(())
    });
    assert_eq!(outcome.err().map(|e| e.to_string()), None);
}

#[test]
fn mldsa_round_trip() {
    let keys = keys();
    let strategy = (
        0..keys.len(),
        proptest::collection::vec(any::<u8>(), 0..80),
        any::<u64>(),
        any::<prop::sample::Index>(),
    );
    let outcome =
        TestRunner::new(config(0x5eed_00b2)).run(&strategy, |(at, payload, draw, change)| {
            let (octets, seed) = keys.get(at).cloned().unwrap_or_default();
            let jwk =
                format!(r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{octets}","priv":"{seed}"}}"#);
            let secret = SecretJwk::decode(jwk.as_bytes());
            let mut e = ident_testkit::seeded(draw);
            let token = secret
                .as_ref()
                .ok()
                .and_then(|k| k.signing_key::<MlDsa65>().ok())
                .and_then(|key| {
                    Unsigned::<MlDsa65>::jws(Header::new(), &payload)
                        .and_then(|u| u.sign_hedged(&key, &mut e))
                        .ok()
                })
                .map(|t| t.as_str().to_owned())
                .unwrap_or_default();
            let key = secret
                .ok()
                .and_then(|k| k.public())
                .and_then(|k| k.verify_key::<MlDsa65>().ok());
            let read = |token: &str| {
                let key = key.as_ref()?;
                let payload = Jws::parse(token).and_then(|jws| jws.verify(key)).ok()?;
                Some(payload.bytes().to_vec())
            };
            prop_assert_eq!(read(&token), Some(payload));
            let at = change.index(token.len());
            let mut changed = token.into_bytes();
            if let Some(byte) = changed.get_mut(at) {
                *byte = if *byte == b'A' { b'B' } else { b'A' };
            }
            prop_assert_eq!(read(&String::from_utf8(changed).unwrap_or_default()), None);
            Ok(())
        });
    assert_eq!(outcome.err().map(|e| e.to_string()), None);
}
