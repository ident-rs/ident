use crate::common;

use hmac::{Hmac, KeyInit, Mac};
use ident_base::b64url_encode;
use ident_jose::{Hs256, Jws, SecretJwk};
use ident_testkit::vector;
use ident_testkit::vectors::{Json, Outcome, Vector, run};
use proptest::prelude::*;
use proptest::test_runner::{RngSeed, TestError, TestRunner};
use serde::Deserialize;
use sha2::Sha256;

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    kind: Option<String>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    alg: String,
    jwk: Json,
    jws: String,
    expect: Expect,
}

fn row(file: Vector, total: usize) {
    let tally = run::<Case>(file, total, |case| {
        let outcome = common::verify(&case.alg, case.jwk.text(), &case.jws);
        ident_testkit::vectors::assert_verdict(
            &outcome,
            case.expect.ok,
            case.expect.kind.as_deref(),
            |e| e.kind(),
            &case.id,
        );
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (total, total));
}

#[test]
fn header_cases() {
    row(vector!("jose-derived/header.json"), 25);
}

#[test]
fn algorithm_confusion() {
    row(vector!("rfc8725-derived/jws-alg.json"), 25);
}

const KEY: &str =
    "AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow";

fn token(kid: &str, extra: &str) -> String {
    let key = ident_base::b64url_decode(KEY).unwrap_or_default();
    let header = format!(
        r#"{{"alg":"HS256","kid":{},{extra}"x":0}}"#,
        serde_json::to_string(kid).unwrap_or_default()
    );
    let input = format!(
        "{}.{}",
        b64url_encode(header.as_bytes()),
        b64url_encode(b"payload")
    );
    Hmac::<Sha256>::new_from_slice(&key)
        .map(|mut mac| {
            mac.update(input.as_bytes());
            format!("{input}.{}", b64url_encode(&mac.finalize().into_bytes()))
        })
        .unwrap_or_default()
}

#[test]
fn kid_never_selects() -> Result<(), TestError<(String, usize)>> {
    let extras = [
        "",
        r#""jku":"https://attacker.example/keys","#,
        r#""jwk":{"kty":"oct","k":"AA"},"#,
        r#""x5u":"https://attacker.example/c","x5c":["AA"],"#,
    ];
    let config = ProptestConfig {
        cases: 128,
        rng_seed: RngSeed::Fixed(0x5eed_0002),
        failure_persistence: None,
        ..ProptestConfig::default()
    };
    let key = SecretJwk::decode(format!(r#"{{"kty":"oct","k":"{KEY}"}}"#).as_bytes())
        .and_then(|k| k.verify_key::<Hs256>());
    TestRunner::new(config).run(&(".{0,40}", 0..extras.len()), |(kid, extra)| {
        let text = token(&kid, extras.get(extra).copied().unwrap_or_default());
        let parsed = Jws::parse(&text);
        prop_assert_eq!(parsed.as_ref().err().map(|e| e.kind()), None);
        let payload = parsed.and_then(|jws| jws.verify(key.as_ref().map_err(|e| *e)?));
        prop_assert_eq!(
            payload.map(|p| p.bytes().to_vec()).ok(),
            Some(b"payload".to_vec())
        );
        Ok(())
    })
}

fn parsed(header: &str) -> Option<ident_jose::ErrorKind> {
    let text = format!(
        "{}.{}.AQ",
        b64url_encode(header.as_bytes()),
        b64url_encode(b"p")
    );
    Jws::parse(&text).err().map(|e| e.kind())
}

#[test]
fn a_header_with_input_after_its_json_text_is_invalid() {
    let malformed = Some(ident_jose::ErrorKind::Malformed);
    assert_eq!(parsed(r#"{"alg":"HS256"}"#), None);
    assert_eq!(parsed("{\"alg\":\"HS256\"} \n"), None);
    for bad in [
        r#"{"alg":"HS256"}x"#,
        r#"{"alg":"HS256"}{}"#,
        r#"{"alg":"HS256"} {"alg":"HS256"}"#,
        r#"{"alg":"HS256"},"#,
    ] {
        assert_eq!(parsed(bad), malformed, "{bad}");
    }
    let protected = |header: &str| b64url_encode(header.as_bytes());
    let flattened = |p: &str| format!(r#"{{"payload":"AA","protected":"{p}","signature":"AQ"}}"#);
    let kind = |json: &str| Jws::parse_json(json.as_bytes()).err().map(|e| e.kind());
    assert_eq!(kind(&flattened(&protected(r#"{"alg":"HS256"}"#))), None);
    assert_eq!(
        kind(&flattened(&protected(r#"{"alg":"HS256"}x"#))),
        malformed
    );
    let document = flattened(&protected(r#"{"alg":"HS256"}"#));
    assert_eq!(kind(&format!("{document} \n")), None);
    for trailing in ["x", "{}", ",", &document] {
        assert_eq!(
            kind(&format!("{document}{trailing}")),
            malformed,
            "{trailing}"
        );
    }
}

#[test]
fn names_outside_the_bmp_are_compared_correctly() {
    let dup = Some(ident_jose::ErrorKind::DuplicateMember);
    assert_eq!(
        parsed("{\"alg\":\"HS256\",\"\\ud83d\\ude00\":1,\"\u{1F600}\":2}"),
        dup
    );
    assert_eq!(
        parsed("{\"alg\":\"HS256\",\"\\ud83d\\ude00\":1,\"\\ud83d\\ude01\":2}"),
        None
    );
    let protected = b64url_encode(b"{\"alg\":\"HS256\",\"\\ud83d\\ude00\":1}");
    let flattened = |header: &str| {
        format!(
            r#"{{"payload":"AA","protected":"{protected}","header":{header},"signature":"AQ"}}"#
        )
    };
    let kind = |json: String| Jws::parse_json(json.as_bytes()).err().map(|e| e.kind());
    assert_eq!(kind(flattened("{\"\u{1F600}\":2}")), dup);
    assert_eq!(kind(flattened("{\"\\ud83d\\ude00\":2}")), dup);
    assert_eq!(kind(flattened("{\"\\ud83d\\ude01\":2}")), None);
    assert_eq!(
        parsed("{\"alg\":\"HS256\",\"\\ud83d\":1}"),
        Some(ident_jose::ErrorKind::Malformed)
    );
}
