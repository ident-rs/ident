use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use ident_base::UnixTime;
use serde::Deserialize;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use super::{Audience, Expiry, Issuer, Leeway, Policy, ReadBack, TokenKind, Typ, check};
use crate::{ErrorKind, MAX_LEEWAY, MAX_NAME_LEN, SigningAlg};

#[derive(Deserialize)]
struct Anything {}

struct Kind;
struct Generic;

impl TokenKind for Kind {
    const TYP: Typ = Typ::Explicit("at+jwt");
    type Claims = Anything;
}

impl TokenKind for Generic {
    const TYP: Typ = Typ::Generic;
    type Claims = Anything;
}

impl ReadBack for Generic {}

const NOW: u64 = 1_000;

fn policy() -> Policy<Kind> {
    Policy {
        issuer: Issuer(String::from("i")),
        audience: Some(Audience(String::from("a"))),
        leeway: Leeway(10),
        expiry: Expiry::Required,
        kind: core::marker::PhantomData,
    }
}

fn kind(payload: &str) -> Option<ErrorKind> {
    let run = check(
        &policy(),
        UnixTime::new(NOW),
        Some("at+jwt"),
        None,
        payload.as_bytes(),
    );
    run.err().map(|e| e.kind())
}

const GOOD: &str = r#""iss":"i","aud":"a","exp":2000"#;

#[test]
fn the_first_failing_check_names_the_error() {
    assert_eq!(kind(&format!("{{{GOOD}}}")), None);
    assert_eq!(kind("[1]"), Some(ErrorKind::Malformed));
    assert_eq!(kind(&format!(" \t\r\n{{{GOOD}}}")), None);
    assert_eq!(kind(" \n[1]"), Some(ErrorKind::Malformed));
    assert_eq!(kind("\u{c}{}"), Some(ErrorKind::Malformed));
    assert_eq!(
        kind(r#"{"iss":"i","iss":"i"}"#),
        Some(ErrorKind::DuplicateMember)
    );
    let all_wrong = r#"{"iss":"x","aud":"x","exp":1,"nbf":9999,"iat":9999}"#;
    assert_eq!(kind(all_wrong), Some(ErrorKind::Issuer));
    assert_eq!(
        kind(r#"{"iss":"i","aud":"x","exp":1,"nbf":9999}"#),
        Some(ErrorKind::Audience)
    );
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a","exp":1,"nbf":9999}"#),
        Some(ErrorKind::Expired)
    );
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a","exp":2000,"nbf":9999,"iat":9999}"#),
        Some(ErrorKind::NotYetValid)
    );
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a","exp":2000,"iat":9999}"#),
        Some(ErrorKind::NotYetValid)
    );
    assert_eq!(
        kind(r#"{"aud":"x","exp":"1"}"#),
        Some(ErrorKind::MissingClaim)
    );
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a","exp":"1","nbf":"1"}"#),
        Some(ErrorKind::ClaimType)
    );
}

#[test]
fn a_claim_of_another_type_or_out_of_time_is_refused() {
    for (member, want) in [
        (r#""iss":5"#, ErrorKind::ClaimType),
        (r#""iss":null"#, ErrorKind::ClaimType),
        (r#""aud":5"#, ErrorKind::ClaimType),
        (r#""aud":["a",5]"#, ErrorKind::ClaimType),
        (r#""exp":"1""#, ErrorKind::ClaimType),
        (r#""exp":null"#, ErrorKind::ClaimType),
        (r#""nbf":"1""#, ErrorKind::ClaimType),
        (r#""iat":true"#, ErrorKind::ClaimType),
        (r#""nbf":1011"#, ErrorKind::NotYetValid),
        (r#""iat":1011"#, ErrorKind::NotYetValid),
        (r#""nbf":1010.5"#, ErrorKind::NotYetValid),
    ] {
        let name = member
            .split(':')
            .next()
            .unwrap_or_default()
            .trim_matches('"');
        let base: Vec<&str> = [r#""iss":"i""#, r#""aud":"a""#, r#""exp":2000"#]
            .into_iter()
            .filter(|m| !m.starts_with(&format!("\"{name}\"")))
            .collect();
        let payload = format!("{{{},{member}}}", base.join(","));
        assert_eq!(kind(&payload), Some(want), "{payload}");
    }
    for ok in [
        r#""aud":["x","a"]"#,
        r#""nbf":1010"#,
        r#""iat":1010"#,
        r#""nbf":1009.5"#,
        r#""exp":1010.5"#,
        r#""nbf":-5"#,
    ] {
        let name = ok.split(':').next().unwrap_or_default().trim_matches('"');
        let base: Vec<&str> = [r#""iss":"i""#, r#""aud":"a""#, r#""exp":2000"#]
            .into_iter()
            .filter(|m| !m.starts_with(&format!("\"{name}\"")))
            .collect();
        assert_eq!(kind(&format!("{{{},{ok}}}", base.join(","))), None, "{ok}");
    }
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a","exp":990}"#),
        Some(ErrorKind::Expired)
    );
    assert_eq!(kind(r#"{"iss":"i","aud":"a","exp":991}"#), None);
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a","exp":990.9}"#),
        Some(ErrorKind::Expired)
    );
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a","exp":-990.5}"#),
        Some(ErrorKind::Expired)
    );
    assert_eq!(
        kind(r#"{"iss":"i","aud":"a"}"#),
        Some(ErrorKind::MissingClaim)
    );
}

#[test]
fn a_generic_kind_reads_typ_without_case() {
    let made = Policy::<Generic>::new(
        Issuer(String::from("i")),
        Audience(String::from("a")),
        Leeway(10),
    );
    let payload = format!("{{{GOOD}}}");
    let kind = made.ok().map(|p| {
        check(
            &p,
            UnixTime::new(NOW),
            Some("jwt"),
            None,
            payload.as_bytes(),
        )
        .err()
        .map(|e| e.kind())
    });
    assert_eq!(kind, Some(None));
}

#[test]
fn a_read_back_does_not_compare_the_audience() {
    let read = |expiry, payload: &str| {
        let made = Policy::<Generic>::read_back(Issuer(String::from("i")), Leeway(10), expiry).ok();
        made.map(|p| {
            check(&p, UnixTime::new(NOW), None, None, payload.as_bytes())
                .err()
                .map(|e| e.kind())
        })
    };
    assert_eq!(
        read(Expiry::Unchecked, r#"{"iss":"i","aud":"x"}"#),
        Some(None)
    );
    assert_eq!(
        read(Expiry::Unchecked, r#"{"iss":"i","aud":"x","exp":1}"#),
        Some(None)
    );
    assert_eq!(
        read(Expiry::Unchecked, r#"{"iss":"i","aud":"x","exp":"1"}"#),
        Some(Some(ErrorKind::ClaimType))
    );
    assert_eq!(
        read(Expiry::Unchecked, r#"{"iss":"i"}"#),
        Some(Some(ErrorKind::MissingClaim))
    );
    assert_eq!(
        read(Expiry::Unchecked, r#"{"iss":"i","aud":7}"#),
        Some(Some(ErrorKind::ClaimType))
    );
    assert_eq!(
        read(Expiry::Required, r#"{"iss":"i","aud":"x","exp":1}"#),
        Some(Some(ErrorKind::Expired))
    );
    assert_eq!(
        read(Expiry::Required, r#"{"iss":"i","aud":"x"}"#),
        Some(Some(ErrorKind::MissingClaim))
    );
}

#[test]
fn claims_the_kind_cannot_read_are_refused() {
    #[derive(Deserialize)]
    struct Needs {
        #[expect(dead_code, reason = "read by the deserializer")]
        sub: String,
    }
    struct Strict;
    impl TokenKind for Strict {
        const TYP: Typ = Typ::Generic;
        type Claims = Needs;
    }
    let made = Policy::<Strict>::new(
        Issuer(String::from("i")),
        Audience(String::from("a")),
        Leeway(10),
    )
    .ok();
    let payload = format!("{{{GOOD}}}");
    let run = made.map(|p| {
        check(&p, UnixTime::new(NOW), None, None, payload.as_bytes())
            .err()
            .map(|e| e.kind())
    });
    assert_eq!(run, Some(Some(ErrorKind::ClaimType)));
}

#[test]
fn an_issuer_or_audience_is_neither_empty_nor_too_long() {
    assert_eq!(
        Issuer::new("").err().map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        Audience::new("").err().map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
    let longest = "x".repeat(MAX_NAME_LEN);
    let too_long = "x".repeat(MAX_NAME_LEN + 1);
    assert_eq!(
        Issuer::new(&longest).map(|i| i.as_str().len()).ok(),
        Some(MAX_NAME_LEN)
    );
    assert_eq!(
        Audience::new(&longest).map(|a| a.as_str().len()).ok(),
        Some(MAX_NAME_LEN)
    );
    assert_eq!(
        Issuer::new(&too_long).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        Audience::new(&too_long).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        serde_json::from_str::<Issuer>("\"x\"").ok(),
        Issuer::new("x").ok()
    );
    assert_eq!(
        serde_json::from_str::<Audience>("\"x\"").ok(),
        Audience::new("x").ok()
    );
    assert_eq!(
        (
            serde_json::from_str::<Issuer>("\"\"")
                .err()
                .map(|e| format!("{e}")),
            serde_json::from_str::<Audience>("\"\"")
                .err()
                .map(|e| format!("{e}")),
        ),
        (
            Some("input is not well-formed; reject it, it cannot be repaired".into()),
            Some("input is not well-formed; reject it, it cannot be repaired".into())
        )
    );
    assert_eq!(
        serde_json::to_string(&Issuer::new("x").ok())
            .ok()
            .as_deref(),
        Some("\"x\"")
    );
    assert_eq!(
        serde_json::to_string(&Audience::new("y").ok())
            .ok()
            .as_deref(),
        Some("\"y\"")
    );
}

#[test]
fn a_fraction_of_a_second_never_widens_the_window() {
    let number = |text: &str| serde_json::from_str::<serde_json::Number>(text).ok();
    let both =
        |text: &str| number(text).map(|n| (super::seconds(&n, false), super::seconds(&n, true)));
    assert_eq!(both("2"), Some((Some(2), Some(2))));
    assert_eq!(both("2.0"), Some((Some(2), Some(2))));
    assert_eq!(both("1.5"), Some((Some(1), Some(2))));
    assert_eq!(both("-1.5"), Some((Some(-2), Some(-1))));
    assert_eq!(both("-0.5"), Some((Some(-1), Some(0))));
    assert_eq!(both("-3"), Some((Some(-3), Some(-3))));
    assert_eq!(both("1e300"), Some((None, None)));
    assert_eq!(both("0.0"), Some((Some(0), Some(0))));
    assert_eq!(both("-0.0"), Some((Some(0), Some(0))));
    assert_eq!(both("3.5"), Some((Some(3), Some(4))));
    assert_eq!(both("-3.5"), Some((Some(-4), Some(-3))));
    assert_eq!(
        both("1e17"),
        Some((Some(100_000_000_000_000_000), Some(100_000_000_000_000_000)))
    );
    assert_eq!(
        both("-1e17"),
        Some((
            Some(-100_000_000_000_000_000),
            Some(-100_000_000_000_000_000)
        ))
    );
    assert_eq!(both("1e-9"), Some((Some(0), Some(1))));
    assert_eq!(
        both("2251799813685248.5"),
        Some((Some(2_251_799_813_685_248), Some(2_251_799_813_685_249)))
    );
    assert_eq!(both("1e3"), Some((Some(1000), Some(1000))));
    assert_eq!(both("1.5e3"), Some((Some(1500), Some(1500))));
    assert_eq!(both("-1.5e0"), Some((Some(-2), Some(-1))));
    assert_eq!(both("18446744073709551615"), Some((None, None)));
    assert_eq!(
        both("9223372036854775807"),
        Some((Some(i64::MAX), Some(i64::MAX)))
    );
    assert_eq!(both("9223372036854775808.0"), Some((None, None)));
    assert_eq!(
        both("-9223372036854775808"),
        Some((Some(i64::MIN), Some(i64::MIN)))
    );
}

#[test]
fn leeway_past_the_bound_is_refused() {
    assert_eq!(
        Leeway::new(MAX_LEEWAY).map(Leeway::seconds).ok(),
        Some(MAX_LEEWAY)
    );
    assert_eq!(
        Leeway::new(MAX_LEEWAY + 1).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
}

#[test]
fn policies_are_equal_when_every_rule_is() {
    let (a, b) = (policy(), policy());
    assert!(a == b && a.clone() == b);
    let other = Policy::<Kind>::new(
        Issuer(String::from("j")),
        Audience(String::from("a")),
        Leeway(10),
    )
    .ok();
    assert!(other.is_some_and(|o| o != a));
    let other = Policy::<Kind>::new(
        Issuer(String::from("i")),
        Audience(String::from("b")),
        Leeway(10),
    )
    .ok();
    assert!(other.is_some_and(|o| o != a));
    let other = Policy::<Kind>::new(
        Issuer(String::from("i")),
        Audience(String::from("a")),
        Leeway(11),
    )
    .ok();
    assert!(other.is_some_and(|o| o != a));
    let read =
        Policy::<Generic>::read_back(Issuer(String::from("i")), Leeway(10), Expiry::Required).ok();
    let other =
        Policy::<Generic>::read_back(Issuer(String::from("i")), Leeway(10), Expiry::Unchecked).ok();
    assert!(read != other);
    let shown = format!("{a:?}");
    assert!(
        shown.contains("Policy")
            && shown.contains("issuer")
            && shown.contains("leeway")
            && shown.contains("Required")
    );
}

#[test]
fn half_hash_takes_the_hash_of_the_alg() {
    let octets = b"an access token";
    let half =
        |hash: &[u8]| ident_base::b64url_encode(hash.get(..hash.len() / 2).unwrap_or_default());
    for alg in crate::alg::SIGNING {
        let want = match alg.name() {
            "ML-DSA-65" => None,
            name if name.ends_with("256") => Some(half(&Sha256::digest(octets))),
            name if name.ends_with("384") => Some(half(&Sha384::digest(octets))),
            _ => Some(half(&Sha512::digest(octets))),
        };
        assert_eq!(alg.half_hash(octets), want, "{}", alg.name());
    }
    assert_eq!(SigningAlg::MlDsa65.half_hash(b"x"), None);
    assert_eq!(SigningAlg::MlDsa65.half_hash(b""), None);
    assert_eq!(SigningAlg::Es256.half_hash(b"x").map(|h| h.len()), Some(22));
    assert_eq!(SigningAlg::Hs384.half_hash(b"x").map(|h| h.len()), Some(32));
    assert_eq!(SigningAlg::Hs512.half_hash(b"x").map(|h| h.len()), Some(43));
}
