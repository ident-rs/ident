use ident_base::UnixTime;
use ident_oidc_provider::{Acr, Amr, AuthnClaim, ErrorKind, Generation, Sid, Subject};

use crate::common::{Result, kind};

const REGISTRY: [&str; 21] = [
    "face", "fpt", "geo", "hwk", "iris", "kba", "mca", "mfa", "otp", "pin", "pop", "pwd", "rba",
    "retina", "sc", "sms", "swk", "tel", "user", "vbm", "wia",
];

fn claim() -> Result<AuthnClaim> {
    Ok(AuthnClaim::new(
        Subject::parse("alice")?,
        UnixTime::new(1),
        Generation::new(7),
    ))
}

fn with(amr: &[&str]) -> Result<core::result::Result<AuthnClaim, ident_oidc_provider::Error>> {
    let amr = amr
        .iter()
        .map(|a| Amr::parse(a))
        .collect::<core::result::Result<Vec<_>, _>>()?;
    Ok(claim()?.with_session(Sid::parse("s1")?, Acr::parse("urn:x:1")?, amr))
}

#[test]
fn every_registry_amr_parses_and_others_are_malformed() -> Result {
    for value in REGISTRY {
        assert_eq!(Amr::parse(value)?.as_str(), value);
    }
    for bad in ["password", "", "PWD", "pwd ", "otpx", "ot"] {
        assert_eq!(kind(Amr::parse(bad)), Some(ErrorKind::Malformed), "{bad:?}");
    }
    Ok(())
}

#[test]
fn a_sid_is_1_to_64_visible_ascii_characters() -> Result {
    assert_eq!(Sid::parse("!")?.as_str(), "!");
    assert_eq!(Sid::parse("!~")?.as_str(), "!~");
    let longest = "s".repeat(64);
    assert_eq!(Sid::parse(&longest)?.as_str(), longest);
    assert_eq!(kind(Sid::parse(&"s".repeat(65))), Some(ErrorKind::TooLarge));
    for bad in ["", "a b", "a\u{7f}", "\u{e9}"] {
        assert_eq!(kind(Sid::parse(bad)), Some(ErrorKind::Malformed), "{bad:?}");
    }
    Ok(())
}

#[test]
fn an_acr_is_an_absolute_uri_with_no_fragment() -> Result {
    for ok in [
        "a:b",
        "urn:x",
        "urn:x:1",
        "https://example.org/loa/2?a=b",
        "a+b-c.d:e",
    ] {
        assert_eq!(Acr::parse(ok)?.as_str(), ok);
    }
    for bad in [
        "urn:x#f",
        "",
        "urn:",
        ":x",
        "x",
        "1a:b",
        "a b:c",
        "/a/b",
        "a_b:c",
        "urn:\u{e9}",
    ] {
        assert_eq!(kind(Acr::parse(bad)), Some(ErrorKind::Malformed), "{bad:?}");
    }
    let longest = format!("urn:{}", "a".repeat(251));
    assert_eq!(longest.len(), 255);
    assert_eq!(Acr::parse(&longest)?.as_str(), longest);
    assert_eq!(
        kind(Acr::parse(&format!("{longest}a"))),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn a_session_needs_one_to_eight_distinct_amr_values() -> Result {
    assert_eq!(with(&["pwd"])?.map(|_| ()), Ok(()));
    assert_eq!(
        with(&["pwd", "otp", "hwk", "mfa", "pin", "sms", "tel", "wia"])?.map(|_| ()),
        Ok(())
    );
    assert_eq!(kind(with(&[])?), Some(ErrorKind::Missing));
    assert_eq!(
        kind(with(&[
            "pwd", "otp", "hwk", "mfa", "pin", "sms", "tel", "wia", "geo"
        ])?),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(kind(with(&["pwd", "pwd"])?), Some(ErrorKind::Duplicate));
    assert_eq!(
        kind(with(&["pwd", "otp", "pwd"])?),
        Some(ErrorKind::Duplicate)
    );
    Ok(())
}

#[test]
fn more_than_eight_amr_values_are_too_large_before_a_repeat_is_a_duplicate() -> Result {
    assert_eq!(
        kind(with(&[
            "pwd", "otp", "hwk", "mfa", "pin", "sms", "tel", "wia", "pwd"
        ])?),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn a_session_claim_round_trips_its_three_values() -> Result {
    assert_eq!(Sid::parse("s-1")?.as_str(), "s-1");
    assert_eq!(Acr::parse("urn:x:loa:1")?.as_str(), "urn:x:loa:1");
    assert_eq!(Amr::parse("pwd")?.as_str(), "pwd");
    let plain = claim()?;
    let with_session = claim()?
        .with_session(
            Sid::parse("s-1")?,
            Acr::parse("urn:x:loa:1")?,
            vec![Amr::parse("pwd")?],
        )
        .map_err(|e| format!("{e:?}"))?;
    assert_eq!(format!("{with_session:?}"), format!("{plain:?}"));
    Ok(())
}
