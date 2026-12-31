//! The sealed keys of `golden/seal.txt` are node's.
use ident_accounts::{Key, KeyVersion, PepperVersion, Refusal, Secrets};
use ident_base::Secret;

use crate::world;

use world::{
    CODE, Check, NOW, PASSWORD, SESSION, SETUP, STEP, TOTP_KEY, World, golden, ok, pair_row, phc,
    sealed, step_row,
};

const URI: &str = "otpauth://totp/Example%20%26%20Co:ada?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example%20%26%20Co&algorithm=SHA1&digits=6&period=30";

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

#[test]
fn a_key_is_sealed_for_its_account_its_row_and_its_version() -> Check {
    let mut w = World::new()?;
    let enrol = w.enrolment(3, SETUP, None)?;
    let (outcome, asked) = w.start(&enrol, PASSWORD, NOW)?;
    ok(outcome.into_parts().0)?;
    let hash = phc(&asked.hashes[0].1);
    let candidate = sealed(&hash, 2, &golden("enrolment")?);
    let rows = w.rows();
    let row = rows
        .iter()
        .find_map(|(key, row)| matches!(key, Key::Enrolment(..)).then_some(row))
        .ok_or("no enrolment")?;
    assert!(row.ends_with(&[&[0, 1][..], &candidate].concat()));
    let done = w.finish(&enrol, CODE, NOW)?;
    assert_eq!(done.verdict().as_ref().err(), None);
    assert_eq!(
        w.row(&w.pair_key()),
        Some(pair_row(&hash, 2, &golden("pair")?, NOW))
    );
    Ok(())
}

#[test]
fn a_key_sealed_for_another_place_does_not_open() -> Check {
    let hash = phc(&[5; 16]);
    for (name, version, opens) in [
        ("enrolment", 2, true),
        ("retiring", 1, true),
        ("retiring", 2, false),
        ("enrolment", 1, false),
        ("enrolment", 7, false),
        ("other_account", 2, false),
        ("other_kind", 2, false),
        ("other_version", 2, false),
        ("other_key", 2, false),
    ] {
        let mut w = World::new()?;
        let candidate = sealed(&hash, version, &golden(name)?);
        let enrol = w.enrolment(3, SETUP, Some(&candidate))?;
        let before = w.rows();
        let done = w.finish(&enrol, CODE, NOW)?;
        if opens {
            assert_eq!(done.verdict().as_ref().err(), None, "{name} {version}");
            let row = w.row(&w.pair_key()).ok_or("no pair")?;
            assert_eq!(row[row.len() - 63..row.len() - 59], 2_u32.to_be_bytes());
            assert_eq!(w.row(&w.step_key()), Some(step_row(STEP)));
        } else {
            let refusal = done.verdict().as_ref().err();
            assert_eq!(refusal, Some(&Refusal::Rejected), "{name} {version}");
            assert_eq!(w.rows(), before, "{name} {version}");
        }
    }
    for short in [0, 11, 12, 27] {
        let mut w = World::new()?;
        let candidate = sealed(&hash, 2, &golden("enrolment")?[..short]);
        let enrol = w.enrolment(3, SETUP, Some(&candidate))?;
        let done = w.finish(&enrol, CODE, NOW)?;
        assert_eq!(done.verdict().as_ref().err(), Some(&Refusal::Rejected));
    }
    Ok(())
}

#[test]
fn a_version_is_bound_though_two_versions_share_a_key() -> Check {
    let key = || Secret::new([0x51; 32]);
    let secrets = Secrets::new(KeyVersion::new(2), key(), PepperVersion::new(1))
        .retiring_seal(KeyVersion::new(1), key())?;
    let mut w = World::over(secrets)?;
    for (version, refusal) in [(1, Some(&Refusal::Rejected)), (2, None)] {
        let candidate = sealed(&phc(&[5; 16]), version, &golden("enrolment")?);
        let enrol = w.enrolment(3, SETUP, Some(&candidate))?;
        let done = w.finish(&enrol, CODE, NOW)?;
        assert_eq!(done.verdict().as_ref().err(), refusal, "{version}");
    }
    Ok(())
}

#[test]
fn a_key_leaves_the_crate_once_in_its_offer() -> Check {
    let mut w = World::new()?;
    let session = w.session()?;
    let step = w.core.enrol_open(&session, &w.browser, world::at(NOW));
    let (opened, _) = w.drive(step)?;
    let enrolment = ok(opened.into_parts().0)?;
    assert_eq!(enrolment.cause(), ident_accounts::Cause::Session);
    assert_eq!(SESSION, 5);
    let (outcome, _) = w.start(enrolment.token(), PASSWORD, NOW)?;
    let shown = format!("{outcome:?}");
    let offer = ok(outcome.into_parts().0)?;
    assert_eq!(offer.uri().to_string(), URI);
    assert_eq!(
        format!("{offer:?}"),
        "TotpOffer { key: SecretBytes(redacted), service: ServiceName(\"Example & Co\"), username: Username(\"ada\") }"
    );
    let done = w.finish(enrolment.token(), CODE, NOW)?;
    assert_eq!(done.verdict().as_ref().err(), None);
    for text in [
        shown,
        format!("{done:?}"),
        format!("{:?}", w.store.contents(world::at(NOW))),
    ] {
        assert!(!text.contains("GEZDGNBV") && !text.contains("49, 50, 51, 52"));
        assert!(!text.contains(PASSWORD));
    }
    for row in w.rows().values() {
        assert!(!holds(row, TOTP_KEY) && !holds(row, PASSWORD.as_bytes()));
    }
    Ok(())
}
