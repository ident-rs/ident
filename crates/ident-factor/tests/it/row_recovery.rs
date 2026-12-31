use crate::common;

use common::{Boxed, Mem, applied, attempts_row, kind, recovery_codes, recovery_row, seen, stored};
use ident_base::{Digest, Entropy, Guard, Row, UnixTime};
use ident_factor::{
    ErrorKind, Key, Record, RecoveryCode, RecoveryCount, RecoveryHash, Rejected, recovery_generate,
    recovery_verify,
};
use ident_testkit::vectors::{Outcome, run as run_vector};
use ident_testkit::{Same, unhex, vector};
use serde::Deserialize;

struct Ramp;

impl Entropy for Ramp {
    fn fill(&mut self, out: &mut [u8]) {
        out.iter_mut().zip(1..).for_each(|(slot, n)| *slot = n);
    }
}

struct Fixed(Vec<u8>);

impl Entropy for Fixed {
    fn fill(&mut self, out: &mut [u8]) {
        out.iter_mut()
            .zip(self.0.iter().cycle())
            .for_each(|(slot, byte)| *slot = *byte);
    }
}

#[derive(Deserialize)]
struct Vector {
    id: String,
    #[serde(flatten)]
    op: Op,
    expect: Expect,
}

#[derive(Deserialize)]
#[serde(tag = "op")]
enum Op {
    #[serde(rename = "recovery_display")]
    Display { bytes: String },
    #[serde(rename = "recovery_parse")]
    Parse { text: String },
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Expect {
    Code { text: String, sha256: String },
    Refused { kind: String },
}

fn digest(hex: &str) -> Option<Digest> {
    Some(Digest::from_bytes(unhex(hex).try_into().ok()?))
}

fn count(n: u8) -> Result<RecoveryCount, ident_factor::Error> {
    RecoveryCount::new(n)
}

#[test]
fn count_bounds() {
    assert_eq!(kind(count(0)), Some(ErrorKind::OutOfRange));
    assert_eq!(kind(count(1)), None);
    assert_eq!(kind(count(16)), None);
    assert_eq!(kind(count(17)), Some(ErrorKind::OutOfRange));
}

#[test]
fn one_row_per_code_under_the_digest_of_its_bytes() -> Result<(), Boxed> {
    let zero = digest("5322fecfc92a5e3248a297a3df3eddfb9bd9049504272e4f572b87fa36d4b3bd")
        .ok_or("digest")?;
    let pending = recovery_generate(count(1)?, &mut Same(0))?;
    let key = Key::Recovery(zero);
    assert_eq!(
        pending.effect().guards().collect::<Vec<_>>(),
        [Guard::Absent(&key)]
    );
    let row = Record::decode(&[&[1, 2][..], zero.as_bytes()].concat())?;
    assert_eq!(
        pending.effect().puts().collect::<Vec<_>>(),
        [(&key, &row, None)]
    );
    let mut store = Mem::new();
    let receipt = applied(&mut store, pending.effect(), UnixTime::new(0)).ok_or("apply")?;
    let codes = pending.settle(receipt)?;
    assert_eq!(codes.len(), 1);
    assert!(
        codes
            .iter()
            .all(|c| c.key() == key && c.display().to_string() == "000000-000000-000000-000000")
    );
    assert_eq!(
        kind(recovery_generate(count(2)?, &mut Same(7))),
        Some(ErrorKind::Internal)
    );
    assert_eq!(kind(recovery_generate(count(1)?, &mut Same(7))), None);
    let pending = recovery_generate(count(16)?, &mut ident_testkit::seeded(8))?;
    assert_eq!(pending.effect().puts().count(), 16);
    Ok(())
}

#[test]
fn crockford_text() -> Result<(), Boxed> {
    let text = |t: &str| RecoveryCode::parse(t).map(|c| c.display().to_string());
    let shown = "041061-050R3G-G28A1C-60T3GF";
    let codes = recovery_codes(&mut Mem::new(), 1, &mut Ramp, UnixTime::new(0))?;
    assert_eq!(
        codes
            .iter()
            .map(|c| c.display().to_string())
            .collect::<Vec<_>>(),
        [shown]
    );
    assert_eq!(
        codes.first().map(RecoveryCode::key),
        RecoveryCode::parse(shown)
            .ok()
            .as_ref()
            .map(RecoveryCode::key)
    );
    for same in [
        "041061050r3gg28a1c60t3gf",
        "0410 6105-0R3G g28a-1c60T3GF ",
        "O41O6l-O5OR3G-G28AlC-6OT3GF",
        "O41O6I05OR3GG28AIC6OT3GF",
    ] {
        assert_eq!(text(same).ok().as_deref(), Some(shown), "{same}");
    }
    // the digests are of bytes worked out from the Crockford table
    for (shown, sha) in [
        (
            "012345-6789AB-CDEFGH-JKMNPQ",
            "dcde05f1ee8715148c2f9ab49b1eeaa0cb9b5b374aae2481f0b6352d8febfb98",
        ),
        (
            "RSTVWX-YZ0123-456789-ABCDEF",
            "b868c7a19ecc048a9ebae3c702e327d0559a4af4f132d1da06916cdf969d0dd8",
        ),
    ] {
        let code = RecoveryCode::parse(shown)?;
        assert_eq!(code.key(), Key::Recovery(digest(sha).ok_or("digest")?));
        assert_eq!(code.display().to_string(), shown);
    }
    assert_eq!(
        text("ZZZZZZ-ZZZZZZ-ZZZZZZ-ZZZZZZ").ok().as_deref(),
        Some("ZZZZZZ-ZZZZZZ-ZZZZZZ-ZZZZZZ")
    );
    assert_eq!(
        text("zzzzzzzzzzzzzzzzzzzzzzzz").ok().as_deref(),
        Some("ZZZZZZ-ZZZZZZ-ZZZZZZ-ZZZZZZ")
    );
    for bad in [
        "",
        "04106105",
        &shown[..shown.len() - 1],
        "041061-050R3G-G28A1C-60T3GFA",
        "U41061-050R3G-G28A1C-60T3GF",
        "u41061-050R3G-G28A1C-60T3GF",
        "041061-050R3G-G28A1C-60T3G_",
        "041061-050R3G-G28A1C-60T3Gé",
        "041061-050R3G-G28A1C-60T3G\u{0}",
    ] {
        assert_eq!(
            kind(RecoveryCode::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
    let padded = |n: usize| format!("{}{}", "0".repeat(24), "-".repeat(n - 24));
    assert_eq!(kind(RecoveryCode::parse(&padded(64))), None);
    assert_eq!(
        kind(RecoveryCode::parse(&padded(65))),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        kind(RecoveryCode::parse(&"!".repeat(65))),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

fn generated(bytes: Vec<u8>) -> Result<RecoveryCode, Boxed> {
    let mut codes = recovery_codes(&mut Mem::new(), 1, &mut Fixed(bytes), UnixTime::new(0))?;
    codes.pop().ok_or_else(|| "one code".into())
}

#[test]
fn an_independent_implementation_agrees() {
    let (mut displayed, mut parsed, mut refused) = (0, 0, 0);
    let tally = run_vector(
        vector!("factor-derived/recovery.json"),
        104,
        |c: &Vector| {
            let code = match &c.op {
                Op::Display { bytes } => {
                    displayed += 1;
                    let bytes = Some(unhex(bytes)).filter(|b| b.len() == 15);
                    Ok(bytes.and_then(|b| generated(b).ok()))
                }
                Op::Parse { text } => RecoveryCode::parse(text).map(Some),
            };
            let seen = code.map(|code| code.map(|c| (c.display().to_string(), c.key())));
            match &c.expect {
                Expect::Code { text, sha256 } => {
                    parsed += usize::from(matches!(c.op, Op::Parse { .. }));
                    let key = digest(sha256).map(Key::Recovery);
                    assert!(key.is_some(), "{}", c.id);
                    assert_eq!(
                        seen.ok().flatten(),
                        key.map(|k| (text.clone(), k)),
                        "{}",
                        c.id
                    );
                }
                Expect::Refused { kind } => {
                    refused += 1;
                    let named = match kind.as_str() {
                        "Malformed" => Some(ErrorKind::Malformed),
                        "TooLarge" => Some(ErrorKind::TooLarge),
                        _ => None,
                    };
                    assert!(named.is_some(), "{}", c.id);
                    assert_eq!(seen.err().map(|e| e.kind()), named, "{}", c.id);
                }
            }
            Outcome::Checked
        },
    );
    assert_eq!(tally.checked(), tally.total());
    assert_eq!((displayed, parsed, refused), (45, 20, 39));
}

#[test]
fn each_code_is_consumed_once() -> Result<(), Boxed> {
    let (mut store, mut e, now) = (Mem::new(), ident_testkit::seeded(11), UnixTime::new(50));
    let codes = recovery_codes(&mut store, 3, &mut e, now)?;
    let [a, b, c] = codes.as_slice() else {
        return Err("three codes".into());
    };
    let verify = |store: &mut Mem,
                  e: &mut ident_testkit::Seeded,
                  code: &RecoveryCode|
     -> Result<Result<(), Rejected>, Boxed> {
        let (counted, read) = (attempts_row(store), recovery_row(store, code));
        let permit = common::permit(counted.as_ref().map(seen), now).ok_or("permit")?;
        let pending = recovery_verify(permit, code, read.as_ref().map(seen), e)?;
        let receipt = applied(store, pending.effect(), now).ok_or("apply verdict")?;
        Ok(pending.settle(receipt)?.map(drop))
    };
    let shown = RecoveryCode::parse(&b.display().to_string())?;
    assert_eq!(verify(&mut store, &mut e, &shown)?, Ok(()));
    assert!(recovery_row(&mut store, b).is_none());
    assert!(recovery_row(&mut store, a).is_some() && recovery_row(&mut store, c).is_some());
    assert_eq!(verify(&mut store, &mut e, b)?, Err(Rejected::Wrong));
    assert!(recovery_row(&mut store, a).is_some() && recovery_row(&mut store, c).is_some());
    let attempts = stored(&mut store, Key::Attempts).ok_or("attempts")?;
    assert_eq!(
        Some(attempts.record().clone()),
        Record::decode(&[&[1, 0, 0, 0, 0, 2][..], &now.secs().to_be_bytes()].concat()).ok()
    );
    assert_eq!(verify(&mut store, &mut e, a)?, Ok(()));
    assert_eq!(verify(&mut store, &mut e, c)?, Ok(()));
    Ok(())
}

#[test]
fn a_row_holding_another_digest_is_not_a_match() -> Result<(), Boxed> {
    let mut e = ident_testkit::seeded(12);
    let (mut store, now) = (Mem::new(), UnixTime::new(1));
    let codes = recovery_codes(&mut store, 2, &mut e, now)?;
    let [a, b] = codes.as_slice() else {
        return Err("two codes".into());
    };
    let (under_a, under_b) = (
        recovery_row(&mut store, a).ok_or("row")?,
        recovery_row(&mut store, b).ok_or("row")?,
    );
    let key = a.key();
    let Key::Recovery(own) = key else {
        return Err("a recovery key".into());
    };
    let near = |at: usize| -> Result<RecoveryHash, Boxed> {
        let flip = |(i, byte): (usize, &u8)| byte ^ u8::from(i == at);
        let digest: Vec<u8> = own.as_bytes().iter().enumerate().map(flip).collect();
        match Record::decode(&[&[1, 2][..], &digest].concat())? {
            Record::Recovery(hash) => Ok(hash),
            _ => Err("a recovery row".into()),
        }
    };
    for held in [*under_b.record(), near(0)?, near(31)?, near(16)?] {
        let counted = attempts_row(&mut store);
        let permit = common::permit(counted.as_ref().map(seen), now).ok_or("permit")?;
        let read = Row::new(&held, under_a.version());
        let pending = recovery_verify(permit, a, Some(read), &mut e)?;
        let unchanged = Guard::Unchanged(&key, under_a.version());
        assert!(pending.effect().guards().any(|guard| guard == unchanged));
        let receipt = applied(&mut store, pending.effect(), now).ok_or("apply")?;
        assert_eq!(pending.settle(receipt)?.map(drop), Err(Rejected::Wrong));
        assert!(recovery_row(&mut store, a).is_some() && recovery_row(&mut store, b).is_some());
    }
    Ok(())
}

#[test]
fn debug_names_the_type_only() -> Result<(), Boxed> {
    assert_eq!(
        format!("{:?}", RecoveryCode::parse(&"1".repeat(24))?),
        "RecoveryCode { .. }"
    );
    Ok(())
}
