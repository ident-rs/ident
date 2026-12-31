use crate::common::{Boxed, cost, kind};
use ident_base::Secret;
use ident_factor::{ErrorKind, NewHash, PepperId, Phc};
use ident_testkit::vector;
use ident_testkit::vectors::{Outcome, run};
use serde::Deserialize;

#[test]
fn cost_floor_is_the_owasp_points() {
    for (kib, passes) in [
        (47_104, 1),
        (19_456, 2),
        (12_288, 3),
        (9_216, 4),
        (7_168, 5),
    ] {
        assert_eq!(kind(cost(kib, passes, 1)), None);
        assert_eq!(kind(cost(kib - 1, passes, 1)), Some(ErrorKind::WeakCost));
        assert_eq!(kind(cost(kib, passes, 4)), None);
    }
    assert_eq!(kind(cost(7_167, 64, 1)), Some(ErrorKind::WeakCost));
    assert_eq!(kind(cost(0, 1, 1)), Some(ErrorKind::WeakCost));
}

#[test]
fn cost_ranges() {
    assert_eq!(kind(cost(65_536, 1, 1)), None);
    assert_eq!(kind(cost(65_536, 64, 64)), None);
    assert_eq!(kind(cost(65_537, 1, 1)), Some(ErrorKind::OutOfRange));
    assert_eq!(kind(cost(47_104, 65, 1)), Some(ErrorKind::OutOfRange));
    assert_eq!(kind(cost(47_104, 0, 1)), Some(ErrorKind::OutOfRange));
    assert_eq!(kind(cost(47_104, 1, 65)), Some(ErrorKind::OutOfRange));
    assert_eq!(kind(cost(47_104, 1, 0)), Some(ErrorKind::OutOfRange));
    assert_eq!(
        kind(cost(u32::MAX, u32::MAX, u32::MAX)),
        Some(ErrorKind::OutOfRange)
    );
}

const HEAD: &str = "$argon2id$v=19$m=7168,t=5,p=1$";

fn parsed(text: &str) -> Option<ErrorKind> {
    kind(Phc::parse(text))
}

fn text(params: &str, salt: usize, tag: usize) -> String {
    format!(
        "$argon2id$v=19${params}${}${}",
        "A".repeat(salt),
        "A".repeat(tag)
    )
}

#[test]
fn phc_text_is_accepted_only_when_canonical() -> Result<(), Boxed> {
    let ok = text("m=7168,t=5,p=1", 22, 43);
    assert_eq!(parsed(&ok), None);
    assert_eq!(Phc::parse(&ok)?.as_str(), ok);
    assert_eq!(Phc::parse(&ok)?.pepper(), None);
    for (id, text_id) in [(0, "AA"), (1, "AQ"), (255, "/w")] {
        let keyed = text(&format!("m=7168,t=5,p=1,keyid={text_id}"), 22, 43);
        assert_eq!(parsed(&keyed), None, "{keyed}");
        assert_eq!(Phc::parse(&keyed)?.as_str(), keyed);
        assert_eq!(Phc::parse(&keyed)?.pepper(), Some(PepperId::new(id)));
    }
    let mut e = ident_testkit::seeded(3);
    let own = NewHash::draw(cost(7_168, 5, 1)?, PepperId::new(1), &mut e)
        .phc(&Secret::new([0xa5; 32]))?;
    assert_eq!(Phc::parse(own.as_str())?.as_str(), own.as_str());
    assert_eq!(parsed(&text("m=8,t=1,p=1", 22, 43)), None);
    assert_eq!(parsed(&text("m=65536,t=64,p=64", 22, 43)), None);
    let at = |n: usize| format!("{ok}{}", "x".repeat(n));
    let len = ok.len();
    assert_eq!(parsed(&at(256 - len)), Some(ErrorKind::Malformed));
    assert_eq!(parsed(&at(257 - len)), Some(ErrorKind::TooLarge));
    for bad in [
        "",
        "garbage",
        "$argon2id$v=19$m=7168,t=5,p=1",
        "$argon2id$v=19$m=7168,t=5,p=1$AAAA",
        "argon2id$v=19$m=7168,t=5,p=1$AAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAA",
    ] {
        assert_eq!(parsed(bad), Some(ErrorKind::Malformed), "{bad}");
    }
    for other in [
        "$argon2i$v=19$m=7168,t=5,p=1$",
        "$argon2d$v=19$m=7168,t=5,p=1$",
        "$scrypt$v=19$m=7168,t=5,p=1$",
    ] {
        let body = format!("{other}{}${}", "A".repeat(22), "A".repeat(43));
        assert_eq!(parsed(&body), Some(ErrorKind::Unsupported), "{other}");
    }
    let tail = format!("{}${}", "A".repeat(22), "A".repeat(43));
    for v in [
        "$argon2id$v=16$m=7168,t=5,p=1$",
        "$argon2id$v=20$m=7168,t=5,p=1$",
        "$argon2id$m=7168,t=5,p=1$",
    ] {
        assert_eq!(
            parsed(&format!("{v}{tail}")),
            Some(ErrorKind::Unsupported),
            "{v}"
        );
    }
    for extra in [
        "m=7168,t=5,p=1,keyid=",
        "m=7168,t=5,p=1,keyid=AAAA",
        "m=7168,t=5,p=1,keyid=AAAAAAAAAAA",
        "m=7168,t=5,p=1,keyid=AAAAAAAAAAAA",
        "m=7168,t=5,p=1,keyid=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        "m=7168,t=5,p=1,data=AAAA",
        "m=7168,t=5,p=1,keyid=AQ,data=AAAA",
    ] {
        assert_eq!(
            parsed(&text(extra, 22, 43)),
            Some(ErrorKind::Unsupported),
            "{extra}"
        );
    }
    // N characters of `A` are N * 6 / 8 bytes
    for (salt, tag, ok) in [
        (10, 43, false),
        (11, 43, true),
        (64, 43, true),
        (66, 43, false),
        (22, 20, false),
        (22, 22, true),
        (22, 86, true),
        (22, 87, false),
    ] {
        let want = if ok { None } else { Some(ErrorKind::Malformed) };
        assert_eq!(
            parsed(&text("m=7168,t=5,p=1", salt, tag)),
            want,
            "salt {salt} tag {tag}"
        );
    }
    for params in [
        "m=7168,t=5,p=1,keyid=AR",
        "m=7168,t=5,p=1,keyid=AQ==",
        "m=7,t=5,p=1",
        "m=65,t=5,p=9",
        "m=65537,t=5,p=1",
        "m=7168,t=0,p=1",
        "m=7168,t=65,p=1",
        "m=7168,t=5,p=0",
        "m=7168,t=5,p=65",
        "m=7168,t=5",
        "t=5,m=7168,p=1",
        "m=7168,t=5,p=1,x=1",
        "m=07168,t=5,p=1",
        "m=7168,t=5,p=+1",
    ] {
        assert_eq!(
            parsed(&text(params, 22, 43)),
            Some(ErrorKind::Malformed),
            "{params}"
        );
    }
    let salty = format!("{HEAD}{}B${}", "A".repeat(21), "A".repeat(43));
    assert_eq!(parsed(&salty), Some(ErrorKind::Malformed));
    let padded = format!("{HEAD}{}==${}", "A".repeat(22), "A".repeat(43));
    assert_eq!(parsed(&padded), Some(ErrorKind::Malformed));
    Ok(())
}

#[test]
fn debug_names_the_type_only() -> Result<(), Boxed> {
    let phc = Phc::parse(&text("m=7168,t=5,p=1", 22, 43))?;
    assert_eq!(format!("{phc:?}"), "Phc { .. }");
    Ok(())
}

#[derive(Deserialize)]
struct Reference {
    id: String,
    m: u32,
    expect: Expected,
}

#[derive(Deserialize)]
struct Expected {
    encoded: String,
}

#[test]
fn reference_strings() {
    let tally = run(
        vector!("phc-winner-argon2/argon2id.json"),
        8,
        |c: &Reference| {
            if c.m > 65_536 {
                assert_eq!(
                    parsed(&c.expect.encoded),
                    Some(ErrorKind::Malformed),
                    "{}",
                    c.id
                );
                return Outcome::Checked;
            }
            assert_eq!(
                Phc::parse(&c.expect.encoded).ok().as_ref().map(Phc::as_str),
                Some(c.expect.encoded.as_str()),
                "{}",
                c.id
            );
            Outcome::Checked
        },
    );
    assert_eq!(tally.checked(), tally.total());
}
