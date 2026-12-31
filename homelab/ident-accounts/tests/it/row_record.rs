use std::collections::BTreeMap;

use ident_accounts::{ErrorKind, MAX_RECORD, Record};

use crate::world::golden_file;

fn golden() -> BTreeMap<&'static str, Vec<u8>> {
    golden_file(include_str!("../golden/records.txt"))
}

type Check = Result<(), Box<dyn std::error::Error>>;

fn row(name: &str) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    Ok(golden().remove(name).ok_or("no golden")?)
}

fn kind(bytes: &[u8]) -> Option<ErrorKind> {
    Record::decode(bytes).err().map(|e| e.kind())
}

fn replaced(bytes: &[u8], from: &[u8], to: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let at = bytes
        .windows(from.len())
        .position(|w| w == from)
        .ok_or("pattern not in the row")?;
    let mut out = bytes.to_vec();
    out.splice(at..at + from.len(), to.iter().copied());
    Ok(out)
}

#[test]
fn equal_bytes_are_equal_rows_and_other_bytes_are_other_rows() -> Check {
    let golden = golden();
    let rows: Vec<(&&str, Record)> = golden
        .iter()
        .map(|(n, b)| Ok((n, Record::decode(b)?)))
        .collect::<Result<_, ident_accounts::Error>>()?;
    for (i, (a_name, a)) in rows.iter().enumerate() {
        for (b_name, b) in rows.iter().skip(i + 1) {
            assert_ne!(a, b, "{a_name} and {b_name}");
        }
    }
    let again = Record::decode(&row("identity")?)?;
    assert_eq!(again, Record::decode(&row("identity")?)?);
    let other_epoch = replaced(
        &row("identity")?,
        &[0, 0, 0, 0, 0, 0, 0, 5],
        &[0, 0, 0, 0, 0, 0, 0, 6],
    )?;
    assert_ne!(again, Record::decode(&other_epoch)?);
    Ok(())
}

#[test]
fn an_unknown_version_is_corrupt() -> Check {
    for (name, bytes) in golden() {
        for version in [0, 2, 255] {
            let mut changed = bytes.clone();
            changed[0] = version;
            assert_eq!(
                kind(&changed),
                Some(ErrorKind::Corrupt),
                "{name} at version {version}"
            );
        }
    }
    Ok(())
}

#[test]
fn an_unknown_tag_is_corrupt() -> Check {
    for (name, bytes) in golden() {
        for tag in [0, 22, 255] {
            let mut changed = bytes.clone();
            changed[1] = tag;
            assert_eq!(
                kind(&changed),
                Some(ErrorKind::Corrupt),
                "{name} at tag {tag}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_short_row_is_corrupt() -> Check {
    for (name, bytes) in golden() {
        for keep in 0..bytes.len() {
            let short = bytes.get(..keep).ok_or("cut")?;
            assert_eq!(
                kind(short),
                Some(ErrorKind::Corrupt),
                "{name} cut to {keep}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_byte_left_over_is_corrupt() -> Check {
    for (name, bytes) in golden() {
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(kind(&longer), Some(ErrorKind::Corrupt), "{name}");
    }
    Ok(())
}

#[test]
fn a_row_past_max_record_is_too_large_before_it_is_read() -> Check {
    for (name, bytes) in golden() {
        let mut padded = bytes.clone();
        padded.resize(MAX_RECORD + 1, 0);
        assert_eq!(kind(&padded), Some(ErrorKind::TooLarge), "{name}");
        padded.truncate(MAX_RECORD);
        assert_eq!(
            kind(&padded),
            Some(ErrorKind::Corrupt),
            "{name} at the bound"
        );
    }
    assert_eq!(kind(&vec![0; MAX_RECORD + 1]), Some(ErrorKind::TooLarge));
    assert_eq!(kind(&vec![0; MAX_RECORD]), Some(ErrorKind::Corrupt));
    Ok(())
}

fn text(t: &str) -> Vec<u8> {
    [
        &u16::try_from(t.len()).unwrap_or(0).to_be_bytes()[..],
        t.as_bytes(),
    ]
    .concat()
}

fn identity_with(groups: &[String]) -> Vec<u8> {
    let listed: Vec<u8> = groups.iter().flat_map(|g| text(g)).collect();
    [
        &[1, 1][..],
        &text("ada"),
        &text("ada@example.org"),
        &text("Ada L"),
        &[u8::try_from(groups.len()).unwrap_or(0)],
        &listed,
        &[1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0],
    ]
    .concat()
}

fn pair_with(hash: &str, sealed: usize, active: u8) -> Vec<u8> {
    let sealed = vec![7; sealed];
    [
        &[1, 7][..],
        &text(hash),
        &[0, 0, 0, 1],
        &text(std::str::from_utf8(&sealed).unwrap_or("")),
        &[active],
        &[0, 0, 0, 0, 0, 0, 0, 99],
    ]
    .concat()
}

#[test]
fn an_identity_holds_at_most_96_groups_each_once_and_in_order() -> Check {
    let groups = |n: usize| -> Vec<String> { (0..n).map(|i| format!("g{i:02}")).collect() };
    assert_eq!(
        Record::decode(&identity_with(&groups(0))).map(|r| r.encode().len()),
        Ok(identity_with(&groups(0)).len())
    );
    let at = identity_with(&groups(96));
    assert_eq!(Record::decode(&at)?.encode(), at);
    assert_eq!(kind(&identity_with(&groups(97))), Some(ErrorKind::Corrupt));
    let mut backwards = groups(2);
    backwards.reverse();
    assert_eq!(kind(&identity_with(&backwards)), Some(ErrorKind::Corrupt));
    assert_eq!(
        kind(&identity_with(&["g00".to_owned(), "g00".to_owned()])),
        Some(ErrorKind::Corrupt)
    );
    assert_eq!(
        kind(&identity_with(&["G00".to_owned()])),
        Some(ErrorKind::Corrupt)
    );
    assert_eq!(
        kind(&identity_with(&[String::new()])),
        Some(ErrorKind::Corrupt)
    );
    Ok(())
}

#[test]
fn an_identity_field_outside_its_grammar_is_corrupt() -> Check {
    let identity = row("identity")?;
    let cases = [
        (
            "uppercase username",
            replaced(&identity, b"\x00\x03ada", b"\x00\x03Ada")?,
        ),
        (
            "a dot at the end of the username",
            replaced(&identity, b"\x00\x03ada", b"\x00\x03ad.")?,
        ),
        (
            "empty username",
            replaced(&identity, b"\x00\x03ada\x00\x0f", b"\x00\x00\x00\x0f")?,
        ),
        (
            "two at signs",
            replaced(&identity, b"ada@example.org", b"ada@@example.or")?,
        ),
        (
            "a control in the name",
            replaced(&identity, b"Ada L", b"Ada\nL")?,
        ),
        (
            "invalid utf-8",
            replaced(&identity, b"Ada L", b"Ada\xff\xfe")?,
        ),
    ];
    for (name, bytes) in cases {
        assert_eq!(kind(&bytes), Some(ErrorKind::Corrupt), "{name}");
    }
    let end = identity.len();
    for (name, at, bad) in [
        ("role", end - 20, 2u8),
        ("standing", end - 19, 4),
        ("end flag", end - 18, 2),
        ("email proof", end - 1, 3),
    ] {
        let mut changed = identity.clone();
        changed[at] = bad;
        assert_eq!(kind(&changed), Some(ErrorKind::Corrupt), "{name}");
        changed[at] = 1;
        assert_eq!(
            Record::decode(&changed).map(|r| r.encode()),
            Ok(changed.clone()),
            "{name} as 1"
        );
    }
    Ok(())
}

#[test]
fn a_pair_holds_a_canonical_hash_a_bounded_seal_and_a_real_flag() -> Check {
    let phc = format!(
        "$argon2id$v=19$m=19456,t=2,p=1${}${}",
        "A".repeat(22),
        "A".repeat(43)
    );
    let at = pair_with(&phc, 128, 1);
    assert_eq!(Record::decode(&at)?.encode(), at);
    assert_eq!(kind(&pair_with(&phc, 129, 1)), Some(ErrorKind::Corrupt));
    assert_eq!(kind(&pair_with(&phc, 128, 2)), Some(ErrorKind::Corrupt));
    assert_eq!(
        kind(&pair_with(&phc.replace("argon2id", "argon2xx"), 48, 1)),
        Some(ErrorKind::Corrupt)
    );
    assert_eq!(
        kind(&pair_with(&phc.replace("t=2", "t=02"), 48, 1)),
        Some(ErrorKind::Corrupt)
    );
    assert_eq!(kind(&pair_with("", 48, 1)), Some(ErrorKind::Corrupt));
    Ok(())
}

#[test]
fn an_enum_or_flag_outside_its_values_is_corrupt() -> Check {
    let end = |name: &str| row(name).map(|b| b.len());
    let cases = [
        ("method", "session", 18, 1, 2),
        ("enrolment cause", "enrolment", 34, 1, 7),
        (
            "enrolment link flag",
            "enrolment",
            end("enrolment")? - 34,
            1,
            2,
        ),
        (
            "enrolment candidate flag",
            "enrolment",
            end("enrolment")? - 1,
            0,
            2,
        ),
        (
            "a candidate of no hash of a password",
            "enrolment_with_candidate",
            end("enrolment_without_link")? + 2,
            b'$',
            b'%',
        ),
        ("link cause", "link", 2, 3, 7),
        ("audit event", "audit_logged_in", 10, 0, 36),
        ("audit action", "audit", 27, 4, 12),
        ("audit actor flag", "audit", 28, 1, 2),
        ("audit client flag", "audit", end("audit")? - 7, 1, 2),
        ("username flag", "username", 2, 1, 2),
        (
            "a factor row of an unknown version",
            "factor_attempts",
            2,
            1,
            9,
        ),
        ("a factor row of an unknown tag", "factor_attempts", 3, 0, 9),
        (
            "a credential row of an unknown version",
            "passkey_credential",
            2,
            1,
            9,
        ),
        (
            "a ceremony row of an unknown version",
            "passkey_authentication",
            2,
            1,
            9,
        ),
    ];
    for (name, file, at, original, bad) in cases {
        let mut bytes = row(file)?;
        assert_eq!(bytes.get(at), Some(&original), "{name} is the byte at {at}");
        *bytes.get_mut(at).ok_or("short")? = bad;
        assert_eq!(kind(&bytes), Some(ErrorKind::Corrupt), "{name}");
    }
    Ok(())
}

#[test]
fn a_passkey_list_names_ids_of_1_to_1023_bytes_and_labels_without_controls() -> Check {
    let entry = |id: usize, label: &str| -> Vec<u8> {
        [
            &[1, 6, 1][..],
            &u16::try_from(id).unwrap_or(0).to_be_bytes(),
            &vec![9; id],
            &text(label),
            &[0, 0, 0, 0, 0, 0, 0, 77],
        ]
        .concat()
    };
    let at = entry(1_023, "Laptop");
    assert_eq!(Record::decode(&at)?.encode(), at);
    assert_eq!(kind(&entry(1_024, "Laptop")), Some(ErrorKind::Corrupt));
    assert_eq!(kind(&entry(0, "Laptop")), Some(ErrorKind::Corrupt));
    assert_eq!(kind(&entry(3, "")), Some(ErrorKind::Corrupt));
    assert_eq!(kind(&entry(3, "a\tb")), Some(ErrorKind::Corrupt));
    let longest = "\u{1F511}".repeat(64);
    assert_eq!(
        Record::decode(&entry(3, &longest))?.encode(),
        entry(3, &longest)
    );
    assert_eq!(
        kind(&entry(3, &"\u{1F511}".repeat(65))),
        Some(ErrorKind::Corrupt)
    );
    Ok(())
}
