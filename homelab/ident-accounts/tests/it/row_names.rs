use ident_accounts::{
    AccountId, CredentialLabel, Email, ErrorKind, FullName, Group, Groups, Identifier, Relying,
    SessionId, Username,
};
use ident_testkit::Counting;

const ID: &str = "AAECAwQFBgcICQoLDA0ODw";

fn kind<T>(parsed: Result<T, ident_accounts::Error>) -> Option<ErrorKind> {
    parsed.err().map(|e| e.kind())
}

fn check(
    name: &str,
    accepted: &[&str],
    refused: &[(&str, ErrorKind)],
    parse: impl Fn(&str) -> Option<ErrorKind>,
) {
    for text in accepted {
        assert_eq!(parse(text), None, "{name} accepts {text:?}");
    }
    for (text, want) in refused {
        assert_eq!(parse(text), Some(*want), "{name} refuses {text:?}");
    }
}

#[test]
fn a_username_is_a_lowercase_letter_then_letters_digits_hyphens_and_underscores()
-> Result<(), ident_accounts::Error> {
    let long = "a".repeat(32);
    let past = "a".repeat(33);
    let upper_past = "A".repeat(33);
    check(
        "username",
        &["a", "ada", "ada_1-x", "z9", "a.b", "a.1._.b-c", &long],
        &[
            ("", ErrorKind::Malformed),
            ("1a", ErrorKind::Malformed),
            ("_a", ErrorKind::Malformed),
            ("-a", ErrorKind::Malformed),
            ("Ada", ErrorKind::Malformed),
            ("a b", ErrorKind::Malformed),
            (".a", ErrorKind::Malformed),
            ("a.", ErrorKind::Malformed),
            ("a..b", ErrorKind::Malformed),
            (".", ErrorKind::Malformed),
            ("a@b", ErrorKind::Malformed),
            ("\u{e9}a", ErrorKind::Malformed),
            ("a\u{e9}", ErrorKind::Malformed),
            (&past, ErrorKind::TooLarge),
            (&upper_past, ErrorKind::TooLarge),
        ],
        |t| kind(Username::parse(t)),
    );
    assert_eq!(Username::parse("ada_1-x")?.as_str(), "ada_1-x");
    Ok(())
}

#[test]
fn an_email_is_a_dot_atom_at_a_lowercase_domain() -> Result<(), ident_accounts::Error> {
    let local = "a".repeat(64);
    let host = format!("{}.{}.{}", "b".repeat(63), "c".repeat(63), "d".repeat(61));
    let longest = format!("{local}@{host}");
    assert_eq!(longest.len(), 254);
    let past = format!("{longest}d");
    let long_local = format!("{}@x.org", "a".repeat(65));
    let long_label = format!("a@{}.org", "b".repeat(64));
    let label = format!("a@{}.org", "b".repeat(63));
    let wide = "\u{e9}".repeat(128);
    check(
        "email",
        &[
            "ada@example.org",
            "a.b+c@x-y.example",
            "A.B@example.org",
            "a!#$%&'*+-/=?^_`{|}~@x",
            "a@localhost",
            "a@1.2.3.4",
            &longest,
            &label,
        ],
        &[
            ("", ErrorKind::Malformed),
            ("ada", ErrorKind::Malformed),
            ("@example.org", ErrorKind::Malformed),
            ("ada@", ErrorKind::Malformed),
            ("a@@b", ErrorKind::Malformed),
            ("a@b@c", ErrorKind::Malformed),
            (".a@x.org", ErrorKind::Malformed),
            ("a.@x.org", ErrorKind::Malformed),
            ("a..b@x.org", ErrorKind::Malformed),
            ("\"a b\"@x.org", ErrorKind::Malformed),
            ("a b@x.org", ErrorKind::Malformed),
            ("a@[1.2.3.4]", ErrorKind::Malformed),
            ("a@Example.org", ErrorKind::Malformed),
            ("a@-x.org", ErrorKind::Malformed),
            ("a@x-.org", ErrorKind::Malformed),
            ("a@x..org", ErrorKind::Malformed),
            ("a@.org", ErrorKind::Malformed),
            ("a@org.", ErrorKind::Malformed),
            ("a@x_y.org", ErrorKind::Malformed),
            ("\u{e9}@x.org", ErrorKind::Malformed),
            (&long_local, ErrorKind::Malformed),
            (&long_label, ErrorKind::Malformed),
            (&past, ErrorKind::TooLarge),
            (&wide, ErrorKind::TooLarge),
            (&"@".repeat(255), ErrorKind::TooLarge),
        ],
        |t| kind(Email::parse(t)),
    );
    assert_eq!(Email::parse("A.B@example.org")?.as_str(), "A.B@example.org");
    Ok(())
}

#[test]
fn a_full_name_is_up_to_64_scalar_values_none_a_control() -> Result<(), ident_accounts::Error> {
    let emoji = "\u{1F600}".repeat(64);
    let past = "\u{1F600}".repeat(65);
    let past_control = format!("{}\n", "a".repeat(64));
    check(
        "full name",
        &[
            "Ada L",
            "\u{540d}\u{524d}",
            "a\u{a0}b",
            &emoji,
            &"x".repeat(64),
        ],
        &[
            ("", ErrorKind::Malformed),
            ("a\u{0}b", ErrorKind::Malformed),
            ("a\nb", ErrorKind::Malformed),
            ("\u{7f}", ErrorKind::Malformed),
            ("\u{9f}", ErrorKind::Malformed),
            ("\u{85}", ErrorKind::Malformed),
            (&past, ErrorKind::TooLarge),
            (&"x".repeat(65), ErrorKind::TooLarge),
            (&past_control, ErrorKind::TooLarge),
        ],
        |t| kind(FullName::parse(t)),
    );
    assert_eq!(FullName::parse("Ada L")?.as_str(), "Ada L");
    Ok(())
}

#[test]
fn a_credential_label_is_up_to_64_characters_none_a_control() -> Result<(), ident_accounts::Error> {
    check(
        "label",
        &["Laptop", "Key #2", &"\u{1F511}".repeat(64)],
        &[
            ("", ErrorKind::Malformed),
            ("a\tb", ErrorKind::Malformed),
            (&"\u{1F511}".repeat(65), ErrorKind::TooLarge),
            (&format!("{}\u{0}", "a".repeat(64)), ErrorKind::TooLarge),
        ],
        |t| kind(CredentialLabel::parse(t)),
    );
    assert_eq!(CredentialLabel::parse("Key #2")?.as_str(), "Key #2");
    Ok(())
}

#[test]
fn a_group_is_a_lowercase_letter_then_letters_digits_and_hyphens()
-> Result<(), ident_accounts::Error> {
    let long = "g".repeat(32);
    check(
        "group",
        &["a", "admins", "team-2", &long],
        &[
            ("", ErrorKind::Malformed),
            ("2team", ErrorKind::Malformed),
            ("Admins", ErrorKind::Malformed),
            ("a_b", ErrorKind::Malformed),
            ("-a", ErrorKind::Malformed),
            (&"g".repeat(33), ErrorKind::TooLarge),
            (&"G".repeat(33), ErrorKind::TooLarge),
        ],
        |t| kind(Group::parse(t)),
    );
    assert_eq!(Group::parse("team-2")?.as_str(), "team-2");
    Ok(())
}

#[test]
fn groups_are_sorted_distinct_and_at_most_96() -> Result<(), ident_accounts::Error> {
    let group = |t: &str| Group::parse(t);
    let sorted = Groups::new(vec![group("staff")?, group("admins")?, group("ops")?])?;
    let order: Vec<&str> = sorted.iter().map(Group::as_str).collect();
    assert_eq!(order, ["admins", "ops", "staff"]);
    assert_eq!(
        kind(Groups::new(vec![group("a")?, group("a")?])),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(Groups::new(vec![])?.iter().count(), 0);
    let many = |n: usize| -> Result<Vec<Group>, ident_accounts::Error> {
        (0..n).map(|i| group(&format!("g{i}"))).collect()
    };
    assert_eq!(Groups::new(many(96)?)?.iter().count(), 96);
    assert_eq!(kind(Groups::new(many(97)?)), Some(ErrorKind::TooLarge));
    let mut repeated = many(97)?;
    repeated.push(group("g0")?);
    assert_eq!(kind(Groups::new(repeated)), Some(ErrorKind::TooLarge));
    Ok(())
}

#[test]
fn a_relying_party_is_up_to_255_visible_ascii_bytes() -> Result<(), ident_accounts::Error> {
    check(
        "relying",
        &[
            "rp-1",
            "https://rp.example/cb?x=1",
            "~",
            "!",
            &"~".repeat(255),
        ],
        &[
            ("", ErrorKind::Malformed),
            ("a b", ErrorKind::Malformed),
            ("a\u{7f}", ErrorKind::Malformed),
            ("\u{e9}", ErrorKind::Malformed),
            ("a\nb", ErrorKind::Malformed),
            (&"~".repeat(256), ErrorKind::TooLarge),
            (&"\u{e9}".repeat(128), ErrorKind::TooLarge),
        ],
        |t| kind(Relying::parse(t)),
    );
    assert_eq!(Relying::parse("rp-1")?.as_str(), "rp-1");
    Ok(())
}

#[test]
fn an_account_id_is_16_bytes_in_22_canonical_base64url_characters()
-> Result<(), ident_accounts::Error> {
    let id = AccountId::generate(&mut Counting);
    let bytes: Vec<u8> = (0..16).collect();
    assert_eq!(id.as_bytes().as_slice(), bytes.as_slice());
    assert_eq!(id.to_string(), ID);
    assert_eq!(AccountId::parse(ID)?, id);
    check(
        "account id",
        &[ID, "AAAAAAAAAAAAAAAAAAAAAA", "_____________________w"],
        &[
            ("", ErrorKind::Malformed),
            ("AAECAwQFBgcICQoLDA0OD", ErrorKind::Malformed),
            ("AAECAwQFBgcICQoLDA0ODw=", ErrorKind::TooLarge),
            ("AAECAwQFBgcICQoLDA0ODx", ErrorKind::Malformed),
            ("AAECAwQFBgcICQoLDA0O+w", ErrorKind::Malformed),
            ("AAECAwQFBgcICQoLDA0ODwA", ErrorKind::TooLarge),
            ("\u{e9}ECAwQFBgcICQoLDA0ODw", ErrorKind::Malformed),
        ],
        |t| kind(AccountId::parse(t)),
    );
    let other = AccountId::parse("AAAAAAAAAAAAAAAAAAAAAA")?;
    assert_ne!(other, id);
    assert!(other < id);
    Ok(())
}

#[test]
fn a_session_id_reads_and_writes_the_same_22_characters() -> Result<(), ident_accounts::Error> {
    let id = SessionId::parse(ID)?;
    assert_eq!(id.to_string(), ID);
    check(
        "session id",
        &[ID],
        &[
            ("", ErrorKind::Malformed),
            ("AAECAwQFBgcICQoLDA0OD", ErrorKind::Malformed),
            ("AAECAwQFBgcICQoLDA0ODx", ErrorKind::Malformed),
            ("AAECAwQFBgcICQoLDA0ODwA", ErrorKind::TooLarge),
        ],
        |t| kind(SessionId::parse(t)),
    );
    Ok(())
}

#[test]
fn an_identifier_is_refused_as_the_form_it_looks_like() {
    assert_eq!(kind(Identifier::parse("ada")), None);
    assert_eq!(kind(Identifier::parse("ada@example.org")), None);
    assert_eq!(kind(Identifier::parse("Ada")), Some(ErrorKind::Malformed));
    assert_eq!(
        kind(Identifier::parse("ada@Example.org")),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(Identifier::parse(&"u".repeat(33))),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        kind(Identifier::parse(&format!("{}@x", "a".repeat(254)))),
        Some(ErrorKind::TooLarge)
    );
}
