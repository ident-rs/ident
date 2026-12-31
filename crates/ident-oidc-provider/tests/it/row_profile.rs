use ident_oidc_provider::{Email, ErrorKind, Group, Name, Profile, Username};

use crate::common::{Result, kind};

fn profile(groups: &[&str]) -> core::result::Result<Profile, ident_oidc_provider::Error> {
    let groups = groups
        .iter()
        .map(|g| Group::parse(g))
        .collect::<core::result::Result<Vec<_>, _>>()?;
    Profile::new(
        Username::parse("alice")?,
        Email::parse("a@example.org")?,
        true,
        Name::parse("Alice")?,
        groups,
    )
}

#[test]
fn a_username_and_a_group_follow_one_grammar() -> Result {
    for ok in ["a", "0", "a.b_c-d", "9z"] {
        assert_eq!(Username::parse(ok)?.as_str(), ok);
        assert_eq!(Group::parse(ok)?.as_str(), ok);
    }
    for bad in ["", "Alice", "-a", ".a", "_a", "a b", "a@b", "\u{e9}"] {
        assert_eq!(
            kind(Username::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
        assert_eq!(
            kind(Group::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
    Ok(())
}

#[test]
fn the_longest_username_and_group_are_kept_and_one_character_more_is_too_large() -> Result {
    let longest = "a".repeat(64);
    assert_eq!(Username::parse(&longest)?.as_str(), longest);
    let group = "a".repeat(32);
    assert_eq!(Group::parse(&group)?.as_str(), group);
    assert_eq!(
        kind(Username::parse(&"a".repeat(65))),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        kind(Group::parse(&"a".repeat(33))),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn a_profile_keeps_its_groups_sorted() -> Result {
    let p = profile(&["b", "a", "c"])?;
    let names: Vec<&str> = p.groups().iter().map(Group::as_str).collect();
    assert_eq!(names, ["a", "b", "c"]);
    assert_eq!(p.username().as_str(), "alice");
    assert_eq!(p.email().as_str(), "a@example.org");
    assert!(p.email_verified());
    assert_eq!(p.name().as_str(), "Alice");
    let unverified = Profile::new(
        Username::parse("alice")?,
        Email::parse("a@example.org")?,
        false,
        Name::parse("Alice")?,
        Vec::new(),
    )?;
    assert!(!unverified.email_verified());
    Ok(())
}

#[test]
fn a_group_named_twice_is_a_duplicate() {
    assert_eq!(kind(profile(&["a", "a"])), Some(ErrorKind::Duplicate));
    assert_eq!(kind(profile(&["a", "b", "a"])), Some(ErrorKind::Duplicate));
}

#[test]
fn a_profile_holds_96_groups_and_not_97() -> Result {
    let names: Vec<String> = (0..97).map(|i| format!("g{i:02}")).collect();
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(
        profile(refs.get(..96).unwrap_or_default())?.groups().len(),
        96
    );
    assert_eq!(kind(profile(&refs)), Some(ErrorKind::TooLarge));
    assert!(profile(&[])?.groups().is_empty());
    Ok(())
}

#[test]
fn an_email_is_a_dot_atom_and_a_lowercase_domain() -> Result {
    for ok in [
        "a@example.org",
        "A.b+c@x-y.example.org",
        "a!#$%&'*+/=?^_`{|}~-b@h",
        "a@1.2",
    ] {
        assert_eq!(Email::parse(ok)?.as_str(), ok);
    }
    for bad in [
        "a@Example.org",
        "\"a b\"@example.org",
        "a@-x.org",
        "a@x-.org",
        "a@b@c.org",
        "a",
        "@example.org",
        "a@",
        "a..b@example.org",
        ".a@example.org",
        "a.@example.org",
        "a@example..org",
        "a@example.org.",
        "a b@example.org",
        "a@exa mple.org",
        "a@\u{e9}.org",
    ] {
        assert_eq!(
            kind(Email::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
    Ok(())
}

#[test]
fn an_email_is_bounded_at_254_bytes_and_its_parts_at_64_and_63() -> Result {
    let domain = format!("{}.{}.{}", "d".repeat(63), "d".repeat(63), "d".repeat(61));
    let longest = format!("{}@{domain}", "l".repeat(64));
    assert_eq!(longest.len(), 254);
    assert_eq!(Email::parse(&longest)?.as_str(), longest);
    assert_eq!(
        kind(Email::parse(&format!("{longest}d"))),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        kind(Email::parse(&format!("{}@x.org", "l".repeat(65)))),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        Email::parse(&format!("a@{}", "d".repeat(63)))?
            .as_str()
            .len(),
        65
    );
    assert_eq!(
        kind(Email::parse(&format!("a@{}", "d".repeat(64)))),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn a_name_is_1_to_64_characters_with_no_control_character() -> Result {
    for ok in ["A", "Alice B. \u{e9}\u{4e2d}", "\u{e9}"] {
        assert_eq!(Name::parse(ok)?.as_str(), ok);
    }
    let longest = "\u{e9}".repeat(64);
    assert_eq!(Name::parse(&longest)?.as_str(), longest);
    assert_eq!(
        kind(Name::parse(&"\u{e9}".repeat(65))),
        Some(ErrorKind::TooLarge)
    );
    for bad in ["", "a\u{7}b", "a\nb", "a\u{7f}", "a\u{85}b"] {
        assert_eq!(
            kind(Name::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
    Ok(())
}

#[test]
fn more_than_96_groups_are_too_large_before_a_repeat_is_a_duplicate() {
    let mut names: Vec<String> = (0..97).map(|i| format!("g{i:02}")).collect();
    names.push("g00".to_owned());
    let refs: Vec<&str> = names.iter().map(String::as_str).collect();
    assert_eq!(kind(profile(&refs)), Some(ErrorKind::TooLarge));
}
