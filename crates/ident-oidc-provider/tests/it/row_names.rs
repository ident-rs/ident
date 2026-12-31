use ident_oidc_provider::{ClientId, ErrorKind, Scope, Scopes, Subject, Ticket};

use crate::common::{Result, kind};

#[test]
fn a_subject_of_255_ascii_characters_is_kept_and_one_of_256_is_too_large() -> Result {
    let longest = "s".repeat(255);
    assert_eq!(Subject::parse(&longest)?.as_str(), longest);
    assert_eq!(
        kind(Subject::parse(&"s".repeat(256))),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn a_subject_is_visible_ascii() -> Result {
    assert_eq!(Subject::parse("!~")?.as_str(), "!~");
    for bad in ["", " ", "a b", "a\u{7f}", "us\u{e9}r", "\n"] {
        assert_eq!(
            kind(Subject::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
    Ok(())
}

#[test]
fn a_subject_of_255_non_ascii_bytes_is_malformed_not_too_large() {
    let text = "\u{e9}".repeat(127) + "a";
    assert_eq!(text.len(), 255);
    assert_eq!(kind(Subject::parse(&text)), Some(ErrorKind::Malformed));
}

#[test]
fn a_client_id_is_visible_ascii_up_to_255() -> Result {
    let longest = "c".repeat(255);
    assert_eq!(ClientId::parse(&longest)?.as_str(), longest);
    assert_eq!(
        kind(ClientId::parse(&"c".repeat(256))),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(ClientId::parse("!~")?.as_str(), "!~");
    for bad in ["", "a b", "a\u{7f}", "\u{e9}"] {
        assert_eq!(
            kind(ClientId::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
    Ok(())
}

#[test]
fn a_scope_token_excludes_quote_and_backslash_and_ends_at_128() -> Result {
    let longest = "s".repeat(128);
    assert_eq!(Scope::parse(&longest)?.as_str(), longest);
    assert_eq!(
        kind(Scope::parse(&"s".repeat(129))),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(Scope::parse("!#[]~")?.as_str(), "!#[]~");
    for bad in ["", "a b", "a\"b", "a\\b", "a\u{7f}", "\u{e9}"] {
        assert_eq!(
            kind(Scope::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
    Ok(())
}

#[test]
fn scopes_are_a_sorted_set() -> Result {
    let scopes = Scopes::parse("openid email openid profile")?;
    let tokens: Vec<&str> = scopes.iter().map(Scope::as_str).collect();
    assert_eq!(tokens, ["email", "openid", "profile"]);
    assert_eq!(scopes, Scopes::parse("profile email openid")?);
    assert_ne!(scopes, Scopes::parse("email openid")?);
    Ok(())
}

#[test]
fn an_empty_token_is_malformed() {
    for bad in ["", " ", " openid", "openid ", "openid  email"] {
        assert_eq!(
            kind(Scopes::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad:?}"
        );
    }
}

#[test]
fn up_to_32_scopes_and_not_33() -> Result {
    let many = |n: usize| {
        (0..n)
            .map(|i| format!("s{i}"))
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(Scopes::parse(&many(32))?.iter().count(), 32);
    assert_eq!(kind(Scopes::parse(&many(33))), Some(ErrorKind::TooLarge));
    assert_eq!(Scopes::parse(&vec!["a"; 40].join(" "))?.iter().count(), 1);
    Ok(())
}

const TICKET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

#[test]
fn a_ticket_is_43_base64url_characters_of_32_bytes() -> Result {
    assert_eq!(Ticket::parse(TICKET)?.as_str(), TICKET);
    let long = format!("{TICKET}A");
    let padded = format!("{TICKET}=");
    let plus = format!("{}+", &TICKET[..42]);
    let tail = format!("{}B", &TICKET[..42]);
    for bad in [&TICKET[..42], "", &long, &padded, &plus, &tail] {
        assert_eq!(
            kind(Ticket::parse(bad)),
            Some(ErrorKind::Malformed),
            "{bad}"
        );
    }
    Ok(())
}

#[test]
fn a_ticket_debug_is_its_length_and_never_its_text() -> Result {
    assert_eq!(
        format!("{:?}", Ticket::parse(TICKET)?),
        "Ticket { len: 43, .. }"
    );
    Ok(())
}
