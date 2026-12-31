use ident_oidc_provider::{ErrorKind, RedirectUri};

type Result<T = ()> = core::result::Result<T, Box<dyn std::error::Error>>;

fn kind(text: &str) -> Option<ErrorKind> {
    RedirectUri::parse(text).err().map(|e| e.kind())
}

#[test]
fn an_absolute_uri_is_kept_as_given() -> Result {
    for ok in [
        "https://localhost.emobix.co.uk:8443/test/a/ident/callback",
        "http://127.0.0.1:8080/cb?a=b&c=d",
        "com.example.app:/cb",
        "a+b-c.d:x",
        "https://[::1]/cb",
        "https://a.example/%7e%7E%2f",
        "https://a.example/!$&'()*+,;=:@/?",
    ] {
        assert_eq!(RedirectUri::parse(ok)?.as_str(), ok);
    }
    Ok(())
}

#[test]
fn a_uri_equals_itself_and_nothing_that_differs_in_a_byte() -> Result {
    let base = RedirectUri::parse("https://app.example/cb")?;
    assert_eq!(base, RedirectUri::parse("https://app.example/cb")?);
    for other in [
        "https://app.example/cb/",
        "https://app.example/CB",
        "https://APP.example/cb",
        "HTTPS://app.example/cb",
        "https://app.example:443/cb",
        "https://app.example:8443/cb",
        "https://app.example/cb?",
        "https://app.example/cb?x=1",
        "http://app.example/cb",
        "https://app.example/c%62",
        "https://app.example/cb%2F",
    ] {
        assert_ne!(base, RedirectUri::parse(other)?, "{other}");
    }
    assert_ne!(
        RedirectUri::parse("https://a.example/~")?,
        RedirectUri::parse("https://a.example/%7e")?
    );
    assert_ne!(
        RedirectUri::parse("https://a.example/%7e")?,
        RedirectUri::parse("https://a.example/%7E")?
    );
    Ok(())
}

#[test]
fn a_fragment_a_relative_reference_and_a_bad_scheme_are_malformed() {
    for bad in [
        "https://a.example/cb#f",
        "https://a.example/cb#",
        "/cb",
        "cb",
        "//a.example/cb",
        "",
        ":x",
        "1http://a",
        "-x:y",
        "h ttp://a",
        "ht_tp://a",
        "https:",
    ] {
        assert_eq!(kind(bad), Some(ErrorKind::Malformed), "{bad:?}");
    }
}

#[test]
fn a_character_outside_the_uri_set_and_a_bad_escape_are_malformed() {
    for bad in [
        "https://a.example/a b",
        "https://a.example/\u{e9}",
        "https://a.example/a\\b",
        "https://a.example/a\"b",
        "https://a.example/<a>",
        "https://a.example/a^b",
        "https://a.example/a`b",
        "https://a.example/{a}",
        "https://a.example/a|b",
        "https://a.example/a\nb",
        "https://a.example/\u{7f}",
        "https://a.example/%",
        "https://a.example/%4",
        "https://a.example/%zz",
        "https://a.example/%4z",
        "https://a.example/%z4",
    ] {
        assert_eq!(kind(bad), Some(ErrorKind::Malformed), "{bad:?}");
    }
}

#[test]
fn a_uri_of_2048_bytes_is_kept_and_one_of_2049_is_too_large() -> Result {
    let prefix = "https://a.example/";
    let at = |n: usize| format!("{prefix}{}", "p".repeat(n - prefix.len()));
    assert_eq!(RedirectUri::parse(&at(2048))?.as_str().len(), 2048);
    assert_eq!(kind(&at(2049)), Some(ErrorKind::TooLarge));
    Ok(())
}
