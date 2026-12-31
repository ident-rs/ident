use ident_oidc_provider::{CODE_ALPHABET, CODE_LEN, Error, ErrorKind, UserCode};

type Result<T = ()> = core::result::Result<T, Box<dyn std::error::Error>>;

fn kind(text: &str) -> Option<ErrorKind> {
    UserCode::parse(text).err().map(|e: Error| e.kind())
}

#[test]
fn a_user_code_is_read_without_regard_to_case_dashes_and_whitespace() -> Result {
    let code = UserCode::parse("WDJBMJHT")?;
    for same in [
        "WDJB-MJHT",
        "wdjb-mjht",
        "wDjBmJhT",
        " WDJB MJHT\r\n",
        "-W-D-J-B--M-J-H-T-",
        "WDJB\t\u{a0}MJHT",
    ] {
        assert!(UserCode::parse(same)? == code, "{same:?}");
    }
    for other in ["WDJBMJHS", "TDJBMJHW"] {
        assert!(UserCode::parse(other)? != code, "{other:?}");
    }
    Ok(())
}

#[test]
fn every_character_of_the_alphabet_is_read_and_no_other() {
    let accepted: String = (0..=0x7f_u8)
        .map(char::from)
        .filter(|c| !c.is_ascii_lowercase())
        .filter(|c| kind(&c.to_string().repeat(CODE_LEN)).is_none())
        .collect();
    assert_eq!(accepted, CODE_ALPHABET);
}

#[test]
fn any_other_text_is_malformed() {
    for bad in [
        "",
        "-",
        "        ",
        "WDJBMJH",
        "WDJB-MJH",
        "WDJBMJHTT",
        "WDJBMJHA",
        "WDJB_MJHT",
        "WDJB1JHT",
        "WDJB\u{2013}MJHT",
        "WDJBMJH\u{17f}",
        "\u{ff37}DJBMJHT",
    ] {
        assert_eq!(kind(bad), Some(ErrorKind::Malformed), "{bad:?}");
    }
}

#[test]
fn a_user_code_debugs_as_its_length() -> Result {
    let text = format!("{:?}", UserCode::parse("wdjb-mjht")?);
    assert_eq!(text, "UserCode { len: 8, .. }");
    Ok(())
}
