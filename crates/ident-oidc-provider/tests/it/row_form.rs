use ident_oidc_provider::{ErrorCode, ErrorKind, Form, MAX_BODY, MAX_FIELDS};
use proptest::collection::vec;
use proptest::prelude::{Just, ProptestConfig, Strategy, prop_oneof};
use proptest::sample::select;
use proptest::test_runner::{RngSeed, TestRunner};

#[path = "property/form_parse.rs"]
mod form_parse;

type Result<T = ()> = core::result::Result<T, Box<dyn std::error::Error>>;

fn refusal(text: &[u8]) -> Option<ErrorKind> {
    Form::parse(text).err().map(|e| e.kind())
}

#[test]
fn percent_and_plus_decode_in_names_and_values() -> Result {
    let form = Form::parse(b"a=b+c%20d%2B%3d&client%5Fid=s6Bh&e=%C3%A9%4a%4A")?;
    assert_eq!(form.get("a"), Ok(Some("b c d+=")));
    assert_eq!(form.get("client_id"), Ok(Some("s6Bh")));
    assert_eq!(form.get("e"), Ok(Some("\u{e9}JJ")));
    assert_eq!(form.get("client%5Fid"), Ok(None));
    Ok(())
}

#[test]
fn only_the_first_equals_sign_splits() -> Result {
    let form = Form::parse(b"state=a=b==")?;
    assert_eq!(form.get("state"), Ok(Some("a=b==")));
    Ok(())
}

#[test]
fn a_repeated_parameter_is_invalid_request() -> Result {
    let form = Form::parse(b"scope=openid&state=x&scope=openid")?;
    assert_eq!(form.get("scope"), Err(ErrorCode::InvalidRequest));
    assert_eq!(form.get("state"), Ok(Some("x")));
    let three = Form::parse(b"a=1&a=2&a=3")?;
    assert_eq!(three.get("a"), Err(ErrorCode::InvalidRequest));
    Ok(())
}

#[test]
fn an_empty_parameter_is_omitted() -> Result {
    let form = Form::parse(b"a=&b&&c=1&c=&=")?;
    assert_eq!(form.get("a"), Ok(None));
    assert_eq!(form.get("b"), Ok(None));
    assert_eq!(form.get("c"), Ok(Some("1")));
    assert_eq!(form.get(""), Ok(None));
    assert_eq!(Form::parse(b"")?.get("a"), Ok(None));
    Ok(())
}

#[test]
fn non_utf8_is_malformed() {
    for text in [&b"a=%FF"[..], b"a=%C3", b"%FF=x", b"a=\xff", b"a=%C3%28"] {
        assert_eq!(refusal(text), Some(ErrorKind::Malformed), "{text:?}");
    }
    assert_eq!(refusal(b"a=%C3%A9"), None);
}

#[test]
fn a_bad_percent_escape_is_malformed() {
    for text in [
        &b"a=%"[..],
        b"a=%4",
        b"a=%zz",
        b"a=%4g",
        b"a=%g4",
        b"%=x",
        b"a=%%41",
    ] {
        assert_eq!(refusal(text), Some(ErrorKind::Malformed), "{text:?}");
    }
}

#[test]
fn the_body_bound_is_inclusive() -> Result {
    let mut text = b"a=".to_vec();
    text.resize(MAX_BODY, b'x');
    assert_eq!(
        Form::parse(&text)?.get("a").map(|v| v.map(str::len)),
        Ok(Some(MAX_BODY - 2))
    );
    text.push(b'x');
    assert_eq!(refusal(&text), Some(ErrorKind::TooLarge));
    Ok(())
}

#[test]
fn the_field_bound_is_inclusive_and_skips_empty_fields() -> Result {
    let fields = |n: usize| (0..n).map(|i| format!("f{i}=v")).collect::<Vec<_>>();
    let at = fields(MAX_FIELDS).join("&&");
    assert_eq!(Form::parse(at.as_bytes())?.get("f31"), Ok(Some("v")));
    let past = fields(MAX_FIELDS + 1).join("&");
    assert_eq!(refusal(past.as_bytes()), Some(ErrorKind::TooLarge));
    Ok(())
}

#[test]
fn a_bound_is_checked_before_any_field_is_decoded() {
    let past = vec!["a=%FF"; MAX_FIELDS + 1].join("&");
    assert_eq!(refusal(past.as_bytes()), Some(ErrorKind::TooLarge));
    let mut long = b"a=%FF&b=".to_vec();
    long.resize(MAX_BODY + 1, b'x');
    assert_eq!(refusal(&long), Some(ErrorKind::TooLarge));
}

#[test]
fn debug_shows_names_only() -> Result {
    let form = Form::parse(b"code=SplxlOBeZQQYbYS6WxSbIA&client_secret=gX1fBat3bV")?;
    assert_eq!(
        format!("{form:?}"),
        r#"Form { names: ["code", "client_secret"], .. }"#
    );
    Ok(())
}

const GOOD: [&[u8]; 14] = [
    b"a",
    b"b",
    b"1",
    b"+",
    b"%41",
    b"%61",
    b"%4a",
    b"%4A",
    b"%2b",
    b"%3D",
    b"=",
    b"%C3%A9",
    b"%e2%82%ac",
    b"%25",
];

const BAD: [&[u8]; 7] = [b"%", b"%4", b"%zz", b"%ff", b"%C3", b"\xff", b"%4g"];

fn piece() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![60 => select(&GOOD[..]), 1 => select(&BAD[..])].prop_map(<[u8]>::to_vec)
}

fn part(most: usize) -> impl Strategy<Value = Vec<u8>> {
    vec(piece(), 0..=most).prop_map(|pieces| pieces.concat())
}

fn field() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        12 => (part(2), part(3)).prop_map(|(name, value)| [name, b"=".to_vec(), value].concat()),
        3 => part(2),
        1 => Just(Vec::new()),
    ]
}

fn body() -> impl Strategy<Value = Vec<u8>> {
    let count = prop_oneof![40 => 0..=6_usize, 3 => 30..=34_usize];
    prop_oneof![
        200 => count
            .prop_flat_map(|count| vec(field(), count))
            .prop_map(|fields| fields.join(&b'&')),
        1 => Just(vec![b'x'; MAX_BODY + 1]),
    ]
}

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        rng_seed: RngSeed::Fixed(0x5eed_0018),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

#[test]
fn a_form_decodes_as_the_reference_does() -> Result {
    TestRunner::new(config(512))
        .run(&body(), |data| {
            let _outcome = form_parse::check(&data);
            Ok(())
        })
        .map_err(|failure| failure.to_string())?;
    Ok(())
}
