//! A reference decoder that shares no code with the crate.
use std::collections::BTreeSet;

use ident_oidc_provider::{Error, ErrorCode, ErrorKind, Form, MAX_BODY, MAX_FIELDS};

type Fields = Vec<(String, String)>;

const ABSENT: &str = "\u{1}absent";

fn nibble(digit: u8) -> Option<u8> {
    match digit {
        b'0'..=b'9' => Some(digit - b'0'),
        b'a'..=b'f' => Some(digit - b'a' + 10),
        b'A'..=b'F' => Some(digit - b'A' + 10),
        _ => None,
    }
}

fn unescape(raw: &[u8]) -> Option<String> {
    let mut bytes = Vec::new();
    let mut at = 0;
    while let Some(&byte) = raw.get(at) {
        at += 1;
        match byte {
            b'+' => bytes.push(b' '),
            b'%' => {
                let high = raw.get(at).copied().and_then(nibble)?;
                let low = raw.get(at + 1).copied().and_then(nibble)?;
                bytes.push(high << 4 | low);
                at += 2;
            }
            other => bytes.push(other),
        }
    }
    String::from_utf8(bytes).ok()
}

fn reference(data: &[u8]) -> Result<Fields, ErrorKind> {
    if data.len() > MAX_BODY {
        return Err(ErrorKind::TooLarge);
    }
    let fields: Vec<&[u8]> = data
        .split(|&byte| byte == b'&')
        .filter(|field| !field.is_empty())
        .collect();
    if fields.len() > MAX_FIELDS {
        return Err(ErrorKind::TooLarge);
    }
    fields
        .into_iter()
        .map(|field| {
            let (name, value) = match field.iter().position(|&byte| byte == b'=') {
                Some(at) => (field.get(..at), field.get(at + 1..)),
                None => (Some(field), Some(&[][..])),
            };
            let name = unescape(name.unwrap_or_default());
            let value = unescape(value.unwrap_or_default());
            name.zip(value).ok_or(ErrorKind::Malformed)
        })
        .collect()
}

fn expected<'a>(fields: &'a [(String, String)], name: &str) -> Result<Option<&'a str>, ErrorCode> {
    let values: Vec<&str> = fields
        .iter()
        .filter(|(field, _)| field == name)
        .map(|(_, value)| value.as_str())
        .filter(|value| !value.is_empty())
        .collect();
    match values.as_slice() {
        [] => Ok(None),
        [one] => Ok(Some(one)),
        _ => Err(ErrorCode::InvalidRequest),
    }
}

pub(crate) fn check(data: &[u8]) -> Result<(), ErrorKind> {
    let want = reference(data);
    let got = Form::parse(data);
    assert_eq!(
        got.as_ref().err().map(Error::kind),
        want.as_ref().err().copied(),
        "{data:?}"
    );
    match (got, want) {
        (Ok(form), Ok(fields)) => {
            let names: BTreeSet<&str> = fields
                .iter()
                .map(|(name, _)| name.as_str())
                .chain([ABSENT])
                .collect();
            for name in names {
                assert_eq!(form.get(name), expected(&fields, name), "{data:?} {name:?}");
            }
            Ok(())
        }
        (_, Err(kind)) => Err(kind),
        (Err(error), Ok(_)) => Err(error.kind()),
    }
}
