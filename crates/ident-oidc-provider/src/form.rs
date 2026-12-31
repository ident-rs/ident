use core::fmt;

use http::Request;
use http::header::CONTENT_TYPE;

use crate::error::{Error, ErrorCode, ErrorKind};
use crate::provider::MAX_BODY;

const MEDIA: &str = "application/x-www-form-urlencoded";

pub const MAX_FIELDS: usize = 32;

/// RFC 6749 appendix B.
pub struct Form {
    fields: Vec<(String, String)>,
}

impl Form {
    pub fn parse(text: &[u8]) -> Result<Self, Error> {
        if text.len() > MAX_BODY {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let raw: Vec<&[u8]> = text
            .split(|&b| b == b'&')
            .filter(|f| !f.is_empty())
            .collect();
        if raw.len() > MAX_FIELDS {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut fields = Vec::new();
        for field in raw {
            let mut parts = field.splitn(2, |&b| b == b'=');
            let name = decode(parts.next().unwrap_or_default())?;
            let value = decode(parts.next().unwrap_or_default())?;
            fields.push((name, value));
        }
        Ok(Self { fields })
    }

    /// None when it is empty (RFC 6749 3.1).
    pub fn get(&self, name: &str) -> Result<Option<&str>, ErrorCode> {
        let mut values = self.values(name).filter(|value| !value.is_empty());
        match (values.next(), values.next()) {
            (_, Some(_)) => Err(ErrorCode::InvalidRequest),
            (value, None) => Ok(value),
        }
    }

    pub(crate) fn values<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        self.fields
            .iter()
            .filter(move |(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

pub(crate) fn form_encoded(request: &Request<Vec<u8>>) -> bool {
    request
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(MEDIA))
}

pub(crate) fn decode(text: &[u8]) -> Result<String, Error> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text.iter();
    while let Some(&b) = rest.next() {
        out.push(match b {
            b'+' => b' ',
            b'%' => {
                let hi = rest.next().and_then(|&h| hex(h));
                let lo = rest.next().and_then(|&l| hex(l));
                match (hi, lo) {
                    (Some(hi), Some(lo)) => hi * 16 + lo,
                    _ => return Err(Error::new(ErrorKind::Malformed)),
                }
            }
            b => b,
        });
    }
    String::from_utf8(out).map_err(|_| Error::new(ErrorKind::Malformed))
}

fn hex(digit: u8) -> Option<u8> {
    char::from(digit)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

impl fmt::Debug for Form {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Form")
            .field(
                "names",
                &self.fields.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .finish_non_exhaustive()
    }
}
