use crate::error::{Error, ErrorKind};

pub const MAX_ISSUER: usize = 256;

const SCHEME: &str = "https://";

/// OpenID Connect Core 2, Discovery 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuerUrl {
    text: String,
    issuer: ident_jose::Issuer,
    path_start: usize,
}

impl IssuerUrl {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_ISSUER {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let malformed = || Error::new(ErrorKind::Malformed);
        let (authority, path) = split(text).ok_or_else(malformed)?;
        if !path
            .strip_prefix('/')
            .is_none_or(|p| p.split('/').all(segment))
        {
            return Err(malformed());
        }
        Ok(Self {
            issuer: ident_jose::Issuer::new(text)?,
            path_start: SCHEME.len() + authority.len(),
            text: text.to_owned(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub const fn issuer(&self) -> &ident_jose::Issuer {
        &self.issuer
    }

    pub(crate) fn path(&self) -> &str {
        self.text.get(self.path_start..).unwrap_or_default()
    }
}

pub(crate) fn split(text: &str) -> Option<(&str, &str)> {
    let rest = text.strip_prefix(SCHEME)?;
    let (authority, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (authority, None),
    };
    (host_ok(host) && port.is_none_or(valid_port)).then_some((authority, path))
}

fn host_ok(host: &str) -> bool {
    host.split('.').all(label)
        && host
            .rsplit('.')
            .next()
            .is_some_and(|last| last.starts_with(|c: char| c.is_ascii_lowercase()))
}

fn label(label: &str) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn valid_port(port: &str) -> bool {
    port != "443"
        && !port.starts_with('0')
        && port.bytes().all(|b| b.is_ascii_digit())
        && port.parse::<u16>().ok().is_some()
}

fn segment(segment: &str) -> bool {
    !matches!(segment, "" | "." | "..")
        && segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}
