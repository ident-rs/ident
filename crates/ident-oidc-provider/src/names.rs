use core::fmt;
use std::collections::BTreeSet;

use ident_base::{Digest, Secret};

use crate::error::{Error, ErrorKind};

pub(crate) const MAX_CLIENT_ID: usize = 255;
const MAX_SCOPE: usize = 128;
const MAX_SCOPES: usize = 32;
pub(crate) const MAX_SUBJECT: usize = 255;
pub(crate) const MAX_OPAQUE: usize = 1_024;
pub(crate) const MAX_STATE: usize = 4_096;

fn printable(text: &str, max: usize, low: u8) -> Result<String, Error> {
    if text.len() > max {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    if text.is_empty() || !text.bytes().all(|b| (low..=b'~').contains(&b)) {
        return Err(Error::new(ErrorKind::Malformed));
    }
    Ok(text.to_owned())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientId(String);

impl ClientId {
    pub fn parse(text: &str) -> Result<Self, Error> {
        printable(text, MAX_CLIENT_ID, b'!').map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// OpenID Connect Core 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Subject(String);

impl Subject {
    pub fn parse(text: &str) -> Result<Self, Error> {
        printable(text, MAX_SUBJECT, b'!').map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// RFC 6749 3.3.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Scope(String);

impl Scope {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.bytes().any(|b| b == b'"' || b == b'\\') {
            return Err(Error::new(ErrorKind::Malformed));
        }
        printable(text, MAX_SCOPE, b'!').map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scopes(BTreeSet<Scope>);

impl Scopes {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let mut set = BTreeSet::new();
        for token in text.split(' ') {
            set.insert(Scope::parse(token)?);
            if set.len() > MAX_SCOPES {
                return Err(Error::new(ErrorKind::TooLarge));
            }
        }
        Ok(Self(set))
    }

    pub(crate) fn sorted(list: Vec<Scope>) -> Result<Self, Error> {
        let set: BTreeSet<Scope> = list.iter().cloned().collect();
        if set.is_empty() || set.len() != list.len() || set.len() > MAX_SCOPES || !list.is_sorted()
        {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(Self(set))
    }

    pub fn iter(&self) -> impl Iterator<Item = &Scope> {
        self.0.iter()
    }

    pub(crate) fn has(&self, token: &str) -> bool {
        self.0.iter().any(|s| s.as_str() == token)
    }

    pub(crate) fn covers(&self, other: &Self) -> bool {
        other.0.is_subset(&self.0)
    }

    pub(crate) fn only(&self, keep: impl Fn(&Scope) -> bool) -> Option<Self> {
        let kept: BTreeSet<Scope> = self.0.iter().filter(|s| keep(s)).cloned().collect();
        (!kept.is_empty()).then_some(Self(kept))
    }

    pub(crate) fn without(&self, token: &str) -> Self {
        Self(
            self.0
                .iter()
                .filter(|s| s.as_str() != token)
                .cloned()
                .collect(),
        )
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Opaque(String);

impl Opaque {
    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        printable(text, MAX_OPAQUE, b' ').map(Self)
    }

    pub(crate) fn state(text: &str) -> Result<Self, Error> {
        printable(text, MAX_STATE, b' ').map(Self)
    }

    pub(crate) fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Opaque {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Opaque")
            .field("len", &self.0.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Ticket {
    text: String,
    digest: Digest,
}

impl Ticket {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let secret =
            Secret::<32>::from_b64url(text).map_err(|_| Error::new(ErrorKind::Malformed))?;
        Ok(Self {
            text: text.to_owned(),
            digest: secret.digest(),
        })
    }

    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub(crate) const fn issued(text: String, digest: Digest) -> Self {
        Self { text, digest }
    }

    pub(crate) const fn digest(&self) -> Digest {
        self.digest
    }
}

impl fmt::Debug for Ticket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("len", &self.text.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::Opaque;

    type Result<T = ()> = core::result::Result<T, Box<dyn core::error::Error>>;

    #[test]
    fn an_opaque_value_debugs_as_its_length() -> Result {
        let text = format!("{:?}", Opaque::parse("a@example.com")?);
        assert_eq!(text, "Opaque { len: 13, .. }");
        Ok(())
    }
}
