use core::fmt;

use ident_base::{Entropy, b64url_decode, b64url_encode};
use ident_oidc_provider::{MAX_EMAIL, MAX_GROUP};
use sha2::{Digest as _, Sha256};

use crate::MAX_GROUPS;
use crate::error::{Error, ErrorKind};
use crate::store::{Key, email_key, username_key};

const ID_TEXT: usize = 22;
const MAX_USERNAME: usize = 32;
const MAX_LOCAL: usize = 64;
const MAX_LABEL: usize = 63;
const MAX_SCALARS: usize = 64;
const MAX_RELYING: usize = 255;
const MAX_BROWSER: usize = 32;

const fn malformed() -> Error {
    Error::new(ErrorKind::Malformed)
}

const fn too_large() -> Error {
    Error::new(ErrorKind::TooLarge)
}

fn id_bytes(text: &str) -> Result<[u8; 16], Error> {
    if text.len() > ID_TEXT {
        return Err(too_large());
    }
    let bytes = b64url_decode(text).map_err(|_| malformed())?;
    <[u8; 16]>::try_from(bytes.as_slice()).map_err(|_| malformed())
}

fn scalars(text: &str, accept: impl Fn(char) -> bool) -> Result<(), Error> {
    if text.len() > MAX_SCALARS * 4 || text.chars().count() > MAX_SCALARS {
        return Err(too_large());
    }
    if text.is_empty() || !text.chars().all(accept) {
        return Err(malformed());
    }
    Ok(())
}

fn lowercase_name(text: &str, max: usize, rest: impl Fn(u8) -> bool) -> Result<(), Error> {
    if text.len() > max {
        return Err(too_large());
    }
    match text.as_bytes().split_first() {
        Some((first, tail)) if first.is_ascii_lowercase() && tail.iter().all(|b| rest(*b)) => {
            Ok(())
        }
        _ => Err(malformed()),
    }
}

fn atext(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b)
}

fn local_part(local: &str) -> Result<(), Error> {
    if local.is_empty() || local.len() > MAX_LOCAL {
        return Err(malformed());
    }
    let atoms = local
        .split('.')
        .all(|atom| !atom.is_empty() && atom.bytes().all(atext));
    if atoms { Ok(()) } else { Err(malformed()) }
}

fn domain(domain: &str) -> Result<(), Error> {
    let labels = domain.split('.').all(|label| {
        let bytes = label.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= MAX_LABEL
            && bytes
                .iter()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
            && bytes.first() != Some(&b'-')
            && bytes.last() != Some(&b'-')
    });
    if labels { Ok(()) } else { Err(malformed()) }
}

/// An account's random id: the subject, the passkey user handle and the store partition.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountId([u8; 16]);

impl AccountId {
    pub fn generate(e: &mut impl Entropy) -> Self {
        let mut bytes = [0; 16];
        e.fill(&mut bytes);
        Self(bytes)
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        id_bytes(text).map(Self)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub(crate) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&b64url_encode(&self.0))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Username(String);

impl Username {
    pub fn parse(text: &str) -> Result<Self, Error> {
        lowercase_name(text, MAX_USERNAME, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.".contains(&b)
        })?;
        if text.ends_with('.') || text.contains("..") {
            return Err(malformed());
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// An email address: a dot-atom local part (RFC 5322 section 3.2.3) at a domain.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Email(String);

impl Email {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_EMAIL {
            return Err(too_large());
        }
        let (local, host) = text.split_once('@').ok_or_else(malformed)?;
        local_part(local)?;
        domain(host)?;
        Ok(Self(text.to_owned()))
    }

    /// The text as typed.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub(crate) fn folded(&self) -> String {
        self.0.to_ascii_lowercase()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct FullName(String);

impl FullName {
    pub fn parse(text: &str) -> Result<Self, Error> {
        scalars(text, |c| !c.is_control())?;
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Group(String);

impl Group {
    pub fn parse(text: &str) -> Result<Self, Error> {
        lowercase_name(text, MAX_GROUP, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'
        })?;
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Groups(Vec<Group>);

impl Groups {
    pub fn new(mut groups: Vec<Group>) -> Result<Self, Error> {
        if groups.len() > MAX_GROUPS {
            return Err(too_large());
        }
        groups.sort();
        if groups.windows(2).any(|pair| pair.first() == pair.get(1)) {
            return Err(malformed());
        }
        Ok(Self(groups))
    }

    pub fn iter(&self) -> impl Iterator<Item = &Group> {
        self.0.iter()
    }

    pub(crate) fn each(&self, next: impl Fn(&Group) -> Option<Group>) -> Self {
        let mut groups: Vec<Group> = self.0.iter().filter_map(next).collect();
        groups.sort();
        groups.dedup();
        Self(groups)
    }
}

#[derive(Clone, Debug)]
pub struct Identifier(Named);

#[derive(Clone, Debug)]
enum Named {
    Username(Username),
    Email(Email),
}

impl Identifier {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.contains('@') {
            Email::parse(text).map(|e| Self(Named::Email(e)))
        } else {
            Username::parse(text).map(|u| Self(Named::Username(u)))
        }
    }

    pub(crate) const fn of(email: Email) -> Self {
        Self(Named::Email(email))
    }

    pub(crate) fn key(&self) -> Key {
        match &self.0 {
            Named::Username(name) => username_key(name),
            Named::Email(email) => email_key(email),
        }
    }

    pub(crate) fn nobody(&self) -> AccountId {
        let name = match &self.0 {
            Named::Username(name) => name.as_str().to_owned(),
            Named::Email(email) => email.folded(),
        };
        let digest = <[u8; 32]>::from(Sha256::digest(name.as_bytes()));
        let mut id = [0; 16];
        id.iter_mut().zip(digest).for_each(|(to, byte)| *to = byte);
        AccountId(id)
    }
}

/// A session's public id, the `sid` of an ID token.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SessionId([u8; 16]);

impl SessionId {
    pub fn parse(text: &str) -> Result<Self, Error> {
        id_bytes(text).map(Self)
    }

    pub(crate) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub(crate) const fn to_bytes(&self) -> [u8; 16] {
        self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&b64url_encode(&self.0))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CredentialLabel(String);

impl CredentialLabel {
    pub fn parse(text: &str) -> Result<Self, Error> {
        scalars(text, |c| !c.is_control())?;
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// A `client_id` in the audit log.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Relying(String);

impl Relying {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_RELYING {
            return Err(too_large());
        }
        if text.is_empty() || !text.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
            return Err(malformed());
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BrowserName(String);

impl BrowserName {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_BROWSER {
            return Err(too_large());
        }
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_alphanumeric() || b == b' ') {
            return Err(malformed());
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// No relying party sees it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    Member,
    Admin,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Standing {
    Pending,
    Active,
    Disabled,
    Ended,
    /// Restored from a backup and not opened yet.
    Held,
}

#[cfg(test)]
mod tests {
    use super::Identifier;
    use crate::error::ErrorKind;

    #[test]
    fn an_identifier_is_an_email_when_it_holds_an_at_sign() {
        assert_eq!(
            format!("{:?}", Identifier::parse("ada_1")),
            r#"Ok(Identifier(Username(Username("ada_1"))))"#
        );
        assert_eq!(
            format!("{:?}", Identifier::parse("ada@example.org")),
            r#"Ok(Identifier(Email(Email("ada@example.org"))))"#
        );
        assert_eq!(
            Identifier::parse("a@").map_err(|e| e.kind()).err(),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(
            Identifier::parse(&"u".repeat(33))
                .map_err(|e| e.kind())
                .err(),
            Some(ErrorKind::TooLarge)
        );
        assert_eq!(
            Identifier::parse(&format!("{}@x", "a".repeat(254)))
                .map_err(|e| e.kind())
                .err(),
            Some(ErrorKind::TooLarge)
        );
    }
}
