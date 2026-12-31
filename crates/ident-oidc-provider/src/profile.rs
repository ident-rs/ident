pub const MAX_GROUPS: usize = 96;

pub const MAX_GROUP: usize = 32;

pub const MAX_NAME: usize = 64;

pub const MAX_EMAIL: usize = 254;

pub const MAX_SID: usize = 64;

pub const MAX_ACR: usize = 255;

pub const MAX_AMR: usize = 8;

use crate::error::{Error, ErrorKind};

fn name_text(text: &str, max: usize) -> Result<String, Error> {
    if text.len() > max {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let mut bytes = text.bytes();
    let starts = bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let rest = text
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'));
    if !starts || !rest {
        return Err(Error::new(ErrorKind::Malformed));
    }
    Ok(text.to_owned())
}

pub(crate) fn visible(text: &str, max: usize) -> Result<String, Error> {
    if text.len() > max {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    if text.is_empty() || !text.bytes().all(|b| (b'!'..=b'~').contains(&b)) {
        return Err(Error::new(ErrorKind::Malformed));
    }
    Ok(text.to_owned())
}

fn malformed<T>() -> Result<T, Error> {
    Err(Error::new(ErrorKind::Malformed))
}

/// An account's username, which never changes.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Username(String);

impl Username {
    pub fn parse(text: &str) -> Result<Self, Error> {
        name_text(text, MAX_NAME).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Group(String);

impl Group {
    pub fn parse(text: &str) -> Result<Self, Error> {
        name_text(text, MAX_GROUP).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub(crate) fn sorted(mut groups: Vec<Group>, most: usize) -> Result<Vec<Group>, Error> {
    if groups.len() > most {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    groups.sort();
    if groups.windows(2).any(|pair| pair.first() == pair.get(1)) {
        return Err(Error::new(ErrorKind::Duplicate));
    }
    Ok(groups)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Email(String);

/// RFC 5322 3.2.3.
const fn atext(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'/'
                | b'='
                | b'?'
                | b'^'
                | b'_'
                | b'`'
                | b'{'
                | b'|'
                | b'}'
                | b'~'
        )
}

impl Email {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_EMAIL {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let Some((local, domain)) = text.split_once('@') else {
            return malformed();
        };
        let local_ok = (1..=64).contains(&local.len())
            && local
                .split('.')
                .all(|atom| !atom.is_empty() && atom.bytes().all(atext));
        let domain_ok = domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
        if local_ok && domain_ok {
            Ok(Self(text.to_owned()))
        } else {
            malformed()
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Name(String);

impl Name {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let count = text.chars().count();
        if count > MAX_NAME {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        if count == 0 || text.chars().any(char::is_control) {
            return malformed();
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    username: Username,
    email: Email,
    email_verified: bool,
    name: Name,
    groups: Vec<Group>,
}

impl Profile {
    pub fn new(
        username: Username,
        email: Email,
        email_verified: bool,
        name: Name,
        groups: Vec<Group>,
    ) -> Result<Self, Error> {
        Ok(Self {
            username,
            email,
            email_verified,
            name,
            groups: sorted(groups, MAX_GROUPS)?,
        })
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    pub const fn email(&self) -> &Email {
        &self.email
    }

    pub const fn email_verified(&self) -> bool {
        self.email_verified
    }

    pub const fn name(&self) -> &Name {
        &self.name
    }

    pub fn groups(&self) -> &[Group] {
        &self.groups
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sid(String);

impl Sid {
    pub fn parse(text: &str) -> Result<Self, Error> {
        visible(text, MAX_SID).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Acr(String);

impl Acr {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let text = visible(text, MAX_ACR)?;
        let Some((scheme, rest)) = text.split_once(':') else {
            return malformed();
        };
        let scheme_ok = scheme
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic())
            && scheme
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'));
        if scheme_ok && !rest.is_empty() && !rest.contains('#') {
            Ok(Self(text))
        } else {
            malformed()
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// RFC 8176 6.1, and `pop` of OpenID Connect EAP ACR Values 1.0 3.
const AMR_VALUES: [&str; 21] = [
    "face", "fpt", "geo", "hwk", "iris", "kba", "mca", "mfa", "otp", "pin", "pop", "pwd", "rba",
    "retina", "sc", "sms", "swk", "tel", "user", "vbm", "wia",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Amr(&'static str);

impl Amr {
    pub fn parse(text: &str) -> Result<Self, Error> {
        AMR_VALUES
            .iter()
            .find(|value| **value == text)
            .map_or_else(malformed, |value| Ok(Self(value)))
    }

    pub const fn as_str(self) -> &'static str {
        self.0
    }
}
