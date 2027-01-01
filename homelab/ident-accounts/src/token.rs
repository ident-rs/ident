use core::fmt;

use ident_base::{BrowserBinding, Digest, Entropy, Secret, b64url_encode};
use ident_expose::Expose as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::error::{Error, ErrorKind};
use crate::names::AccountId;
use crate::store::Key;

const MAX_TOKEN_TEXT: usize = 128;
const SECRET_TEXT: usize = 43;

#[derive(Debug)]
pub struct BrowserToken(Secret<32>);

#[derive(Debug)]
pub struct SessionToken {
    account: AccountId,
    secret: Secret<32>,
}

#[derive(Debug)]
pub struct EnrolToken {
    account: AccountId,
    secret: Secret<32>,
}

/// The token of a link, for the fragment of its URL and no other part.
#[derive(Debug)]
pub struct LinkToken {
    account: AccountId,
    secret: Secret<32>,
}

#[derive(Debug)]
pub struct SetupToken(Secret<32>);

fn secret(text: &str) -> Result<Secret<32>, Error> {
    if text.len() != SECRET_TEXT {
        return Err(Error::new(ErrorKind::Malformed));
    }
    Secret::from_b64url(text).map_err(|_| Error::new(ErrorKind::Malformed))
}

fn bare(text: &str) -> Result<Secret<32>, Error> {
    if text.len() > MAX_TOKEN_TEXT {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    secret(text)
}

fn owned(text: &str) -> Result<(AccountId, Secret<32>), Error> {
    if text.len() > MAX_TOKEN_TEXT {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let (account, rest) = text
        .split_once('.')
        .ok_or(Error::new(ErrorKind::Malformed))?;
    let account = AccountId::parse(account).map_err(|_| Error::new(ErrorKind::Malformed))?;
    Ok((account, secret(rest)?))
}

struct Shown<'a> {
    account: Option<&'a AccountId>,
    secret: &'a Secret<32>,
}

impl fmt::Display for Shown<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(account) = self.account {
            write!(f, "{account}.")?;
        }
        let text = Zeroizing::new(b64url_encode(self.secret.expose()));
        f.write_str(&text)
    }
}

impl BrowserToken {
    pub fn generate(e: &mut impl Entropy) -> Self {
        Self(Secret::generate(e))
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        bare(text).map(Self)
    }

    pub fn display(&self) -> impl fmt::Display + '_ {
        Shown {
            account: None,
            secret: &self.0,
        }
    }

    pub fn binding(&self) -> BrowserBinding {
        BrowserBinding::from(&self.0)
    }
}

impl SessionToken {
    pub fn parse(text: &str) -> Result<Self, Error> {
        owned(text).map(|(account, secret)| Self { account, secret })
    }

    pub fn display(&self) -> impl fmt::Display + '_ {
        Shown {
            account: Some(&self.account),
            secret: &self.secret,
        }
    }

    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub(crate) fn mint(account: AccountId, e: &mut impl Entropy) -> Self {
        Self {
            account,
            secret: Secret::generate(e),
        }
    }

    pub(crate) fn digest(&self) -> Digest {
        self.secret.digest()
    }

    pub(crate) fn key(&self) -> Key {
        Key::Session(self.account.clone(), self.digest())
    }
}

impl EnrolToken {
    pub fn parse(text: &str) -> Result<Self, Error> {
        owned(text).map(|(account, secret)| Self { account, secret })
    }

    pub fn display(&self) -> impl fmt::Display + '_ {
        Shown {
            account: Some(&self.account),
            secret: &self.secret,
        }
    }

    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub(crate) fn mint(account: AccountId, e: &mut impl Entropy) -> Self {
        Self {
            account,
            secret: Secret::generate(e),
        }
    }

    pub(crate) fn digest(&self) -> Digest {
        self.secret.digest()
    }

    pub(crate) fn key(&self) -> Key {
        Key::Enrolment(self.account.clone(), self.digest())
    }
}

impl LinkToken {
    pub fn parse(text: &str) -> Result<Self, Error> {
        owned(text).map(|(account, secret)| Self { account, secret })
    }

    pub fn display(&self) -> impl fmt::Display + '_ {
        Shown {
            account: Some(&self.account),
            secret: &self.secret,
        }
    }

    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub(crate) fn mint(account: AccountId, e: &mut impl Entropy) -> Self {
        Self {
            account,
            secret: Secret::generate(e),
        }
    }

    pub(crate) fn digest(&self) -> Digest {
        self.secret.digest()
    }

    pub(crate) fn key(&self) -> Key {
        Key::Link(self.account.clone(), self.digest())
    }
}

impl SetupToken {
    pub fn generate(e: &mut impl Entropy) -> Self {
        Self(Secret::generate(e))
    }

    pub fn parse(text: &str) -> Result<Self, Error> {
        bare(text).map(Self)
    }

    pub fn display(&self) -> impl fmt::Display + '_ {
        Shown {
            account: None,
            secret: &self.0,
        }
    }

    /// What the deployment keeps.
    pub fn digest(&self) -> Digest {
        self.0.digest()
    }

    /// The account that this link founds, another for each link.
    pub(crate) fn account(&self) -> AccountId {
        let hash = Sha256::new()
            .chain_update(b"ident/v1/founder")
            .chain_update(self.digest().as_bytes());
        let hash = <[u8; 32]>::from(hash.finalize());
        let mut id = [0; 16];
        id.iter_mut().zip(hash).for_each(|(to, byte)| *to = byte);
        AccountId::from_bytes(id)
    }
}
