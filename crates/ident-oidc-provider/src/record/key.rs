use ident_base::{Codec, Digest, Scope as StoreScope, StoreKey};

use super::bytes::Reader;
use super::{
    ACCESS, ASSERTION, CLIENT, CODE, CONSENT, DEVICE, REACHED, REFRESH, RESOURCE, TICKET, USER_CODE,
};
use crate::error::{Error, ErrorKind};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    Client(Digest),
    Code(Digest),
    Refresh(Digest),
    Ticket(Digest),
    Consent(Digest),
    Access(Digest),
    Resource(Digest),
    Assertion(Digest),
    Device(Digest),
    UserCode(Digest),
    Reached(Digest),
}

impl Key {
    pub fn encode(&self) -> [u8; 33] {
        let (tag, digest) = match self {
            Self::Client(d) => (CLIENT, d),
            Self::Code(d) => (CODE, d),
            Self::Refresh(d) => (REFRESH, d),
            Self::Ticket(d) => (TICKET, d),
            Self::Consent(d) => (CONSENT, d),
            Self::Access(d) => (ACCESS, d),
            Self::Resource(d) => (RESOURCE, d),
            Self::Assertion(d) => (ASSERTION, d),
            Self::Device(d) => (DEVICE, d),
            Self::UserCode(d) => (USER_CODE, d),
            Self::Reached(d) => (REACHED, d),
        };
        let mut out = [tag; 33];
        let (_, rest) = out.split_at_mut(1);
        rest.copy_from_slice(digest.as_bytes());
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(bytes);
        let tag = r.byte()?;
        let d = r.digest()?;
        r.end()?;
        match tag {
            CLIENT => Ok(Self::Client(d)),
            CODE => Ok(Self::Code(d)),
            REFRESH => Ok(Self::Refresh(d)),
            TICKET => Ok(Self::Ticket(d)),
            CONSENT => Ok(Self::Consent(d)),
            ACCESS => Ok(Self::Access(d)),
            RESOURCE => Ok(Self::Resource(d)),
            ASSERTION => Ok(Self::Assertion(d)),
            DEVICE => Ok(Self::Device(d)),
            USER_CODE => Ok(Self::UserCode(d)),
            REACHED => Ok(Self::Reached(d)),
            _ => Err(Error::new(ErrorKind::Malformed)),
        }
    }

    /// Whether a backup of the store holds the row.
    pub const fn lasting(&self) -> bool {
        match self {
            Self::Client(_) | Self::Consent(_) | Self::Resource(_) | Self::Reached(_) => true,
            Self::Code(_)
            | Self::Refresh(_)
            | Self::Ticket(_)
            | Self::Access(_)
            | Self::Assertion(_)
            | Self::Device(_)
            | Self::UserCode(_) => false,
        }
    }
}

impl Codec for Key {
    fn encode(&self) -> Vec<u8> {
        Self::encode(self).to_vec()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode(bytes).ok()
    }
}

impl StoreKey for Key {
    fn scope(&self) -> StoreScope {
        StoreScope::Global
    }
}
