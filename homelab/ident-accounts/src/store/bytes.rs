use ident_base::Digest;

use crate::error::{Error, ErrorKind};
use crate::names::{AccountId, SessionId};

pub(super) const fn corrupt() -> Error {
    Error::new(ErrorKind::Corrupt)
}

pub(super) fn field<T, E>(parsed: Result<T, E>) -> Result<T, Error> {
    parsed.map_err(|_| corrupt())
}

pub(super) struct Out(pub(super) Vec<u8>);

impl Out {
    pub(super) const fn new() -> Self {
        Self(Vec::new())
    }

    pub(super) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }

    pub(super) fn u32(&mut self, v: u32) {
        self.0.extend(v.to_be_bytes());
    }

    pub(super) fn u64(&mut self, v: u64) {
        self.0.extend(v.to_be_bytes());
    }

    pub(super) fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    pub(super) fn bytes(&mut self, v: &[u8]) {
        self.0
            .extend(u16::try_from(v.len()).unwrap_or(u16::MAX).to_be_bytes());
        self.0.extend(v);
    }

    pub(super) fn str(&mut self, v: &str) {
        self.bytes(v.as_bytes());
    }

    pub(super) fn account(&mut self, v: &AccountId) {
        self.0.extend(v.as_bytes());
    }

    pub(super) fn session(&mut self, v: &SessionId) {
        self.0.extend(v.to_bytes());
    }

    pub(super) fn digest(&mut self, v: &Digest) {
        self.0.extend(v.as_bytes());
    }

    pub(super) fn opt<T>(&mut self, v: Option<&T>, put: impl FnOnce(&mut Self, &T)) {
        match v {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                put(self, v);
            }
        }
    }

    pub(super) fn list<T>(&mut self, v: &[T], mut put: impl FnMut(&mut Self, &T)) {
        self.u8(u8::try_from(v.len()).unwrap_or(u8::MAX));
        for item in v {
            put(self, item);
        }
    }
}

pub(super) struct In<'a>(pub(super) &'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or_else(corrupt)?;
        self.0 = tail;
        Ok(head)
    }

    pub(super) fn rest(&mut self) -> &'a [u8] {
        core::mem::take(&mut self.0)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| corrupt())
    }

    pub(super) fn u8(&mut self) -> Result<u8, Error> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    pub(super) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    pub(super) fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    pub(super) fn bool(&mut self) -> Result<bool, Error> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(corrupt()),
        }
    }

    pub(super) fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::from(self.u16()?);
        self.take(n)
    }

    pub(super) fn str(&mut self) -> Result<&'a str, Error> {
        core::str::from_utf8(self.bytes()?).map_err(|_| corrupt())
    }

    pub(super) fn account(&mut self) -> Result<AccountId, Error> {
        Ok(AccountId::from_bytes(self.array()?))
    }

    pub(super) fn session(&mut self) -> Result<SessionId, Error> {
        Ok(SessionId::from_bytes(self.array()?))
    }

    pub(super) fn digest(&mut self) -> Result<Digest, Error> {
        Ok(Digest::from_bytes(self.array()?))
    }

    pub(super) fn opt<T>(
        &mut self,
        get: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        if self.bool()? {
            get(self).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn list<T>(
        &mut self,
        max: usize,
        mut get: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let n = usize::from(self.u8()?);
        if n > max {
            return Err(corrupt());
        }
        (0..n).map(|_| get(self)).collect()
    }

    pub(super) fn done(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(corrupt())
        }
    }
}

pub(super) fn credential_id(bytes: &[u8]) -> Result<ident_webauthn_rp::CredentialId, Error> {
    field(ident_webauthn_rp::CredentialId::from_bytes(bytes))
}
