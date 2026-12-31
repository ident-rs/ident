use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use ident_base::{Digest, Row, Scope, StoreKey, UnixTime};

use crate::cose::{CoseAlgorithm, CoseKey};
use crate::error::{Error, ErrorKind};
use crate::extensions::{
    AppId, AuthenticationExtensions, LargeBlobOp, LargeBlobRequest, PrfEval, PrfRequest,
    RegistrationExtensions,
};
use crate::options::{
    Attachment, AuthenticationOptions, Conveyance, CredentialDescriptor, Hint, Mediation,
    RegistrationOptions, Requirement, ResidentKey, Timeout, Transport, UserHandle,
};
use crate::trust::{Attestation, AttestationType, Format, Trust};
use crate::verify::{Backup, BackupState, UserVerification};
use crate::{MAX_CREDENTIAL_ID, MAX_RECORD};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CredentialId(pub(crate) Vec<u8>);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Aaguid(pub(crate) [u8; 16]);

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    Ceremony(Digest),
    Credential(CredentialId),
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Registration(RegistrationCeremony),
    Authentication(AuthenticationCeremony),
    Credential(Credential),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationCeremony {
    pub(crate) challenge: Digest,
    pub(crate) browser: Digest,
    pub(crate) deadline: UnixTime,
    pub(crate) user: UserHandle,
    pub(crate) options: RegistrationOptions,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticationCeremony {
    pub(crate) challenge: Digest,
    pub(crate) browser: Digest,
    pub(crate) deadline: UnixTime,
    pub(crate) user: Option<UserHandle>,
    pub(crate) allowed: Vec<Digest>,
    pub(crate) options: AuthenticationOptions,
}

/// A registered credential (L3 7.1 step 27).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Credential {
    pub(crate) id: CredentialId,
    pub(crate) public_key: CoseKey,
    pub(crate) sign_count: u32,
    pub(crate) uv_initialized: UserVerification,
    pub(crate) transports: Vec<Transport>,
    pub(crate) backup: Backup,
    pub(crate) user: UserHandle,
    pub(crate) aaguid: Aaguid,
    pub(crate) attestation: Attestation,
}

impl CredentialId {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        match bytes.len() {
            0 => Err(Error::new(ErrorKind::Malformed)),
            1..=MAX_CREDENTIAL_ID => Ok(Self(bytes.to_vec())),
            _ => Err(Error::new(ErrorKind::TooLarge)),
        }
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl Aaguid {
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

impl Key {
    /// Whether a backup holds the row.
    pub const fn lasting(&self) -> bool {
        match self {
            Self::Credential(_) => true,
            Self::Ceremony(_) => false,
        }
    }
}

impl StoreKey for Key {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

const VERSION: u8 = 1;
const REGISTRATION: u8 = 0;
const AUTHENTICATION: u8 = 1;
const CREDENTIAL: u8 = 2;
trait Tag {
    fn tag(&self) -> u8;
}

const fn in_order(tags: &[u8], from: u8) -> bool {
    match tags {
        [] => true,
        [first, rest @ ..] => *first == from && in_order(rest, from.wrapping_add(1)),
    }
}

macro_rules! tags {
    ($ty:ident, $table:ident, { $($variant:ident = $tag:literal),+ $(,)? }) => {
        tags!($ty, $table, { $([$ty::$variant] = $tag),+ });
    };
    ($ty:ident, $table:ident, { $([$($value:tt)+] = $tag:literal),+ $(,)? }) => {
        impl Tag for $ty {
            fn tag(&self) -> u8 {
                match self {
                    $($($value)+ => $tag,)+
                }
            }
        }
        const $table: &[$ty] = &[$($($value)+),+];
        const _: () = assert!(in_order(&[$($tag),+], 0));
    };
}

tags!(Requirement, REQUIREMENTS, { Required = 0, Preferred = 1, Discouraged = 2 });
tags!(ResidentKey, RESIDENT_KEYS, { Required = 0, Preferred = 1, Discouraged = 2 });
tags!(Attachment, ATTACHMENTS, { Platform = 0, CrossPlatform = 1 });
tags!(Conveyance, CONVEYANCES, { None = 0, Indirect = 1, Direct = 2, Enterprise = 3 });
tags!(Hint, HINTS, { SecurityKey = 0, ClientDevice = 1, Hybrid = 2 });
tags!(Mediation, MEDIATIONS, { Optional = 0, Conditional = 1 });
tags!(Transport, TRANSPORTS, { Usb = 0, Nfc = 1, Ble = 2, SmartCard = 3, Hybrid = 4, Internal = 5 });
tags!(CoseAlgorithm, ALGORITHMS, { Es256 = 0, Es384 = 1, EdDsa = 2, Rs256 = 3, MlDsa44 = 4, MlDsa65 = 5, MlDsa87 = 6 });
tags!(Format, FORMATS, { None = 0, Packed = 1, Tpm = 2, AndroidKey = 3, Apple = 4, FidoU2f = 5 });
tags!(AttestationType, KINDS, { None = 0, SelfAttestation = 1, Basic = 2, AttCa = 3, AnonCa = 4, Uncertain = 5 });
tags!(Trust, TRUSTS, { Anchored = 0, Unanchored = 1 });
tags!(LargeBlobRequest, LARGE_BLOBS, { Required = 0, Preferred = 1 });
tags!(UserVerification, VERIFICATIONS, { Verified = 0, PresenceOnly = 1 });
tags!(Backup, BACKUPS, {
    [Backup::SingleDevice] = 0,
    [Backup::MultiDevice(BackupState::NotBackedUp)] = 1,
    [Backup::MultiDevice(BackupState::BackedUp)] = 2
});

fn put_pick<T: Tag>(out: &mut Vec<u8>, value: &T) -> Result<(), Error> {
    out.push(value.tag());
    Ok(())
}

fn put_bytes(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::new(ErrorKind::TooLarge))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_opt<T>(
    out: &mut Vec<u8>,
    value: Option<&T>,
    put: impl FnOnce(&mut Vec<u8>, &T) -> Result<(), Error>,
) -> Result<(), Error> {
    out.push(u8::from(value.is_some()));
    value.map_or(Ok(()), |v| put(out, v))
}

fn put_list<T>(
    out: &mut Vec<u8>,
    values: &[T],
    put: impl Fn(&mut Vec<u8>, &T) -> Result<(), Error>,
) -> Result<(), Error> {
    out.push(u8::try_from(values.len()).map_err(|_| Error::new(ErrorKind::TooLarge))?);
    values.iter().try_for_each(|v| put(out, v))
}

fn put_digest(out: &mut Vec<u8>, digest: &Digest) -> Result<(), Error> {
    out.extend_from_slice(digest.as_bytes());
    Ok(())
}

fn put_eval(out: &mut Vec<u8>, eval: &PrfEval) -> Result<(), Error> {
    put_bytes(out, &eval.first)?;
    put_opt(out, eval.second.as_ref(), |o, s| put_bytes(o, s))
}

fn put_key(out: &mut Vec<u8>, key: &CoseKey) -> Result<(), Error> {
    put_pick(out, &key.algorithm())?;
    match key {
        CoseKey::Es256 { x, y } => [x.as_slice(), y]
            .iter()
            .for_each(|c| out.extend_from_slice(c)),
        CoseKey::Es384 { x, y } => [x.as_slice(), y]
            .iter()
            .for_each(|c| out.extend_from_slice(c)),
        CoseKey::EdDsa(point) => out.extend_from_slice(point),
        CoseKey::Rs256 { n, e } => return [n, e].iter().try_for_each(|c| put_bytes(out, c)),
        CoseKey::MlDsa44(key) => out.extend_from_slice(key.as_slice()),
        CoseKey::MlDsa65(key) => out.extend_from_slice(key.as_slice()),
        CoseKey::MlDsa87(key) => out.extend_from_slice(key.as_slice()),
    }
    Ok(())
}

fn put_registration_options(out: &mut Vec<u8>, o: &RegistrationOptions) -> Result<(), Error> {
    put_pick(out, &o.user_verification)?;
    put_pick(out, &o.resident_key)?;
    out.extend_from_slice(&o.timeout.0.to_be_bytes());
    put_list(out, &o.algorithms, put_pick)?;
    put_opt(out, o.attachment.as_ref(), put_pick)?;
    put_pick(out, &o.conveyance)?;
    put_list(out, &o.formats, put_pick)?;
    put_list(out, &o.hints, put_pick)?;
    put_pick(out, &o.mediation)?;
    let e = &o.extensions;
    out.push(u8::from(e.cred_props));
    put_opt(out, e.prf.as_ref(), |o, p| match p {
        PrfRequest::Enable => {
            o.push(0);
            Ok(())
        }
        PrfRequest::Eval(eval) => {
            o.push(1);
            put_eval(o, eval)
        }
    })?;
    put_opt(out, e.large_blob.as_ref(), put_pick)?;
    put_opt(out, e.app_id_exclude.as_ref(), |o, a| {
        put_bytes(o, a.0.as_bytes())
    })
}

fn put_authentication_options(out: &mut Vec<u8>, o: &AuthenticationOptions) -> Result<(), Error> {
    put_pick(out, &o.user_verification)?;
    out.extend_from_slice(&o.timeout.0.to_be_bytes());
    put_list(out, &o.hints, put_pick)?;
    let e = &o.extensions;
    put_opt(out, e.app_id.as_ref(), |o, a| put_bytes(o, a.0.as_bytes()))?;
    put_opt(out, e.prf.as_ref(), put_eval)?;
    put_list(out, &e.prf_by_credential, |o, (id, eval)| {
        put_bytes(o, &id.0)?;
        put_eval(o, eval)
    })?;
    put_opt(out, e.large_blob.as_ref(), |o, l| match l {
        LargeBlobOp::Read => {
            o.push(0);
            Ok(())
        }
        LargeBlobOp::Write(blob) => {
            o.push(1);
            put_bytes(o, blob)
        }
    })
}

impl Record {
    /// For the store alone: a ceremony kept elsewhere can be finished twice.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let out = self.encode_unbounded()?;
        if out.len() > MAX_RECORD {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        Ok(out)
    }

    fn encode_unbounded(&self) -> Result<Vec<u8>, Error> {
        let mut out = alloc::vec![VERSION];
        match self {
            Self::Registration(c) => {
                out.push(REGISTRATION);
                out.extend_from_slice(c.challenge.as_bytes());
                out.extend_from_slice(c.browser.as_bytes());
                out.extend_from_slice(&c.deadline.secs().to_be_bytes());
                put_bytes(&mut out, &c.user.0)?;
                put_registration_options(&mut out, &c.options)?;
            }
            Self::Authentication(c) => {
                out.push(AUTHENTICATION);
                out.extend_from_slice(c.challenge.as_bytes());
                out.extend_from_slice(c.browser.as_bytes());
                out.extend_from_slice(&c.deadline.secs().to_be_bytes());
                put_opt(&mut out, c.user.as_ref(), |o, u| put_bytes(o, &u.0))?;
                put_list(&mut out, &c.allowed, put_digest)?;
                put_authentication_options(&mut out, &c.options)?;
            }
            Self::Credential(c) => {
                out.push(CREDENTIAL);
                put_bytes(&mut out, &c.id.0)?;
                put_key(&mut out, &c.public_key)?;
                out.extend_from_slice(&c.sign_count.to_be_bytes());
                put_pick(&mut out, &c.uv_initialized)?;
                put_list(&mut out, &c.transports, put_pick)?;
                put_pick(&mut out, &c.backup)?;
                put_bytes(&mut out, &c.user.0)?;
                out.extend_from_slice(&c.aaguid.0);
                let a = &c.attestation;
                put_pick(&mut out, &a.format)?;
                put_pick(&mut out, &a.kind)?;
                put_pick(&mut out, &a.trust)?;
                put_list(&mut out, &a.chain, put_digest)?;
                put_opt(&mut out, a.anchor.as_ref(), put_digest)?;
            }
        }
        Ok(out)
    }
}

struct In<'a>(&'a [u8]);

impl<'a> In<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self.0.split_at_checked(n).ok_or_else(corrupt)?;
        self.0 = rest;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| corrupt())
    }

    fn u8(&mut self) -> Result<u8, Error> {
        self.array::<1>().map(|[b]| b)
    }

    fn u32(&mut self) -> Result<u32, Error> {
        self.array().map(u32::from_be_bytes)
    }

    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::try_from(self.u32()?).map_err(|_| corrupt())?;
        self.take(n)
    }

    fn digest(&mut self) -> Result<Digest, Error> {
        self.array().map(Digest::from_bytes)
    }

    fn pick<T: Copy>(&mut self, table: &[T]) -> Result<T, Error> {
        table
            .get(usize::from(self.u8()?))
            .copied()
            .ok_or_else(corrupt)
    }

    fn opt<T>(
        &mut self,
        get: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        match self.u8()? {
            0 => Ok(None),
            1 => get(self).map(Some),
            _ => Err(corrupt()),
        }
    }

    fn list<T>(&mut self, get: impl Fn(&mut Self) -> Result<T, Error>) -> Result<Vec<T>, Error> {
        (0..self.u8()?).map(|_| get(self)).collect()
    }

    fn text(&mut self) -> Result<String, Error> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| corrupt())
    }

    fn user(&mut self) -> Result<UserHandle, Error> {
        UserHandle::from_stored(self.bytes()?).map_err(|_| corrupt())
    }

    fn eval(&mut self) -> Result<PrfEval, Error> {
        Ok(PrfEval {
            first: self.bytes()?.to_vec(),
            second: self.opt(|i| i.bytes().map(<[u8]>::to_vec))?,
        })
    }

    fn timeout(&mut self) -> Result<Timeout, Error> {
        Timeout::from_secs(self.u32()?).map_err(|_| corrupt())
    }

    fn key(&mut self) -> Result<CoseKey, Error> {
        Ok(match self.pick(ALGORITHMS)? {
            CoseAlgorithm::Es256 => CoseKey::Es256 {
                x: self.array()?,
                y: self.array()?,
            },
            CoseAlgorithm::Es384 => CoseKey::Es384 {
                x: self.array()?,
                y: self.array()?,
            },
            CoseAlgorithm::EdDsa => CoseKey::EdDsa(self.array()?),
            CoseAlgorithm::Rs256 => CoseKey::Rs256 {
                n: self.bytes()?.to_vec(),
                e: self.bytes()?.to_vec(),
            },
            CoseAlgorithm::MlDsa44 => CoseKey::MlDsa44(Box::new(self.array()?)),
            CoseAlgorithm::MlDsa65 => CoseKey::MlDsa65(Box::new(self.array()?)),
            CoseAlgorithm::MlDsa87 => CoseKey::MlDsa87(Box::new(self.array()?)),
        })
    }

    fn registration_options(&mut self) -> Result<RegistrationOptions, Error> {
        Ok(RegistrationOptions {
            user_verification: self.pick(REQUIREMENTS)?,
            resident_key: self.pick(RESIDENT_KEYS)?,
            timeout: self.timeout()?,
            algorithms: self.list(|i| i.pick(ALGORITHMS))?,
            attachment: self.opt(|i| i.pick(ATTACHMENTS))?,
            conveyance: self.pick(CONVEYANCES)?,
            formats: self.list(|i| i.pick(FORMATS))?,
            hints: self.list(|i| i.pick(HINTS))?,
            mediation: self.pick(MEDIATIONS)?,
            extensions: RegistrationExtensions {
                cred_props: match self.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(corrupt()),
                },
                prf: self.opt(|i| match i.u8()? {
                    0 => Ok(PrfRequest::Enable),
                    1 => i.eval().map(PrfRequest::Eval),
                    _ => Err(corrupt()),
                })?,
                large_blob: self.opt(|i| i.pick(LARGE_BLOBS))?,
                app_id_exclude: self.opt(|i| i.text().map(AppId))?,
            },
        })
    }

    fn authentication_options(&mut self) -> Result<AuthenticationOptions, Error> {
        Ok(AuthenticationOptions {
            user_verification: self.pick(REQUIREMENTS)?,
            timeout: self.timeout()?,
            hints: self.list(|i| i.pick(HINTS))?,
            extensions: AuthenticationExtensions {
                app_id: self.opt(|i| i.text().map(AppId))?,
                prf: self.opt(Self::eval)?,
                prf_by_credential: self.list(|i| {
                    let id = CredentialId::from_bytes(i.bytes()?).map_err(|_| corrupt())?;
                    Ok((id, i.eval()?))
                })?,
                large_blob: self.opt(|i| match i.u8()? {
                    0 => Ok(LargeBlobOp::Read),
                    1 => i.bytes().map(|b| LargeBlobOp::Write(b.to_vec())),
                    _ => Err(corrupt()),
                })?,
            },
        })
    }

    fn credential(&mut self) -> Result<Credential, Error> {
        Ok(Credential {
            id: CredentialId::from_bytes(self.bytes()?).map_err(|_| corrupt())?,
            public_key: self.key()?,
            sign_count: self.u32()?,
            uv_initialized: self.pick(VERIFICATIONS)?,
            transports: self.list(|i| i.pick(TRANSPORTS))?,
            backup: self.pick(BACKUPS)?,
            user: self.user()?,
            aaguid: Aaguid(self.array()?),
            attestation: Attestation {
                format: self.pick(FORMATS)?,
                kind: self.pick(KINDS)?,
                trust: self.pick(TRUSTS)?,
                chain: self.list(Self::digest)?,
                anchor: self.opt(Self::digest)?,
            },
        })
    }
}

const fn corrupt() -> Error {
    Error::new(ErrorKind::Corrupt)
}

impl Record {
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut i = In(bytes);
        if i.u8()? != VERSION {
            return Err(corrupt());
        }
        let record = match i.u8()? {
            REGISTRATION => Self::Registration(RegistrationCeremony {
                challenge: i.digest()?,
                browser: i.digest()?,
                deadline: UnixTime::new(u64::from_be_bytes(i.array()?)),
                user: i.user()?,
                options: i.registration_options()?,
            }),
            AUTHENTICATION => Self::Authentication(AuthenticationCeremony {
                challenge: i.digest()?,
                browser: i.digest()?,
                deadline: UnixTime::new(u64::from_be_bytes(i.array()?)),
                user: i.opt(In::user)?,
                allowed: i.list(In::digest)?,
                options: i.authentication_options()?,
            }),
            CREDENTIAL => Self::Credential(i.credential()?),
            _ => return Err(corrupt()),
        };
        if i.0.is_empty() {
            Ok(record)
        } else {
            Err(corrupt())
        }
    }
}

fn narrow<R, T>(
    row: &Row<R>,
    record: impl FnOnce(&R) -> Option<&Record>,
    pick: impl FnOnce(&Record) -> Option<&T>,
) -> Result<Row<T>, Error>
where
    T: Clone,
{
    let seen = record(row.record()).and_then(pick).ok_or_else(corrupt)?;
    Ok(Row::new(seen.clone(), row.version()))
}

impl RegistrationCeremony {
    pub fn from_row<R>(
        row: &Row<R>,
        record: impl FnOnce(&R) -> Option<&Record>,
    ) -> Result<Row<Self>, Error> {
        narrow(row, record, |r| match r {
            Record::Registration(c) => Some(c),
            _ => None,
        })
    }
}

impl AuthenticationCeremony {
    pub fn from_row<R>(
        row: &Row<R>,
        record: impl FnOnce(&R) -> Option<&Record>,
    ) -> Result<Row<Self>, Error> {
        narrow(row, record, |r| match r {
            Record::Authentication(c) => Some(c),
            _ => None,
        })
    }
}

impl Credential {
    pub fn from_row<R>(
        row: &Row<R>,
        record: impl FnOnce(&R) -> Option<&Record>,
    ) -> Result<Row<Self>, Error> {
        narrow(row, record, |r| match r {
            Record::Credential(c) => Some(c),
            _ => None,
        })
    }

    pub fn id(&self) -> &CredentialId {
        &self.id
    }

    pub fn user(&self) -> &UserHandle {
        &self.user
    }

    pub fn descriptor(&self) -> CredentialDescriptor {
        CredentialDescriptor::new(self.id.clone(), &self.transports)
    }

    pub fn algorithm(&self) -> CoseAlgorithm {
        self.public_key.algorithm()
    }

    pub fn sign_count(&self) -> u32 {
        self.sign_count
    }

    pub fn backup(&self) -> Backup {
        self.backup
    }

    pub fn uv_initialized(&self) -> UserVerification {
        self.uv_initialized
    }

    /// As the client reported them.
    pub fn transports(&self) -> &[Transport] {
        &self.transports
    }

    /// The client's word, unless `Anchored` under a root of this model alone; in `android-key` always,
    /// in `tpm` unless the certificate names it.
    pub fn aaguid(&self) -> Aaguid {
        self.aaguid
    }

    pub fn attestation(&self) -> &Attestation {
        &self.attestation
    }
}

#[cfg(test)]
mod tests;
