use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use ident_base::Digest;
use sha2::{Digest as _, Sha256};

use crate::authdata::AuthData;
use crate::cbor::{Order, Value, decode};
use crate::client_data::ClientData;
use crate::cose::LONGEST_SIGNATURE;
use crate::error::{Error, ErrorKind, SpecStep};
use crate::extensions::ClientOutputs;
use crate::options::{Transport, UserHandle, kept_once};
use crate::record::{CredentialId, Key};
use crate::{MAX_ATTESTATION_OBJECT, MAX_AUTHENTICATOR_DATA, MAX_LARGE_BLOB};

/// Not verified.
pub struct RegistrationResponse {
    pub(crate) id: CredentialId,
    pub(crate) client_data_json: Vec<u8>,
    pub(crate) client_data: ClientData,
    pub(crate) attestation_object: Vec<u8>,
    pub(crate) auth_data: AuthData,
    pub(crate) transports: Vec<Transport>,
    pub(crate) extensions: ClientOutputs,
}

/// Not verified.
pub struct AuthenticationResponse {
    pub(crate) raw_id: CredentialId,
    pub(crate) client_data_json: Vec<u8>,
    pub(crate) client_data: ClientData,
    pub(crate) authenticator_data: Vec<u8>,
    pub(crate) auth_data: AuthData,
    pub(crate) signature: Vec<u8>,
    pub(crate) user_handle: Option<UserHandle>,
    pub(crate) extensions: ClientOutputs,
}

#[derive(Clone, Debug)]
pub struct Lookup {
    pub(crate) ceremony: Key,
    pub(crate) credential: Key,
    pub(crate) user: Option<UserHandle>,
}

pub(crate) fn sha256(bytes: &[u8]) -> Digest {
    Digest::from_bytes(Sha256::digest(bytes).into())
}

impl RegistrationResponse {
    pub fn new(
        raw_id: &[u8],
        client_data_json: &[u8],
        attestation_object: &[u8],
        transports: &[Transport],
    ) -> Result<Self, Error> {
        let at = |kind: ErrorKind, step: u8| Error::at(kind, SpecStep::Registration(step));
        if attestation_object.len() > MAX_ATTESTATION_OBJECT {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let client_data = ClientData::parse(client_data_json).map_err(|e| at(e.kind(), 6))?;
        let auth_data = split(attestation_object)
            .map_err(|e| {
                at(
                    e.kind(),
                    match e.kind() {
                        ErrorKind::Algorithm => 20,
                        ErrorKind::CredentialIdInvalid => 25,
                        _ => 13,
                    },
                )
            })?
            .auth_data;
        let id = auth_data
            .attested
            .as_ref()
            .ok_or(at(ErrorKind::Malformed, 13))?
            .id
            .clone();
        if id.as_bytes() != raw_id {
            return Err(Error::new(ErrorKind::CredentialIdInvalid));
        }
        Ok(Self {
            id,
            client_data_json: client_data_json.to_vec(),
            client_data,
            attestation_object: attestation_object.to_vec(),
            auth_data,
            transports: kept_once(transports),
            extensions: ClientOutputs::default(),
        })
    }

    pub fn locate(&self) -> Key {
        Key::Ceremony(sha256(&self.client_data.challenge))
    }

    pub fn id(&self) -> &CredentialId {
        &self.id
    }

    pub fn with_cred_props(mut self, rk: Option<bool>) -> Self {
        self.extensions.cred_props_seen = true;
        self.extensions.cred_props_rk = rk;
        self
    }

    pub fn with_prf(
        mut self,
        enabled: Option<bool>,
        first: Option<[u8; 32]>,
        second: Option<[u8; 32]>,
    ) -> Self {
        self.extensions.prf_seen = true;
        self.extensions.prf_enabled = enabled;
        self.extensions.prf_first = first;
        self.extensions.prf_second = second;
        self
    }

    pub fn with_large_blob(mut self, supported: Option<bool>) -> Self {
        self.extensions.large_blob_seen = true;
        self.extensions.large_blob_supported = supported;
        self
    }

    pub fn with_app_id_exclude(mut self, excluded: bool) -> Self {
        self.extensions.app_id_exclude = Some(excluded);
        self
    }

    pub fn with_unsolicited_extension(mut self, name: impl Into<String>) -> Self {
        self.extensions.unsolicited.push(name.into());
        self
    }
}

pub(crate) struct Split<'a> {
    pub(crate) fmt: &'a str,
    pub(crate) att_stmt: Value<'a>,
    pub(crate) auth_data_bytes: &'a [u8],
    pub(crate) auth_data: AuthData,
}

pub(crate) fn split(object: &[u8]) -> Result<Split<'_>, Error> {
    let malformed = Error::new(ErrorKind::Malformed);
    let Value::Map(members) = decode(object, Order::TopTolerant)? else {
        return Err(malformed);
    };
    let find = |name: &str| {
        members
            .iter()
            .find(|(k, _)| matches!(k, Value::Text(t) if *t == name))
            .map(|(_, v)| v.clone())
    };
    let (Some(Value::Text(fmt)), Some(stmt @ Value::Map(_)), Some(Value::Bytes(data))) =
        (find("fmt"), find("attStmt"), find("authData"))
    else {
        return Err(malformed);
    };
    if members.len() != 3 {
        return Err(malformed);
    }
    Ok(Split {
        fmt,
        att_stmt: stmt,
        auth_data_bytes: data,
        auth_data: AuthData::parse(data)?,
    })
}

impl AuthenticationResponse {
    pub fn new(
        raw_id: &[u8],
        client_data_json: &[u8],
        authenticator_data: &[u8],
        signature: &[u8],
        user_handle: Option<&[u8]>,
    ) -> Result<Self, Error> {
        if signature.len() > LONGEST_SIGNATURE || authenticator_data.len() > MAX_AUTHENTICATOR_DATA
        {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let client_data = ClientData::parse(client_data_json)
            .map_err(|e| Error::at(e.kind(), SpecStep::Authentication(9)))?;
        let auth_data = AuthData::parse(authenticator_data)?;
        if auth_data.attested.is_some() {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(Self {
            raw_id: CredentialId::from_bytes(raw_id)?,
            client_data_json: client_data_json.to_vec(),
            client_data,
            authenticator_data: authenticator_data.to_vec(),
            auth_data,
            signature: signature.to_vec(),
            user_handle: user_handle
                .filter(|h| !h.is_empty())
                .map(UserHandle::from_stored)
                .transpose()?,
            extensions: ClientOutputs::default(),
        })
    }

    pub fn locate(&self) -> Lookup {
        Lookup {
            ceremony: Key::Ceremony(sha256(&self.client_data.challenge)),
            credential: Key::Credential(self.raw_id.clone()),
            user: self.user_handle.clone(),
        }
    }

    pub fn with_app_id(mut self, used: bool) -> Self {
        self.extensions.app_id = Some(used);
        self
    }

    pub fn with_prf(mut self, first: Option<[u8; 32]>, second: Option<[u8; 32]>) -> Self {
        self.extensions.prf_seen = true;
        self.extensions.prf_first = first;
        self.extensions.prf_second = second;
        self
    }

    pub fn with_large_blob_read(mut self, blob: Option<&[u8]>) -> Result<Self, Error> {
        if let Some(bytes) = blob
            && bytes.len() > MAX_LARGE_BLOB
        {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        self.extensions.large_blob_seen = true;
        self.extensions.large_blob_blob = blob.map(<[u8]>::to_vec);
        Ok(self)
    }

    pub fn with_large_blob_written(mut self, written: bool) -> Self {
        self.extensions.large_blob_seen = true;
        self.extensions.large_blob_written = Some(written);
        self
    }

    pub fn with_unsolicited_extension(mut self, name: impl Into<String>) -> Self {
        self.extensions.unsolicited.push(name.into());
        self
    }
}

impl Lookup {
    pub fn ceremony(&self) -> &Key {
        &self.ceremony
    }

    pub fn credential(&self) -> &Key {
        &self.credential
    }

    pub fn user(&self) -> Option<&UserHandle> {
        self.user.as_ref()
    }
}

impl fmt::Debug for RegistrationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RegistrationResponse")
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for AuthenticationResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthenticationResponse")
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
