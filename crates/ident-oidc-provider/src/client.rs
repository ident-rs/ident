use std::sync::Arc;

use http::header::AUTHORIZATION;
use http::{Request, Response};
use ident_base::{Digest, Effect, Entropy, Row, Rows, Secret, SecretBytes, Slot, b64url_encode};
use ident_expose::Expose;

use crate::admission::{Admission, RoleClaim};
use crate::alg::TokenAlg;
use crate::assertion::Assertion;
use crate::device::DeviceGrant;
use crate::device_approve::FreshLogin;
use crate::error::{Error, ErrorCode, ErrorKind};
use crate::form::{self, Form};
use crate::machine::MachineRegistration;
use crate::names::ClientId;
use crate::profile::{Amr, Name};
use crate::record::{
    Auth, ClientRecord, ConsentPolicy, Key, MAX_URIS, Pkce, Record, Refresh, SecretMethod,
};
use crate::resource::{self, ResourceGrant};
use crate::uri::{self, BackchannelLogout, RedirectUri};

/// One registration among all that a `client_id` ever has: what another was given is not its own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Incarnation([u8; 16]);

impl Incarnation {
    pub fn generate(e: &mut impl Entropy) -> Self {
        let mut bytes = [0; 16];
        e.fill(&mut bytes);
        Self(bytes)
    }

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Its bytes, which are no secret.
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }
}

#[derive(Clone, Debug)]
pub struct Registration {
    id: ClientId,
    uris: Vec<RedirectUri>,
    logout_uris: Vec<RedirectUri>,
    refresh: Refresh,
    device: DeviceGrant,
    fresh: FreshLogin,
    id_token_alg: TokenAlg,
    admission: Admission,
    resources: Vec<ResourceGrant>,
    name: Option<Name>,
    backchannel: Option<BackchannelLogout>,
    role_claim: Option<RoleClaim>,
    incarnation: Option<Incarnation>,
    amr: Option<Amr>,
}

impl Registration {
    pub fn new(
        id: ClientId,
        uris: Vec<RedirectUri>,
        refresh: Refresh,
        id_token_alg: TokenAlg,
        admission: Admission,
    ) -> Result<Self, Error> {
        if uris.is_empty() {
            return Err(Error::new(ErrorKind::Missing));
        }
        if uris.len() > MAX_URIS {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let uris = uris
            .into_iter()
            .map(RedirectUri::registrable)
            .collect::<Result<_, _>>()?;
        Ok(Self {
            id,
            uris,
            logout_uris: Vec::new(),
            refresh,
            device: DeviceGrant::Denied,
            fresh: FreshLogin::NotRequired,
            id_token_alg,
            admission,
            resources: Vec::new(),
            name: None,
            backchannel: None,
            role_claim: None,
            incarnation: None,
            amr: None,
        })
    }

    #[must_use]
    pub fn with_incarnation(self, incarnation: Incarnation) -> Self {
        Self {
            incarnation: Some(incarnation),
            ..self
        }
    }

    #[must_use]
    pub fn with_name(self, name: Name) -> Self {
        Self {
            name: Some(name),
            ..self
        }
    }

    pub fn with_backchannel_logout(self, told: BackchannelLogout) -> Result<Self, Error> {
        if !uri::fit(&self.uris, &self.logout_uris, Some(&told)) {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        Ok(Self {
            backchannel: Some(told),
            ..self
        })
    }

    #[must_use]
    pub fn with_role_claim(self, claim: RoleClaim) -> Self {
        Self {
            role_claim: Some(claim),
            ..self
        }
    }

    pub fn with_resources(self, grants: Vec<ResourceGrant>) -> Result<Self, Error> {
        Ok(Self {
            resources: resource::checked(grants)?,
            ..self
        })
    }

    pub fn with_logout_uris(self, uris: Vec<RedirectUri>) -> Result<Self, Error> {
        if uris.len() > MAX_URIS || !uri::fit(&self.uris, &uris, self.backchannel.as_ref()) {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        Ok(Self {
            logout_uris: uris
                .into_iter()
                .map(RedirectUri::registrable)
                .collect::<Result<_, _>>()?,
            ..self
        })
    }

    #[must_use]
    pub fn with_device_grant(self, grant: DeviceGrant) -> Self {
        Self {
            device: grant,
            ..self
        }
    }

    #[must_use]
    pub fn with_fresh_login(self, fresh: FreshLogin) -> Self {
        Self { fresh, ..self }
    }

    /// Only a login whose `amr` has this value opens the client.
    #[must_use]
    pub fn with_amr(self, amr: Amr) -> Self {
        Self {
            amr: Some(amr),
            ..self
        }
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    id: ClientId,
    record: ClientRecord,
}

impl Client {
    pub fn public(r: Registration) -> Self {
        Self::new(r, Auth::Public)
    }

    pub fn confidential(
        r: Registration,
        pkce: Pkce,
        consent: ConsentPolicy,
        e: &mut impl Entropy,
    ) -> (Self, ClientSecret) {
        let secret = ClientSecret::generate(e);
        let client = Self::confidential_from_digest(r, pkce, consent, secret.digest());
        (client, secret)
    }

    /// Nothing here can tell a weak secret: it must be drawn at random and never be one that a person chose.
    pub fn confidential_from_digest(
        r: Registration,
        pkce: Pkce,
        consent: ConsentPolicy,
        secret: Digest,
    ) -> Self {
        Self::new(
            r,
            Auth::Confidential {
                secret,
                method: SecretMethod::Basic,
                pkce,
                consent,
            },
        )
    }

    pub fn with_secret_method(mut self, method: SecretMethod) -> Result<Self, Error> {
        match &mut self.record.auth {
            Auth::Confidential { method: held, .. } => *held = method,
            Auth::Public | Auth::Machine(_) => return Err(Error::new(ErrorKind::Missing)),
        }
        Ok(self)
    }

    pub fn machine(r: MachineRegistration) -> Self {
        Self {
            id: r.id,
            record: ClientRecord::machine(r.keys, r.grants),
        }
    }

    fn new(r: Registration, auth: Auth) -> Self {
        Self {
            id: r.id,
            record: ClientRecord {
                auth,
                uris: r.uris,
                logout_uris: r.logout_uris,
                refresh: r.refresh,
                device: r.device,
                fresh: r.fresh,
                id_token_alg: r.id_token_alg,
                admission: r.admission,
                resources: r.resources,
                name: r.name,
                backchannel: r.backchannel,
                role_claim: r.role_claim,
                incarnation: r.incarnation,
                amr: r.amr,
            },
        }
    }
}

#[derive(Debug)]
pub struct ClientSecret(SecretBytes);

impl ClientSecret {
    pub fn generate(e: &mut impl Entropy) -> Self {
        let text = b64url_encode(Secret::<32>::generate(e).expose()).into_bytes();
        Self(SecretBytes::new(text))
    }

    pub fn digest(&self) -> Digest {
        self.0.digest()
    }

    pub fn to_text(&self) -> String {
        String::from_utf8_lossy(self.0.expose()).into_owned()
    }
}

pub fn register(client: Client, e: &mut impl Entropy) -> Effect<Key, Record> {
    let digest = client_digest(&client.id);
    resource::apart(
        e,
        Key::Client(digest),
        Key::Resource(digest),
        Record::Client(client.record),
    )
}

pub(crate) fn client_key(id: &ClientId) -> Key {
    Key::Client(client_digest(id))
}

pub(crate) fn client_digest(id: &ClientId) -> Digest {
    SecretBytes::new(id.as_str().as_bytes().to_vec()).digest()
}

pub(crate) fn owner(client: &Digest, incarnation: Option<&Incarnation>) -> Digest {
    incarnation.map_or(*client, |incarnation| {
        let named = [client.as_bytes().as_slice(), incarnation.as_bytes()].concat();
        SecretBytes::new(named).digest()
    })
}

pub(crate) fn registered<'a>(
    rows: &'a Rows<Key, Record>,
    key: &Key,
) -> Result<Option<(&'a Row<Record>, &'a ClientRecord)>, ErrorCode> {
    match rows.get(key) {
        Some(Slot::Absent) => Ok(None),
        Some(Slot::Row(row)) => match row.record() {
            Record::Client(client) => Ok(Some((row, client))),
            _ => Err(ErrorCode::ServerError),
        },
        _ => Err(ErrorCode::ServerError),
    }
}

/// Compared for a client that is not registered, so that the time taken does not tell whether it is.
const UNKNOWN: Digest = Digest::from_bytes([0; 32]);

pub(crate) struct Credentials {
    id: ClientId,
    proof: Proof,
}

enum Proof {
    None,
    Secret(SecretMethod, SecretBytes),
    Assertion(Arc<Assertion>),
}

impl Credentials {
    /// RFC 6749 2.3, 2.3.1 and 3.2.1, RFC 7523 2.2.
    pub(crate) fn parse(
        request: &Request<Vec<u8>>,
        form: &Form,
    ) -> Result<Self, Response<Vec<u8>>> {
        let denied = || ErrorCode::InvalidClient.response();
        let body_id = form.get("client_id").map_err(ErrorCode::response)?;
        let in_body = body_id.map(ClientId::parse).transpose();
        let sent = |name: &str| form.get(name).map_err(ErrorCode::response);
        let in_form = sent("client_secret")?;
        let (kind, assertion) = (sent("client_assertion_type")?, sent("client_assertion")?);
        let mut headers = request.headers().get_all(AUTHORIZATION).iter();
        if kind.is_some() || assertion.is_some() {
            let (id, assertion) = Assertion::parse(kind, assertion)
                .filter(|_| headers.next().is_none() && in_form.is_none())
                .ok_or_else(denied)?;
            return match in_body {
                Ok(named) if named.as_ref().is_none_or(|named| *named == id) => Ok(Self {
                    id,
                    proof: Proof::Assertion(Arc::new(assertion)),
                }),
                _ => Err(denied()),
            };
        }
        match (headers.next(), headers.next()) {
            (None, _) => match in_body {
                Ok(Some(id)) => Ok(Self {
                    id,
                    proof: in_form.map_or(Proof::None, |text| {
                        let secret = SecretBytes::new(text.as_bytes().to_vec());
                        Proof::Secret(SecretMethod::Post, secret)
                    }),
                }),
                _ => Err(denied()),
            },
            (Some(value), None) if in_form.is_none() => {
                let (id, secret) = value.to_str().ok().and_then(basic).ok_or_else(denied)?;
                match in_body {
                    Ok(named) if named.as_ref().is_none_or(|named| *named == id) => Ok(Self {
                        id,
                        proof: Proof::Secret(SecretMethod::Basic, secret),
                    }),
                    _ => Err(denied()),
                }
            }
            (Some(_), _) => Err(denied()),
        }
    }

    pub(crate) const fn assertion(&self) -> Option<&Arc<Assertion>> {
        match &self.proof {
            Proof::Assertion(assertion) => Some(assertion),
            Proof::None | Proof::Secret(..) => None,
        }
    }

    pub(crate) const fn id(&self) -> &ClientId {
        &self.id
    }

    pub(crate) fn authenticate<T>(
        &self,
        stored: Option<(T, &ClientRecord)>,
    ) -> Result<T, Response<Vec<u8>>> {
        let row = stored.as_ref().map(|(_, c)| &c.auth);
        let secret = match row {
            Some(Auth::Confidential { method, secret, .. }) => Some((method, secret)),
            _ => None,
        };
        let matched = match &self.proof {
            Proof::Secret(by, presented) => {
                let held = secret.map_or(&UNKNOWN, |(_, digest)| digest);
                held.ct_eq(&presented.digest()) && secret.is_some_and(|(method, _)| method == by)
            }
            Proof::None => matches!(row, Some(Auth::Public)),
            Proof::Assertion(_) => false,
        };
        stored
            .filter(|_| matched)
            .map(|(held, _)| held)
            .ok_or_else(|| ErrorCode::InvalidClient.response())
    }
}

/// RFC 7617, with both halves form-urlencoded (RFC 6749 appendix B).
fn basic(value: &str) -> Option<(ClientId, SecretBytes)> {
    let (scheme, token) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let pair = String::from_utf8(base64(token)?).ok()?;
    let (id, secret) = pair.split_once(':')?;
    let id = ClientId::parse(&form::decode(id.as_bytes()).ok()?).ok()?;
    let secret = form::decode(secret.as_bytes()).ok()?;
    Some((id, SecretBytes::new(secret.into_bytes())))
}

/// RFC 4648 4.
fn base64(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    if !text.len().is_multiple_of(4) || text.len() - body.len() > 2 {
        return None;
    }
    let (mut acc, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for b in body.bytes() {
        let sextet = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) + u32::from(sextet);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(acc >> bits).ok()?);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

#[cfg(test)]
mod tests;
