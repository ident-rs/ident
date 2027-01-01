mod bytes;
mod key;

use core::fmt;

use ident_base::{Codec, Digest, UnixTime};

use crate::admission::{Admission, RoleClaim};
use crate::alg::TokenAlg;
use crate::assertion::{AssertionRecord, ClientKeys};
use crate::client::{Incarnation, client_digest, owner};
use crate::device::{DeviceGrant, DeviceRecord, MAX_DEVICE_SECS, UserCodeRecord};
use crate::device_approve::FreshLogin;
use crate::error::{Error, ErrorKind};
use crate::logout_token::LogoutNotice;
use crate::names::{ClientId, Opaque, Scopes, Subject};
use crate::profile::{Acr, Amr, Group, MAX_AMR, Name, Profile, Sid};
use crate::reached::{Mark, Reach, ReachedRecord, Registered};
use crate::resource::{ResourceGrant, ResourceId, ResourceRecord};
use crate::subject::Generation;
use crate::uri::{BackchannelLogout, RedirectUri};
use bytes::{Reader, Writer};

pub use key::Key;

pub const MAX_RECORD: usize = 32_768;

pub(crate) const MAX_URIS: usize = 8;

const VERSION: u8 = 1;

// a stored row outlives a release, so a tag is never used again
const CLIENT: u8 = 1;
const CODE: u8 = 2;
const REFRESH: u8 = 3;
const TICKET: u8 = 4;
const CONSENT: u8 = 5;
const ACCESS: u8 = 6;
const RESOURCE: u8 = 7;
const ASSERTION: u8 = 8;
const DEVICE: u8 = 9;
const USER_CODE: u8 = 10;
const REACHED: u8 = 11;

const TOMBSTONE: u8 = 1;
const CLIENT_ROW: u8 = 2;
const CODE_ROW: u8 = 3;
const SPENT_ROW: u8 = 4;
const REFRESH_ROW: u8 = 5;
const TICKET_ROW: u8 = 6;
const CONSENT_ROW: u8 = 7;
const ACCESS_ROW: u8 = 8;
const RESOURCE_ROW: u8 = 9;
const ASSERTION_ROW: u8 = 10;
const DEVICE_ROW: u8 = 11;
const USER_CODE_ROW: u8 = 13;
const REACHED_ROW: u8 = 14;
/// A release that does not know it lets nobody in.
const CLIENT_AMR_ROW: u8 = 15;

const BEARER: u8 = 0;

const NO_SECRET: u8 = 0;
const BASIC: u8 = 1;
const POST: u8 = 2;

const NOBODY: u8 = 0;
const GROUPS: u8 = 1;
const EVERYBODY: u8 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tombstone {
    client: Digest,
    successor: Digest,
    expires: u64,
}

impl Tombstone {
    pub(crate) const fn new(client: Digest, successor: Digest, expires: u64) -> Self {
        Self {
            client,
            successor,
            expires,
        }
    }

    pub const fn client(&self) -> &Digest {
        &self.client
    }

    pub const fn successor(&self) -> &Digest {
        &self.successor
    }

    pub const fn expires(&self) -> u64 {
        self.expires
    }
}

/// RFC 9700 2.1.1.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pkce {
    Required,
    /// One that is sent is enforced.
    IfSent,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refresh {
    Denied,
    Allowed,
}

/// OpenID Connect Core 9.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretMethod {
    Basic,
    Post,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsentPolicy {
    Ask,
    /// The administrator's, for every end-user (OpenID Connect Core 3.1.2.4).
    Preauthorized,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reauth {
    Required,
    NotRequired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    Login(Reauth),
    Consent,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Request {
    pub(crate) client: ClientId,
    pub(crate) owner: Digest,
    pub(crate) redirect_uri: RedirectUri,
    pub(crate) state: Option<Opaque>,
    pub(crate) scopes: Scopes,
    pub(crate) resource: Option<ResourceId>,
    pub(crate) nonce: Option<Opaque>,
    pub(crate) challenge: Option<Digest>,
    pub(crate) max_age: Option<u64>,
    pub(crate) hint: Option<Subject>,
    pub(crate) login_hint: Option<Opaque>,
    pub(crate) force_consent: bool,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) enum Requested {
    Authorization(Box<Request>),
    Device(Digest),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Auth {
    Public,
    Confidential {
        secret: Digest,
        method: SecretMethod,
        pkce: Pkce,
        consent: ConsentPolicy,
    },
    Machine(ClientKeys),
}

const NO_ID_TOKEN: TokenAlg = TokenAlg::Es256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientRecord {
    pub(crate) auth: Auth,
    pub(crate) uris: Vec<RedirectUri>,
    pub(crate) logout_uris: Vec<RedirectUri>,
    pub(crate) refresh: Refresh,
    pub(crate) device: DeviceGrant,
    pub(crate) fresh: FreshLogin,
    pub(crate) id_token_alg: TokenAlg,
    pub(crate) admission: Admission,
    pub(crate) resources: Vec<ResourceGrant>,
    pub(crate) name: Option<Name>,
    pub(crate) backchannel: Option<BackchannelLogout>,
    pub(crate) role_claim: Option<RoleClaim>,
    pub(crate) incarnation: Option<Incarnation>,
    pub(crate) amr: Option<Amr>,
}

impl ClientRecord {
    pub(crate) const fn machine(keys: ClientKeys, resources: Vec<ResourceGrant>) -> Self {
        Self {
            auth: Auth::Machine(keys),
            uris: Vec::new(),
            logout_uris: Vec::new(),
            refresh: Refresh::Denied,
            device: DeviceGrant::Denied,
            fresh: FreshLogin::NotRequired,
            id_token_alg: NO_ID_TOKEN,
            admission: Admission::NOBODY,
            resources,
            name: None,
            backchannel: None,
            role_claim: None,
            incarnation: None,
            amr: None,
        }
    }

    pub(crate) fn owner(&self, id: &ClientId) -> Digest {
        owner(&client_digest(id), self.incarnation.as_ref())
    }

    pub const fn name(&self) -> Option<&Name> {
        self.name.as_ref()
    }

    pub const fn admission(&self) -> &Admission {
        &self.admission
    }

    pub const fn backchannel_logout(&self) -> Option<&BackchannelLogout> {
        self.backchannel.as_ref()
    }

    pub const fn role_claim(&self) -> Option<&RoleClaim> {
        self.role_claim.as_ref()
    }

    pub const fn device_grant(&self) -> DeviceGrant {
        self.device
    }

    pub const fn secret_method(&self) -> Option<SecretMethod> {
        match self.auth {
            Auth::Confidential { method, .. } => Some(method),
            Auth::Public | Auth::Machine(_) => None,
        }
    }

    pub(crate) const fn rotates(&self) -> bool {
        !matches!(self.auth, Auth::Confidential { .. })
    }

    pub(crate) const fn id_token_alg(&self) -> TokenAlg {
        self.id_token_alg
    }

    pub(crate) const fn may_refresh(&self) -> bool {
        matches!(self.refresh, Refresh::Allowed)
    }

    pub(crate) const fn pkce(&self) -> Pkce {
        match self.auth {
            Auth::Public | Auth::Machine(_) => Pkce::Required,
            Auth::Confidential { pkce, .. } => pkce,
        }
    }

    /// What this login lacks to open the client.
    pub(crate) fn unmet(&self, session: Option<&Session>) -> Option<Amr> {
        self.amr
            .filter(|amr| !session.is_some_and(|session| session.amr.contains(amr)))
    }

    pub(crate) fn admits(&self, groups: &[Group]) -> bool {
        self.admission.admits(groups)
    }

    pub(crate) const fn confidential(&self) -> bool {
        matches!(self.auth, Auth::Confidential { .. })
    }

    pub(crate) fn registers(&self, uri: &RedirectUri) -> bool {
        self.uris.iter().any(|registered| uri.matches(registered))
    }

    pub(crate) const fn consent(&self) -> ConsentPolicy {
        match self.auth {
            Auth::Public | Auth::Machine(_) => ConsentPolicy::Ask,
            Auth::Confidential { consent, .. } => consent,
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct CodeRecord {
    pub(crate) client: Digest,
    pub(crate) redirect_uri: RedirectUri,
    pub(crate) challenge: Option<Digest>,
    pub(crate) nonce: Option<Opaque>,
    pub(crate) sub: Subject,
    pub(crate) auth_time: UnixTime,
    pub(crate) generation: Generation,
    pub(crate) session: Option<Session>,
    pub(crate) scopes: Scopes,
    pub(crate) resource: Option<ResourceId>,
    pub(crate) offline: bool,
    pub(crate) expires: UnixTime,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Session {
    pub(crate) sid: Sid,
    pub(crate) acr: Acr,
    pub(crate) amr: Vec<Amr>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session").finish_non_exhaustive()
    }
}

impl Session {
    pub(crate) fn new(sid: Sid, acr: Acr, amr: Vec<Amr>) -> Result<Self, Error> {
        if amr.is_empty() {
            return Err(Error::new(ErrorKind::Missing));
        }
        if amr.len() > MAX_AMR {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        if amr
            .iter()
            .enumerate()
            .any(|(i, a)| amr.iter().skip(i + 1).any(|b| a == b))
        {
            return Err(Error::new(ErrorKind::Duplicate));
        }
        Ok(Self { sid, acr, amr })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpentRecord {
    pub(crate) client: Digest,
    pub(crate) access: Option<Digest>,
    pub(crate) successor: Option<Digest>,
    pub(crate) expires: UnixTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RefreshRecord {
    pub(crate) client: Digest,
    pub(crate) sub: Subject,
    pub(crate) auth_time: UnixTime,
    pub(crate) generation: Generation,
    pub(crate) session: Option<Session>,
    pub(crate) scopes: Scopes,
    pub(crate) resource: Option<ResourceId>,
    pub(crate) deadline: UnixTime,
    pub(crate) access: Digest,
    pub(crate) rotation: u32,
}

#[derive(Clone, PartialEq, Eq)]
pub struct AccessRecord {
    pub(crate) client: Digest,
    pub(crate) owner: Digest,
    pub(crate) sub: Subject,
    pub(crate) scopes: Scopes,
    pub(crate) profile: Profile,
    pub(crate) expires: UnixTime,
}

#[derive(Clone, PartialEq, Eq)]
pub struct TicketRecord {
    pub(crate) stage: Stage,
    pub(crate) binding: Digest,
    pub(crate) request: Requested,
    pub(crate) authn: Option<(Subject, UnixTime, Generation, Option<Session>)>,
    pub(crate) issued: UnixTime,
    pub(crate) expires: UnixTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsentRecord {
    pub(crate) owner: Digest,
    pub(crate) scopes: Scopes,
    pub(crate) offline: bool,
    pub(crate) expires: UnixTime,
}

impl ConsentRecord {
    pub fn given_to(&self, client: &ClientId, incarnation: Option<&Incarnation>) -> bool {
        self.owner == owner(&client_digest(client), incarnation)
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Tombstone(Tombstone),
    Client(ClientRecord),
    Code(CodeRecord),
    CodeSpent(SpentRecord),
    Refresh(RefreshRecord),
    Ticket(TicketRecord),
    Consent(ConsentRecord),
    Access(AccessRecord),
    Resource(ResourceRecord),
    Assertion(AssertionRecord),
    Device(DeviceRecord),
    UserCode(UserCodeRecord),
    Reached(ReachedRecord),
}

impl Record {
    pub fn expiry(&self) -> Option<UnixTime> {
        match self {
            Self::Tombstone(t) => Some(UnixTime::new(t.expires)),
            Self::Client(_) | Self::Resource(_) => None,
            Self::Code(c) => Some(c.expires),
            Self::CodeSpent(s) => Some(s.expires),
            Self::Refresh(r) => Some(r.deadline),
            Self::Ticket(t) => Some(t.expires),
            Self::Consent(c) => Some(c.expires),
            Self::Access(a) => Some(a.expires),
            Self::Assertion(a) => Some(a.expires),
            Self::Device(d) => Some(d.expires.saturating_add(MAX_DEVICE_SECS)),
            Self::UserCode(u) => Some(u.expires),
            Self::Reached(r) => Some(r.expires()),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(vec![VERSION]);
        match self {
            Self::Tombstone(t) => {
                w.byte(TOMBSTONE);
                w.digest(&t.client);
                w.digest(&t.successor);
                w.u64(t.expires);
            }
            Self::Client(c) => {
                w.byte(c.amr.map_or(CLIENT_ROW, |_| CLIENT_AMR_ROW));
                let (pkce, consent) = (c.pkce(), c.consent());
                match &c.auth {
                    Auth::Public | Auth::Machine(_) => w.byte(NO_SECRET),
                    Auth::Confidential { secret, method, .. } => {
                        w.byte(match method {
                            SecretMethod::Basic => BASIC,
                            SecretMethod::Post => POST,
                        });
                        w.digest(secret);
                    }
                }
                w.flag(matches!(pkce, Pkce::IfSent));
                w.flag(matches!(c.refresh, Refresh::Allowed));
                w.flag(matches!(c.device, DeviceGrant::Allowed));
                w.flag(matches!(c.fresh, FreshLogin::Required));
                w.flag(matches!(consent, ConsentPolicy::Preauthorized));
                w.byte(c.id_token_alg.tag());
                w.byte(BEARER);
                let keys = match &c.auth {
                    Auth::Machine(keys) => keys.keys(),
                    Auth::Public | Auth::Confidential { .. } => &[],
                };
                w.list(keys, |w, k| {
                    w.byte(k.tag());
                    w.text(k.kid());
                    w.bytes(k.public());
                });
                w.list(&c.uris, |w, u| w.text(u.as_str()));
                w.list(&c.logout_uris, |w, u| w.text(u.as_str()));
                w.admission(&c.admission);
                w.list(&c.resources, |w, g| {
                    w.text(g.resource.as_str());
                    w.scopes(&g.scopes);
                });
                w.option(c.name.as_ref(), |w, n| w.text(n.as_str()));
                w.option(c.backchannel.as_ref(), |w, b| {
                    w.text(b.uri());
                    w.flag(b.session_required());
                });
                w.option(c.role_claim.as_ref(), |w, claim| {
                    w.text(claim.name());
                    w.list(claim.roles(), |w, (group, value)| {
                        w.text(group.as_str());
                        w.text(value);
                    });
                });
                w.option(c.incarnation.as_ref(), |w, i| {
                    w.0.extend_from_slice(i.as_bytes());
                });
                if let Some(amr) = &c.amr {
                    w.text(amr.as_str());
                }
            }
            Self::Code(c) => {
                w.byte(CODE_ROW);
                w.digest(&c.client);
                w.text(c.redirect_uri.as_str());
                w.option(c.challenge.as_ref(), Writer::digest);
                w.option(c.nonce.as_ref(), |w, n| w.text(n.as_str()));
                w.text(c.sub.as_str());
                w.time(c.auth_time);
                w.u64(c.generation.get());
                w.option(c.session.as_ref(), Writer::session);
                w.scopes(&c.scopes);
                w.resource(c.resource.as_ref());
                w.flag(c.offline);
                w.time(c.expires);
            }
            Self::CodeSpent(s) => {
                w.byte(SPENT_ROW);
                w.digest(&s.client);
                w.option(s.access.as_ref(), Writer::digest);
                w.option(s.successor.as_ref(), Writer::digest);
                w.time(s.expires);
            }
            Self::Refresh(t) => {
                w.byte(REFRESH_ROW);
                w.digest(&t.client);
                w.text(t.sub.as_str());
                w.time(t.auth_time);
                w.u64(t.generation.get());
                w.option(t.session.as_ref(), Writer::session);
                w.scopes(&t.scopes);
                w.resource(t.resource.as_ref());
                w.time(t.deadline);
                w.digest(&t.access);
                w.u32(t.rotation);
            }
            Self::Ticket(t) => {
                w.byte(TICKET_ROW);
                match &t.request {
                    Requested::Authorization(request) => {
                        w.byte(t.stage.tag());
                        w.digest(&t.binding);
                        w.request(request);
                    }
                    Requested::Device(code) => {
                        w.byte(t.stage.device_tag());
                        w.digest(&t.binding);
                        w.digest(code);
                    }
                }
                w.option(
                    t.authn.as_ref(),
                    |w, (sub, auth_time, generation, session)| {
                        w.text(sub.as_str());
                        w.time(*auth_time);
                        w.u64(generation.get());
                        w.option(session.as_ref(), Writer::session);
                    },
                );
                w.time(t.issued);
                w.time(t.expires);
            }
            Self::Consent(c) => {
                w.byte(CONSENT_ROW);
                w.digest(&c.owner);
                w.scopes(&c.scopes);
                w.flag(c.offline);
                w.time(c.expires);
            }
            Self::Access(a) => {
                w.byte(ACCESS_ROW);
                w.digest(&a.client);
                w.digest(&a.owner);
                w.text(a.sub.as_str());
                w.scopes(&a.scopes);
                w.profile(&a.profile);
                w.time(a.expires);
            }
            Self::Resource(r) => {
                w.byte(RESOURCE_ROW);
                w.byte(r.alg.tag());
                w.byte(BEARER);
                w.scopes(&r.scopes);
            }
            Self::Assertion(a) => {
                w.byte(ASSERTION_ROW);
                w.time(a.expires);
            }
            Self::Device(d) => {
                w.byte(DEVICE_ROW);
                w.digest(&d.client);
                w.scopes(&d.scopes);
                w.resource(d.resource.as_ref());
                w.flag(d.offline);
                w.time(d.expires);
                w.text(d.id.as_str());
                w.state(&d.state);
            }
            Self::UserCode(u) => {
                w.byte(USER_CODE_ROW);
                w.digest(&u.device);
                w.digest(&u.client);
                w.time(u.expires);
            }
            Self::Reached(r) => {
                w.byte(REACHED_ROW);
                w.u64(r.mark().count);
                w.time(r.mark().last);
                w.list(r.clients(), |w, reach| {
                    w.text(reach.client.as_str());
                    w.0.extend_from_slice(&reach.of.0);
                    w.time(reach.last);
                    w.byte(u8::from(reach.more) | u8::from(reach.unnamed) << 1);
                    w.list(&reach.sessions, |w, sid| w.text(sid.as_str()));
                });
            }
        }
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut r = Reader(bytes);
        if r.byte()? != VERSION {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let record = match r.byte()? {
            TOMBSTONE => Self::Tombstone(Tombstone {
                client: r.digest()?,
                successor: r.digest()?,
                expires: r.u64()?,
            }),
            CLIENT_ROW => Self::Client(r.client()?),
            CLIENT_AMR_ROW => {
                let client = r.client()?;
                if matches!(client.auth, Auth::Machine(_)) {
                    return Err(Error::new(ErrorKind::Malformed));
                }
                Self::Client(ClientRecord {
                    amr: Some(Amr::parse(r.text()?)?),
                    ..client
                })
            }
            CODE_ROW => Self::Code(CodeRecord {
                client: r.digest()?,
                redirect_uri: RedirectUri::parse(r.text()?)?,
                challenge: r.option(Reader::digest)?,
                nonce: r.option(Reader::opaque)?,
                sub: Subject::parse(r.text()?)?,
                auth_time: r.time()?,
                generation: Generation::new(r.u64()?),
                session: r.option(Reader::session)?,
                scopes: r.scopes()?,
                resource: r.option(Reader::resource)?,
                offline: r.flag()?,
                expires: r.time()?,
            }),
            SPENT_ROW => Self::CodeSpent(SpentRecord {
                client: r.digest()?,
                access: r.option(Reader::digest)?,
                successor: r.option(Reader::digest)?,
                expires: r.time()?,
            }),
            REFRESH_ROW => Self::Refresh(RefreshRecord {
                client: r.digest()?,
                sub: Subject::parse(r.text()?)?,
                auth_time: r.time()?,
                generation: Generation::new(r.u64()?),
                session: r.option(Reader::session)?,
                scopes: r.scopes()?,
                resource: r.option(Reader::resource)?,
                deadline: r.time()?,
                access: r.digest()?,
                rotation: r.u32()?,
            }),
            TICKET_ROW => {
                let (stage, device) = Stage::from_tag(r.byte()?)?;
                Self::Ticket(TicketRecord {
                    stage,
                    binding: r.digest()?,
                    request: if device {
                        Requested::Device(r.digest()?)
                    } else {
                        Requested::Authorization(Box::new(r.request()?))
                    },
                    authn: r.option(|r| {
                        Ok((
                            Subject::parse(r.text()?)?,
                            r.time()?,
                            Generation::new(r.u64()?),
                            r.option(Reader::session)?,
                        ))
                    })?,
                    issued: r.time()?,
                    expires: r.time()?,
                })
            }
            CONSENT_ROW => Self::Consent(ConsentRecord {
                owner: r.digest()?,
                scopes: r.scopes()?,
                offline: r.flag()?,
                expires: r.time()?,
            }),
            ACCESS_ROW => Self::Access(AccessRecord {
                client: r.digest()?,
                owner: r.digest()?,
                sub: Subject::parse(r.text()?)?,
                scopes: r.scopes()?,
                profile: r.profile()?,
                expires: r.time()?,
            }),
            RESOURCE_ROW => {
                let alg = TokenAlg::from_tag(r.byte()?)?;
                r.bearer()?;
                let scopes = r.scopes()?;
                Self::Resource(ResourceRecord { alg, scopes })
            }
            ASSERTION_ROW => Self::Assertion(AssertionRecord { expires: r.time()? }),
            DEVICE_ROW => Self::Device(DeviceRecord {
                client: r.digest()?,
                scopes: r.scopes()?,
                resource: r.option(Reader::resource)?,
                offline: r.flag()?,
                expires: r.time()?,
                id: ClientId::parse(r.text()?)?,
                state: r.state()?,
            }),
            USER_CODE_ROW => Self::UserCode(UserCodeRecord {
                device: r.digest()?,
                client: r.digest()?,
                expires: r.time()?,
            }),
            REACHED_ROW => {
                let mark = Mark {
                    count: r.u64()?,
                    last: r.time()?,
                };
                let clients = r.list(|r| {
                    let (client, of) = (ClientId::parse(r.text()?)?, Registered(r.take()?));
                    let (last, flags) = (r.time()?, r.byte()?);
                    if flags > 3 {
                        return Err(Error::new(ErrorKind::Malformed));
                    }
                    Ok(Reach {
                        client,
                        of,
                        last,
                        more: flags & 1 != 0,
                        unnamed: flags & 2 != 0,
                        sessions: r.list(|r| Sid::parse(r.text()?))?,
                    })
                })?;
                Self::Reached(ReachedRecord::stored(mark, clients)?)
            }
            _ => return Err(Error::new(ErrorKind::Malformed)),
        };
        r.end()?;
        Ok(record)
    }
}

impl Codec for Record {
    fn encode(&self) -> Vec<u8> {
        Self::encode(self)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode(bytes).ok()
    }
}

impl LogoutNotice {
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer(vec![VERSION]);
        w.text(self.client.as_str());
        w.text(&self.uri);
        w.byte(self.alg.tag());
        w.text(self.sub.as_str());
        w.option(self.session.as_ref(), |w, sid| w.text(sid.as_str()));
        w.flag(self.spare);
        w.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(bytes);
        if r.byte()? != VERSION {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let notice = Self {
            client: ClientId::parse(r.text()?)?,
            uri: BackchannelLogout::new(r.text()?, false)?.uri().to_owned(),
            alg: TokenAlg::from_tag(r.byte()?)?,
            sub: Subject::parse(r.text()?)?,
            session: r.option(|r| Sid::parse(r.text()?))?,
            spare: r.flag()?,
        };
        r.end()?;
        Ok(notice)
    }
}

impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Request")
            .field("client", &self.client)
            .field("redirect_uri", &self.redirect_uri)
            .field("scopes", &self.scopes)
            .field("resource", &self.resource)
            .field("state", &self.state.is_some())
            .field("nonce", &self.nonce.is_some())
            .field("challenge", &self.challenge.is_some())
            .field("max_age", &self.max_age)
            .field("hint", &self.hint.is_some())
            .field("login_hint", &self.login_hint.is_some())
            .field("force_consent", &self.force_consent)
            .finish()
    }
}

impl fmt::Debug for Requested {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Authorization(request) => request.fmt(f),
            Self::Device(code) => f.debug_tuple("Device").field(code).finish(),
        }
    }
}

impl fmt::Debug for CodeRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CodeRecord")
            .field("client", &self.client)
            .field("redirect_uri", &self.redirect_uri)
            .field("challenge", &self.challenge.is_some())
            .field("nonce", &self.nonce.is_some())
            .field("scopes", &self.scopes)
            .field("offline", &self.offline)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for AccessRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AccessRecord")
            .field("client", &self.client)
            .field("scopes", &self.scopes)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for TicketRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TicketRecord")
            .field("stage", &self.stage)
            .field("request", &self.request)
            .field("authn", &self.authn.is_some())
            .field("issued", &self.issued)
            .field("expires", &self.expires)
            .finish_non_exhaustive()
    }
}

impl Stage {
    const fn tag(self) -> u8 {
        match self {
            Self::Login(Reauth::NotRequired) => 0,
            Self::Login(Reauth::Required) => 1,
            Self::Consent => 2,
        }
    }

    const fn device_tag(self) -> u8 {
        match self {
            Self::Login(_) => 3,
            Self::Consent => 4,
        }
    }

    fn from_tag(tag: u8) -> Result<(Self, bool), Error> {
        match tag {
            0 => Ok((Self::Login(Reauth::NotRequired), false)),
            1 => Ok((Self::Login(Reauth::Required), false)),
            2 => Ok((Self::Consent, false)),
            3 => Ok((Self::Login(Reauth::Required), true)),
            4 => Ok((Self::Consent, true)),
            _ => Err(Error::new(ErrorKind::Malformed)),
        }
    }
}

#[cfg(test)]
mod tests;
