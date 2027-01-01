use core::fmt;
use std::sync::Arc;

use http::Response;
use ident_base::{
    Conflict, Effect, Entropy, Pending, REAPPLY, REDECIDE, Receipt, Rows, Store, UnixTime,
};
use ident_jose::{AnySigner, AnyUnsigned, AnyVerifyKey, Compact, Jws, Kid};

use crate::alg::{KeyPurpose, TokenAlg};
use crate::authorize::Freshness;
use crate::device_approve::DeviceEnd;
use crate::error::{Error, ErrorCode, ErrorKind};
use crate::keys::SigningKeys;
use crate::logout::{EndSession, NeedLogout};
use crate::logout_token::{LogoutNotice, LogoutRequest};
use crate::names::{ClientId, Opaque, Scopes, Ticket};
use crate::profile::{Amr, Name};
use crate::record::{Key, Reauth, Record};
use crate::resource::ResourceId;
use crate::subject::{SubjectState, SubjectWait};

#[must_use]
#[non_exhaustive]
pub enum Step {
    Load(Load),
    Sign(SignRequest),
    Subject(SubjectWait),
    Commit(Commit),
    Done(Outcome),
}

#[must_use]
#[non_exhaustive]
pub enum Outcome {
    Respond(Response<Vec<u8>>),
    NeedLogin(NeedLogin),
    NeedConsent(NeedConsent),
    Closed(Closed),
    Asking(Asking),
    /// The login has not this `amr`, which the client wants. What was asked still waits for one that has.
    NeedAmr(Amr),
    NeedLogout(NeedLogout),
    EndSession(EndSession),
    Device(DeviceEnd),
    LogoutNotices(Vec<LogoutNotice>),
    LogoutRequest(LogoutRequest),
    Forgotten,
}

/// What the registration says of the client that asks, or nothing when none waits.
#[non_exhaustive]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Asking {
    pub name: Option<Name>,
    /// Only a login with this value opens it.
    pub amr: Option<Amr>,
}

pub struct NeedLogin {
    ticket: Ticket,
    reauth: Reauth,
    fresh: Freshness,
    login_hint: Option<Opaque>,
}

impl NeedLogin {
    pub(crate) const fn new(
        ticket: Ticket,
        reauth: Reauth,
        fresh: Freshness,
        login_hint: Option<Opaque>,
    ) -> Self {
        Self {
            ticket,
            reauth,
            fresh,
            login_hint,
        }
    }

    pub const fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    pub const fn reauth(&self) -> Reauth {
        self.reauth
    }

    /// Ask when the login is made: `max_age` runs on.
    pub fn fresh_enough(&self, auth_time: UnixTime, now: UnixTime) -> bool {
        self.fresh.holds(auth_time, now)
    }

    /// The client's `login_hint`, unread.
    pub fn login_hint(&self) -> Option<&str> {
        self.login_hint.as_ref().map(Opaque::as_str)
    }
}

#[derive(Debug)]
pub struct NeedConsent {
    ticket: Ticket,
    client: ClientId,
    scopes: Scopes,
    more: Box<More>,
}

#[derive(Debug)]
struct More {
    name: Option<Name>,
    resource: Option<ResourceId>,
    rememberable: bool,
    device: Option<UnixTime>,
}

impl NeedConsent {
    pub(crate) fn new(
        ticket: Ticket,
        client: ClientId,
        scopes: Scopes,
        resource: Option<ResourceId>,
        rememberable: bool,
        name: Option<Name>,
    ) -> Self {
        Self {
            ticket,
            client,
            scopes,
            more: Box::new(More {
                name,
                resource,
                rememberable,
                device: None,
            }),
        }
    }

    pub(crate) fn for_device(
        ticket: Ticket,
        client: ClientId,
        scopes: Scopes,
        resource: Option<ResourceId>,
        expires: UnixTime,
        name: Option<Name>,
    ) -> Self {
        let mut need = Self::new(ticket, client, scopes, resource, false, name);
        need.more.device = Some(expires);
        need
    }

    pub const fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    pub const fn client(&self) -> &ClientId {
        &self.client
    }

    /// Another client may have the same name, so show the `client_id` beside it.
    pub fn client_name(&self) -> Option<&Name> {
        self.more.name.as_ref()
    }

    pub const fn scopes(&self) -> &Scopes {
        &self.scopes
    }

    pub fn resource(&self) -> Option<&ResourceId> {
        self.more.resource.as_ref()
    }

    pub fn rememberable(&self) -> bool {
        self.more.rememberable
    }

    /// Somebody else may have sent the user code, so ask in other words.
    pub fn is_device(&self) -> bool {
        self.more.device.is_some()
    }

    pub fn device_expires(&self) -> Option<UnixTime> {
        self.more.device
    }
}

#[derive(Debug)]
pub struct Closed {
    ticket: Ticket,
    client: ClientId,
    name: Option<Name>,
}

impl Closed {
    pub(crate) const fn new(ticket: Ticket, client: ClientId, name: Option<Name>) -> Self {
        Self {
            ticket,
            client,
            name,
        }
    }

    /// For a denial or another login.
    pub const fn ticket(&self) -> &Ticket {
        &self.ticket
    }

    pub const fn client(&self) -> &ClientId {
        &self.client
    }

    pub const fn client_name(&self) -> Option<&Name> {
        self.name.as_ref()
    }
}

pub(crate) enum Next {
    Load(Load),
    Subject(SubjectWait),
    Sign(Box<SignRequest>),
    Commit(Pending<After, Key, Record>),
    Done(Outcome),
}

pub(crate) type After = Box<dyn FnOnce() -> Step + Send>;

type Decide = Arc<dyn Fn(&Rows<Key, Record>, &mut dyn Entropy) -> Next + Send + Sync>;

#[must_use]
pub struct Load {
    keys: Vec<Key>,
    decide: Decide,
    attempt: u8,
}

impl Load {
    pub(crate) fn new(
        keys: Vec<Key>,
        decide: impl Fn(&Rows<Key, Record>, &mut dyn Entropy) -> Next + Send + Sync + 'static,
    ) -> Self {
        Self {
            keys,
            decide: Arc::new(decide),
            attempt: 0,
        }
    }

    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    pub fn resume(self, rows: Rows<Key, Record>, e: &mut impl Entropy) -> Step {
        match (self.decide)(&rows, e) {
            Next::Load(load) => Step::Load(load),
            Next::Subject(wait) => Step::Subject(wait),
            Next::Sign(request) => Step::Sign(*request),
            Next::Done(outcome) => Step::Done(outcome),
            Next::Commit(pending) => Step::Commit(Commit {
                pending,
                redo: self,
            }),
        }
    }
}

#[must_use]
pub struct Commit {
    pending: Pending<After, Key, Record>,
    redo: Load,
}

impl Commit {
    /// To be applied in one transaction.
    pub const fn effect(&self) -> &Effect<Key, Record> {
        self.pending.effect()
    }

    pub fn resume(self, result: Result<Receipt, Conflict<Key>>) -> Step {
        match result {
            Ok(receipt) => match self.pending.settle(receipt) {
                Ok(after) => after(),
                Err(_) => server_error(),
            },
            Err(_) if self.redo.attempt < REDECIDE => Step::Load(Load {
                attempt: self.redo.attempt.saturating_add(1),
                ..self.redo
            }),
            Err(_) => server_error(),
        }
    }
}

pub(crate) fn server_error() -> Step {
    Step::Done(Outcome::Respond(ErrorCode::ServerError.response()))
}

pub fn drive<S: Store<Key, Record>>(
    mut step: Step,
    store: &mut S,
    signer: &impl AnySigner,
    subjects: &mut impl FnMut(&SubjectWait) -> Option<SubjectState>,
    now: UnixTime,
    e: &mut impl Entropy,
) -> Result<Outcome, S::Error> {
    loop {
        step = match step {
            Step::Load(load) => {
                let rows = store.load(load.keys(), now)?;
                load.resume(rows, e)
            }
            Step::Sign(request) => match signer.sign(
                request.alg().signing_alg(),
                Some(request.kid()),
                request.signing_input(),
                &mut *e,
            ) {
                Ok(signature) => request.resume(&signature),
                Err(_) => server_error(),
            },
            Step::Subject(wait) => {
                let state = subjects(&wait);
                wait.resume(state)
            }
            Step::Commit(commit) => {
                let result = apply(store, commit.effect(), now)?;
                commit.resume(result)
            }
            Step::Done(outcome) => return Ok(outcome),
        };
    }
}

fn apply<S: Store<Key, Record>>(
    store: &mut S,
    effect: &Effect<Key, Record>,
    now: UnixTime,
) -> Result<Result<Receipt, Conflict<Key>>, S::Error> {
    for _ in 0..REAPPLY.attempts() {
        if let Ok(result) = store.apply(effect, now) {
            return Ok(result);
        }
    }
    store.apply(effect, now)
}

type Then = Box<dyn FnOnce(Compact) -> Step + Send>;

#[must_use]
pub struct SignRequest {
    kid: Kid,
    purpose: KeyPurpose,
    alg: TokenAlg,
    key: AnyVerifyKey,
    unsigned: AnyUnsigned,
    then: Then,
}

impl SignRequest {
    pub(crate) fn new(
        keys: &SigningKeys,
        purpose: KeyPurpose,
        now: UnixTime,
        unsigned: AnyUnsigned,
        then: impl FnOnce(Compact) -> Step + Send + 'static,
    ) -> Result<Self, Error> {
        let kid = unsigned.kid().ok_or(Error::new(ErrorKind::Missing))?;
        let key = keys
            .find(kid)
            .filter(|key| key.purpose() == purpose && key.alg().signing_alg() == unsigned.alg())
            .filter(|key| {
                keys.choose(purpose, key.alg(), now)
                    .is_some_and(|chosen| chosen.kid() == key.kid())
            })
            .ok_or(Error::new(ErrorKind::Missing))?;
        Self::over(
            key.kid().clone(),
            purpose,
            key.alg(),
            key.verify_key()?,
            unsigned,
            then,
        )
    }

    pub(crate) fn over(
        kid: Kid,
        purpose: KeyPurpose,
        alg: TokenAlg,
        key: AnyVerifyKey,
        unsigned: AnyUnsigned,
        then: impl FnOnce(Compact) -> Step + Send + 'static,
    ) -> Result<Self, Error> {
        if unsigned.alg() != alg.signing_alg() || unsigned.kid() != Some(&kid) {
            return Err(Error::new(ErrorKind::Missing));
        }
        Ok(Self {
            kid,
            purpose,
            alg,
            key,
            unsigned,
            then: Box::new(then),
        })
    }

    pub const fn purpose(&self) -> KeyPurpose {
        self.purpose
    }

    pub const fn alg(&self) -> TokenAlg {
        self.alg
    }

    pub const fn kid(&self) -> &Kid {
        &self.kid
    }

    pub fn signing_input(&self) -> &[u8] {
        self.unsigned.signing_input()
    }

    pub fn resume(self, signature: &[u8]) -> Step {
        let Self {
            key,
            unsigned,
            then,
            ..
        } = self;
        match released(&key, unsigned, signature) {
            Ok(token) => then(token),
            Err(_) => server_error(),
        }
    }
}

fn released(
    key: &AnyVerifyKey,
    unsigned: AnyUnsigned,
    signature: &[u8],
) -> Result<Compact, ident_jose::Error> {
    let token = unsigned.finish(signature)?;
    Jws::parse(token.as_str())?.verify_any(key)?;
    Ok(token)
}

impl fmt::Debug for SignRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignRequest")
            .field("purpose", &self.purpose)
            .field("alg", &self.alg)
            .field("kid", &self.kid.as_str())
            .field("input_len", &self.unsigned.signing_input().len())
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Load {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Load")
            .field("keys", &self.keys.len())
            .field("attempt", &self.attempt)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Commit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Commit")
            .field("attempt", &self.redo.attempt)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Respond(response) => f.debug_tuple("Respond").field(&response.status()).finish(),
            Self::NeedLogin(login) => f.debug_tuple("NeedLogin").field(login).finish(),
            Self::NeedConsent(consent) => f.debug_tuple("NeedConsent").field(consent).finish(),
            Self::Closed(closed) => f.debug_tuple("Closed").field(closed).finish(),
            Self::Asking(asking) => f.debug_tuple("Asking").field(asking).finish(),
            Self::NeedAmr(amr) => f.debug_tuple("NeedAmr").field(amr).finish(),
            Self::NeedLogout(logout) => f.debug_tuple("NeedLogout").field(logout).finish(),
            Self::EndSession(end) => f.debug_tuple("EndSession").field(end).finish(),
            Self::Device(end) => f.debug_tuple("Device").field(end).finish(),
            Self::LogoutNotices(told) => f.debug_tuple("LogoutNotices").field(told).finish(),
            Self::LogoutRequest(r) => f.debug_tuple("LogoutRequest").field(r).finish(),
            Self::Forgotten => f.write_str("Forgotten"),
        }
    }
}

impl fmt::Debug for NeedLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NeedLogin")
            .field("ticket", &self.ticket)
            .field("reauth", &self.reauth)
            .field("fresh", &self.fresh)
            .field("login_hint", &self.login_hint.is_some())
            .finish()
    }
}

impl fmt::Debug for Step {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(load) => f.debug_tuple("Load").field(load).finish(),
            Self::Sign(request) => f.debug_tuple("Sign").field(request).finish(),
            Self::Subject(wait) => f.debug_tuple("Subject").field(wait).finish(),
            Self::Commit(commit) => f.debug_tuple("Commit").field(commit).finish(),
            Self::Done(outcome) => f.debug_tuple("Done").field(outcome).finish(),
        }
    }
}

#[cfg(test)]
mod tests;
