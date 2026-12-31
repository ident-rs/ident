use core::fmt;
use std::sync::Arc;

use ident_base::{
    Conflict, Effect, Entropy, Pending, REAPPLY, REDECIDE, Receipt, Rows, Store, UnixTime,
};

use crate::config::PepperVersion;
use crate::names::{AccountId, Email, Username};
use crate::password::{HashReply, HashRequest};
use crate::session::Method;
use crate::store::{Domain, Key, Record};
use crate::token::LinkToken;
use crate::untold::{listed_first, loser};

type Decide<T> = Arc<dyn Fn(&Rows<Key, Record>, &mut dyn Entropy) -> Next<T> + Send + Sync>;
pub(crate) type Busy<T> = Arc<dyn Fn() -> Outcome<T> + Send + Sync>;
type Undo<T> = Arc<dyn Fn(Outcome<T>) -> Step<T> + Send + Sync>;
type Then<T> = Box<dyn FnOnce(BreachReply<'_>, &mut dyn Entropy) -> Next<T> + Send>;
type Hashed<T> = Box<dyn FnOnce(HashReply, &mut dyn Entropy) -> Next<T> + Send>;
type Held<T> = Box<dyn Settle<T>>;

pub(crate) trait Settle<T>: Send {
    fn effect(&self) -> &Effect<Key, Record>;
    fn settle(self: Box<Self>, receipt: Receipt) -> Result<Step<T>, ident_base::Error>;
}

struct Holding<V, F> {
    pending: Pending<V, Key, Record>,
    then: F,
}

impl<V: Send, T, F: FnOnce(V) -> Step<T> + Send> Settle<T> for Holding<V, F> {
    fn effect(&self) -> &Effect<Key, Record> {
        self.pending.effect()
    }

    fn settle(self: Box<Self>, receipt: Receipt) -> Result<Step<T>, ident_base::Error> {
        let Self { pending, then } = *self;
        pending.settle(receipt).map(then)
    }
}

pub(crate) enum Next<T> {
    Load(Load<T>),
    Fetch(BreachRange, Then<T>),
    Hash(HashRequest, Hashed<T>),
    Hold(Domain, Held<T>),
    Done(Outcome<T>),
}

impl<T> Next<T> {
    pub(crate) fn hold<V: Send + 'static>(
        domain: Domain,
        pending: Pending<V, Key, Record>,
        then: impl FnOnce(V) -> Step<T> + Send + 'static,
    ) -> Self
    where
        T: 'static,
    {
        Self::Hold(domain, Box::new(Holding { pending, then }))
    }

    pub(crate) fn commit(
        domain: Domain,
        effect: Effect<Key, Record>,
        then: impl FnOnce() -> Step<T> + Send + 'static,
    ) -> Self
    where
        T: 'static,
    {
        Self::hold(domain, Pending::new((), effect), move |()| then())
    }
}

#[must_use]
#[non_exhaustive]
pub enum Step<T> {
    Load(Load<T>),
    Commit(Commit<T>),
    Fetch(Fetch<T>),
    /// Have a password hashed, in another isolate than this one.
    Hash(HashWait<T>),
    Done(Outcome<T>),
}

#[must_use]
pub struct Load<T> {
    domain: Domain,
    keys: Vec<Key>,
    now: UnixTime,
    busy: Busy<T>,
    decide: Decide<T>,
    attempt: u8,
    tidies: bool,
    listed: bool,
    undo: Option<Undo<T>>,
}

#[must_use]
pub struct Commit<T> {
    domain: Domain,
    pending: Held<T>,
    redo: Load<T>,
}

#[must_use]
pub struct Fetch<T> {
    range: BreachRange,
    then: Then<T>,
    redo: Load<T>,
}

#[must_use]
pub struct HashWait<T> {
    request: HashRequest,
    then: Hashed<T>,
    redo: Load<T>,
}

#[must_use]
pub struct Outcome<T> {
    verdict: T,
    followups: Vec<Followup>,
    signals: Vec<Signal>,
}

/// The five digits of a password's SHA-1 that leave the crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreachRange(String);

#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum BreachReply<'a> {
    Range(&'a [u8]),
    Unavailable,
}

/// Work that an applied decision leaves the host, which nothing here repeats.
#[non_exhaustive]
#[derive(Debug)]
pub enum Followup {
    Mail(Mail),
    Purge(AccountId),
}

#[derive(Debug)]
pub struct Mail {
    template: MailTemplate,
    to: Email,
    account: AccountId,
    username: Username,
    link: Option<LinkToken>,
    end: Option<UnixTime>,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MailTemplate {
    Invite,
    Recovery,
    /// The account was recovered.
    Notice,
    /// The address changed; to the old one and the new.
    EmailChanged,
    NewBrowser,
    LastDay,
    DeviceAdded,
}

impl MailTemplate {
    /// Whether nobody waits for the mail; the host counts such a one with `Core::count_notice`
    /// first.
    pub const fn is_notice(self) -> bool {
        match self {
            Self::Invite | Self::Recovery => false,
            Self::Notice
            | Self::EmailChanged
            | Self::NewBrowser
            | Self::LastDay
            | Self::DeviceAdded => true,
        }
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Signal {
    Login(Method),
    Refused,
    /// The account waits the longest wait, until this time.
    Backoff(AccountId, UnixTime),
    /// The account's attempts were stamped in the future, and count anew.
    ClockFault(AccountId),
    MailCapped,
    PepperMissing(AccountId, PepperVersion),
}

impl<T: 'static> Step<T> {
    /// Runs to the end against a synchronous store, with no hasher.
    pub fn drive<S: Store<Key, Record>>(
        self,
        store: &mut S,
        breach: &mut impl FnMut(&BreachRange) -> Option<Vec<u8>>,
        e: &mut impl Entropy,
    ) -> Result<Outcome<T>, S::Error> {
        let mut step = self;
        loop {
            step = match step {
                Step::Load(load) => {
                    let rows = store.load(load.keys(), load.now())?;
                    load.resume(rows, e)
                }
                Step::Commit(commit) => {
                    let result = apply(store, &commit)?;
                    commit.resume(result)
                }
                Step::Fetch(fetch) => match breach(fetch.range()) {
                    Some(body) => fetch.resume(BreachReply::Range(&body), e),
                    None => fetch.resume(BreachReply::Unavailable, e),
                },
                Step::Hash(wait) => wait.resume(HashReply::Unavailable, e),
                Step::Done(outcome) => return Ok(outcome),
            };
        }
    }
}

fn apply<T, S: Store<Key, Record>>(
    store: &mut S,
    commit: &Commit<T>,
) -> Result<Result<Receipt, Conflict<Key>>, S::Error> {
    for _ in 0..REAPPLY.attempts() {
        if let Ok(result) = store.apply(commit.effect(), commit.now()) {
            return Ok(result);
        }
    }
    store.apply(commit.effect(), commit.now())
}

impl<T: 'static> Load<T> {
    pub(crate) fn new(
        domain: Domain,
        keys: Vec<Key>,
        now: UnixTime,
        busy: impl Fn() -> Outcome<T> + Send + Sync + 'static,
        decide: impl Fn(&Rows<Key, Record>, &mut dyn Entropy) -> Next<T> + Send + Sync + 'static,
    ) -> Self {
        Self {
            domain,
            keys,
            now,
            busy: Arc::new(busy),
            decide: Arc::new(decide),
            attempt: 0,
            tidies: false,
            listed: false,
            undo: None,
        }
    }

    pub(crate) fn tidying(self) -> Self {
        Self {
            tidies: true,
            ..self
        }
    }

    pub(crate) fn undoing(
        self,
        undo: impl Fn(Outcome<T>) -> Step<T> + Send + Sync + 'static,
    ) -> Self {
        self.after(Some(Arc::new(undo)))
    }

    pub(crate) fn after(self, undo: Option<Undo<T>>) -> Self {
        let undo = self.undo.or(undo);
        Self { undo, ..self }
    }

    /// The outcome of an operation that is done even if this load fails for good.
    pub fn failed(&self) -> Option<Outcome<T>> {
        self.tidies.then(|| (self.busy)())
    }

    pub(crate) const fn listed(mut self) -> Self {
        self.listed = true;
        self
    }

    pub fn keys(&self) -> &[Key] {
        &self.keys
    }

    pub const fn domain(&self) -> &Domain {
        &self.domain
    }

    pub const fn now(&self) -> UnixTime {
        self.now
    }

    pub fn resume(self, rows: Rows<Key, Record>, e: &mut impl Entropy) -> Step<T> {
        let next = (self.decide)(&rows, e);
        self.advance(next)
    }

    pub(crate) fn advance(self, next: Next<T>) -> Step<T> {
        match next {
            Next::Load(load) => Step::Load(load.after(self.undo)),
            Next::Fetch(range, then) => Step::Fetch(Fetch {
                range,
                then,
                redo: self,
            }),
            Next::Hash(request, then) => Step::Hash(HashWait {
                request,
                then,
                redo: self,
            }),
            Next::Hold(domain, pending) => {
                let loser = loser(pending.effect()).filter(|_| !self.listed).cloned();
                let commit = Commit {
                    domain,
                    pending,
                    redo: self,
                };
                match loser {
                    Some(account) => listed_first(account, commit),
                    None => Step::Commit(commit),
                }
            }
            Next::Done(outcome) => self.refused(outcome),
        }
    }
}

impl<T> Load<T> {
    fn refused(&self, outcome: Outcome<T>) -> Step<T> {
        match &self.undo {
            Some(undo) => undo(outcome),
            None => Step::Done(outcome),
        }
    }
}

impl<T> Commit<T> {
    pub fn effect(&self) -> &Effect<Key, Record> {
        self.pending.effect()
    }

    /// The account that loses something by this effect; once it is applied, the host asks
    /// `Core::untold`.
    pub fn loser(&self) -> Option<&AccountId> {
        loser(self.pending.effect())
    }

    pub(crate) fn busy(&self) -> Busy<T> {
        Arc::clone(&self.redo.busy)
    }

    pub(crate) fn undo(&self) -> Option<Undo<T>> {
        self.redo.undo.clone()
    }

    pub const fn domain(&self) -> &Domain {
        &self.domain
    }

    pub const fn now(&self) -> UnixTime {
        self.redo.now
    }

    /// The outcome of an operation that is done even if this commit fails for good.
    pub fn failed(&self) -> Option<Outcome<T>> {
        self.redo.tidies.then(|| (self.redo.busy)())
    }

    pub fn resume(self, result: Result<Receipt, Conflict<Key>>) -> Step<T> {
        match result {
            Ok(receipt) => match self.pending.settle(receipt) {
                Ok(step) => step,
                Err(_) => Step::Done((self.redo.busy)()),
            },
            Err(_) if self.redo.attempt < REDECIDE => Step::Load(Load {
                attempt: self.redo.attempt.saturating_add(1),
                ..self.redo
            }),
            Err(_) => self.redo.refused((self.redo.busy)()),
        }
    }
}

impl<T: 'static> Fetch<T> {
    pub const fn range(&self) -> &BreachRange {
        &self.range
    }

    pub fn resume(self, reply: BreachReply<'_>, e: &mut impl Entropy) -> Step<T> {
        let next = (self.then)(reply, e);
        self.redo.advance(next)
    }
}

impl<T: 'static> HashWait<T> {
    pub const fn request(&self) -> &HashRequest {
        &self.request
    }

    pub fn resume(self, reply: HashReply, e: &mut impl Entropy) -> Step<T> {
        let Self {
            request,
            then,
            redo,
        } = self;
        drop(request);
        let next = then(reply, e);
        redo.advance(next)
    }
}

impl BreachRange {
    pub(crate) fn new(digits: &str) -> Self {
        Self(digits.to_owned())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<T> Outcome<T> {
    pub(crate) const fn new(verdict: T, followups: Vec<Followup>, signals: Vec<Signal>) -> Self {
        Self {
            verdict,
            followups,
            signals,
        }
    }

    pub const fn verdict(&self) -> &T {
        &self.verdict
    }

    /// The work, in order.
    pub fn followups(&self) -> &[Followup] {
        &self.followups
    }

    pub fn signals(&self) -> &[Signal] {
        &self.signals
    }

    pub fn into_parts(self) -> (T, Vec<Followup>, Vec<Signal>) {
        (self.verdict, self.followups, self.signals)
    }
}

impl Mail {
    pub(crate) const fn new(
        template: MailTemplate,
        to: Email,
        account: AccountId,
        username: Username,
        link: Option<LinkToken>,
    ) -> Self {
        Self {
            template,
            to,
            account,
            username,
            link,
            end: None,
        }
    }

    pub(crate) const fn ending(mut self, end: UnixTime) -> Self {
        self.end = Some(end);
        self
    }

    pub const fn template(&self) -> MailTemplate {
        self.template
    }

    pub const fn to(&self) -> &Email {
        &self.to
    }

    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    pub const fn link(&self) -> Option<&LinkToken> {
        self.link.as_ref()
    }

    pub const fn end(&self) -> Option<UnixTime> {
        self.end
    }
}

impl<T> fmt::Debug for Step<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(load) => f.debug_tuple("Load").field(load).finish(),
            Self::Commit(commit) => f.debug_tuple("Commit").field(commit).finish(),
            Self::Fetch(fetch) => f.debug_tuple("Fetch").field(fetch).finish(),
            Self::Hash(wait) => f.debug_tuple("Hash").field(wait).finish(),
            Self::Done(outcome) => f.debug_tuple("Done").field(outcome).finish(),
        }
    }
}

impl<T> fmt::Debug for Load<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Load")
            .field("domain", &self.domain)
            .field("keys", &self.keys.len())
            .field("attempt", &self.attempt)
            .finish()
    }
}

impl<T> fmt::Debug for Commit<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Commit")
            .field("domain", &self.domain)
            .field("attempt", &self.redo.attempt)
            .finish()
    }
}

impl<T> fmt::Debug for Fetch<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Fetch")
            .field("range", &self.range.0.len())
            .finish()
    }
}

impl<T> fmt::Debug for HashWait<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashWait")
            .field("request", &self.request)
            .finish()
    }
}

impl<T> fmt::Debug for Outcome<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Outcome")
            .field("followups", &self.followups.len())
            .field("signals", &self.signals.len())
            .finish()
    }
}

#[cfg(test)]
mod tests;
