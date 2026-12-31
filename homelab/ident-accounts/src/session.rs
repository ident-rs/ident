use ident_base::{Builder, Digest, Effect, Entropy, Pending, Rows, Slot, UnixTime};
use ident_factor::Throttle;
use ident_webauthn_rp::CredentialId;

use crate::account::held_or_absent;
use crate::admin::kept;
use crate::audit::{self, AuditEvent, By};
use crate::bounds::SessionBounds;
use crate::browsers::Browsers;
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, BrowserName, Role, SessionId};
use crate::step::{Followup, Load, Mail, MailTemplate, Next, Outcome, Step};
use crate::store::{Domain, Identity, Key, Made, Record, Row, SessionEntry, SessionRow, UntoldRow};
use crate::token::SessionToken;
use crate::untold::noted;
use crate::{FRESH_SECS, MAX_SESSIONS, SESSION_TOUCH_SECS};

#[non_exhaustive]
#[derive(Debug)]
pub enum Visit {
    Anonymous,
    Session(Session),
    /// The store kept changing; the session may well live.
    Busy,
}

#[derive(Debug)]
pub struct Session {
    role: Role,
    context: AuthnContext,
}

/// The statement that somebody logged in, made by a settled login alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthnContext {
    account: AccountId,
    session: SessionId,
    auth_time: UnixTime,
    method: Method,
    epoch: Epoch,
}

#[derive(Debug)]
pub struct LoggedIn {
    token: SessionToken,
    context: AuthnContext,
    absolute: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionInfo {
    id: SessionId,
    created: UnixTime,
    auth_time: UnixTime,
    last_seen: UnixTime,
    method: Method,
    made: Option<Made>,
}

/// A step-up does not change it.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Opener {
    Passkey(CredentialId),
    Pair,
}

/// The generation of an account's sessions, links and grants; raising it ends them all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Epoch(u64);

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Method {
    /// A passkey, its user verified.
    Passkey,
    PasswordTotp,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Acr {
    Mfa,
}

/// A value of the `amr` claim, registered with IANA.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Amr {
    /// A key; from OpenID Connect EAP ACR Values 1.0, and not RFC 8176.
    Pop,
    User,
    Pwd,
    Otp,
    Mfa,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Freshness {
    Fresh,
    Stale,
}

impl Epoch {
    pub const fn get(self) -> u64 {
        self.0
    }

    pub(crate) const fn new(n: u64) -> Self {
        Self(n)
    }
}

impl Method {
    pub const fn amr(self) -> &'static [Amr] {
        match self {
            Self::Passkey => &[Amr::Pop, Amr::User, Amr::Mfa],
            Self::PasswordTotp => &[Amr::Pwd, Amr::Otp, Amr::Mfa],
        }
    }
}

impl Opener {
    pub const fn method(&self) -> Method {
        match self {
            Self::Passkey(_) => Method::Passkey,
            Self::Pair => Method::PasswordTotp,
        }
    }
}

impl Acr {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mfa => "https://ident.rs/acr/mfa",
        }
    }
}

impl Amr {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pop => "pop",
            Self::User => "user",
            Self::Pwd => "pwd",
            Self::Otp => "otp",
            Self::Mfa => "mfa",
        }
    }
}

impl Session {
    pub const fn account(&self) -> &AccountId {
        &self.context.account
    }

    pub const fn id(&self) -> &SessionId {
        &self.context.session
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub const fn context(&self) -> &AuthnContext {
        &self.context
    }
}

impl AuthnContext {
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn session(&self) -> &SessionId {
        &self.session
    }

    pub const fn auth_time(&self) -> UnixTime {
        self.auth_time
    }

    pub const fn method(&self) -> Method {
        self.method
    }

    pub const fn acr(&self) -> Acr {
        Acr::Mfa
    }

    pub const fn amr(&self) -> &'static [Amr] {
        self.method.amr()
    }

    /// The generation of the account at the login.
    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub const fn freshness(&self, now: UnixTime) -> Freshness {
        if fresh(self.auth_time.secs(), now.secs()) {
            Freshness::Fresh
        } else {
            Freshness::Stale
        }
    }
}

pub(crate) const fn fresh(auth_time: u64, now: u64) -> bool {
    auth_time <= now && now <= auth_time.saturating_add(FRESH_SECS)
}

impl LoggedIn {
    pub const fn token(&self) -> &SessionToken {
        &self.token
    }

    pub const fn context(&self) -> &AuthnContext {
        &self.context
    }

    /// The session's life in seconds, for its cookie.
    pub const fn absolute(&self) -> u64 {
        self.absolute
    }
}

impl SessionInfo {
    pub const fn id(&self) -> &SessionId {
        &self.id
    }

    pub const fn created(&self) -> UnixTime {
        self.created
    }

    /// When a login or a step-up last settled in it.
    pub const fn auth_time(&self) -> UnixTime {
        self.auth_time
    }

    /// When it was last used, about.
    pub const fn last_seen(&self) -> UnixTime {
        self.last_seen
    }

    /// The method of that login or step-up.
    pub const fn method(&self) -> Method {
        self.method
    }

    pub fn opener(&self) -> Option<&Opener> {
        self.made.as_ref().map(|made| &made.opener)
    }

    pub fn browser(&self) -> Option<&BrowserName> {
        self.made.as_ref()?.browser.as_ref()
    }
}

impl Core {
    pub fn visit(&self, token: &SessionToken, now: UnixTime) -> Step<Visit> {
        let caller = Caller::of(token, self.config().sessions());
        let keys = vec![caller.identity(), caller.row.clone(), caller.index()];
        Step::Load(ask(
            &caller,
            keys,
            now,
            || Visit::Busy,
            move |rows, caller, mut e| visit_of(rows, caller, now, &mut e),
        ))
    }

    pub fn logout(&self, token: &SessionToken, now: UnixTime) -> Step<Result<(), Refusal>> {
        self.ended(token, true, now)
    }

    /// Ends a session whose place a login took in its browser, with no word in the log.
    pub fn session_replaced(
        &self,
        token: &SessionToken,
        now: UnixTime,
    ) -> Step<Result<(), Refusal>> {
        self.ended(token, false, now)
    }

    fn ended(&self, token: &SessionToken, said: bool, now: UnixTime) -> Step<Result<(), Refusal>> {
        let caller = Caller::of(token, self.config().sessions());
        let mut keys = vec![
            caller.row.clone(),
            caller.index(),
            caller.identity(),
            caller.untold(),
        ];
        keys.extend(said.then(|| caller.head()));
        Step::Load(ask(&caller, keys, now, busy, move |rows, caller, mut e| {
            logout_of(rows, caller, said, now, &mut e)
        }))
    }

    pub fn sessions(
        &self,
        token: &SessionToken,
        now: UnixTime,
    ) -> Step<Result<Vec<SessionInfo>, Refusal>> {
        let caller = Caller::of(token, self.config().sessions());
        let keys = vec![caller.identity(), caller.row.clone(), caller.index()];
        Step::Load(ask(&caller, keys, now, busy, move |rows, caller, _| {
            listing_of(rows, caller, now)
        }))
    }

    pub fn session_revoke(
        &self,
        token: &SessionToken,
        session: &SessionId,
        now: UnixTime,
    ) -> Step<Result<(), Refusal>> {
        let caller = Caller::of(token, self.config().sessions());
        let keys = vec![
            caller.identity(),
            caller.row.clone(),
            caller.index(),
            caller.browsers(),
            caller.head(),
            caller.untold(),
        ];
        let target = session.clone();
        Step::Load(ask(&caller, keys, now, busy, move |rows, caller, mut e| {
            revoke_of(rows, caller, &target, now, &mut e)
        }))
    }

    /// Ends every session and grant of the account, this session too.
    pub fn sessions_end(&self, token: &SessionToken, now: UnixTime) -> Step<Result<(), Refusal>> {
        let caller = Caller::of(token, self.config().sessions());
        let keys = vec![
            caller.identity(),
            caller.row.clone(),
            caller.index(),
            caller.head(),
            caller.untold(),
        ];
        Step::Load(ask(&caller, keys, now, busy, move |rows, caller, mut e| {
            end_of(rows, caller, now, &mut e)
        }))
    }
}

#[derive(Clone)]
pub(crate) struct Caller {
    pub(crate) account: AccountId,
    digest: Digest,
    pub(crate) row: Key,
    bounds: SessionBounds,
}

impl Caller {
    pub(crate) fn of(token: &SessionToken, bounds: SessionBounds) -> Self {
        Self {
            account: token.account().clone(),
            digest: token.digest(),
            row: token.key(),
            bounds,
        }
    }

    fn identity(&self) -> Key {
        Key::Identity(self.account.clone())
    }

    fn index(&self) -> Key {
        Key::Sessions(self.account.clone())
    }

    fn head(&self) -> Key {
        Key::AuditHead(self.account.clone())
    }

    fn untold(&self) -> Key {
        Key::Untold(self.account.clone())
    }

    fn browsers(&self) -> Key {
        Key::Browsers(self.account.clone())
    }
}

pub(crate) type Held<'a, T> = (&'a ident_base::Row<Record>, &'a T);

pub(crate) enum Read<'a, T> {
    Absent,
    Held(Held<'a, T>),
    Unreadable,
}

pub(crate) fn read<'a, T>(
    rows: &'a Rows<Key, Record>,
    key: &Key,
    pick: impl Fn(&'a Row) -> Option<&'a T>,
) -> Read<'a, T> {
    match rows.get(key) {
        Some(Slot::Absent) => Read::Absent,
        Some(Slot::Row(row)) => {
            pick(row.record().row()).map_or(Read::Unreadable, |v| Read::Held((row, v)))
        }
        _ => Read::Unreadable,
    }
}

pub(crate) fn seen<T>(
    builder: Builder<Key, Record>,
    key: Key,
    held: Option<Held<'_, T>>,
) -> Builder<Key, Record> {
    match held {
        Some((row, _)) => builder.expect(key, row),
        None => builder.expect_absent(key),
    }
}

pub(crate) fn placed<T>(
    builder: Builder<Key, Record>,
    key: Key,
    held: Option<Held<'_, T>>,
    next: Row,
) -> Builder<Key, Record> {
    match held {
        Some((row, _)) => builder.update(key, row, Record::from_row(next), None),
        None => builder.create(key, Record::from_row(next), None),
    }
}

pub(crate) const fn identity_of(row: &Row) -> Option<&Identity> {
    match row {
        Row::Identity(identity) => Some(identity),
        _ => None,
    }
}

pub(crate) fn attempts_key(account: &AccountId) -> Key {
    Key::Factor(account.clone(), ident_factor::Key::Attempts)
}

pub(crate) const fn attempts_of(row: &Row) -> Option<&ident_factor::Attempts> {
    match row {
        Row::Factor(ident_factor::Record::Attempts(attempts)) => Some(attempts),
        _ => None,
    }
}

pub(crate) const fn session_of(row: &Row) -> Option<&SessionRow> {
    match row {
        Row::Session(session) => Some(session),
        _ => None,
    }
}

pub(crate) const fn entries_of(row: &Row) -> Option<&Vec<SessionEntry>> {
    match row {
        Row::Sessions(entries) => Some(entries),
        _ => None,
    }
}

pub(crate) struct Live<'a> {
    pub(crate) identity: Held<'a, Identity>,
    pub(crate) session: Held<'a, SessionRow>,
    pub(crate) index: Held<'a, Vec<SessionEntry>>,
}

pub(crate) fn live<'a>(
    identity: &Read<'a, Identity>,
    session: &Read<'a, SessionRow>,
    index: &Read<'a, Vec<SessionEntry>>,
    digest: &Digest,
    bounds: &SessionBounds,
    now: UnixTime,
) -> Option<Live<'a>> {
    let (Read::Held(identity), Read::Held(session), Read::Held(index)) = (identity, session, index)
    else {
        return None;
    };
    let (account, row, entries) = (identity.1, session.1, index.1);
    let listed = entries
        .iter()
        .any(|entry| entry.id == row.id && entry.secret == *digest);
    let inside = now.secs() < bounds.ends(row.method, row.auth_time, row.last_seen);
    (listed && row.epoch == account.epoch && account.standing.active(now) && inside).then_some(
        Live {
            identity: *identity,
            session: *session,
            index: *index,
        },
    )
}

impl Live<'_> {
    pub(crate) fn session(&self, account: &AccountId) -> Session {
        let (identity, row) = (self.identity.1, self.session.1);
        Session {
            role: identity.role,
            context: AuthnContext {
                account: account.clone(),
                session: row.id.clone(),
                auth_time: UnixTime::new(row.auth_time),
                method: row.method,
                epoch: Epoch(row.epoch),
            },
        }
    }
}

struct View<'a> {
    identity: Read<'a, Identity>,
    session: Read<'a, SessionRow>,
    index: Read<'a, Vec<SessionEntry>>,
}

impl<'a> View<'a> {
    fn of(rows: &'a Rows<Key, Record>, caller: &Caller) -> Self {
        Self {
            identity: read(rows, &caller.identity(), identity_of),
            session: read(rows, &caller.row, session_of),
            index: read(rows, &caller.index(), entries_of),
        }
    }

    fn live(&self, caller: &Caller, now: UnixTime) -> Option<Live<'a>> {
        live(
            &self.identity,
            &self.session,
            &self.index,
            &caller.digest,
            &caller.bounds,
            now,
        )
    }
}

pub(crate) fn is_live(rows: &Rows<Key, Record>, caller: &Caller, now: UnixTime) -> bool {
    View::of(rows, caller).live(caller, now).is_some()
}

fn unthrottled(
    effect: Effect<Key, Record>,
    rows: &Rows<Key, Record>,
    account: &AccountId,
    mut e: &mut impl Entropy,
) -> Result<Effect<Key, Record>, Refusal> {
    let key = attempts_key(account);
    let reset = match read(rows, &key, attempts_of) {
        Read::Held((seen, attempts)) => {
            let row = ident_base::Row::new(attempts, seen.version());
            Throttle::reset(row, &mut e).lift(
                |key| Key::Factor(account.clone(), key),
                |record| Record::from_row(Row::Factor(record)),
            )
        }
        Read::Absent => Effect::builder(e).expect_absent(key).build(),
        Read::Unreadable => return Err(Refusal::Busy),
    };
    reset
        .and_then(|reset| effect.merge(reset))
        .map_err(|_| Refusal::Busy)
}

fn expiry(row: &SessionRow, bounds: &SessionBounds) -> UnixTime {
    UnixTime::new(bounds.ends(row.method, row.auth_time, row.last_seen))
}

pub(crate) fn finished<T>(verdict: T) -> Outcome<T> {
    Outcome::new(verdict, Vec::new(), Vec::new())
}

pub(crate) fn done<T>(verdict: T) -> Next<T> {
    Next::Done(finished(verdict))
}

const fn busy<T>() -> Result<T, Refusal> {
    Err(Refusal::Busy)
}

fn ask<T: 'static>(
    caller: &Caller,
    keys: Vec<Key>,
    now: UnixTime,
    busy: fn() -> T,
    decide: impl Fn(&Rows<Key, Record>, &Caller, &mut dyn Entropy) -> Next<T> + Send + Sync + 'static,
) -> Load<T> {
    let own = caller.clone();
    Load::new(
        Domain::Account(caller.account.clone()),
        keys,
        now,
        move || finished(busy()),
        move |rows, e| decide(rows, &own, e),
    )
}

fn write<T: Send + 'static>(
    account: &AccountId,
    effect: Option<Effect<Key, Record>>,
    verdict: T,
    busy: T,
) -> Next<T> {
    match effect {
        Some(effect) => Next::commit(Domain::Account(account.clone()), effect, move || {
            Step::Done(finished(verdict))
        }),
        None => done(busy),
    }
}

fn visit_of(
    rows: &Rows<Key, Record>,
    caller: &Caller,
    now: UnixTime,
    e: &mut impl Entropy,
) -> Next<Visit> {
    let Some(live) = View::of(rows, caller).live(caller, now) else {
        return done(Visit::Anonymous);
    };
    let (seen, row) = (live.session(&caller.account), live.session.1);
    if now.secs().saturating_sub(row.last_seen) <= SESSION_TOUCH_SECS {
        return done(Visit::Session(seen));
    }
    let touched = SessionRow {
        last_seen: now.secs(),
        ..row.clone()
    };
    let index = live
        .index
        .1
        .iter()
        .map(|entry| SessionEntry {
            last_seen: if entry.id == row.id {
                now.secs()
            } else {
                entry.last_seen
            },
            ..entry.clone()
        })
        .collect();
    let expires = expiry(&touched, &caller.bounds);
    let effect = Effect::builder(e)
        .update(
            caller.row.clone(),
            live.session.0,
            Record::from_row(Row::Session(touched)),
            Some(expires),
        )
        .update(
            caller.index(),
            live.index.0,
            Record::from_row(Row::Sessions(index)),
            None,
        )
        .expect(caller.identity(), live.identity.0)
        .build()
        .ok();
    write(&caller.account, effect, Visit::Session(seen), Visit::Busy)
}

fn index_without(
    builder: Builder<Key, Record>,
    caller: &Caller,
    index: &Read<'_, Vec<SessionEntry>>,
    id: &SessionId,
) -> Option<Builder<Key, Record>> {
    match index {
        Read::Held((seen, entries)) => {
            let kept = entries
                .iter()
                .filter(|entry| entry.id != *id)
                .cloned()
                .collect();
            Some(builder.update(
                caller.index(),
                seen,
                Record::from_row(Row::Sessions(kept)),
                None,
            ))
        }
        Read::Absent => Some(builder.expect_absent(caller.index())),
        Read::Unreadable => None,
    }
}

fn logout_of(
    rows: &Rows<Key, Record>,
    caller: &Caller,
    said: bool,
    now: UnixTime,
    e: &mut impl Entropy,
) -> Next<Result<(), Refusal>> {
    match read(rows, &caller.row, session_of) {
        Read::Absent => done(Ok(())),
        Read::Unreadable => done(busy()),
        Read::Held((seen, row)) => {
            let index = read(rows, &caller.index(), entries_of);
            let builder = kept(Effect::builder(e), rows, &caller.identity());
            let effect = index_without(
                builder.delete(caller.row.clone(), seen),
                caller,
                &index,
                &row.id,
            )
            .and_then(|b| {
                if !said {
                    let lost = UntoldRow::of(vec![row.id.clone()]);
                    return noted(b, rows, &caller.account, &lost);
                }
                audit::append(
                    b,
                    rows,
                    &caller.account,
                    &caller.account,
                    now,
                    AuditEvent::LoggedOut,
                    Some(row.id.clone()),
                )
            })
            .and_then(|b| b.build().ok());
            write(&caller.account, effect, Ok(()), busy())
        }
    }
}

pub(crate) fn info(row: &SessionRow) -> SessionInfo {
    SessionInfo {
        id: row.id.clone(),
        created: UnixTime::new(row.created),
        auth_time: UnixTime::new(row.auth_time),
        last_seen: UnixTime::new(row.last_seen),
        method: row.method,
        made: row.made.clone(),
    }
}

fn listing_of(
    rows: &Rows<Key, Record>,
    caller: &Caller,
    now: UnixTime,
) -> Next<Result<Vec<SessionInfo>, Refusal>> {
    let Some(live) = View::of(rows, caller).live(caller, now) else {
        return done(Err(Refusal::Anonymous));
    };
    let mut keys = vec![caller.identity(), caller.row.clone(), caller.index()];
    keys.extend(
        live.index
            .1
            .iter()
            .filter(|entry| entry.secret != caller.digest)
            .map(|entry| Key::Session(caller.account.clone(), entry.secret)),
    );
    Next::Load(ask(caller, keys, now, busy, move |rows, caller, _| {
        listed_of(rows, caller, now)
    }))
}

fn listed_of(
    rows: &Rows<Key, Record>,
    caller: &Caller,
    now: UnixTime,
) -> Next<Result<Vec<SessionInfo>, Refusal>> {
    let view = View::of(rows, caller);
    let Some(own) = view.live(caller, now) else {
        return done(Err(Refusal::Anonymous));
    };
    let listed = own
        .index
        .1
        .iter()
        .filter_map(|entry| {
            let session = read(
                rows,
                &Key::Session(caller.account.clone(), entry.secret),
                session_of,
            );
            live(
                &view.identity,
                &session,
                &view.index,
                &entry.secret,
                &caller.bounds,
                now,
            )
            .map(|found| info(found.session.1))
        })
        .collect();
    done(Ok(listed))
}

pub(crate) fn forgotten(
    rows: &Rows<Key, Record>,
    builder: Builder<Key, Record>,
    browsers: Key,
    ended: &[SessionId],
) -> Builder<Key, Record> {
    let known = Browsers::of(rows, &browsers);
    match known.without(ended) {
        Some(left) => known.placed(builder, browsers, left),
        None => known.kept(builder, browsers),
    }
}

fn revoke_of(
    rows: &Rows<Key, Record>,
    caller: &Caller,
    target: &SessionId,
    now: UnixTime,
    e: &mut impl Entropy,
) -> Next<Result<(), Refusal>> {
    let view = View::of(rows, caller);
    let Some(live) = view.live(caller, now) else {
        return done(Err(Refusal::Anonymous));
    };
    if !live.index.1.iter().any(|entry| entry.id == *target) {
        return done(Err(Refusal::Missing));
    }
    let builder = Effect::builder(e).expect(caller.identity(), live.identity.0);
    let builder = if live.session.1.id == *target {
        builder.delete(caller.row.clone(), live.session.0)
    } else {
        builder.expect(caller.row.clone(), live.session.0)
    };
    let builder = forgotten(
        rows,
        builder,
        caller.browsers(),
        std::slice::from_ref(target),
    );
    let effect = index_without(builder, caller, &view.index, target)
        .and_then(|b| {
            audit::append(
                b,
                rows,
                &caller.account,
                &caller.account,
                now,
                AuditEvent::SessionRevoked,
                Some(target.clone()),
            )
        })
        .and_then(|b| b.build().ok());
    write(&caller.account, effect, Ok(()), busy())
}

fn end_of(
    rows: &Rows<Key, Record>,
    caller: &Caller,
    now: UnixTime,
    e: &mut impl Entropy,
) -> Next<Result<(), Refusal>> {
    let Some(live) = View::of(rows, caller).live(caller, now) else {
        return done(Err(Refusal::Anonymous));
    };
    let Some(epoch) = live.identity.1.epoch.checked_add(1) else {
        return done(busy());
    };
    let raised = Identity {
        epoch,
        ..live.identity.1.clone()
    };
    let effect = audit::append(
        Effect::builder(e)
            .update(
                caller.identity(),
                live.identity.0,
                Record::from_row(Row::Identity(raised)),
                None,
            )
            .delete(caller.row.clone(), live.session.0)
            .update(
                caller.index(),
                live.index.0,
                Record::from_row(Row::Sessions(Vec::new())),
                None,
            ),
        rows,
        &caller.account,
        &caller.account,
        now,
        AuditEvent::SessionsRevoked,
        Some(live.session.1.id.clone()),
    )
    .and_then(|b| b.build().ok());
    write(&caller.account, effect, Ok(()), busy())
}

pub(crate) struct Entrance<'a> {
    pub(crate) account: &'a AccountId,
    pub(crate) made: Made,
    pub(crate) browser: Digest,
    pub(crate) bounds: &'a SessionBounds,
    pub(crate) now: UnixTime,
}

pub(crate) fn begin<V>(
    rows: &Rows<Key, Record>,
    entrance: Entrance<'_>,
    e: &mut impl Entropy,
    then: impl FnOnce(LoggedIn, Vec<Followup>) -> V,
) -> Result<Pending<V, Key, Record>, Refusal> {
    let Entrance {
        account,
        made,
        browser,
        bounds,
        now,
    } = entrance;
    let Read::Held((seen, identity)) = read(rows, &Key::Identity(account.clone()), identity_of)
    else {
        return Err(Refusal::Rejected);
    };
    if !identity.standing.active(now) {
        return Err(Refusal::Rejected);
    }
    let index = held_or_absent(read(rows, &Key::Sessions(account.clone()), entries_of))
        .ok_or(Refusal::Busy)?;
    let browsers = Key::Browsers(account.clone());
    let known = Browsers::of(rows, &browsers);
    let mut entries = index.map_or_else(Vec::new, |(_, listed)| listed.clone());
    let mut bytes = [0; 16];
    e.fill(&mut bytes);
    let id = SessionId::from_bytes(bytes);
    let token = SessionToken::mint(account.clone(), e);
    let method = made.opener.method();
    let row = SessionRow {
        id: id.clone(),
        method,
        created: now.secs(),
        auth_time: now.secs(),
        last_seen: now.secs(),
        epoch: identity.epoch,
        made: Some(made),
    };
    let mut ended = Vec::new();
    while entries.len() >= MAX_SESSIONS {
        let oldest = entries
            .iter()
            .enumerate()
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(at, _)| at);
        let oldest = oldest.map(|at| entries.remove(at)).ok_or(Refusal::Busy)?;
        if !bounds.idled(oldest.last_seen, now) {
            ended.push(oldest.id);
        }
    }
    entries.push(SessionEntry {
        id: id.clone(),
        secret: token.digest(),
        last_seen: now.secs(),
    });
    let builder = Effect::builder(e)
        .create(
            token.key(),
            Record::from_row(Row::Session(row.clone())),
            Some(expiry(&row, bounds)),
        )
        .expect(Key::Identity(account.clone()), seen);
    let sessions = Key::Sessions(account.clone());
    let (left, new) = known.entered(identity.epoch, browser, &entries, now);
    let builder = placed(builder, sessions, index, Row::Sessions(entries));
    let builder = known.placed(builder, browsers, left);
    let by = By {
        actor: Some(account.clone()),
        session: Some(id.clone()),
        client: None,
        lost: Some(UntoldRow::of(ended)),
    };
    let effect = audit::append_by(builder, rows, account, by, now, AuditEvent::LoggedIn)
        .and_then(|b| b.build().ok())
        .ok_or(Refusal::Busy)?;
    let effect = unthrottled(effect, rows, account, e)?;
    let context = AuthnContext {
        account: account.clone(),
        session: id,
        auth_time: now,
        method,
        epoch: Epoch(identity.epoch),
    };
    let login = LoggedIn {
        token,
        context,
        absolute: bounds.absolute(method),
    };
    let told = new.then(|| {
        Followup::Mail(Mail::new(
            MailTemplate::NewBrowser,
            identity.email.clone(),
            account.clone(),
            identity.username.clone(),
            None,
        ))
    });
    Ok(Pending::new(
        then(login, told.into_iter().collect()),
        effect,
    ))
}

pub(crate) fn renew<V>(
    rows: &Rows<Key, Record>,
    caller: &Caller,
    method: Method,
    now: UnixTime,
    e: &mut impl Entropy,
    then: impl FnOnce(LoggedIn, Vec<Followup>) -> V,
) -> Result<Pending<V, Key, Record>, Refusal> {
    let Some(live) = View::of(rows, caller).live(caller, now) else {
        return Err(Refusal::Anonymous);
    };
    let token = SessionToken::mint(caller.account.clone(), e);
    let stored = live.session.1;
    let row = SessionRow {
        method,
        auth_time: now.secs(),
        last_seen: now.secs(),
        ..stored.clone()
    };
    let entries = live
        .index
        .1
        .iter()
        .map(|entry| {
            if entry.id == row.id {
                SessionEntry {
                    id: row.id.clone(),
                    secret: token.digest(),
                    last_seen: now.secs(),
                }
            } else {
                entry.clone()
            }
        })
        .collect();
    let effect = Effect::builder(e)
        .delete(caller.row.clone(), live.session.0)
        .create(
            token.key(),
            Record::from_row(Row::Session(row.clone())),
            Some(expiry(&row, &caller.bounds)),
        )
        .expect(caller.identity(), live.identity.0)
        .update(
            caller.index(),
            live.index.0,
            Record::from_row(Row::Sessions(entries)),
            None,
        );
    let effect = audit::append(
        effect,
        rows,
        &caller.account,
        &caller.account,
        now,
        AuditEvent::SteppedUp,
        Some(row.id.clone()),
    )
    .and_then(|b| b.build().ok())
    .ok_or(Refusal::Busy)?;
    let effect = unthrottled(effect, rows, &caller.account, e)?;
    let context = AuthnContext {
        account: caller.account.clone(),
        session: row.id.clone(),
        auth_time: now,
        method,
        epoch: Epoch(row.epoch),
    };
    let login = LoggedIn {
        token,
        context,
        absolute: caller.bounds.absolute(method),
    };
    Ok(Pending::new(then(login, Vec::new()), effect))
}

#[cfg(test)]
mod tests;
