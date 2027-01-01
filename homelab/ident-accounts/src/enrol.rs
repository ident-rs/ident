mod ceremony;
mod door;
mod grant;

use std::sync::Arc;

use ident_base::{BrowserBinding, Rows, UnixTime};
use ident_factor::RecoveryCode;
use ident_webauthn_rp::CreationOptions;

use crate::ENROL_SECS;
use crate::account::passkeys_of;
use crate::bounds::SessionBounds;
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, Email, FullName, Username};
use crate::session::{
    Method, Read, done, entries_of, finished, identity_of, live, read, session_of,
};
use crate::step::{Load, Step};
use crate::store::{CodesRow, Domain, EnrolmentRow, Identity, Key, PasskeyEntry, Record, Row};
use crate::token::{BrowserToken, EnrolToken};
use door::{lapsed, link_of, standings};

pub(crate) use door::{admin_link_of, invitation_end, opening};
pub(crate) use grant::{Grant, granted, issuing};

pub(crate) type Completed = Result<Enrolled, Refusal>;

#[derive(Debug)]
pub struct Enrolment {
    token: EnrolToken,
    cause: Cause,
    recovers: bool,
    username: Username,
    until: Option<UnixTime>,
}

impl Enrolment {
    pub const fn token(&self) -> &EnrolToken {
        &self.token
    }

    pub const fn cause(&self) -> Cause {
        self.cause
    }

    /// Whether it recovers an account that somebody has signed in to, so that `Older` counts.
    pub const fn recovers(&self) -> bool {
        self.recovers
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    /// When the link that opened it runs out.
    pub const fn until(&self) -> Option<UnixTime> {
        self.until
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Cause {
    Setup,
    Invite,
    RecoveryCode,
    AdminLink,
    EmailLink,
    Session,
    Device,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Older {
    Removed,
    /// They stay, but for a password in whose place a new one is set.
    Kept,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Before {
    older: Older,
    passkeys: usize,
    pair: bool,
}

impl Before {
    pub const fn older(&self) -> Older {
        self.older
    }

    pub const fn passkeys(&self) -> usize {
        self.passkeys
    }

    pub const fn pair(&self) -> bool {
        self.pair
    }
}

/// What an open enrolment is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrolling {
    cause: Cause,
    recovers: bool,
    username: Username,
}

impl Enrolling {
    pub const fn cause(&self) -> Cause {
        self.cause
    }

    pub const fn recovers(&self) -> bool {
        self.recovers
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }
}

impl Core {
    /// Whoever holds both tokens may ask. It changes nothing, and a finish looks again.
    pub fn enrolling(
        &self,
        enrol: &EnrolToken,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Result<Enrolling, Refusal>> {
        let seen = Seen::of(enrol, self.config().sessions());
        let (domain, binding) = (Domain::Account(enrol.account().clone()), browser.binding());
        let keys = seen.entry();
        let busy = || finished(Err(Refusal::Busy));
        Step::Load(Load::new(domain, keys, now, busy, move |rows, _| {
            done(open(rows, &seen, &binding, now).map(|open| Enrolling {
                cause: open.enrolment.1.cause,
                recovers: open.recovers(now),
                username: open.identity.1.username.clone(),
            }))
        }))
    }
}

#[derive(Clone, Debug)]
pub struct Founder {
    username: Username,
    email: Email,
    name: FullName,
}

impl Founder {
    pub const fn new(username: Username, email: Email, name: FullName) -> Self {
        Self {
            username,
            email,
            name,
        }
    }
}

#[derive(Debug)]
pub struct PasskeyOffer(CreationOptions);

impl PasskeyOffer {
    pub const fn options(&self) -> &CreationOptions {
        &self.0
    }
}

pub(crate) struct Seen {
    pub(crate) enrolment: Key,
    pub(crate) identity: Key,
    pub(crate) codes: Key,
    listed: Key,
    bounds: SessionBounds,
}

impl Seen {
    pub(crate) fn of(enrol: &EnrolToken, bounds: SessionBounds) -> Self {
        let account = enrol.account();
        Self {
            enrolment: enrol.key(),
            identity: Key::Identity(account.clone()),
            codes: Key::Codes(account.clone()),
            listed: Key::PasskeysOf(account.clone()),
            bounds,
        }
    }

    pub(crate) fn entry(&self) -> Vec<Key> {
        vec![
            self.enrolment.clone(),
            self.identity.clone(),
            self.codes.clone(),
        ]
    }

    fn keys(&self) -> Vec<Key> {
        let mut keys = self.entry();
        keys.insert(2, self.listed.clone());
        keys
    }
}

const fn enrolment_of(row: &Row) -> Option<&EnrolmentRow> {
    match row {
        Row::Enrolment(enrolment) => Some(enrolment),
        _ => None,
    }
}

pub(crate) struct Open<'a> {
    pub(crate) enrolment: (&'a ident_base::Row<Record>, &'a EnrolmentRow),
    pub(crate) identity: (&'a ident_base::Row<Record>, &'a Identity),
}

impl Open<'_> {
    fn recovers(&self, now: UnixTime) -> bool {
        recovering(self.enrolment.1.cause, self.identity.1, now)
    }

    fn removes(&self, older: Older, now: UnixTime) -> bool {
        self.recovers(now) && older == Older::Removed
    }
}

type Listed<'a> = (Option<&'a ident_base::Row<Record>>, &'a [PasskeyEntry]);

fn open_list<'a>(
    rows: &'a Rows<Key, Record>,
    seen: &Seen,
    binding: &BrowserBinding,
    now: UnixTime,
) -> Result<(Open<'a>, Listed<'a>), Refusal> {
    let (listed, entries): Listed<'_> = match read(rows, &seen.listed, passkeys_of) {
        Read::Unreadable => return Err(Refusal::Busy),
        Read::Held((held, entries)) => (Some(held), entries),
        Read::Absent => (None, &[]),
    };
    let open = open(rows, seen, binding, now)?;
    Ok((open, (listed, entries)))
}

pub(crate) fn open<'a>(
    rows: &'a Rows<Key, Record>,
    seen: &Seen,
    binding: &BrowserBinding,
    now: UnixTime,
) -> Result<Open<'a>, Refusal> {
    let enrolment = read(rows, &seen.enrolment, enrolment_of);
    let identity = read(rows, &seen.identity, identity_of);
    let (Read::Held(enrolment), Read::Held(identity)) = (&enrolment, &identity) else {
        return Err(match (&enrolment, &identity) {
            (Read::Unreadable, _) | (_, Read::Unreadable) => Refusal::Busy,
            _ => Refusal::Gone,
        });
    };
    let (&(enrolment_row, row), &(identity_row, identity)) = (enrolment, identity);
    if !row.browser.ct_eq(&binding.digest()) {
        return Err(Refusal::Gone);
    }
    if now.secs() >= row.opened.saturating_add(ENROL_SECS) {
        return Err(Refusal::Gone);
    }
    if identity.standing.stopped(now) {
        return Err(Refusal::Gone);
    }
    if identity.epoch != row.epoch {
        return Err(Refusal::Gone);
    }
    if row.cause == Cause::RecoveryCode {
        // every code of a new set is another
        match read(rows, &seen.codes, codes_of) {
            Read::Unreadable => return Err(Refusal::Busy),
            Read::Held((_, listed))
                if listed.digests.iter().all(|code| row.rest.contains(code)) => {}
            Read::Held(_) | Read::Absent => return Err(Refusal::Gone),
        }
    }
    Ok(Open {
        enrolment: (enrolment_row, row),
        identity: (identity_row, identity),
    })
}

pub(crate) enum Opener<'a> {
    Unread(Vec<Key>),
    Holds(Vec<(Key, &'a ident_base::Row<Record>)>),
}

pub(crate) fn opener<'a>(
    rows: &'a Rows<Key, Record>,
    open: &Open<'a>,
    account: &AccountId,
    seen: &Seen,
    now: UnixTime,
) -> Result<Opener<'a>, Refusal> {
    let row = open.enrolment.1;
    if row.cause != Cause::Session {
        return Ok(Opener::Holds(Vec::new()));
    }
    let digest = row.opener.ok_or(Refusal::Gone)?;
    let held = Key::Session(account.clone(), digest);
    let index = Key::Sessions(account.clone());
    if rows.get(&held).is_none() {
        return Ok(Opener::Unread(vec![held, index]));
    }
    let session = read(rows, &held, session_of);
    let entries = read(rows, &index, entries_of);
    if matches!(session, Read::Unreadable) || matches!(entries, Read::Unreadable) {
        return Err(Refusal::Busy);
    }
    let identity = Read::Held(open.identity);
    let live =
        live(&identity, &session, &entries, &digest, &seen.bounds, now).ok_or(Refusal::Gone)?;
    Ok(Opener::Holds(vec![
        (held, live.session.0),
        (index, live.index.0),
    ]))
}

/// The rows still to be read to say whether the link that opened the enrolment counts, none when it does or there was no link.
pub(crate) fn link_holds(
    rows: &Rows<Key, Record>,
    open: &Open<'_>,
    account: &AccountId,
    now: UnixTime,
) -> Result<Vec<Key>, Refusal> {
    let row = open.enrolment.1;
    let Some(digest) = row.opener.filter(|_| row.cause != Cause::Session) else {
        return Ok(Vec::new());
    };
    let key = Key::Link(account.clone(), digest);
    let mut keys = standings(account, row.cause);
    keys.push(key.clone());
    if keys.iter().any(|key| rows.get(key).is_none()) {
        return Ok(keys);
    }
    let refusal = match read(rows, &key, link_of) {
        Read::Unreadable => Some(Refusal::Busy),
        Read::Absent => Some(Refusal::Gone),
        Read::Held((_, link)) => lapsed(rows, account, &digest, link, open.identity.1, now),
    };
    refusal.map_or(Ok(Vec::new()), Err)
}

pub(crate) const fn codes_of(row: &Row) -> Option<&CodesRow> {
    match row {
        Row::Codes(codes) => Some(codes),
        _ => None,
    }
}

const fn recovering(cause: Cause, identity: &Identity, now: UnixTime) -> bool {
    matches!(
        cause,
        Cause::RecoveryCode | Cause::AdminLink | Cause::EmailLink
    ) && identity.standing.active(now)
}

#[derive(Debug)]
pub struct Enrolled {
    account: AccountId,
    method: Method,
    codes: Option<Arc<Vec<RecoveryCode>>>,
    before: Option<Before>,
}

impl Enrolled {
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn method(&self) -> Method {
        self.method
    }

    /// The new recovery codes, shown once.
    pub fn codes(&self) -> Option<&[RecoveryCode]> {
        self.codes.as_deref().map(Vec::as_slice)
    }

    pub const fn before(&self) -> Option<Before> {
        self.before
    }
}

#[cfg(test)]
mod tests;
