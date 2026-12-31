use std::sync::{Arc, Mutex};

use ident_base::{Builder, Effect, Rows, Slot, UnixTime, Version};
use ident_oidc_provider::{Ended, Group, Sid};

use crate::MAX_SESSIONS;
use crate::account::held_or_absent;
use crate::admin::{Verdict, contended, kept, put};
use crate::audit::{AuditEvent, By};
use crate::config::Core;
use crate::due::listing;
use crate::error::Refusal;
use crate::names::{AccountId, SessionId};
use crate::session::{done, finished, identity_of, read};
use crate::step::{Commit, Load, Step};
use crate::store::{Domain, Key, Record, Row, UntoldRow};

const HAND_ON_SECS: u64 = 600;

impl UntoldRow {
    pub(crate) fn all() -> Self {
        Self {
            all: true,
            ..Self::default()
        }
    }

    pub(crate) fn groups() -> Self {
        Self {
            groups: true,
            ..Self::default()
        }
    }

    pub(crate) fn of(sessions: Vec<SessionId>) -> Self {
        Self {
            sessions,
            ..Self::default()
        }
    }

    pub(crate) fn and(&self, other: &Self) -> Self {
        let mut sessions = self.sessions.clone();
        sessions.extend(other.sessions.iter().cloned());
        sessions.sort();
        sessions.dedup();
        let all = self.all || other.all || sessions.len() > MAX_SESSIONS;
        if all {
            sessions.clear();
        }
        Self {
            all,
            groups: self.groups || other.groups,
            sessions,
        }
    }
}

/// It has no arm for the rest, so that a new event is decided here.
pub(crate) fn lost(event: &AuditEvent, by: &By) -> Option<UntoldRow> {
    match event {
        AuditEvent::LoggedOut | AuditEvent::SessionRevoked => {
            by.session.clone().map(|ended| UntoldRow::of(vec![ended]))
        }
        AuditEvent::SessionsRevoked
        | AuditEvent::Recovered
        | AuditEvent::EmailChanged
        | AuditEvent::Disabled
        | AuditEvent::Deleted => Some(UntoldRow::all()),
        AuditEvent::LoggedIn
        | AuditEvent::PasskeyRemoved
        | AuditEvent::PairSet
        | AuditEvent::PairRemoved
        | AuditEvent::GroupsChanged
        | AuditEvent::EndChanged => by.lost.clone(),
        AuditEvent::SteppedUp
        | AuditEvent::LoginRefused
        | AuditEvent::Invited
        | AuditEvent::Founded
        | AuditEvent::PasskeyAdded
        | AuditEvent::PasskeyRenamed
        | AuditEvent::CodesRenewed
        | AuditEvent::RecoveryCodeUsed
        | AuditEvent::RecoveryMailed
        | AuditEvent::AdminLinkIssued
        | AuditEvent::DeviceLinkIssued
        | AuditEvent::NameChanged
        | AuditEvent::EmailVouched
        | AuditEvent::Enabled
        | AuditEvent::Opened
        | AuditEvent::AllOpened
        | AuditEvent::Witnessed
        | AuditEvent::ServicesChanged
        | AuditEvent::Application(_)
        | AuditEvent::Acted { .. } => by.lost.is_none().then(UntoldRow::default),
    }
}

pub(crate) fn noted(
    builder: Builder<Key, Record>,
    rows: &Rows<Key, Record>,
    account: &AccountId,
    lost: &UntoldRow,
) -> Option<Builder<Key, Record>> {
    let key = Key::Untold(account.clone());
    if *lost == UntoldRow::default() {
        return Some(kept(builder, rows, &key));
    }
    let record = |row| Record::from_row(Row::Untold(row));
    Some(match rows.get(&key)? {
        Slot::Absent => builder.create(key, record(lost.clone()), None),
        Slot::Row(row) => {
            let before = untold_of(row.record().row());
            let next = before.map_or_else(UntoldRow::all, |before| before.and(lost));
            builder.update(key, row, record(next), None)
        }
        _ => {
            let row = rows.unread(&key)?;
            builder.update(key, row, record(UntoldRow::all()), None)
        }
    })
}

pub(crate) const fn untold_of(row: &Row) -> Option<&UntoldRow> {
    match row {
        Row::Untold(untold) => Some(untold),
        _ => None,
    }
}

pub(crate) fn loser(effect: &Effect<Key, Record>) -> Option<&AccountId> {
    effect.puts().find_map(|(key, _, _)| match key {
        Key::Untold(account) => Some(account),
        _ => None,
    })
}

pub(crate) fn listed_first<T: 'static>(account: AccountId, commit: Commit<T>) -> Step<T> {
    let (now, busy, undo) = (commit.now(), commit.busy(), commit.undo());
    let at = now.saturating_add(HAND_ON_SECS).secs();
    let (held, otherwise) = (Mutex::new(Some(commit)), Arc::clone(&busy));
    let then = move || {
        let commit = held.lock().ok().and_then(|mut held| held.take());
        commit.map_or_else(|| Step::Done(otherwise()), Step::Commit)
    };
    Step::Load(listing(account, at, now, 0, busy, Arc::new(then)).after(undo))
}

/// It names a person, so it has no `Debug`.
pub struct Untold {
    account: AccountId,
    version: Version,
    ended: Vec<Ended>,
    open: bool,
}

impl Untold {
    /// Each loss, for `Provider::signed_out`.
    pub fn ended(&self) -> &[Ended] {
        &self.ended
    }

    /// Whether the person can sign in again.
    pub const fn open(&self) -> bool {
        self.open
    }
}

impl Core {
    /// It asks for no session.
    pub fn untold(account: &AccountId, now: UnixTime) -> Step<Verdict<Option<Untold>>> {
        let account = account.clone();
        let (key, owner) = (Key::Untold(account.clone()), Key::Identity(account.clone()));
        Step::Load(Load::new(
            Domain::Account(account.clone()),
            vec![key.clone(), owner.clone()],
            now,
            contended,
            move |rows, _| {
                let (version, lost) = match rows.get(&key) {
                    Some(Slot::Absent) => return done(Ok(None)),
                    Some(Slot::Row(row)) => {
                        let lost = untold_of(row.record().row()).cloned();
                        (row.version(), lost.unwrap_or_else(UntoldRow::all))
                    }
                    _ => match rows.unread(&key) {
                        Some(row) => (row.version(), UntoldRow::all()),
                        None => return done(Err(Refusal::Busy)),
                    },
                };
                let Some(identity) = held_or_absent(read(rows, &owner, identity_of)) else {
                    return done(Err(Refusal::Busy));
                };
                let identity = identity.map(|(_, identity)| identity);
                let groups = identity.map_or_else(Vec::new, |identity| {
                    let named = identity.groups.iter();
                    named.map(|group| Group::parse(group.as_str())).collect()
                });
                let Ok(groups) = groups.into_iter().collect() else {
                    return done(Err(Refusal::Busy));
                };
                let Some(ended) = each(&lost, groups) else {
                    return done(Err(Refusal::Busy));
                };
                done(Ok(Some(Untold {
                    account: account.clone(),
                    version,
                    ended,
                    open: identity.is_some_and(|identity| !identity.standing.stopped(now)),
                })))
            },
        ))
    }

    /// Notes that the applications were told; the host calls it once their notices are stored.
    pub fn told(untold: Untold, now: UnixTime) -> Step<Verdict<()>> {
        let key = Key::Untold(untold.account.clone());
        let domain = Domain::Account(untold.account);
        let version = untold.version;
        Step::Load(Load::new(
            domain.clone(),
            vec![key.clone()],
            now,
            contended,
            move |rows, mut e| {
                let builder = Effect::builder(&mut e);
                let builder = match (rows.get(&key), rows.unread(&key)) {
                    (Some(Slot::Row(row)), _) if row.version() == version => {
                        builder.delete(key.clone(), row)
                    }
                    (_, Some(row)) if row.version() == version => builder.delete(key.clone(), row),
                    _ => return done(Ok(())),
                };
                put(domain.clone(), Some(builder), || {
                    Step::Done(finished(Ok(())))
                })
            },
        ))
    }
}

fn each(lost: &UntoldRow, groups: Vec<Group>) -> Option<Vec<Ended>> {
    if lost.all {
        return Some(vec![Ended::All]);
    }
    let sessions = lost.sessions.iter();
    let mut ended: Vec<Ended> = sessions
        .map(|id| Sid::parse(&id.to_string()).ok().map(Ended::Session))
        .collect::<Option<_>>()?;
    if lost.groups {
        ended.push(Ended::Groups(groups));
    }
    Some(ended)
}
