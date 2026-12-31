use ident_base::{Builder, Rows, UnixTime};

use crate::account::{Actor, acting_guard, held_or_absent, lived, seat};
use crate::admin::{Verdict, contended, put};
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, Relying, SessionId};
use crate::session::{AuthnContext, Freshness, Read, done, finished, placed, read};
use crate::step::{Load, Next, Step};
use crate::store::{AuditRow, Domain, Key, Record, Row, UntoldRow};
use crate::token::SessionToken;
use crate::untold::{lost, noted};
use crate::{AUDIT_PAGE, AUDIT_SECS};

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AuditEvent {
    LoggedIn,
    LoginRefused,
    SteppedUp,
    LoggedOut,
    SessionRevoked,
    SessionsRevoked,
    Invited,
    Founded,
    PasskeyAdded,
    PasskeyRenamed,
    PasskeyRemoved,
    PairSet,
    PairRemoved,
    CodesRenewed,
    RecoveryCodeUsed,
    RecoveryMailed,
    AdminLinkIssued,
    DeviceLinkIssued,
    Recovered,
    EmailChanged,
    NameChanged,
    EmailVouched,
    GroupsChanged,
    EndChanged,
    Disabled,
    Enabled,
    Opened,
    /// This admin set out to open every held account of a page.
    AllOpened,
    Deleted,
    /// A relying party was given a fresh login.
    Witnessed,
    /// This admin set out to change the services.
    ServicesChanged,
    /// This admin set out to do this to an application.
    Application(ApplicationAction),
    /// This admin set out to do this to an account.
    Acted {
        target: AccountId,
        action: AdminAction,
    },
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdminAction {
    Invited,
    AdminLinkIssued,
    Disabled,
    Enabled,
    Deleted,
    GroupsChanged,
    EmailChanged,
    SessionsRevoked,
    EndChanged,
    NameChanged,
    EmailVouched,
    Opened,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApplicationAction {
    Added,
    Changed,
    SecretRenewed,
    Removed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditEntry(AuditRow);

impl AuditEntry {
    pub const fn at(&self) -> UnixTime {
        UnixTime::new(self.0.at)
    }

    pub const fn event(&self) -> &AuditEvent {
        &self.0.event
    }

    /// None for the operator's command.
    pub const fn actor(&self) -> Option<&AccountId> {
        self.0.actor.as_ref()
    }

    pub const fn session(&self) -> Option<&SessionId> {
        self.0.session.as_ref()
    }

    pub const fn client(&self) -> Option<&Relying> {
        self.0.client.as_ref()
    }
}

/// Newest first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuditPage {
    entries: Vec<AuditEntry>,
    older: Option<AuditCursor>,
}

impl AuditPage {
    pub fn entries(&self) -> &[AuditEntry] {
        &self.entries
    }

    pub const fn older(&self) -> Option<AuditCursor> {
        self.older
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct AuditCursor(Option<u64>);

impl AuditCursor {
    pub const fn newest() -> Self {
        Self(None)
    }

    pub const fn before(row: u64) -> Self {
        Self(Some(row))
    }

    pub const fn number(self) -> Option<u64> {
        self.0
    }
}

impl Core {
    pub fn audit(
        &self,
        token: &SessionToken,
        target: &AccountId,
        from: AuditCursor,
        now: UnixTime,
    ) -> Step<Verdict<AuditPage>> {
        let target = target.clone();
        self.look(token, now, move |_| heading(target.clone(), from, now))
    }

    /// A fresh login for a relying party, once it is in the log.
    pub fn witness(
        &self,
        token: &SessionToken,
        client: &Relying,
        now: UnixTime,
    ) -> Step<Verdict<AuthnContext>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let client = client.clone();
        let mut keys = seat(&actor);
        keys.push(Key::AuditHead(actor.account.clone()));
        let domain = Domain::Account(actor.account.clone());
        Step::Load(Load::new(domain.clone(), keys, now, contended, {
            move |rows, mut e| {
                let Some(live) = lived(rows, &actor) else {
                    return done(Err(Refusal::Anonymous));
                };
                let context = live.session(&actor.account).context().clone();
                if context.freshness(now) != Freshness::Fresh {
                    return done(Err(Refusal::StepUp));
                }
                let by = By {
                    actor: Some(actor.account.clone()),
                    session: Some(live.session.1.id.clone()),
                    client: Some(client.clone()),
                    lost: None,
                };
                let builder = acting_guard(&mut e, &actor, &live);
                let event = AuditEvent::Witnessed;
                let builder = append_by(builder, rows, &actor.account, by, now, event);
                put(domain.clone(), builder, move || {
                    Step::Done(finished(Ok(context)))
                })
            }
        }))
    }
}

const fn head_of(row: &Row) -> Option<&u64> {
    match row {
        Row::AuditHead(next) => Some(next),
        _ => None,
    }
}

const fn audit_of(row: &Row) -> Option<&AuditRow> {
    match row {
        Row::Audit(row) => Some(row),
        _ => None,
    }
}

fn heading(target: AccountId, from: AuditCursor, now: UnixTime) -> Load<Verdict<AuditPage>> {
    let head = Key::AuditHead(target.clone());
    let (domain, keys) = (Domain::Account(target.clone()), vec![head.clone()]);
    Load::new(domain, keys, now, contended, move |rows, _| {
        match read(rows, &head, head_of) {
            Read::Held((_, next)) => {
                let end = from.0.map_or(*next, |from| from.min(*next));
                Next::Load(paging(target.clone(), end, now))
            }
            Read::Absent => done(Err(Refusal::Missing)),
            Read::Unreadable => done(Err(Refusal::Busy)),
        }
    })
}

fn paging(target: AccountId, end: u64, now: UnixTime) -> Load<Verdict<AuditPage>> {
    let keys: Vec<Key> = (0..end)
        .rev()
        .take(AUDIT_PAGE.saturating_add(1))
        .map(|at| Key::Audit(target.clone(), at))
        .collect();
    let (domain, mine) = (Domain::Account(target), keys.clone());
    Load::new(domain, keys, now, contended, move |rows, _| {
        let mut entries = Vec::new();
        for key in &mine {
            match read(rows, key, audit_of) {
                Read::Held((_, row)) => entries.push(AuditEntry(row.clone())),
                Read::Absent => break,
                Read::Unreadable => return done(Err(Refusal::Busy)),
            }
        }
        let more = entries.len() > AUDIT_PAGE;
        entries.truncate(AUDIT_PAGE);
        let page = u64::try_from(AUDIT_PAGE).unwrap_or(u64::MAX);
        done(Ok(AuditPage {
            entries,
            older: more.then(|| AuditCursor(Some(end.saturating_sub(page)))),
        }))
    })
}

#[derive(Clone, Debug, Default)]
pub(crate) struct By {
    pub(crate) actor: Option<AccountId>,
    pub(crate) session: Option<SessionId>,
    pub(crate) client: Option<Relying>,
    pub(crate) lost: Option<UntoldRow>,
}

pub(crate) fn append(
    builder: Builder<Key, Record>,
    rows: &Rows<Key, Record>,
    account: &AccountId,
    actor: &AccountId,
    now: UnixTime,
    event: AuditEvent,
    session: Option<SessionId>,
) -> Option<Builder<Key, Record>> {
    let by = By {
        actor: Some(actor.clone()),
        session,
        client: None,
        lost: None,
    };
    append_by(builder, rows, account, by, now, event)
}

pub(crate) fn append_by(
    builder: Builder<Key, Record>,
    rows: &Rows<Key, Record>,
    account: &AccountId,
    by: By,
    now: UnixTime,
    event: AuditEvent,
) -> Option<Builder<Key, Record>> {
    append_all(builder, rows, account, &by, now, [event])
}

pub(crate) fn append_all(
    mut builder: Builder<Key, Record>,
    rows: &Rows<Key, Record>,
    account: &AccountId,
    by: &By,
    now: UnixTime,
    events: impl IntoIterator<Item = AuditEvent>,
) -> Option<Builder<Key, Record>> {
    let head = Key::AuditHead(account.clone());
    let held = held_or_absent(read(rows, &head, head_of))?;
    let mut at = held.map_or(0, |(_, next)| *next);
    let mut gone = UntoldRow::default();
    for event in events {
        gone = gone.and(&lost(&event, by)?);
        let entry = Record::from_row(Row::Audit(AuditRow {
            at: now.secs(),
            event,
            actor: by.actor.clone(),
            session: by.session.clone(),
            client: by.client.clone(),
        }));
        let end = Some(now.saturating_add(AUDIT_SECS));
        builder = builder.create(Key::Audit(account.clone(), at), entry, end);
        at = at.checked_add(1)?;
    }
    let builder = noted(builder, rows, account, &gone)?;
    Some(placed(builder, head, held, Row::AuditHead(at)))
}
