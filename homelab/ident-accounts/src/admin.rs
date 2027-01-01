use std::sync::Arc;

use ident_base::{Builder, Effect, Rows, UnixTime};
use ident_factor::Closed;

use crate::account::{
    AccountView, Actor, EmailProof, held_or_absent, lived, pair_of, passkeys_of, seat, supporting,
    viewed,
};
use crate::audit::{AuditEvent, By, append_all, append_by};
use crate::bounds::SessionBounds;
use crate::config::Core;
use crate::enrol::{Cause, admin_link_of, invitation_end};
use crate::error::Refusal;
use crate::names::{
    AccountId, BrowserName, Email, FullName, Groups, Role, SessionId, Standing, Username,
};
use crate::password::{named_by, permitted};
use crate::recovery::{MAILS, daily, today};
use crate::session::{
    Freshness, Live, Method, Read, SessionInfo, attempts_key, attempts_of, done, entries_of,
    finished, forgotten, identity_of, info, live, placed, read, seen, session_of,
};
use crate::step::{Followup, Load, Mail, MailTemplate, Next, Outcome, Step};
use crate::store::{
    Domain, Identity, Key, LinkRow, LooseRow, Record, Row, UntoldRow, username_digest,
};
use crate::token::{LinkToken, SessionToken};
use crate::{ADMIN_LINK_SECS, INVITE_SECS};

mod deciding;
mod deleting;
mod ending;
mod inviting;
mod moving;
mod opening;
mod regroup;
mod withdrawing;

use deciding::Exit;
pub(crate) use deleting::kept;
pub use regroup::{Membership, Regroup, Regrouped};

#[derive(Clone, Debug)]
pub struct Invitee {
    username: Username,
    email: Email,
    name: FullName,
    role: Role,
    groups: Groups,
    end: Option<UnixTime>,
    vouched: bool,
}

impl Invitee {
    /// The username never changes later.
    pub const fn new(
        username: Username,
        email: Email,
        name: FullName,
        role: Role,
        groups: Groups,
    ) -> Self {
        Self {
            username,
            email,
            name,
            role,
            groups,
            end: None,
            vouched: false,
        }
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub const fn groups(&self) -> &Groups {
        &self.groups
    }

    pub const fn end(&self) -> Option<UnixTime> {
        self.end
    }

    pub const fn is_vouched(&self) -> bool {
        self.vouched
    }

    #[must_use]
    pub const fn vouched(mut self) -> Self {
        self.vouched = true;
        self
    }

    #[must_use]
    pub fn until(self, end: UnixTime) -> Option<Self> {
        let end = Some(end);
        (self.role != Role::Admin).then_some(Self { end, ..self })
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Delivery {
    Mail,
    Copy,
}

#[derive(Debug)]
pub struct Invited {
    account: AccountId,
    link: Option<LinkToken>,
}

impl Invited {
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn link(&self) -> Option<&LinkToken> {
        self.link.as_ref()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    entries: Vec<(AccountId, Username)>,
    next: Option<RosterPage>,
    now: UnixTime,
}

impl Roster {
    pub fn entries(&self) -> impl Iterator<Item = (&AccountId, &Username)> {
        self.entries.iter().map(|(account, name)| (account, name))
    }

    pub const fn next(&self) -> Option<RosterPage> {
        self.next
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RosterPage(u32);

impl RosterPage {
    pub const fn first() -> Self {
        Self(0)
    }

    pub const fn new(number: u32) -> Self {
        Self(number)
    }

    pub const fn number(self) -> u32 {
        self.0
    }
}

pub(crate) type Verdict<T> = Result<T, Refusal>;
type Unit = Verdict<()>;

/// Whoever holds an administrator's session, as its rows name them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Administrator {
    account: AccountId,
    username: Username,
    session: SessionId,
    browser: Option<BrowserName>,
}

impl Administrator {
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    pub const fn session(&self) -> &SessionId {
        &self.session
    }

    pub const fn browser(&self) -> Option<&BrowserName> {
        self.browser.as_ref()
    }
}

#[derive(Clone)]
struct Deed {
    target: AccountId,
    actor: AccountId,
    by: By,
    now: UnixTime,
}

impl Core {
    /// `account` is a new id, made by the host.
    pub fn invite(
        &self,
        token: &SessionToken,
        account: &AccountId,
        invitee: Invitee,
        delivery: Delivery,
        now: UnixTime,
    ) -> Step<Verdict<Invited>> {
        let invitee = Arc::new(invitee);
        self.act(token, account, now, move |deed| {
            inviting::start(deed, Arc::clone(&invitee), delivery)
        })
    }

    /// A link for an account, to join or to recover, in place of the one before.
    pub fn admin_link(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
    ) -> Step<Verdict<LinkToken>> {
        self.act(token, target, now, |deed| {
            let may = |target: &Identity, now| !target.standing.stopped(now);
            let (target, by) = (deed.target.clone(), deed.by.clone());
            linking(target, by, deed.now, may, false, shown)
        })
    }

    /// Mails a new invitation to an account that has not joined, in place of the link before.
    pub fn mail_link(&self, token: &SessionToken, target: &AccountId, now: UnixTime) -> Step<Unit> {
        self.act(token, target, now, |deed| {
            let day = today(deed.now).unwrap_or(u32::MAX);
            let full = inviting::capped;
            daily(MAILS, day, deed.now, contended, full, move || {
                let may = |target: &Identity, now| target.standing.at(now) == Standing::Pending;
                let (target, by) = (deed.target.clone(), deed.by.clone());
                Step::Load(linking(target, by, deed.now, may, true, mailing))
            })
        })
    }

    /// It asks for no session, so no route may reach it.
    pub fn operator_link(&self, target: &AccountId, now: UnixTime) -> Step<Verdict<LinkToken>> {
        let may = |target: &Identity, now| deciding::reigns(target.role, target.standing.at(now));
        let by = By::default();
        Step::Load(linking(target.clone(), by, now, may, false, shown))
    }

    /// It asks for no session, so no route may reach it.
    pub fn named(name: &Username, now: UnixTime) -> Step<Verdict<AccountId>> {
        let key = Key::Username(username_digest(name));
        let keys = vec![key.clone()];
        let load = Load::new(Domain::Directory, keys, now, contended, move |rows, _| {
            done(match named_by(rows, &key) {
                Some(Some(account)) => Ok(account),
                Some(None) => Err(Refusal::Missing),
                None => Err(Refusal::Busy),
            })
        });
        Step::Load(load)
    }

    /// Turns an account off and ends all it holds open.
    pub fn disable(&self, token: &SessionToken, target: &AccountId, now: UnixTime) -> Step<Unit> {
        let event = AuditEvent::Disabled;
        self.change(token, target, event, now, move |identity, _| {
            if identity.standing.at(now) == Standing::Disabled {
                return Ok(None);
            }
            Ok(Some(Identity {
                standing: identity.standing.turned(Standing::Disabled),
                ..raised(identity)?
            }))
        })
    }

    pub fn enable(&self, token: &SessionToken, target: &AccountId, now: UnixTime) -> Step<Unit> {
        let account = target.clone();
        let event = AuditEvent::Enabled;
        self.change(token, target, event, now, move |identity, rows| {
            if identity.standing.at(now) != Standing::Disabled {
                return Ok(None);
            }
            let kept = supported(rows, &account).ok_or(Refusal::Busy)?;
            Ok(Some(Identity {
                standing: identity.standing.turned(kept),
                ..identity.clone()
            }))
        })
    }

    /// Opens an account that a restore holds, and says whether it was held.
    pub fn open(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
    ) -> Step<Verdict<bool>> {
        self.act(token, target, now, |deed| {
            opening::opening(deed.target.clone(), deed.by.clone(), deed.now)
        })
    }

    /// Called again after a crash it completes.
    pub fn delete(&self, token: &SessionToken, target: &AccountId, now: UnixTime) -> Step<Unit> {
        self.act(token, target, now, |deed| deleting::start(deed, None))
    }

    pub fn set_groups(
        &self,
        token: &SessionToken,
        target: &AccountId,
        from: Groups,
        groups: Groups,
        now: UnixTime,
    ) -> Step<Unit> {
        let event = AuditEvent::GroupsChanged;
        self.change(token, target, event, now, move |identity, _| {
            if identity.groups == groups {
                return Ok(None);
            }
            if identity.groups != from {
                return Err(Refusal::Changed);
            }
            Ok(Some(Identity {
                groups: groups.clone(),
                ..identity.clone()
            }))
        })
    }

    pub fn set_end(
        &self,
        token: &SessionToken,
        target: &AccountId,
        from: Option<UnixTime>,
        end: Option<UnixTime>,
        now: UnixTime,
    ) -> Step<Unit> {
        let (from, end) = (from.map(UnixTime::secs), end.map(UnixTime::secs));
        let next: Arc<Change> = Arc::new(move |identity: &Identity, _: &_| {
            if identity.role == Role::Admin && end.is_some() {
                return Err(Refusal::Forbidden);
            }
            if identity.standing.end() == end {
                return Ok(None);
            }
            if identity.standing.end() != from {
                return Err(Refusal::Changed);
            }
            let kept = match identity.standing.at(now) {
                Standing::Ended => raised(identity)?,
                _ => identity.clone(),
            };
            Ok(Some(Identity {
                standing: identity.standing.ending(end),
                ..kept
            }))
        });
        self.act(token, target, now, move |deed| match end {
            Some(end) => ending::start(deed, end, Arc::clone(&next)),
            None => changing(deed, Some(AuditEvent::EndChanged), Arc::clone(&next), None),
        })
    }

    /// Asks for a fresh login with a passkey. Somebody who becomes an administrator begins with no
    /// session, link or last day of before; somebody who becomes a member stays signed in.
    pub fn set_role(
        &self,
        token: &SessionToken,
        target: &AccountId,
        from: Role,
        role: Role,
        now: UnixTime,
    ) -> Step<Unit> {
        let next: Arc<Change> = Arc::new(move |identity: &Identity, _: &_| {
            if identity.role == role {
                return Ok(None);
            }
            if identity.role != from {
                return Err(Refusal::Changed);
            }
            Ok(Some(match role {
                Role::Admin => promoted(identity, now)?,
                Role::Member => Identity {
                    role,
                    ..identity.clone()
                },
            }))
        });
        let gate = deciding::barred_without_passkey;
        self.act_by(gate, token, target, now, move |deed| {
            changing(deed, None, Arc::clone(&next), None)
        })
    }

    pub fn change_name(
        &self,
        token: &SessionToken,
        target: &AccountId,
        from: FullName,
        name: FullName,
        now: UnixTime,
    ) -> Step<Unit> {
        let event = AuditEvent::NameChanged;
        self.change(
            token,
            target,
            event,
            now,
            move |identity, _| match identity.renamed(&name) {
                Some(_) if identity.name != from => Err(Refusal::Changed),
                renamed => Ok(renamed),
            },
        )
    }

    /// Vouches for an account's address, if it is still `email`.
    pub fn vouch(
        &self,
        token: &SessionToken,
        target: &AccountId,
        email: Email,
        now: UnixTime,
    ) -> Step<Unit> {
        let event = AuditEvent::EmailVouched;
        self.change(token, target, event, now, move |identity, _| {
            vouched(identity, &email)
        })
    }

    /// Called again after a crash it completes.
    pub fn change_email(
        &self,
        token: &SessionToken,
        target: &AccountId,
        from: Email,
        email: Email,
        vouched: bool,
        now: UnixTime,
    ) -> Step<Unit> {
        self.act(token, target, now, move |deed| {
            moving::start(deed, from.clone(), email.clone(), vouched, true)
        })
    }

    /// Ends every session, link and grant of an account.
    pub fn user_sessions_end(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
    ) -> Step<Unit> {
        let event = AuditEvent::SessionsRevoked;
        self.change(token, target, event, now, |identity, _| {
            raised(identity).map(Some)
        })
    }

    /// Ends one session of an account.
    pub fn user_session_end(
        &self,
        token: &SessionToken,
        target: &AccountId,
        session: &SessionId,
        now: UnixTime,
    ) -> Step<Unit> {
        let session = session.clone();
        self.act(token, target, now, move |deed| {
            revoking(deed, session.clone())
        })
    }

    /// It asks for no session, so no route may reach it.
    pub fn roster(page: RosterPage, now: UnixTime) -> Step<Verdict<Roster>> {
        Step::Load(listing(page, now, |roster| roster))
    }

    pub fn users(
        &self,
        token: &SessionToken,
        page: RosterPage,
        now: UnixTime,
    ) -> Step<Verdict<Roster>> {
        self.look(token, now, move |_| listing(page, now, |roster| roster))
    }

    /// The steps ask for no session.
    pub fn views(&self, roster: &Roster) -> impl Iterator<Item = Step<Verdict<AccountView>>> {
        let (bounds, now) = (self.config().sessions(), roster.now);
        roster
            .entries
            .iter()
            .map(move |(account, _)| Step::Load(viewing(account.clone(), bounds, now, Vec::new())))
    }

    /// Whether each is an active administrator, in one load each. The steps ask for no session.
    pub fn reigning(roster: &Roster) -> impl Iterator<Item = Step<Verdict<bool>>> {
        let now = roster.now;
        let accounts = roster.entries.iter().map(|(account, _)| account.clone());
        accounts.map(move |account| Step::Load(reigning(account, now)))
    }

    pub fn user(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
    ) -> Step<Verdict<AccountView>> {
        let (target, bounds) = (target.clone(), self.config().sessions());
        self.look(token, now, move |_| {
            viewing(target.clone(), bounds, now, Vec::new())
        })
    }

    pub fn user_sessions(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
    ) -> Step<Verdict<Vec<SessionInfo>>> {
        let target = target.clone();
        self.look(token, now, move |actor| {
            sessions(target.clone(), actor.clone(), Vec::new())
        })
    }

    /// The administrator whose session may do their work now.
    pub fn administers(&self, token: &SessionToken, now: UnixTime) -> Step<Verdict<Administrator>> {
        self.administering(deciding::barred, token, now)
    }

    /// The same, for what only a fresh login with a passkey may do.
    pub fn administers_by_passkey(
        &self,
        token: &SessionToken,
        now: UnixTime,
    ) -> Step<Verdict<Administrator>> {
        self.administering(deciding::barred_without_passkey, token, now)
    }

    fn administering(
        &self,
        gate: Gate,
        token: &SessionToken,
        now: UnixTime,
    ) -> Step<Verdict<Administrator>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let domain = Domain::Account(actor.account.clone());
        Step::Load(Load::new(
            domain,
            seat(&actor),
            now,
            contended,
            move |rows, _| {
                done(gated(gate, rows, &actor).map(|live| Administrator {
                    account: actor.account.clone(),
                    username: live.identity.1.username.clone(),
                    session: live.session.1.id.clone(),
                    browser: info(live.session.1).browser().cloned(),
                }))
            },
        ))
    }

    pub(crate) fn look<T: 'static>(
        &self,
        token: &SessionToken,
        now: UnixTime,
        then: impl Fn(&Arc<Actor>) -> Load<Verdict<T>> + Send + Sync + 'static,
    ) -> Step<Verdict<T>> {
        let actor = Arc::new(Actor::of(token, self.config().sessions(), now));
        Step::Load(Load::new(
            Domain::Account(actor.account.clone()),
            seat(&actor),
            now,
            contended,
            move |rows, _| match gated(deciding::barred, rows, &actor) {
                Ok(_) => Next::Load(then(&actor)),
                Err(refusal) => done(Err(refusal)),
            },
        ))
    }

    fn act<T: 'static>(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
        then: impl Fn(Arc<Deed>) -> Load<Verdict<T>> + Send + Sync + 'static,
    ) -> Step<Verdict<T>> {
        self.act_by(deciding::barred, token, target, now, then)
    }

    fn act_by<T: 'static>(
        &self,
        gate: Gate,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
        then: impl Fn(Arc<Deed>) -> Load<Verdict<T>> + Send + Sync + 'static,
    ) -> Step<Verdict<T>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let target = target.clone();
        Step::Load(Load::new(
            Domain::Account(actor.account.clone()),
            seat(&actor),
            now,
            contended,
            move |rows, _| {
                let live = match gated(gate, rows, &actor) {
                    Ok(live) => live,
                    Err(refusal) => return done(Err(refusal)),
                };
                Next::Load(then(Arc::new(Deed {
                    target: target.clone(),
                    actor: actor.account.clone(),
                    by: By {
                        actor: Some(actor.account.clone()),
                        session: Some(live.session.1.id.clone()),
                        client: None,
                        lost: None,
                    },
                    now,
                })))
            },
        ))
    }

    fn change(
        &self,
        token: &SessionToken,
        target: &AccountId,
        event: AuditEvent,
        now: UnixTime,
        next: impl Fn(&Identity, &Rows<Key, Record>) -> Verdict<Option<Identity>>
        + Send
        + Sync
        + 'static,
    ) -> Step<Unit> {
        let next: Arc<Change> = Arc::new(next);
        self.act(token, target, now, move |deed| {
            changing(deed, Some(event.clone()), Arc::clone(&next), None)
        })
    }
}

type Gate = fn(Role, Freshness, Method) -> Option<Refusal>;
type Change = dyn Fn(&Identity, &Rows<Key, Record>) -> Verdict<Option<Identity>> + Send + Sync;

pub(crate) const fn contended<T>() -> Outcome<Verdict<T>> {
    Outcome::new(Err(Refusal::Busy), Vec::new(), Vec::new())
}

pub(crate) fn put<T: 'static>(
    domain: Domain,
    builder: Option<Builder<Key, Record>>,
    then: impl FnOnce() -> Step<Verdict<T>> + Send + 'static,
) -> Next<Verdict<T>> {
    match builder.and_then(|builder| builder.build().ok()) {
        Some(effect) => Next::commit(domain, effect, then),
        None => done(Err(Refusal::Busy)),
    }
}

fn gated<'a>(gate: Gate, rows: &'a Rows<Key, Record>, actor: &Actor) -> Verdict<Live<'a>> {
    let live = lived(rows, actor).ok_or(Refusal::Anonymous)?;
    let held = live.session(&actor.account);
    let login = held.context();
    match gate(held.role(), login.freshness(actor.now), login.method()) {
        Some(refusal) => Err(refusal),
        None => Ok(live),
    }
}

fn vouched(identity: &Identity, email: &Email) -> Verdict<Option<Identity>> {
    if identity.email != *email {
        return Err(Refusal::Changed);
    }
    Ok((!identity.email_proof.confirmed()).then(|| Identity {
        email_proof: EmailProof::Vouched,
        ..identity.clone()
    }))
}

fn standing_on(vouched: bool, event: AuditEvent) -> (EmailProof, Vec<AuditEvent>) {
    if vouched {
        (EmailProof::Vouched, vec![event, AuditEvent::EmailVouched])
    } else {
        (EmailProof::Unverified, vec![event])
    }
}

fn raised(identity: &Identity) -> Verdict<Identity> {
    let epoch = identity.epoch.checked_add(1).ok_or(Refusal::Busy)?;
    Ok(Identity {
        epoch,
        ..identity.clone()
    })
}

/// The new epoch ends what could still open the account from before, and keeps a withdrawal from
/// when it was an administrator's from counting again. Whoever has still to join was never one who
/// reigns, and keeps the invitation; after their last day it ends too.
fn promoted(identity: &Identity, now: UnixTime) -> Verdict<Identity> {
    let kept = match identity.standing.at(now) {
        Standing::Pending => identity.clone(),
        _ => raised(identity)?,
    };
    Ok(Identity {
        role: Role::Admin,
        standing: identity.standing.ending(None),
        ..kept
    })
}

fn supported(rows: &Rows<Key, Record>, account: &AccountId) -> Option<Standing> {
    let passkeys = held_or_absent(read(rows, &Key::PasskeysOf(account.clone()), passkeys_of))?;
    let pair = held_or_absent(read(rows, &Key::Pair(account.clone()), pair_of))?;
    Some(supporting(
        passkeys.map_or(&[], |(_, listed)| listed),
        pair.map(|(_, pair)| pair),
    ))
}

pub(crate) const fn loose_of(row: &Row) -> Option<&LooseRow> {
    match row {
        Row::Loose(loose) => Some(loose),
        _ => None,
    }
}

pub(crate) const fn roster_of(row: &Row) -> Option<&Vec<(AccountId, Username)>> {
    match row {
        Row::Roster(entries) => Some(entries),
        _ => None,
    }
}

pub(crate) const fn named(row: &Row) -> Option<&AccountId> {
    match row {
        Row::Email(account) | Row::Username(Some(account)) => Some(account),
        _ => None,
    }
}

fn leave(
    deed: &Arc<Deed>,
    identity: &Identity,
    withdrawn: Option<u64>,
    again: impl Fn(u64) -> Load<Unit> + Send + Sync + 'static,
) -> Result<(), Next<Unit>> {
    let reigns = deciding::reigns(identity.role, identity.standing.at(deed.now));
    match deciding::exit(reigns, identity.epoch, withdrawn) {
        Exit::Open => Ok(()),
        Exit::Withdraw => {
            let deed = Arc::clone(deed);
            let epoch = identity.epoch;
            Err(Next::Load(withdrawing::start(deed, epoch, Arc::new(again))))
        }
        Exit::Changed => Err(done(Err(Refusal::Busy))),
    }
}

fn losing(event: &AuditEvent, was: &Identity, next: &Identity, now: UnixTime) -> Option<UntoldRow> {
    let gone = |group| !next.groups.iter().any(|kept| kept == group);
    let ends = next.standing.at(now) == Standing::Ended && was.standing.active(now);
    let lost = match event {
        AuditEvent::GroupsChanged if was.groups.iter().any(gone) => UntoldRow::groups(),
        AuditEvent::EndChanged if ends || next.epoch != was.epoch => UntoldRow::all(),
        AuditEvent::GroupsChanged | AuditEvent::EndChanged => UntoldRow::default(),
        _ => return None,
    };
    Some(lost)
}

/// Without an event, the person's history says only that their sessions ended, if they did.
fn changing(
    deed: Arc<Deed>,
    event: Option<AuditEvent>,
    next: Arc<Change>,
    withdrawn: Option<u64>,
) -> Load<Unit> {
    let domain = Domain::Account(deed.target.clone());
    let key = Key::Identity(deed.target.clone());
    let methods = if event == Some(AuditEvent::Enabled) {
        let target = &deed.target;
        vec![Key::PasskeysOf(target.clone()), Key::Pair(target.clone())]
    } else {
        Vec::new()
    };
    let mut keys = vec![
        key.clone(),
        Key::AuditHead(deed.target.clone()),
        Key::Untold(deed.target.clone()),
    ];
    keys.extend(methods.iter().cloned());
    Load::new(
        domain.clone(),
        keys,
        deed.now,
        contended,
        move |rows, mut e| {
            let (row, identity) = match read(rows, &key, identity_of) {
                Read::Held(held) => held,
                Read::Absent => return done(Err(Refusal::Missing)),
                Read::Unreadable => return done(Err(Refusal::Busy)),
            };
            let changed = match next(identity, rows) {
                Ok(Some(changed)) => changed,
                Ok(None) => {
                    return withdrawn.map_or_else(
                        || done(Ok(())),
                        |epoch| {
                            Next::Load(withdrawing::ending(deed.target.clone(), epoch, deed.now))
                        },
                    );
                }
                Err(refusal) => return done(Err(refusal)),
            };
            if changed.standing.at(deed.now) != identity.standing.at(deed.now)
                || changed.role != identity.role
            {
                let (deed, event, next) = (Arc::clone(&deed), event.clone(), Arc::clone(&next));
                let again = Arc::clone(&deed);
                let left = leave(&again, identity, withdrawn, move |epoch| {
                    changing(
                        Arc::clone(&deed),
                        event.clone(),
                        Arc::clone(&next),
                        Some(epoch),
                    )
                });
                if let Err(first) = left {
                    return first;
                }
            }
            let ended = changed.epoch != identity.epoch;
            let event = event
                .clone()
                .or_else(|| ended.then_some(AuditEvent::SessionsRevoked));
            let lost = event
                .as_ref()
                .and_then(|event| losing(event, identity, &changed, deed.now));
            let changed = Record::from_row(Row::Identity(changed));
            let builder = Effect::builder(&mut e).update(key.clone(), row, changed, None);
            let guard = |builder, key| kept(builder, rows, key);
            let builder = methods.iter().fold(builder, guard);
            let by = By {
                lost,
                ..deed.by.clone()
            };
            let builder = append_all(builder, rows, &deed.target, &by, deed.now, event);
            let (target, now) = (deed.target.clone(), deed.now);
            put(domain.clone(), builder, move || match withdrawn {
                Some(epoch) => Step::Load(withdrawing::ending(target, epoch, now)),
                None => Step::Done(finished(Ok(()))),
            })
        },
    )
}

type Hand<T> = fn(LinkToken, &Identity) -> Outcome<Verdict<T>>;

fn shown(link: LinkToken, _: &Identity) -> Outcome<Verdict<LinkToken>> {
    finished(Ok(link))
}

fn mailing(link: LinkToken, identity: &Identity) -> Outcome<Verdict<()>> {
    let account = link.account().clone();
    let (to, username) = (identity.email.clone(), identity.username.clone());
    let mail = Mail::new(MailTemplate::Invite, to, account, username, Some(link));
    Outcome::new(Ok(()), vec![Followup::Mail(mail)], Vec::new())
}

fn linking<T: Send + 'static>(
    target: AccountId,
    by: By,
    now: UnixTime,
    may: fn(&Identity, UnixTime) -> bool,
    mailed: bool,
    hand: Hand<T>,
) -> Load<Verdict<T>> {
    let key = Key::Identity(target.clone());
    let newest = Key::AdminLink(target.clone());
    let domain = Domain::Account(target.clone());
    let keys = vec![key.clone(), newest.clone(), Key::AuditHead(target.clone())];
    Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        let (seen, identity) = match read(rows, &key, identity_of) {
            Read::Held(held) => held,
            Read::Absent => return done(Err(Refusal::Missing)),
            Read::Unreadable => return done(Err(Refusal::Busy)),
        };
        if !may(identity, now) {
            return done(Err(Refusal::Forbidden));
        }
        let Some(before) = held_or_absent(read(rows, &newest, Some)) else {
            return done(Err(Refusal::Busy));
        };
        let link = LinkToken::mint(target.clone(), &mut e);
        let (cause, life) = match identity.standing.at(now) {
            Standing::Pending => (Cause::Invite, INVITE_SECS),
            _ => (Cause::AdminLink, ADMIN_LINK_SECS),
        };
        let row = LinkRow {
            cause,
            epoch: identity.epoch,
            issued: now.secs(),
            mailed,
        };
        let builder = Effect::builder(&mut e).expect(key.clone(), seen).create(
            link.key(),
            Record::from_row(Row::Link(row)),
            Some(now.saturating_add(life)),
        );
        let builder = placed(
            builder,
            newest.clone(),
            before,
            Row::AdminLink(link.digest()),
        );
        let event = AuditEvent::AdminLinkIssued;
        let builder = append_by(builder, rows, &target, by.clone(), now, event);
        let handed = hand(link, identity);
        put(domain.clone(), builder, move || Step::Done(handed))
    })
}

fn revoking(deed: Arc<Deed>, session: SessionId) -> Load<Unit> {
    let target = &deed.target;
    let (index, browsers) = (Key::Sessions(target.clone()), Key::Browsers(target.clone()));
    let keys = vec![
        index.clone(),
        browsers.clone(),
        Key::AuditHead(target.clone()),
        Key::Untold(target.clone()),
    ];
    let domain = Domain::Account(target.clone());
    Load::new(
        domain.clone(),
        keys,
        deed.now,
        contended,
        move |rows, mut e| {
            let (seen, entries) = match read(rows, &index, entries_of) {
                Read::Held(held) => held,
                Read::Absent => return done(Err(Refusal::Missing)),
                Read::Unreadable => return done(Err(Refusal::Busy)),
            };
            if !entries.iter().any(|entry| entry.id == session) {
                return done(Err(Refusal::Missing));
            }
            let kept = entries.iter().filter(|entry| entry.id != session);
            let kept = Record::from_row(Row::Sessions(kept.cloned().collect()));
            let builder = Effect::builder(&mut e).update(index.clone(), seen, kept, None);
            let ended = std::slice::from_ref(&session);
            let builder = forgotten(rows, builder, browsers.clone(), ended);
            // the applications are told of the session that the entry names
            let by = By {
                session: Some(session.clone()),
                ..deed.by.clone()
            };
            let event = AuditEvent::SessionRevoked;
            let builder = append_by(builder, rows, &deed.target, by, deed.now, event);
            put(domain.clone(), builder, || Step::Done(finished(Ok(()))))
        },
    )
}

fn listing<T: 'static>(
    RosterPage(page): RosterPage,
    now: UnixTime,
    then: impl Fn(Roster) -> T + Send + Sync + 'static,
) -> Load<Verdict<T>> {
    let (key, after) = (
        Key::Roster(page),
        page.checked_add(1).map(|n| (n, Key::Roster(n))),
    );
    let keys = core::iter::once(key.clone());
    let keys = keys.chain(after.clone().map(|(_, key)| key)).collect();
    Load::new(Domain::Directory, keys, now, contended, move |rows, _| {
        let Some(entries) = held_or_absent(read(rows, &key, roster_of)) else {
            return done(Err(Refusal::Busy));
        };
        let next = match &after {
            Some((page, key)) => match read(rows, key, roster_of) {
                Read::Held(_) => Some(RosterPage(*page)),
                Read::Absent => None,
                Read::Unreadable => return done(Err(Refusal::Busy)),
            },
            None => None,
        };
        done(Ok(then(Roster {
            entries: entries.map_or_else(Vec::new, |(_, entries)| entries.clone()),
            next,
            now,
        })))
    })
}

/// `named` are the rows that the index and the newest link pointed at when last read.
fn reigning(target: AccountId, now: UnixTime) -> Load<Verdict<bool>> {
    let owner = Key::Identity(target.clone());
    let (domain, keys) = (Domain::Account(target), vec![owner.clone()]);
    Load::new(domain, keys, now, contended, move |rows, _| {
        done(match read(rows, &owner, identity_of) {
            Read::Held((_, held)) => Ok(deciding::reigns(held.role, held.standing.at(now))),
            Read::Absent => Err(Refusal::Missing),
            Read::Unreadable => Err(Refusal::Busy),
        })
    })
}

fn viewing(
    target: AccountId,
    bounds: SessionBounds,
    now: UnixTime,
    named: Vec<Key>,
) -> Load<Verdict<AccountView>> {
    let (owner, index) = (Key::Identity(target.clone()), Key::Sessions(target.clone()));
    let (newest, attempts) = (Key::AdminLink(target.clone()), attempts_key(&target));
    let mut keys = vec![
        owner.clone(),
        index.clone(),
        newest.clone(),
        attempts.clone(),
        Key::PasskeysOf(target.clone()),
        Key::Pair(target.clone()),
        Key::Codes(target.clone()),
    ];
    keys.extend(named);
    let domain = Domain::Account(target.clone());
    Load::new(domain, keys, now, contended, move |rows, _| {
        let identity = read(rows, &owner, identity_of);
        let held = match &identity {
            Read::Held((_, held)) => *held,
            Read::Absent => return done(Err(Refusal::Missing)),
            Read::Unreadable => return done(Err(Refusal::Busy)),
        };
        let sessions = read(rows, &index, entries_of);
        let (Some(listed), Some(newest), Some(attempts)) = (
            held_or_absent(read(rows, &index, entries_of)),
            held_or_absent(read(rows, &newest, admin_link_of)),
            held_or_absent(read(rows, &attempts, attempts_of)),
        ) else {
            return done(Err(Refusal::Busy));
        };
        let entries = listed.map_or(&[][..], |(_, entries)| entries);
        let newest = newest
            .map(|(_, digest)| *digest)
            .filter(|_| held.standing.at(now) == Standing::Pending);
        let named: Vec<Key> = entries
            .iter()
            .map(|entry| Key::Session(target.clone(), entry.secret))
            .chain(newest.map(|digest| Key::Link(target.clone(), digest)))
            .collect();
        if named.iter().any(|key| rows.get(key).is_none()) {
            return Next::Load(viewing(target.clone(), bounds, now, named));
        }
        let Some(mut view) = viewed(rows, &target, held, now) else {
            return done(Err(Refusal::Busy));
        };
        let stands = entries.iter().filter(|entry| {
            let session = read(
                rows,
                &Key::Session(target.clone(), entry.secret),
                session_of,
            );
            live(&identity, &session, &sessions, &entry.secret, &bounds, now).is_some()
        });
        view.seen = stands.map(|entry| entry.last_seen).max().map(UnixTime::new);
        view.invited_until =
            newest.and_then(|digest| invitation_end(rows, &target, &digest, held, now));
        view.locked_until = match permitted(attempts, now) {
            Some(Err(Closed::Wait(until))) => Some(until),
            _ => None,
        };
        done(Ok(view))
    })
}

fn sessions(
    target: AccountId,
    actor: Arc<Actor>,
    listed: Vec<Key>,
) -> Load<Verdict<Vec<SessionInfo>>> {
    let (owner, index) = (Key::Identity(target.clone()), Key::Sessions(target.clone()));
    let mut keys = vec![owner.clone(), index.clone()];
    keys.extend(listed.iter().cloned());
    let (domain, now) = (Domain::Account(target.clone()), actor.now);
    Load::new(domain, keys, now, contended, move |rows, _| {
        let identity = read(rows, &owner, identity_of);
        let index = read(rows, &index, entries_of);
        let entries = match (&identity, &index) {
            (Read::Absent, _) => return done(Err(Refusal::Missing)),
            (Read::Held(_), Read::Absent) => return done(Ok(Vec::new())),
            (Read::Held(_), Read::Held((_, entries))) => entries,
            _ => return done(Err(Refusal::Busy)),
        };
        let named: Vec<Key> = entries
            .iter()
            .map(|entry| Key::Session(target.clone(), entry.secret))
            .collect();
        if named.iter().any(|key| rows.get(key).is_none()) {
            return Next::Load(sessions(target.clone(), Arc::clone(&actor), named));
        }
        let found = entries.iter().zip(&named).filter_map(|(entry, key)| {
            let session = read(rows, key, session_of);
            live(
                &identity,
                &session,
                &index,
                &entry.secret,
                &actor.bounds,
                now,
            )
            .map(|found| info(found.session.1))
        });
        done(Ok(found.collect()))
    })
}
