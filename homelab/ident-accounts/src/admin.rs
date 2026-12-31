use std::sync::Arc;

use ident_base::{Builder, Effect, Rows, UnixTime};

use crate::account::{
    AccountView, Actor, EmailProof, acting_guard, held_or_absent, lived, pair_of, passkeys_of,
    seat, supporting, viewed,
};
use crate::audit::{AdminAction, ApplicationAction, AuditEvent, By, append_by};
use crate::config::Core;
use crate::enrol::Cause;
use crate::error::Refusal;
use crate::names::{AccountId, Email, FullName, Groups, Relying, Role, Standing, Username};
use crate::password::named_by;
use crate::session::{
    Live, Read, SessionInfo, done, entries_of, finished, identity_of, info, live, placed, read,
    seen, session_of,
};
use crate::step::{Load, Next, Outcome, Step};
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
mod withdrawing;

use deciding::Exit;
pub(crate) use deleting::kept;
pub use opening::Opening;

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
    /// The username and the role never change later.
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

    /// The steps ask for no session.
    pub fn views(&self) -> impl Iterator<Item = Step<Verdict<AccountView>>> {
        let view = |(account, _): &(AccountId, _)| Step::Load(viewing(account.clone(), self.now));
        self.entries.iter().map(view)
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

#[derive(Clone)]
struct Deed {
    target: AccountId,
    actor: AccountId,
    by: By,
    now: UnixTime,
}

impl Core {
    pub fn invite(
        &self,
        token: &SessionToken,
        invitee: Invitee,
        delivery: Delivery,
        now: UnixTime,
    ) -> Step<Verdict<Invited>> {
        let invitee = Arc::new(invitee);
        self.act(token, None, AdminAction::Invited, now, move |deed| {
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
        let action = AdminAction::AdminLinkIssued;
        self.act(token, Some(target), action, now, |deed| {
            let may = |target: &Identity, now| !target.standing.stopped(now);
            linking(deed.target.clone(), deed.by.clone(), deed.now, may)
        })
    }

    /// It asks for no session, so no route may reach it.
    pub fn operator_link(&self, target: &AccountId, now: UnixTime) -> Step<Verdict<LinkToken>> {
        let may = |target: &Identity, now| deciding::reigns(target.role, target.standing.at(now));
        Step::Load(linking(target.clone(), By::default(), now, may))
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
        let action = AdminAction::Disabled;
        self.change(token, target, action, now, move |identity, _| {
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
        let action = AdminAction::Enabled;
        self.change(token, target, action, now, move |identity, rows| {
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
        self.act(token, Some(target), AdminAction::Opened, now, |deed| {
            let absent = Err(Refusal::Missing);
            opening::opening(deed.target.clone(), deed.by.clone(), deed.now, absent)
        })
    }

    /// Opens each held account of a page of the roster, by the steps of the answer.
    pub fn open_all(
        &self,
        token: &SessionToken,
        page: RosterPage,
        now: UnixTime,
    ) -> Step<Verdict<Opening>> {
        self.noted(token, None, AuditEvent::AllOpened, now, move |by| {
            Step::Load(opening::paged(page, by, now))
        })
    }

    /// Called again after a crash it completes.
    pub fn delete(&self, token: &SessionToken, target: &AccountId, now: UnixTime) -> Step<Unit> {
        self.act(token, Some(target), AdminAction::Deleted, now, |deed| {
            deleting::start(deed, None)
        })
    }

    pub fn set_groups(
        &self,
        token: &SessionToken,
        target: &AccountId,
        from: Groups,
        groups: Groups,
        now: UnixTime,
    ) -> Step<Unit> {
        let action = AdminAction::GroupsChanged;
        self.change(token, target, action, now, move |identity, _| {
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
        end: Option<UnixTime>,
        now: UnixTime,
    ) -> Step<Unit> {
        let action = AdminAction::EndChanged;
        let end = end.map(UnixTime::secs);
        let next: Arc<Change> = Arc::new(move |identity: &Identity, _: &_| {
            if identity.role == Role::Admin && end.is_some() {
                return Err(Refusal::Forbidden);
            }
            if identity.standing.end() == end {
                return Ok(None);
            }
            let from = match identity.standing.at(now) {
                Standing::Ended => raised(identity)?,
                _ => identity.clone(),
            };
            Ok(Some(Identity {
                standing: identity.standing.ending(end),
                ..from
            }))
        });
        self.act(token, Some(target), action, now, move |deed| match end {
            Some(end) => ending::start(deed, end, Arc::clone(&next)),
            None => changing(deed, AuditEvent::EndChanged, Arc::clone(&next), None),
        })
    }

    pub fn change_name(
        &self,
        token: &SessionToken,
        target: &AccountId,
        name: FullName,
        now: UnixTime,
    ) -> Step<Unit> {
        let action = AdminAction::NameChanged;
        self.change(token, target, action, now, move |identity, _| {
            Ok(identity.renamed(&name))
        })
    }

    /// Vouches for an account's address, if it is still `email`.
    pub fn vouch(
        &self,
        token: &SessionToken,
        target: &AccountId,
        email: Email,
        now: UnixTime,
    ) -> Step<Unit> {
        let action = AdminAction::EmailVouched;
        self.change(token, target, action, now, move |identity, _| {
            vouched(identity, &email)
        })
    }

    /// Called again after a crash it completes.
    pub fn change_email(
        &self,
        token: &SessionToken,
        target: &AccountId,
        email: Email,
        vouched: bool,
        now: UnixTime,
    ) -> Step<Unit> {
        let action = AdminAction::EmailChanged;
        self.act(token, Some(target), action, now, move |deed| {
            moving::start(deed, email.clone(), vouched, true)
        })
    }

    /// Ends every session, link and grant of an account.
    pub fn user_sessions_end(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
    ) -> Step<Unit> {
        let action = AdminAction::SessionsRevoked;
        self.change(token, target, action, now, |identity, _| {
            raised(identity).map(Some)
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

    pub fn user(
        &self,
        token: &SessionToken,
        target: &AccountId,
        now: UnixTime,
    ) -> Step<Verdict<AccountView>> {
        let target = target.clone();
        self.look(token, now, move |_| viewing(target.clone(), now))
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

    /// Whether the session may do an admin's work on rows of the host.
    pub fn administers(&self, token: &SessionToken, now: UnixTime) -> Step<Unit> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let domain = Domain::Account(actor.account.clone());
        Step::Load(Load::new(
            domain,
            seat(&actor),
            now,
            contended,
            move |rows, _| done(gated(rows, &actor).map(|_| ())),
        ))
    }

    /// The same for a change of the services, once it is in the log.
    pub fn services_change(&self, token: &SessionToken, now: UnixTime) -> Step<Unit> {
        self.noted(token, None, AuditEvent::ServicesChanged, now, |_| {
            Step::Done(finished(Ok(())))
        })
    }

    /// The same for a change of the application `client`, once it is in the log.
    pub fn application_change(
        &self,
        token: &SessionToken,
        client: &Relying,
        action: ApplicationAction,
        now: UnixTime,
    ) -> Step<Unit> {
        let event = AuditEvent::Application(action);
        self.noted(token, Some(client.clone()), event, now, |_| {
            Step::Done(finished(Ok(())))
        })
    }

    fn noted<T: Send + 'static>(
        &self,
        token: &SessionToken,
        client: Option<Relying>,
        event: AuditEvent,
        now: UnixTime,
        then: impl Fn(By) -> Step<Verdict<T>> + Send + Sync + 'static,
    ) -> Step<Verdict<T>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let domain = Domain::Account(actor.account.clone());
        let then = Arc::new(then);
        let mut keys = seat(&actor);
        keys.push(Key::AuditHead(actor.account.clone()));
        Step::Load(Load::new(
            domain.clone(),
            keys,
            now,
            contended,
            move |rows, mut e| {
                let live = match gated(rows, &actor) {
                    Ok(live) => live,
                    Err(refusal) => return done(Err(refusal)),
                };
                let by = By {
                    actor: Some(actor.account.clone()),
                    session: Some(live.session.1.id.clone()),
                    client: client.clone(),
                    lost: None,
                };
                let builder = acting_guard(&mut e, &actor, &live);
                let (event, then) = (event.clone(), Arc::clone(&then));
                let builder = append_by(builder, rows, &actor.account, by.clone(), now, event);
                put(domain.clone(), builder, move || then(by))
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
            move |rows, _| match gated(rows, &actor) {
                Ok(_) => Next::Load(then(&actor)),
                Err(refusal) => done(Err(refusal)),
            },
        ))
    }

    fn act<T: Send + 'static>(
        &self,
        token: &SessionToken,
        target: Option<&AccountId>,
        action: AdminAction,
        now: UnixTime,
        then: impl Fn(Arc<Deed>) -> Load<Verdict<T>> + Send + Sync + 'static,
    ) -> Step<Verdict<T>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let (target, then) = (target.cloned(), Arc::new(then));
        let mut keys = seat(&actor);
        keys.push(Key::AuditHead(actor.account.clone()));
        Step::Load(Load::new(
            Domain::Account(actor.account.clone()),
            keys,
            now,
            contended,
            move |rows, mut e| {
                let live = match gated(rows, &actor) {
                    Ok(live) => live,
                    Err(refusal) => return done(Err(refusal)),
                };
                let target = target.clone();
                let target = target.unwrap_or_else(|| AccountId::generate(&mut e));
                let by = By {
                    actor: Some(actor.account.clone()),
                    session: Some(live.session.1.id.clone()),
                    client: None,
                    lost: None,
                };
                let event = AuditEvent::Acted {
                    target: target.clone(),
                    action,
                };
                let builder = acting_guard(&mut e, &actor, &live);
                let effect = append_by(builder, rows, &actor.account, by.clone(), now, event);
                let deed = Arc::new(Deed {
                    target,
                    actor: actor.account.clone(),
                    by,
                    now,
                });
                let then = Arc::clone(&then);
                put(Domain::Account(actor.account.clone()), effect, move || {
                    Step::Load(then(deed))
                })
            },
        ))
    }

    fn change(
        &self,
        token: &SessionToken,
        target: &AccountId,
        action: AdminAction,
        now: UnixTime,
        next: impl Fn(&Identity, &Rows<Key, Record>) -> Verdict<Option<Identity>>
        + Send
        + Sync
        + 'static,
    ) -> Step<Unit> {
        let next: Arc<Change> = Arc::new(next);
        self.act(token, Some(target), action, now, move |deed| {
            changing(deed, event_of(action), Arc::clone(&next), None)
        })
    }
}

type Change = dyn Fn(&Identity, &Rows<Key, Record>) -> Verdict<Option<Identity>> + Send + Sync;

const fn event_of(action: AdminAction) -> AuditEvent {
    match action {
        AdminAction::Invited => AuditEvent::Invited,
        AdminAction::AdminLinkIssued => AuditEvent::AdminLinkIssued,
        AdminAction::Disabled => AuditEvent::Disabled,
        AdminAction::Enabled => AuditEvent::Enabled,
        AdminAction::Deleted => AuditEvent::Deleted,
        AdminAction::GroupsChanged => AuditEvent::GroupsChanged,
        AdminAction::EmailChanged => AuditEvent::EmailChanged,
        AdminAction::SessionsRevoked => AuditEvent::SessionsRevoked,
        AdminAction::EndChanged => AuditEvent::EndChanged,
        AdminAction::NameChanged => AuditEvent::NameChanged,
        AdminAction::EmailVouched => AuditEvent::EmailVouched,
        AdminAction::Opened => AuditEvent::Opened,
    }
}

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

fn gated<'a>(rows: &'a Rows<Key, Record>, actor: &Actor) -> Verdict<Live<'a>> {
    let live = lived(rows, actor).ok_or(Refusal::Anonymous)?;
    let held = live.session(&actor.account);
    match deciding::barred(held.role(), held.context().freshness(actor.now)) {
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

const fn roster_of(row: &Row) -> Option<&Vec<(AccountId, Username)>> {
    match row {
        Row::Roster(entries) => Some(entries),
        _ => None,
    }
}

const fn named(row: &Row) -> Option<&AccountId> {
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

fn changing(
    deed: Arc<Deed>,
    event: AuditEvent,
    next: Arc<Change>,
    withdrawn: Option<u64>,
) -> Load<Unit> {
    let domain = Domain::Account(deed.target.clone());
    let key = Key::Identity(deed.target.clone());
    let methods = if event == AuditEvent::Enabled {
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
            if changed.standing.at(deed.now) != identity.standing.at(deed.now) {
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
            let lost = losing(&event, identity, &changed, deed.now);
            let changed = Record::from_row(Row::Identity(changed));
            let builder = Effect::builder(&mut e).update(key.clone(), row, changed, None);
            let guard = |builder, key| kept(builder, rows, key);
            let builder = methods.iter().fold(builder, guard);
            let by = By {
                lost,
                ..deed.by.clone()
            };
            let builder = append_by(builder, rows, &deed.target, by, deed.now, event.clone());
            let (target, now) = (deed.target.clone(), deed.now);
            put(domain.clone(), builder, move || match withdrawn {
                Some(epoch) => Step::Load(withdrawing::ending(target, epoch, now)),
                None => Step::Done(finished(Ok(()))),
            })
        },
    )
}

fn linking(
    target: AccountId,
    by: By,
    now: UnixTime,
    may: fn(&Identity, UnixTime) -> bool,
) -> Load<Verdict<LinkToken>> {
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
            mailed: false,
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
        put(domain.clone(), builder, move || {
            Step::Done(finished(Ok(link)))
        })
    })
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

fn viewing(target: AccountId, now: UnixTime) -> Load<Verdict<AccountView>> {
    let keys = vec![
        Key::Identity(target.clone()),
        Key::PasskeysOf(target.clone()),
        Key::Pair(target.clone()),
        Key::Codes(target.clone()),
    ];
    let domain = Domain::Account(target.clone());
    Load::new(domain, keys, now, contended, move |rows, _| {
        match read(rows, &Key::Identity(target.clone()), identity_of) {
            Read::Held((_, identity)) => {
                done(viewed(rows, &target, identity, now).ok_or(Refusal::Busy))
            }
            Read::Absent => done(Err(Refusal::Missing)),
            Read::Unreadable => done(Err(Refusal::Busy)),
        }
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
