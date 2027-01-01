use std::sync::Arc;

use ident_base::{Digest, Effect, Entropy, Rows, Slot, UnixTime};

use super::{Cause, Enrolment, Founder, recovering};
use crate::account::{Actor, EmailProof, acting_guard, held_or_absent, lived, passkeys_of, seat};
use crate::admin::{kept, loose_of, named, roster_of};
use crate::audit::{self, AuditEvent};
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, Groups, Role, Standing, Username};
use crate::session::{Freshness, Read, done, entries_of, finished, identity_of, placed, read};
use crate::step::{Load, Next, Step};
use crate::store::{
    DeviceLinkRow, Domain, EnrolmentRow, Hold, Identity, Key, LinkRow, LooseRow, Record, Row,
    Stand, email_digest, email_key, username_digest, username_key,
};
use crate::token::{BrowserToken, EnrolToken, LinkToken, SessionToken, SetupToken};
use crate::{
    ADMIN_LINK_SECS, DEVICE_LINK_SECS, EMAIL_LINK_SECS, ENROL_SECS, INVITE_SECS, MAX_PASSKEYS,
};

pub(super) type Opened = Result<Enrolment, Refusal>;

impl Core {
    pub fn setup(
        &self,
        token: &SetupToken,
        founder: Founder,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Opened> {
        let configured = self
            .config()
            .setup()
            .is_some_and(|digest| digest.ct_eq(&token.digest()));
        if !configured {
            return Step::Done(finished(Err(Refusal::Gone)));
        }
        let founding = Founding {
            account: token.account(),
            founder,
            browser: browser.binding().digest(),
            now,
        };
        Step::Load(claiming(Arc::new(founding), None))
    }

    /// Opens an enrolment with a link, which stays unspent until the enrolment completes.
    pub fn redeem(&self, link: &LinkToken, browser: &BrowserToken, now: UnixTime) -> Step<Opened> {
        let account = link.account().clone();
        let door = Arc::new(Door {
            link: link.key(),
            identity: Key::Identity(account.clone()),
            digest: link.digest(),
            account,
            browser: browser.binding().digest(),
            now,
        });
        Step::Load(entering(&door, Cause::AdminLink))
    }

    pub fn enrol_open(
        &self,
        token: &SessionToken,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Opened> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let browser = browser.binding().digest();
        Step::Load(Load::new(
            Domain::Account(actor.account.clone()),
            seat(&actor),
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, e| reopening(rows, &actor, browser, e),
        ))
    }

    /// A link that adds a passkey of another device, in place of the one before.
    pub fn device_link(
        &self,
        token: &SessionToken,
        now: UnixTime,
    ) -> Step<Result<LinkToken, Refusal>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let account = actor.account.clone();
        let mut keys = seat(&actor);
        keys.extend([
            Key::PasskeysOf(account.clone()),
            Key::DeviceLink(account.clone()),
            Key::AuditHead(account.clone()),
        ]);
        Step::Load(Load::new(
            Domain::Account(account),
            keys,
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, e| handing(rows, &actor, e),
        ))
    }
}

pub(super) const fn link_of(row: &Row) -> Option<&LinkRow> {
    match row {
        Row::Link(link) => Some(link),
        _ => None,
    }
}

pub(crate) const fn admin_link_of(row: &Row) -> Option<&Digest> {
    match row {
        Row::AdminLink(digest) => Some(digest),
        _ => None,
    }
}

const fn device_link_of(row: &Row) -> Option<&DeviceLinkRow> {
    match row {
        Row::DeviceLink(newest) => Some(newest),
        _ => None,
    }
}

pub(super) fn standings(account: &AccountId, cause: Cause) -> Vec<Key> {
    match cause {
        Cause::Device => vec![
            Key::DeviceLink(account.clone()),
            Key::Sessions(account.clone()),
        ],
        _ => vec![Key::AdminLink(account.clone())],
    }
}

struct Door {
    account: AccountId,
    link: Key,
    identity: Key,
    digest: Digest,
    browser: Digest,
    now: UnixTime,
}

const fn life_of(cause: Cause) -> Option<u64> {
    match cause {
        Cause::Invite => Some(INVITE_SECS),
        Cause::AdminLink => Some(ADMIN_LINK_SECS),
        Cause::EmailLink => Some(EMAIL_LINK_SECS),
        Cause::Device => Some(DEVICE_LINK_SECS),
        Cause::Setup | Cause::RecoveryCode | Cause::Session => None,
    }
}

fn end_of(link: &LinkRow) -> Option<UnixTime> {
    life_of(link.cause).map(|life| UnixTime::new(link.issued.saturating_add(life)))
}

pub(super) fn lapsed(
    rows: &Rows<Key, Record>,
    account: &AccountId,
    digest: &Digest,
    link: &LinkRow,
    identity: &Identity,
    now: UnixTime,
) -> Option<Refusal> {
    let Some(end) = end_of(link) else {
        return Some(Refusal::Busy);
    };
    if now >= end {
        return Some(Refusal::Gone);
    }
    if identity.standing.stopped(now) {
        return Some(Refusal::Gone);
    }
    if link.epoch != identity.epoch {
        return Some(Refusal::Gone);
    }
    match link.cause {
        Cause::EmailLink => return None,
        Cause::Device => return unhanded(rows, account, digest),
        _ => {}
    }
    match read(rows, &Key::AdminLink(account.clone()), admin_link_of) {
        Read::Unreadable => Some(Refusal::Busy),
        Read::Held((_, newest)) if newest != digest => Some(Refusal::Gone),
        Read::Held(_) | Read::Absent => None,
    }
}

/// The end of the invitation that `newest` names, while it still opens.
pub(crate) fn invitation_end(
    rows: &Rows<Key, Record>,
    account: &AccountId,
    newest: &Digest,
    identity: &Identity,
    now: UnixTime,
) -> Option<UnixTime> {
    let Read::Held((_, link)) = read(rows, &Key::Link(account.clone(), *newest), link_of) else {
        return None;
    };
    let open = lapsed(rows, account, newest, link, identity, now).is_none();
    end_of(link).filter(|_| open)
}

fn unhanded(rows: &Rows<Key, Record>, account: &AccountId, digest: &Digest) -> Option<Refusal> {
    let newest = read(rows, &Key::DeviceLink(account.clone()), device_link_of);
    let sessions = read(rows, &Key::Sessions(account.clone()), entries_of);
    match (newest, sessions) {
        (Read::Unreadable, _) | (_, Read::Unreadable) => Some(Refusal::Busy),
        (Read::Held((_, newest)), Read::Held((_, entries)))
            if newest.link == *digest && entries.iter().any(|one| one.id == newest.session) =>
        {
            None
        }
        _ => Some(Refusal::Gone),
    }
}

fn handing(
    rows: &Rows<Key, Record>,
    actor: &Actor,
    mut e: &mut dyn Entropy,
) -> Next<Result<LinkToken, Refusal>> {
    let Some(live) = lived(rows, actor) else {
        return done(Err(Refusal::Anonymous));
    };
    let held = live.session(&actor.account);
    if held.context().freshness(actor.now) != Freshness::Fresh {
        return done(Err(Refusal::StepUp));
    }
    let account = &actor.account;
    let (list, newest) = (
        Key::PasskeysOf(account.clone()),
        Key::DeviceLink(account.clone()),
    );
    let listed = held_or_absent(read(rows, &list, passkeys_of));
    let before = held_or_absent(read(rows, &newest, Some));
    let (Some(listed), Some(before)) = (listed, before) else {
        return done(Err(Refusal::Busy));
    };
    if listed.is_some_and(|(_, entries)| entries.len() >= MAX_PASSKEYS) {
        return done(Err(Refusal::Full));
    }
    let link = LinkToken::mint(account.clone(), &mut e);
    let session = live.session.1.id.clone();
    let end = Some(actor.now.saturating_add(DEVICE_LINK_SECS));
    let row = Record::from_row(Row::Link(LinkRow {
        cause: Cause::Device,
        epoch: live.identity.1.epoch,
        issued: actor.now.secs(),
        mailed: false,
    }));
    let pointer = Record::from_row(Row::DeviceLink(DeviceLinkRow {
        link: link.digest(),
        session: session.clone(),
    }));
    let builder = kept(acting_guard(&mut e, actor, &live), rows, &list);
    let builder = builder.create(link.key(), row, end);
    let builder = match before {
        Some((before, _)) => builder.update(newest, before, pointer, end),
        None => builder.create(newest, pointer, end),
    };
    let by = audit::By {
        actor: Some(account.clone()),
        session: Some(session),
        ..audit::By::default()
    };
    let events = [AuditEvent::DeviceLinkIssued];
    let effect = audit::append_all(builder, rows, account, &by, actor.now, events)
        .and_then(|builder| builder.build().ok());
    let Some(effect) = effect else {
        return done(Err(Refusal::Busy));
    };
    Next::commit(Domain::Account(account.clone()), effect, move || {
        Step::Done(finished(Ok(link)))
    })
}

fn entering(door: &Arc<Door>, cause: Cause) -> Load<Opened> {
    let mut keys = vec![door.link.clone(), door.identity.clone()];
    keys.extend(standings(&door.account, cause));
    let (now, door) = (door.now, Arc::clone(door));
    Load::new(
        Domain::Account(door.account.clone()),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, e| redeeming(rows, &door, e),
    )
}

fn redeeming(rows: &Rows<Key, Record>, door: &Arc<Door>, e: &mut dyn Entropy) -> Next<Opened> {
    let link = read(rows, &door.link, link_of);
    let identity = read(rows, &door.identity, identity_of);
    let (Read::Held(link), Read::Held(identity)) = (&link, &identity) else {
        return done(Err(match (&link, &identity) {
            (Read::Unreadable, _) | (_, Read::Unreadable) => Refusal::Busy,
            _ => Refusal::Gone,
        }));
    };
    let (&(_, link), &(_, identity)) = (link, identity);
    let standings = standings(&door.account, link.cause);
    if standings.iter().any(|key| rows.get(key).is_none()) {
        return Next::Load(entering(door, link.cause));
    }
    let refusal = lapsed(rows, &door.account, &door.digest, link, identity, door.now);
    if let Some(refusal) = refusal {
        return done(Err(refusal));
    }
    let row = EnrolmentRow {
        browser: door.browser,
        cause: link.cause,
        epoch: link.epoch,
        opened: door.now.secs(),
        opener: Some(door.digest),
        rest: Vec::new(),
        candidate: None,
    };
    let mut seen = vec![&door.link, &door.identity];
    seen.extend(&standings);
    let until = end_of(link);
    opened(
        rows,
        &door.account,
        &seen,
        (row, until),
        identity,
        door.now,
        e,
    )
}

fn reopening(
    rows: &Rows<Key, Record>,
    actor: &Actor,
    browser: Digest,
    e: &mut dyn Entropy,
) -> Next<Opened> {
    let Some(live) = lived(rows, actor) else {
        return done(Err(Refusal::Anonymous));
    };
    let held = live.session(&actor.account);
    if held.context().freshness(actor.now) != Freshness::Fresh {
        return done(Err(Refusal::StepUp));
    }
    let (_, identity) = live.identity;
    let row = EnrolmentRow {
        browser,
        cause: Cause::Session,
        epoch: identity.epoch,
        opened: actor.now.secs(),
        opener: Some(actor.digest),
        rest: Vec::new(),
        candidate: None,
    };
    let owner = Key::Identity(actor.account.clone());
    let index = Key::Sessions(actor.account.clone());
    let seen = [&owner, &actor.session, &index];
    opened(
        rows,
        &actor.account,
        &seen,
        (row, None),
        identity,
        actor.now,
        e,
    )
}

pub(crate) fn opening(
    account: &AccountId,
    row: EnrolmentRow,
    identity: &Identity,
    now: UnixTime,
    mut e: &mut dyn Entropy,
) -> (Enrolment, (Key, Record, Option<UnixTime>)) {
    let token = EnrolToken::mint(account.clone(), &mut e);
    let (key, cause) = (token.key(), row.cause);
    let enrolment = Enrolment {
        token,
        cause,
        recovers: recovering(cause, identity, now),
        username: identity.username.clone(),
        until: None,
    };
    let end = Some(now.saturating_add(ENROL_SECS));
    (enrolment, (key, Record::from_row(Row::Enrolment(row)), end))
}

pub(super) fn opened(
    rows: &Rows<Key, Record>,
    account: &AccountId,
    seen: &[&Key],
    (row, until): (EnrolmentRow, Option<UnixTime>),
    identity: &Identity,
    now: UnixTime,
    mut e: &mut dyn Entropy,
) -> Next<Opened> {
    let (enrolment, (key, record, end)) = opening(account, row, identity, now, e);
    let enrolment = Enrolment { until, ..enrolment };
    let guarded = seen.iter().fold(Effect::builder(&mut e), |builder, key| {
        kept(builder, rows, key)
    });
    let Ok(effect) = guarded.create(key, record, end).build() else {
        return done(Err(Refusal::Busy));
    };
    Next::commit(Domain::Account(account.clone()), effect, move || {
        Step::Done(finished(Ok(enrolment)))
    })
}

struct Founding {
    account: AccountId,
    founder: Founder,
    browser: Digest,
    now: UnixTime,
}

/// A founder who never finished and whose account is ended already.
struct Ended {
    account: AccountId,
    claims: Vec<Key>,
}

const fn founded_of(row: &Row) -> Option<&AccountId> {
    match row {
        Row::Founded(account) => Some(account),
        _ => None,
    }
}

fn claiming(founding: Arc<Founding>, ended: Option<Ended>) -> Load<Opened> {
    let founder = &founding.founder;
    let claims = [username_key(&founder.username), email_key(&founder.email)];
    let roster = Key::Roster(0);
    let mut left = ended.as_ref().map_or_else(Vec::new, |e| e.claims.clone());
    left.retain(|key| !claims.contains(key));
    let mut keys = vec![Key::Founded, roster.clone()];
    keys.extend(claims.iter().chain(&left).cloned());
    let now = founding.now;
    let decide = move |rows: &Rows<Key, Record>, mut e: &mut dyn Entropy| {
        let (Some(founded), Some(listed)) = (
            held_or_absent(read(rows, &Key::Founded, founded_of)),
            held_or_absent(read(rows, &roster, roster_of)),
        ) else {
            return done(Err(Refusal::Busy));
        };
        let account = &founding.account;
        let before = match (founded, listed.map(|(_, entries)| entries.as_slice())) {
            (None, None) => None,
            (None, Some(_)) => return done(Err(Refusal::Busy)),
            (Some((_, owner)), Some([(only, name)])) if only == owner && owner != account => {
                Some((owner, name))
            }
            (Some(_), _) => return done(Err(Refusal::Gone)),
        };
        let theirs = |row: &ident_base::Row<Record>| {
            before.is_some_and(|(owner, _)| named(row.record().row()) == Some(owner))
        };
        for key in &claims {
            match rows.get(key) {
                Some(Slot::Absent) => {}
                Some(Slot::Row(row)) if theirs(row) => {}
                Some(Slot::Row(_)) => return done(Err(Refusal::Taken)),
                _ => return done(Err(Refusal::Busy)),
            }
        }
        if let Some((owner, name)) = before
            && ended.as_ref().is_none_or(|ended| ended.account != *owner)
        {
            let next = (owner.clone(), name.clone());
            return Next::Load(unused(Arc::clone(&founding), next));
        }
        let builder = placed(
            Effect::builder(&mut e),
            Key::Founded,
            founded,
            Row::Founded(account.clone()),
        );
        let entry = (account.clone(), founding.founder.username.clone());
        let builder = placed(builder, roster.clone(), listed, Row::Roster(vec![entry]));
        let [username, email] = claims.clone();
        let builder = [
            (username, Row::Username(Some(account.clone()))),
            (email, Row::Email(account.clone())),
        ]
        .into_iter()
        .fold(builder, |builder, (key, row)| {
            let held = match rows.get(&key) {
                Some(Slot::Row(held)) => Some((held, held.record())),
                _ => None,
            };
            placed(builder, key, held, row)
        });
        let builder = left
            .iter()
            .fold(builder, |builder, key| match rows.get(key) {
                Some(Slot::Row(row)) if theirs(row) => builder.delete(key.clone(), row),
                _ => kept(builder, rows, key),
            });
        let Ok(effect) = builder.build() else {
            return done(Err(Refusal::Busy));
        };
        let founding = Arc::clone(&founding);
        Next::commit(Domain::Directory, effect, move || accounting(founding))
    };
    let busy = || finished(Err(Refusal::Busy));
    Load::new(Domain::Directory, keys, now, busy, decide)
}

/// A link whose own founder was taken over does not take over in turn.
fn unused(founding: Arc<Founding>, before: (AccountId, Username)) -> Load<Opened> {
    let account = founding.account.clone();
    let keys = vec![Key::Identity(account.clone()), Key::Loose(account.clone())];
    let (mine, now) = (keys.clone(), founding.now);
    Load::new(
        Domain::Account(account),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, _| {
            if mine
                .iter()
                .any(|key| matches!(rows.get(key), Some(Slot::Row(_))))
            {
                return done(Err(Refusal::Gone));
            }
            if !absent(rows, &mine) {
                return done(Err(Refusal::Busy));
            }
            Next::Load(ending(Arc::clone(&founding), before.clone()))
        },
    )
}

/// Ends the account in its own domain first, where its passkey would finish it. The row it leaves
/// keeps a founding that stopped half way from going on.
fn ending(founding: Arc<Founding>, (account, name): (AccountId, Username)) -> Load<Opened> {
    let (owner, loose) = (Key::Identity(account.clone()), Key::Loose(account.clone()));
    let (keys, now) = (vec![owner.clone(), loose.clone()], founding.now);
    let domain = Domain::Account(account.clone());
    let busy = || finished(Err(Refusal::Busy));
    Load::new(domain.clone(), keys, now, busy, move |rows, mut e| {
        let (Some(identity), Some(held)) = (
            held_or_absent(read(rows, &owner, identity_of)),
            held_or_absent(read(rows, &loose, loose_of)),
        ) else {
            return done(Err(Refusal::Busy));
        };
        let claiming = {
            let (founding, account, name) = (Arc::clone(&founding), account.clone(), name.clone());
            move |emails: &[Digest]| {
                let mut claims = vec![username_key(&name)];
                claims.extend(emails.iter().copied().map(Key::Email));
                claiming(founding, Some(Ended { account, claims }))
            }
        };
        let (builder, emails) = match (identity, held) {
            (None, Some((_, held))) if held.hold == Hold::Invited => {
                return Next::Load(claiming(&held.emails));
            }
            (Some((row, identity)), None) if never_finished(identity) => (
                Effect::builder(&mut e).delete(owner.clone(), row),
                vec![email_digest(&identity.email)],
            ),
            (None, None) => (
                Effect::builder(&mut e).expect_absent(owner.clone()),
                Vec::new(),
            ),
            _ => return done(Err(Refusal::Gone)),
        };
        let row = Record::from_row(Row::Loose(LooseRow {
            hold: Hold::Invited,
            username: username_digest(&name),
            emails: emails.clone(),
        }));
        let Ok(effect) = builder.create(loose.clone(), row, None).build() else {
            return done(Err(Refusal::Busy));
        };
        Next::commit(domain.clone(), effect, move || {
            Step::Load(claiming(&emails))
        })
    })
}

/// Every way to finish an enrolment raises the epoch.
fn never_finished(identity: &Identity) -> bool {
    identity.standing.kept() == Standing::Pending && identity.epoch == 0
}

fn absent(rows: &Rows<Key, Record>, keys: &[Key]) -> bool {
    keys.iter()
        .all(|key| matches!(rows.get(key), Some(Slot::Absent)))
}

fn accounting(founding: Arc<Founding>) -> Step<Opened> {
    let account = founding.account.clone();
    let unborn = [Key::Identity(account.clone()), Key::Loose(account.clone())];
    let mut keys = unborn.to_vec();
    keys.push(Key::AuditHead(account.clone()));
    Step::Load(Load::new(
        Domain::Account(account.clone()),
        keys,
        founding.now,
        || finished(Err(Refusal::Busy)),
        move |rows, mut e| {
            if !absent(rows, &unborn) {
                return done(Err(Refusal::Busy));
            }
            let token = EnrolToken::mint(account.clone(), &mut e);
            let Some(effect) = founded(rows, &founding, &token, &mut e) else {
                return done(Err(Refusal::Busy));
            };
            let opened = Enrolment {
                token,
                cause: Cause::Setup,
                recovers: false,
                username: founding.founder.username.clone(),
                until: None,
            };
            Next::commit(Domain::Account(account.clone()), effect, move || {
                Step::Done(finished(Ok(opened)))
            })
        },
    ))
}

fn founded(
    rows: &Rows<Key, Record>,
    founding: &Founding,
    token: &EnrolToken,
    mut e: &mut dyn Entropy,
) -> Option<Effect<Key, Record>> {
    let Founding {
        account,
        founder,
        browser,
        now,
    } = founding;
    let identity = Identity {
        username: founder.username.clone(),
        email: founder.email.clone(),
        name: founder.name.clone(),
        groups: Groups::new(Vec::new()).ok()?,
        role: Role::Admin,
        standing: Stand::new(Standing::Pending),
        epoch: 0,
        email_proof: EmailProof::Vouched,
    };
    let enrolment = EnrolmentRow {
        browser: *browser,
        cause: Cause::Setup,
        epoch: 0,
        opened: now.secs(),
        opener: None,
        rest: Vec::new(),
        candidate: None,
    };
    let builder = Effect::builder(&mut e)
        .create(
            Key::Identity(account.clone()),
            Record::from_row(Row::Identity(identity)),
            None,
        )
        .create(
            token.key(),
            Record::from_row(Row::Enrolment(enrolment)),
            Some(now.saturating_add(ENROL_SECS)),
        )
        .expect_absent(Key::Loose(account.clone()));
    let by = audit::By {
        actor: Some(account.clone()),
        ..audit::By::default()
    };
    let events = [AuditEvent::Founded, AuditEvent::EmailVouched];
    audit::append_all(builder, rows, account, &by, *now, events)?
        .build()
        .ok()
}
