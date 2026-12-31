use std::sync::Arc;

use ident_base::{Digest, Effect, Entropy, Rows, Slot, UnixTime};

use super::{Cause, Enrolment, Founder, recovering};
use crate::account::{Actor, EmailProof, acting_guard, held_or_absent, lived, passkeys_of, seat};
use crate::admin::kept;
use crate::audit::{self, AuditEvent};
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, Groups, Role, Standing};
use crate::session::{Freshness, Read, done, entries_of, finished, identity_of, read};
use crate::step::{Load, Next, Step};
use crate::store::{
    DeviceLinkRow, Domain, EnrolmentRow, Identity, Key, LinkRow, Record, Row, Stand, email_key,
    username_key,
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
        let browser = browser.binding().digest();
        let keys = vec![
            Key::Founded,
            username_key(&founder.username),
            email_key(&founder.email),
            Key::Roster(0),
        ];
        Step::Load(Load::new(
            Domain::Directory,
            keys,
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, mut e| founding(rows, &founder, &browser, now, &mut e),
        ))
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

const fn admin_link_of(row: &Row) -> Option<&Digest> {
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

fn founding(
    rows: &Rows<Key, Record>,
    founder: &Founder,
    browser: &Digest,
    now: UnixTime,
    mut e: &mut dyn Entropy,
) -> Next<Opened> {
    let (username, email) = (username_key(&founder.username), email_key(&founder.email));
    if matches!(rows.get(&Key::Founded), Some(Slot::Row(_))) {
        return done(Err(Refusal::Gone));
    }
    if matches!(rows.get(&username), Some(Slot::Row(_)))
        || matches!(rows.get(&email), Some(Slot::Row(_)))
    {
        return done(Err(Refusal::Taken));
    }
    let loaded = [&Key::Founded, &username, &email, &Key::Roster(0)];
    if loaded
        .iter()
        .any(|key| !matches!(rows.get(key), Some(Slot::Absent)))
    {
        return done(Err(Refusal::Busy));
    }
    let account = AccountId::generate(&mut e);
    let effect = Effect::builder(&mut e)
        .create(
            Key::Founded,
            Record::from_row(Row::Founded(account.clone())),
            None,
        )
        .create(
            username,
            Record::from_row(Row::Username(Some(account.clone()))),
            None,
        )
        .create(email, Record::from_row(Row::Email(account.clone())), None)
        .create(
            Key::Roster(0),
            Record::from_row(Row::Roster(vec![(
                account.clone(),
                founder.username.clone(),
            )])),
            None,
        )
        .build();
    let Ok(effect) = effect else {
        return done(Err(Refusal::Busy));
    };
    let (founder, browser) = (founder.clone(), *browser);
    Next::commit(Domain::Directory, effect, move || {
        accounting(account, founder, browser, now)
    })
}

fn accounting(
    account: AccountId,
    founder: Founder,
    browser: Digest,
    now: UnixTime,
) -> Step<Opened> {
    let (identity, head) = (
        Key::Identity(account.clone()),
        Key::AuditHead(account.clone()),
    );
    let keys = vec![identity.clone(), head];
    Step::Load(Load::new(
        Domain::Account(account.clone()),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, mut e| {
            if !matches!(rows.get(&identity), Some(Slot::Absent)) {
                return done(Err(Refusal::Busy));
            }
            let token = EnrolToken::mint(account.clone(), &mut e);
            let Some(effect) = founded(rows, &account, &founder, &browser, &token, now, &mut e)
            else {
                return done(Err(Refusal::Busy));
            };
            let opened = Enrolment {
                token,
                cause: Cause::Setup,
                recovers: false,
                username: founder.username.clone(),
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
    account: &AccountId,
    founder: &Founder,
    browser: &Digest,
    token: &EnrolToken,
    now: UnixTime,
    mut e: &mut dyn Entropy,
) -> Option<Effect<Key, Record>> {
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
        );
    let by = audit::By {
        actor: Some(account.clone()),
        ..audit::By::default()
    };
    let events = [AuditEvent::Founded, AuditEvent::EmailVouched];
    audit::append_all(builder, rows, account, &by, now, events)?
        .build()
        .ok()
}
