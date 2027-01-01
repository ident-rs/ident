mod codes;
mod pair;
mod passkeys;

use ident_base::{Builder, Digest, Effect, Entropy, Pending, Rows, UnixTime};
use ident_factor::RecoveryCode;
use ident_webauthn_rp::CredentialId;

use self::passkeys::{Ask, Facts, Verdict, decide};
use crate::admin::Regroup;
use crate::audit::{self, AuditEvent, By};
use crate::bounds::SessionBounds;
use crate::config::Core;
use crate::enrol::codes_of;
use crate::error::Refusal;
use crate::names::{
    AccountId, CredentialLabel, Email, FullName, Groups, Role, SessionId, Standing, Username,
};
use crate::passkey::passkey_of;
use crate::session::{
    Epoch, Held, Live, Opener, Read, done, entries_of, finished, forgotten, fresh, identity_of,
    live, placed, read, seen, session_of,
};
use crate::step::{Load, Next, Step};
use crate::store::{
    CodesRow, Domain, Identity, Key, PairRow, PasskeyEntry, Record, Row, SessionEntry, UntoldRow,
};
use crate::token::SessionToken;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountView {
    id: AccountId,
    username: Username,
    email: Email,
    email_proof: EmailProof,
    name: FullName,
    role: Role,
    standing: Standing,
    opened: Option<Standing>,
    end: Option<UnixTime>,
    groups: Groups,
    passkeys: Vec<PasskeyInfo>,
    pair: PairState,
    codes_left: u8,
    codes_made: Option<UnixTime>,
    pub(crate) seen: Option<UnixTime>,
    pub(crate) invited_until: Option<UnixTime>,
    pub(crate) locked_until: Option<UnixTime>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyInfo {
    id: CredentialId,
    label: CredentialLabel,
    added: UnixTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubjectView {
    account: AccountId,
    standing: Standing,
    epoch: Epoch,
    claims: Claims,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Claims {
    email: Email,
    email_proof: EmailProof,
    name: FullName,
    preferred_username: Username,
    groups: Groups,
}

/// Nothing in ident is decided by it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EmailProof {
    Verified,
    Vouched,
    Unverified,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PairState {
    Set,
    Unset,
}

impl AccountView {
    pub const fn id(&self) -> &AccountId {
        &self.id
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    pub const fn email(&self) -> &Email {
        &self.email
    }

    pub const fn email_proof(&self) -> EmailProof {
        self.email_proof
    }

    pub const fn name(&self) -> &FullName {
        &self.name
    }

    pub const fn role(&self) -> Role {
        self.role
    }

    pub const fn standing(&self) -> Standing {
        self.standing
    }

    /// The standing that a held account gets once it is opened.
    pub const fn opened(&self) -> Option<Standing> {
        self.opened
    }

    pub const fn end(&self) -> Option<UnixTime> {
        self.end
    }

    pub const fn groups(&self) -> &Groups {
        &self.groups
    }

    pub fn passkeys(&self) -> &[PasskeyInfo] {
        &self.passkeys
    }

    pub const fn pair(&self) -> PairState {
        self.pair
    }

    pub const fn codes_left(&self) -> u8 {
        self.codes_left
    }

    pub const fn codes_made(&self) -> Option<UnixTime> {
        self.codes_made
    }

    #[must_use]
    pub fn regrouped(mut self, regroup: &Regroup) -> Self {
        self.groups = regroup.of(&self.groups);
        self
    }

    // The three below are for an admin's view alone: `overview` does not read them.

    /// The latest that a session which still stands was seen.
    pub const fn seen(&self) -> Option<UnixTime> {
        self.seen
    }

    /// The end of the open invitation of an account that has not joined.
    pub const fn invited_until(&self) -> Option<UnixTime> {
        self.invited_until
    }

    /// When the password is taken again, while wrong tries hold it.
    pub const fn locked_until(&self) -> Option<UnixTime> {
        self.locked_until
    }
}

impl PasskeyInfo {
    pub const fn id(&self) -> &CredentialId {
        &self.id
    }

    pub const fn label(&self) -> &CredentialLabel {
        &self.label
    }

    pub const fn added(&self) -> UnixTime {
        self.added
    }
}

impl SubjectView {
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn standing(&self) -> Standing {
        self.standing
    }

    pub const fn epoch(&self) -> Epoch {
        self.epoch
    }

    pub const fn claims(&self) -> &Claims {
        &self.claims
    }

    #[must_use]
    pub fn regrouped(mut self, regroup: &Regroup) -> Self {
        self.claims.groups = regroup.of(&self.claims.groups);
        self
    }
}

impl EmailProof {
    /// The `email_verified` claim (OpenID Connect Core section 5.1).
    pub const fn confirmed(self) -> bool {
        !matches!(self, Self::Unverified)
    }
}

impl Claims {
    pub const fn email(&self) -> &Email {
        &self.email
    }

    pub const fn email_proof(&self) -> EmailProof {
        self.email_proof
    }

    pub const fn name(&self) -> &FullName {
        &self.name
    }

    pub const fn preferred_username(&self) -> &Username {
        &self.preferred_username
    }

    pub const fn groups(&self) -> &Groups {
        &self.groups
    }
}

fn subject_view(account: &AccountId, identity: &Identity, now: UnixTime) -> SubjectView {
    SubjectView {
        account: account.clone(),
        standing: identity.standing.at(now),
        epoch: Epoch::new(identity.epoch),
        claims: Claims {
            email: identity.email.clone(),
            email_proof: identity.email_proof,
            name: identity.name.clone(),
            preferred_username: identity.username.clone(),
            groups: identity.groups.clone(),
        },
    }
}

pub(crate) fn viewed(
    rows: &Rows<Key, Record>,
    account: &AccountId,
    identity: &Identity,
    now: UnixTime,
) -> Option<AccountView> {
    let passkeys = held_or_absent(read(rows, &Key::PasskeysOf(account.clone()), passkeys_of))?;
    let pair = held_or_absent(read(rows, &Key::Pair(account.clone()), pair_of))?;
    let codes = held_or_absent(read(rows, &Key::Codes(account.clone()), codes_of))?;
    Some(account_view(
        account,
        identity,
        passkeys.map_or(&[], |(_, entries)| entries),
        pair.map(|(_, pair)| pair),
        codes.map(|(_, codes)| codes),
        now,
    ))
}

pub(crate) fn supporting(passkeys: &[PasskeyEntry], pair: Option<&PairRow>) -> Standing {
    if !passkeys.is_empty() || pair.is_some_and(|pair| pair.active) {
        Standing::Active
    } else {
        Standing::Pending
    }
}

fn account_view(
    account: &AccountId,
    identity: &Identity,
    passkeys: &[PasskeyEntry],
    pair: Option<&PairRow>,
    codes: Option<&CodesRow>,
    now: UnixTime,
) -> AccountView {
    let (standing, kept) = (identity.standing, supporting(passkeys, pair));
    AccountView {
        id: account.clone(),
        username: identity.username.clone(),
        email: identity.email.clone(),
        email_proof: identity.email_proof,
        name: identity.name.clone(),
        role: identity.role,
        standing: standing.at(now),
        opened: (standing.at(now) == Standing::Held).then(|| standing.turned(kept).at(now)),
        end: identity.standing.end().map(UnixTime::new),
        groups: identity.groups.clone(),
        passkeys: passkeys
            .iter()
            .map(|entry| PasskeyInfo {
                id: entry.id.clone(),
                label: entry.label.clone(),
                added: UnixTime::new(entry.added),
            })
            .collect(),
        pair: match pair {
            Some(row) if row.active => PairState::Set,
            _ => PairState::Unset,
        },
        codes_left: u8::try_from(codes.map_or(0, |codes| codes.digests.len())).unwrap_or(u8::MAX),
        codes_made: codes.and_then(|codes| codes.made).map(UnixTime::new),
        seen: None,
        invited_until: None,
        locked_until: None,
    }
}

impl Core {
    pub fn overview(
        &self,
        token: &SessionToken,
        now: UnixTime,
    ) -> Step<Result<AccountView, Refusal>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        let account = actor.account.clone();
        let mut keys = seat(&actor);
        keys.extend([
            Key::PasskeysOf(account.clone()),
            Key::Pair(account.clone()),
            Key::Codes(account.clone()),
        ]);
        Step::Load(Load::new(
            Domain::Account(account),
            keys,
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, _| overviewing(rows, &actor),
        ))
    }

    /// A subject for the provider alone. Of `session` it asks only that the account still lists it.
    pub fn subject(
        &self,
        account: &AccountId,
        session: Option<&SessionId>,
        now: UnixTime,
    ) -> Step<Option<SubjectView>> {
        let (account, session) = (account.clone(), session.cloned());
        let mut keys = vec![Key::Identity(account.clone())];
        keys.extend(session.iter().map(|_| Key::Sessions(account.clone())));
        Step::Load(Load::new(
            Domain::Account(account.clone()),
            keys,
            now,
            || finished(None),
            move |rows, _| subjecting(rows, &account, session.as_ref(), now),
        ))
    }
}

fn subjecting(
    rows: &Rows<Key, Record>,
    account: &AccountId,
    session: Option<&SessionId>,
    now: UnixTime,
) -> Next<Option<SubjectView>> {
    let listed = |id: &SessionId| match read(rows, &Key::Sessions(account.clone()), entries_of) {
        Read::Held((_, entries)) => entries.iter().any(|entry| entry.id == *id),
        Read::Absent | Read::Unreadable => false,
    };
    if !session.is_none_or(listed) {
        return done(None);
    }
    match read(rows, &Key::Identity(account.clone()), identity_of) {
        Read::Held((_, identity)) => done(Some(subject_view(account, identity, now))),
        Read::Absent | Read::Unreadable => done(None),
    }
}

fn overviewing(rows: &Rows<Key, Record>, actor: &Actor) -> Next<Result<AccountView, Refusal>> {
    let Some(open) = lived(rows, actor) else {
        return done(Err(Refusal::Anonymous));
    };
    done(viewed(rows, &actor.account, open.identity.1, actor.now).ok_or(Refusal::Busy))
}

impl Core {
    pub fn rename(
        &self,
        token: &SessionToken,
        name: FullName,
        now: UnixTime,
    ) -> Step<Result<(), Refusal>> {
        let who = Actor::of(token, self.config().sessions(), now);
        let account = who.account.clone();
        let mut keys = seat(&who);
        keys.push(Key::AuditHead(account.clone()));
        Step::Load(Load::new(
            Domain::Account(account),
            keys,
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, mut e| naming(rows, &who, &name, &mut e),
        ))
    }

    pub fn passkey_rename(
        &self,
        token: &SessionToken,
        passkey: &CredentialId,
        label: CredentialLabel,
        now: UnixTime,
    ) -> Step<Result<(), Refusal>> {
        let who = Actor::of(token, self.config().sessions(), now);
        let (account, named) = (who.account.clone(), passkey.clone());
        let mut keys = seat(&who);
        keys.extend([
            Key::PasskeysOf(account.clone()),
            Key::AuditHead(account.clone()),
        ]);
        Step::Load(Load::new(
            Domain::Account(account),
            keys,
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, mut e| renaming(rows, &who, &named, &label, &mut e),
        ))
    }

    /// Removes an own passkey, with the other sessions it opened.
    pub fn passkey_remove(
        &self,
        token: &SessionToken,
        passkey: &CredentialId,
        now: UnixTime,
    ) -> Step<Result<(), Refusal>> {
        let who = Actor::of(token, self.config().sessions(), now);
        Step::Load(removal(who, passkey.clone(), Vec::new()))
    }
}

impl Core {
    /// Removes the own password with its code, and the other sessions it opened.
    pub fn pair_remove(&self, token: &SessionToken, now: UnixTime) -> Step<Result<(), Refusal>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        Step::Load(unpaired(actor, Vec::new()))
    }
}

impl Core {
    pub fn codes_renew(
        &self,
        token: &SessionToken,
        now: UnixTime,
    ) -> Step<Result<Vec<RecoveryCode>, Refusal>> {
        let actor = Actor::of(token, self.config().sessions(), now);
        Step::Load(renewal(actor, Vec::new()))
    }
}

struct Decided<'a> {
    live: Live<'a>,
    listed: Option<Held<'a, Vec<PasskeyEntry>>>,
    pair: Option<Held<'a, PairRow>>,
    at: usize,
}

pub(crate) const fn held_or_absent<'a, T>(read: Read<'a, T>) -> Option<Option<Held<'a, T>>> {
    match read {
        Read::Absent => Some(None),
        Read::Held(held) => Some(Some(held)),
        Read::Unreadable => None,
    }
}

fn decided<'a>(
    rows: &'a Rows<Key, Record>,
    who: &Actor,
    named: &CredentialId,
    ask: Ask,
    with_pair: bool,
) -> Result<Decided<'a>, Refusal> {
    let found = lived(rows, who).ok_or(Refusal::Anonymous)?;
    let listed = held_or_absent(read(
        rows,
        &Key::PasskeysOf(who.account.clone()),
        passkeys_of,
    ));
    let pair = if with_pair {
        held_or_absent(read(rows, &Key::Pair(who.account.clone()), pair_of))
    } else {
        Some(None)
    };
    let (Some(listed), Some(pair)) = (listed, pair) else {
        return Err(Refusal::Busy);
    };
    let ids: Vec<&[u8]> = listed.map_or_else(Vec::new, |(_, entries)| {
        entries.iter().map(|entry| entry.id.as_bytes()).collect()
    });
    let facts = Facts {
        fresh: fresh(found.session.1.auth_time, who.now.secs()),
        listed: &ids,
        named: named.as_bytes(),
        pair: pair.map(|(_, held)| held.active),
    };
    match decide(ask, &facts) {
        Verdict::Relabel(at) | Verdict::Drop(at) => Ok(Decided {
            live: found,
            listed,
            pair,
            at,
        }),
        Verdict::StepUp => Err(Refusal::StepUp),
        Verdict::Missing => Err(Refusal::Missing),
        Verdict::LastMethod => Err(Refusal::LastMethod),
    }
}

fn settled(
    account: &AccountId,
    effect: Option<Effect<Key, Record>>,
    then: impl FnOnce() -> Step<Result<(), Refusal>> + Send + 'static,
) -> Next<Result<(), Refusal>> {
    match effect {
        Some(effect) => Next::commit(Domain::Account(account.clone()), effect, then),
        None => done(Err(Refusal::Busy)),
    }
}

fn without(entries: &[PasskeyEntry], at: usize) -> Option<Vec<PasskeyEntry>> {
    let (head, tail) = entries.split_at_checked(at)?;
    let (_, rest) = tail.split_first()?;
    Some([head, rest].concat())
}

fn relabelled(
    entries: &[PasskeyEntry],
    at: usize,
    label: &CredentialLabel,
) -> Option<Vec<PasskeyEntry>> {
    let mut list = entries.to_vec();
    list.get_mut(at)?.label = label.clone();
    Some(list)
}

fn naming(
    rows: &Rows<Key, Record>,
    who: &Actor,
    name: &FullName,
    e: &mut impl Entropy,
) -> Next<Result<(), Refusal>> {
    let Some(open) = lived(rows, who) else {
        return done(Err(Refusal::Anonymous));
    };
    let (row, identity) = open.identity;
    let Some(renamed) = identity.renamed(name) else {
        return done(Ok(()));
    };
    let account = &who.account;
    let builder = Effect::builder(e)
        .update(
            Key::Identity(account.clone()),
            row,
            Record::from_row(Row::Identity(renamed)),
            None,
        )
        .expect(who.session.clone(), open.session.0)
        .expect(Key::Sessions(account.clone()), open.index.0);
    let effect = audit::append(
        builder,
        rows,
        account,
        account,
        who.now,
        AuditEvent::NameChanged,
        Some(open.session.1.id.clone()),
    )
    .and_then(|b| b.build().ok());
    settled(account, effect, || Step::Done(finished(Ok(()))))
}

fn renaming(
    rows: &Rows<Key, Record>,
    who: &Actor,
    named: &CredentialId,
    label: &CredentialLabel,
    e: &mut impl Entropy,
) -> Next<Result<(), Refusal>> {
    let found = match decided(rows, who, named, Ask::Rename, false) {
        Ok(found) => found,
        Err(refusal) => return done(Err(refusal)),
    };
    let Some((seen, entries)) = found.listed else {
        return done(Err(Refusal::Busy));
    };
    let Some(renamed) = relabelled(entries, found.at, label) else {
        return done(Err(Refusal::Busy));
    };
    let effect = audit::append(
        acting_guard(e, who, &found.live).update(
            Key::PasskeysOf(who.account.clone()),
            seen,
            Record::from_row(Row::PasskeysOf(renamed)),
            None,
        ),
        rows,
        &who.account,
        &who.account,
        who.now,
        AuditEvent::PasskeyRenamed,
        Some(found.live.session.1.id.clone()),
    )
    .and_then(|b| b.build().ok());
    settled(&who.account, effect, || Step::Done(finished(Ok(()))))
}

fn removal(who: Actor, named: CredentialId, others: Vec<Key>) -> Load<Result<(), Refusal>> {
    let account = who.account.clone();
    let mut keys = seat(&who);
    keys.extend([
        Key::PasskeysOf(account.clone()),
        Key::Pair(account.clone()),
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account.clone()),
    ]);
    keys.extend(others);
    Load::new(
        Domain::Account(account),
        keys,
        who.now,
        || finished(Err(Refusal::Busy)),
        move |rows, mut e| removing(rows, &who, &named, &mut e),
    )
}

fn removing(
    rows: &Rows<Key, Record>,
    who: &Actor,
    named: &CredentialId,
    e: &mut impl Entropy,
) -> Next<Result<(), Refusal>> {
    let found = match decided(rows, who, named, Ask::Remove, true) {
        Ok(found) => found,
        Err(refusal) => return done(Err(refusal)),
    };
    let Some((list, entries)) = found.listed else {
        return done(Err(Refusal::Busy));
    };
    let Some(kept) = without(entries, found.at) else {
        return done(Err(Refusal::Busy));
    };
    let gone = Opener::Passkey(named.clone());
    let (builder, lost) = match ending_guard(rows, e, who, &found.live, &gone) {
        Ok(ending) => ending,
        Err(Unended::Unread(others)) => {
            return Next::Load(removal(who.clone(), named.clone(), others));
        }
        Err(Unended::Unreadable) => return done(Err(Refusal::Busy)),
    };
    let builder = builder.update(
        Key::PasskeysOf(who.account.clone()),
        list,
        Record::from_row(Row::PasskeysOf(kept)),
        None,
    );
    let builder = seen(builder, Key::Pair(who.account.clone()), found.pair);
    let by = By {
        actor: Some(who.account.clone()),
        session: Some(found.live.session.1.id.clone()),
        client: None,
        lost: Some(lost),
    };
    let event = AuditEvent::PasskeyRemoved;
    let effect = audit::append_by(builder, rows, &who.account, by, who.now, event)
        .and_then(|b| b.build().ok());
    let (credential, now) = (named.clone(), who.now);
    settled(&who.account, effect, move || {
        Step::Load(reservation(credential, now))
    })
}

#[derive(Clone)]
pub(crate) struct Actor {
    pub(crate) account: AccountId,
    pub(crate) session: Key,
    pub(crate) digest: Digest,
    pub(crate) bounds: SessionBounds,
    pub(crate) now: UnixTime,
}

impl Actor {
    pub(crate) fn of(token: &SessionToken, bounds: SessionBounds, now: UnixTime) -> Self {
        Self {
            account: token.account().clone(),
            session: token.key(),
            digest: token.digest(),
            bounds,
            now,
        }
    }
}

pub(crate) fn seat(actor: &Actor) -> Vec<Key> {
    vec![
        Key::Identity(actor.account.clone()),
        actor.session.clone(),
        Key::Sessions(actor.account.clone()),
    ]
}

pub(crate) fn lived<'a>(rows: &'a Rows<Key, Record>, actor: &Actor) -> Option<Live<'a>> {
    let owner = read(rows, &Key::Identity(actor.account.clone()), identity_of);
    let row = read(rows, &actor.session, session_of);
    let list = read(rows, &Key::Sessions(actor.account.clone()), entries_of);
    live(&owner, &row, &list, &actor.digest, &actor.bounds, actor.now)
}

pub(crate) fn acting_guard(
    e: &mut impl Entropy,
    actor: &Actor,
    open: &Live<'_>,
) -> Builder<Key, Record> {
    Effect::builder(e)
        .expect(Key::Identity(actor.account.clone()), open.identity.0)
        .expect(actor.session.clone(), open.session.0)
        .expect(Key::Sessions(actor.account.clone()), open.index.0)
}

pub(crate) enum Unended {
    Unread(Vec<Key>),
    Unreadable,
}

fn ending_guard(
    rows: &Rows<Key, Record>,
    e: &mut impl Entropy,
    actor: &Actor,
    open: &Live<'_>,
    gone: &Opener,
) -> Result<(Builder<Key, Record>, UntoldRow), Unended> {
    let builder = Effect::builder(e)
        .expect(Key::Identity(actor.account.clone()), open.identity.0)
        .expect(actor.session.clone(), open.session.0);
    others_ended(
        rows,
        builder,
        &actor.account,
        &actor.digest,
        open.index,
        gone,
    )
}

pub(crate) fn others_ended(
    rows: &Rows<Key, Record>,
    mut builder: Builder<Key, Record>,
    account: &AccountId,
    own: &Digest,
    (index, entries): Held<'_, Vec<SessionEntry>>,
    gone: &Opener,
) -> Result<(Builder<Key, Record>, UntoldRow), Unended> {
    let key = |entry: &SessionEntry| Key::Session(account.clone(), entry.secret);
    let others = || entries.iter().filter(|entry| entry.secret != *own);
    if others().any(|entry| rows.get(&key(entry)).is_none()) {
        return Err(Unended::Unread(others().map(key).collect()));
    }
    let (mut dropped, mut ended) = (Vec::new(), Vec::new());
    for entry in others() {
        let at = key(entry);
        let (stays, next) = match read(rows, &at, session_of) {
            Read::Held((seen, row)) if row.made.as_ref().is_some_and(|m| m.opener != *gone) => {
                (true, builder.expect(at, seen))
            }
            Read::Held((seen, _)) => {
                ended.push(entry.id.clone());
                (false, builder.delete(at, seen))
            }
            Read::Absent => (false, builder.expect_absent(at)),
            Read::Unreadable => return Err(Unended::Unreadable),
        };
        builder = next;
        if !stays {
            dropped.push(entry.id.clone());
        }
    }
    let browsers = Key::Browsers(account.clone());
    let builder = forgotten(rows, builder, browsers, &ended);
    let list = Key::Sessions(account.clone());
    if dropped.is_empty() {
        return Ok((builder.expect(list, index), UntoldRow::default()));
    }
    let mut kept = entries.clone();
    kept.retain(|entry| !dropped.contains(&entry.id));
    let kept = Record::from_row(Row::Sessions(kept));
    let builder = builder.update(list, index, kept, None);
    Ok((builder, UntoldRow::of(ended)))
}

pub(crate) fn step_key(account: &AccountId) -> Key {
    Key::Factor(account.clone(), ident_factor::Key::TotpStep)
}

fn unpaired(actor: Actor, others: Vec<Key>) -> Load<Result<(), Refusal>> {
    let account = actor.account.clone();
    let mut keys = seat(&actor);
    keys.extend([
        Key::PasskeysOf(account.clone()),
        Key::Pair(account.clone()),
        step_key(&account),
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account.clone()),
    ]);
    keys.extend(others);
    Load::new(
        Domain::Account(account),
        keys,
        actor.now,
        || finished(Err(Refusal::Busy)),
        move |rows, mut e| unpairing(rows, &actor, &mut e),
    )
}

fn unpairing(
    rows: &Rows<Key, Record>,
    actor: &Actor,
    e: &mut impl Entropy,
) -> Next<Result<(), Refusal>> {
    let Some(open) = lived(rows, actor) else {
        return done(Err(Refusal::Anonymous));
    };
    let account = &actor.account;
    let step = step_key(account);
    let listed = held_or_absent(read(rows, &Key::PasskeysOf(account.clone()), passkeys_of));
    let held_pair = held_or_absent(read(rows, &Key::Pair(account.clone()), pair_of));
    let stepped = held_or_absent(read(rows, &step, step_of));
    let (Some(listed), Some(held_pair), Some(stepped)) = (listed, held_pair, stepped) else {
        return done(Err(Refusal::Busy));
    };
    let facts = pair::Facts {
        fresh: fresh(open.session.1.auth_time, actor.now.secs()),
        passkeys: listed.map_or(0, |(_, entries)| entries.len()),
        pair: held_pair.map(|(_, held)| held.active),
    };
    match pair::decide(&facts) {
        pair::Verdict::Remove => {}
        pair::Verdict::StepUp => return done(Err(Refusal::StepUp)),
        pair::Verdict::Missing => return done(Err(Refusal::Missing)),
        pair::Verdict::LastMethod => return done(Err(Refusal::LastMethod)),
    }
    let Some((pair_row, _)) = held_pair else {
        return done(Err(Refusal::Busy));
    };
    let (builder, lost) = match ending_guard(rows, e, actor, &open, &Opener::Pair) {
        Ok(ending) => ending,
        Err(Unended::Unread(others)) => return Next::Load(unpaired(actor.clone(), others)),
        Err(Unended::Unreadable) => return done(Err(Refusal::Busy)),
    };
    let builder = seen(builder, Key::PasskeysOf(account.clone()), listed);
    let builder = builder.delete(Key::Pair(account.clone()), pair_row);
    let builder = match stepped {
        Some((seen, _)) => builder.delete(step, seen),
        None => builder.expect_absent(step),
    };
    let by = By {
        actor: Some(account.clone()),
        session: Some(open.session.1.id.clone()),
        client: None,
        lost: Some(lost),
    };
    let event = AuditEvent::PairRemoved;
    let effect =
        audit::append_by(builder, rows, account, by, actor.now, event).and_then(|b| b.build().ok());
    settled(account, effect, || Step::Done(finished(Ok(()))))
}

type Renewal = Result<Vec<RecoveryCode>, Refusal>;

pub(crate) fn code_key(account: &AccountId, digest: Digest) -> Key {
    Key::Factor(account.clone(), ident_factor::Key::Recovery(digest))
}

fn renewal(actor: Actor, listed: Vec<Key>) -> Load<Renewal> {
    let account = actor.account.clone();
    let mut keys = seat(&actor);
    keys.extend([Key::Codes(account.clone()), Key::AuditHead(account.clone())]);
    keys.extend(listed);
    Load::new(
        Domain::Account(account),
        keys,
        actor.now,
        || finished(Err(Refusal::Busy)),
        move |rows, mut e| renewing(rows, &actor, &mut e),
    )
}

fn code_read<'a>(
    rows: &'a Rows<Key, Record>,
    key: &Key,
) -> Option<(codes::Code, Option<&'a ident_base::Row<Record>>)> {
    if rows.get(key).is_none() {
        return Some((codes::Code::Unread, None));
    }
    match read(rows, key, code_of) {
        Read::Absent => Some((codes::Code::Gone, None)),
        Read::Held((row, _)) => Some((codes::Code::Held, Some(row))),
        Read::Unreadable => None,
    }
}

fn renewing(rows: &Rows<Key, Record>, actor: &Actor, e: &mut impl Entropy) -> Next<Renewal> {
    let Some(current) = lived(rows, actor) else {
        return done(Err(Refusal::Anonymous));
    };
    let account = &actor.account;
    let held = Key::Codes(account.clone());
    let Some(listed) = held_or_absent(read(rows, &held, codes_of)) else {
        return done(Err(Refusal::Busy));
    };
    let old = listed.map_or(&[][..], |(_, codes)| codes.digests.as_slice());
    let mut classes = Vec::new();
    let mut replaced = Vec::new();
    for digest in old {
        let key = code_key(account, *digest);
        let Some((class, row)) = code_read(rows, &key) else {
            return done(Err(Refusal::Busy));
        };
        classes.push(class);
        replaced.push((key, row));
    }
    let facts = codes::Facts {
        fresh: fresh(current.session.1.auth_time, actor.now.secs()),
        listed: &classes,
    };
    match codes::decide(&facts) {
        codes::Verdict::StepUp => return done(Err(Refusal::StepUp)),
        codes::Verdict::ReadFirst => {
            let named = replaced.into_iter().map(|(key, _)| key).collect();
            return Next::Load(renewal(actor.clone(), named));
        }
        codes::Verdict::Renew => {}
    }
    let mut builder = acting_guard(e, actor, &current);
    for (key, row) in replaced {
        builder = match row {
            Some(row) => builder.delete(key, row),
            None => builder.expect_absent(key),
        };
    }
    let Some((pending, renewed)) = crate::enrol::issuing(account, e) else {
        return done(Err(Refusal::Busy));
    };
    let renewed = CodesRow {
        digests: renewed,
        made: Some(actor.now.secs()),
    };
    let builder = placed(builder, held, listed, Row::Codes(renewed));
    let effect = audit::append(
        builder,
        rows,
        account,
        account,
        actor.now,
        AuditEvent::CodesRenewed,
        Some(current.session.1.id.clone()),
    )
    .and_then(|b| b.build().ok());
    let Some(effect) = effect else {
        return done(Err(Refusal::Busy));
    };
    match pending.join(Pending::new((), effect)) {
        Ok(joined) => Next::hold(Domain::Account(account.clone()), joined, |(codes, ())| {
            Step::Done(finished(Ok(codes)))
        }),
        Err(_) => done(Err(Refusal::Busy)),
    }
}

fn reservation(credential: CredentialId, now: UnixTime) -> Load<Result<(), Refusal>> {
    let key = Key::Passkey(ident_webauthn_rp::Key::Credential(credential));
    Load::new(
        Domain::Passkeys,
        vec![key.clone()],
        now,
        || finished(Ok(())),
        move |rows, mut e| match read(rows, &key, passkey_of) {
            Read::Held((seen, _)) => {
                match Effect::builder(&mut e).delete(key.clone(), seen).build() {
                    Ok(effect) => {
                        Next::commit(Domain::Passkeys, effect, || Step::Done(finished(Ok(()))))
                    }
                    Err(_) => done(Ok(())),
                }
            }
            Read::Absent | Read::Unreadable => done(Ok(())),
        },
    )
}

pub(crate) const fn passkeys_of(row: &Row) -> Option<&Vec<PasskeyEntry>> {
    match row {
        Row::PasskeysOf(entries) => Some(entries),
        _ => None,
    }
}

pub(crate) const fn pair_of(row: &Row) -> Option<&PairRow> {
    match row {
        Row::Pair(pair) => Some(pair),
        _ => None,
    }
}

pub(crate) const fn step_of(row: &Row) -> Option<&ident_factor::Record> {
    match row {
        Row::Factor(record @ ident_factor::Record::TotpStep(_)) => Some(record),
        _ => None,
    }
}

const fn code_of(row: &Row) -> Option<&ident_factor::Record> {
    match row {
        Row::Factor(record @ ident_factor::Record::Recovery(_)) => Some(record),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
