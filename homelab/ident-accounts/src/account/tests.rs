use ident_base::{Digest, Slot, Store};
use ident_testkit::{Decide, MemStore, Seeded, race, seeded};
use ident_webauthn_rp::CredentialId;

use super::{AccountView, CodesRow, EmailProof, PairState};
use crate::audit::AuditEvent;
use crate::bounds::SessionBounds;
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{
    AccountId, CredentialLabel, Email, FullName, Group, Groups, Role, SessionId, Standing, Username,
};
use crate::passkey::account_step;
use crate::rig::{self, Held, T0, ada, at, deciding, deployed, digest_of, ok, until_done};
use crate::session::{Method, Opener};
use crate::step::{Signal, Step};
use crate::store::{
    AuditRow, BrowserEntry, BrowsersRow, Domain, Identity, Key, Made, PairRow, PasskeyEntry,
    Record, Row, SessionEntry, SessionRow, Stand,
};
use crate::token::SessionToken;
use crate::{FRESH_SECS, MAX_BROWSERS, MAX_SESSIONS, RECOVERY_CODES, SESSION_IDLE_SECS};

type Check = Result<(), String>;

fn grace(standing: Standing, epoch: u64) -> Result<Identity, String> {
    Ok(Identity {
        username: ok(Username::parse("grace-h"))?,
        email: ok(Email::parse("grace@example.net"))?,
        name: ok(FullName::parse("Grace Hopper"))?,
        groups: ok(Groups::new(vec![
            ok(Group::parse("family"))?,
            ok(Group::parse("admins"))?,
        ]))?,
        role: Role::Admin,
        standing: Stand::new(standing),
        epoch,
        email_proof: EmailProof::Unverified,
    })
}

fn pair(active: bool) -> PairRow {
    PairRow {
        hash: format!(
            "$argon2id$v=19$m=19456,t=2,p=1${}${}",
            "A".repeat(22),
            "A".repeat(43)
        ),
        seal_version: 1,
        sealed: vec![7; 48],
        active,
        set: 99,
    }
}

fn texts(groups: &Groups) -> Vec<&str> {
    groups.iter().map(Group::as_str).collect()
}

struct Rig {
    core: Core,
    store: MemStore<Key, Record>,
    e: Seeded,
    account: AccountId,
}

impl Rig {
    fn new() -> Result<Self, String> {
        Ok(Self {
            core: deployed(SessionBounds::STANDARD)?,
            store: MemStore::new(),
            e: seeded(7),
            account: AccountId::from_bytes([7; 16]),
        })
    }

    fn set(&mut self, key: Key, row: Row) -> Check {
        rig::set(&mut self.store, &mut self.e, key, row, None)
    }

    fn plant(&mut self, row: SessionRow) -> Result<SessionToken, String> {
        let token = SessionToken::mint(self.account.clone(), &mut self.e);
        rig::plant(&mut self.store, &mut self.e, &token, row, None)?;
        Ok(token)
    }

    fn identity(&mut self, identity: Identity) -> Check {
        self.set(Key::Identity(self.account.clone()), Row::Identity(identity))
    }

    fn once<T: 'static>(&mut self, step: Step<T>, keys: &[Key]) -> Result<T, String> {
        let account = self.account.clone();
        self.once_of(&account, step, keys)
    }

    fn once_of<T: 'static>(
        &mut self,
        account: &AccountId,
        step: Step<T>,
        keys: &[Key],
    ) -> Result<T, String> {
        let load = match step {
            Step::Load(load) => load,
            other => return Err(format!("not a load: {other:?}")),
        };
        assert_eq!(load.domain(), &Domain::Account(account.clone()));
        assert_eq!(load.keys(), keys);
        let rows = ok(self.store.load(load.keys(), load.now()))?;
        match load.resume(rows, &mut self.e) {
            Step::Done(outcome) => {
                let (verdict, followups, signals) = outcome.into_parts();
                assert!(followups.is_empty(), "followups {followups:?}");
                assert!(signals.is_empty(), "signals {signals:?}");
                Ok(verdict)
            }
            other => Err(format!("the decision answered {other:?}")),
        }
    }
}

fn session(epoch: u64) -> SessionRow {
    SessionRow {
        id: SessionId::from_bytes([9; 16]),
        method: Method::Passkey,
        created: T0 + 2,
        auth_time: T0 + 2,
        last_seen: T0 + 2,
        epoch,
        made: None,
    }
}

fn keys_of(token: &SessionToken) -> [Key; 6] {
    let account = token.account().clone();
    [
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
        Key::PasskeysOf(account.clone()),
        Key::Pair(account.clone()),
        Key::Codes(account),
    ]
}

fn digests(n: u8) -> Vec<Digest> {
    (1..=n).map(|i| Digest::from_bytes([i; 32])).collect()
}

const fn codes(digests: Vec<Digest>, made: Option<u64>) -> Row {
    Row::Codes(CodesRow { digests, made })
}

fn grace_with_session() -> Result<(Rig, SessionToken), String> {
    let mut rig = Rig::new()?;
    rig.identity(grace(Standing::Active, u64::MAX)?)?;
    let token = rig.plant(session(u64::MAX))?;
    Ok((rig, token))
}

fn full() -> Result<(Rig, SessionToken), String> {
    let (mut rig, token) = grace_with_session()?;
    let account = rig.account.clone();
    rig.set(
        Key::PasskeysOf(account.clone()),
        Row::PasskeysOf(vec![
            entry(b"key-two", "Phone", T0 + 7)?,
            entry(b"key-one", "Laptop", T0 + 5)?,
        ]),
    )?;
    rig.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    rig.set(Key::Codes(account), codes(digests(3), Some(T0 + 9)))?;
    Ok((rig, token))
}

fn overview_at(
    rig: &mut Rig,
    token: &SessionToken,
    now: u64,
) -> Result<Result<AccountView, Refusal>, String> {
    let step = rig.core.overview(token, at(now));
    rig.once(step, &keys_of(token))
}

fn graces(view: &AccountView, account: &AccountId) {
    assert_eq!(view.id(), account);
    assert_eq!(view.username().as_str(), "grace-h");
    assert_eq!(view.email().as_str(), "grace@example.net");
    assert_eq!(view.email_proof(), EmailProof::Unverified);
    assert_eq!(view.name().as_str(), "Grace Hopper");
    assert_eq!(view.role(), Role::Admin);
    assert_eq!(view.standing(), Standing::Active);
    assert_eq!(texts(view.groups()), ["admins", "family"]);
}

fn entry(id: &[u8], label: &str, added: u64) -> Result<PasskeyEntry, String> {
    Ok(PasskeyEntry {
        id: ok(CredentialId::from_bytes(id))?,
        label: ok(CredentialLabel::parse(label))?,
        added,
    })
}

#[test]
fn the_subject_view_is_the_identity_row() -> Check {
    let mut rig = Rig::new()?;
    let account = rig.account.clone();
    rig.set(Key::Sessions(account.clone()), Row::Sessions(Vec::new()))?;
    rig.set(
        Key::PasskeysOf(account.clone()),
        Row::PasskeysOf(vec![entry(b"key-one", "Laptop", T0)?]),
    )?;
    rig.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    let keys = [Key::Identity(account.clone())];

    rig.identity(ada(Standing::Active, 3)?)?;
    let step = rig.core.subject(&account, None, at(T0 + 1));
    let Some(view) = rig.once(step, &keys)? else {
        return Err("no view for ada".to_owned());
    };
    assert_eq!(view.account(), &account);
    assert_eq!(view.account().to_string(), "BwcHBwcHBwcHBwcHBwcHBw");
    assert_eq!(view.standing(), Standing::Active);
    assert_eq!(view.epoch().get(), 3);
    let claims = view.claims();
    assert_eq!(claims.preferred_username().as_str(), "ada");
    assert_eq!(claims.email().as_str(), "ada@example.org");
    assert_eq!(claims.email_proof(), EmailProof::Verified);
    assert_eq!(claims.name().as_str(), "Ada");
    assert_eq!(claims.groups().iter().count(), 0);

    for standing in [Standing::Disabled, Standing::Pending] {
        rig.identity(grace(standing, u64::MAX)?)?;
        let step = rig.core.subject(&account, None, at(T0 + 1));
        let Some(view) = rig.once(step, &keys)? else {
            return Err(format!("no view for {standing:?}"));
        };
        assert_eq!(view.standing(), standing);
        assert_eq!(view.epoch().get(), u64::MAX);
        let claims = view.claims();
        assert_eq!(claims.preferred_username().as_str(), "grace-h");
        assert_eq!(claims.email().as_str(), "grace@example.net");
        assert_eq!(claims.email_proof(), EmailProof::Unverified);
        assert_eq!(claims.name().as_str(), "Grace Hopper");
        assert_eq!(texts(claims.groups()), ["admins", "family"]);
    }
    Ok(())
}

#[test]
fn a_subject_without_an_identity_is_none() -> Check {
    let mut rig = Rig::new()?;
    let account = rig.account.clone();
    let keys = [Key::Identity(account.clone())];

    let step = rig.core.subject(&account, None, at(T0 + 1));
    assert_eq!(rig.once(step, &keys)?, None);

    rig.set(Key::Identity(account.clone()), Row::Sessions(Vec::new()))?;
    let step = rig.core.subject(&account, None, at(T0 + 1));
    assert_eq!(rig.once(step, &keys)?, None);

    rig.identity(ada(Standing::Active, 3)?)?;
    let step = rig.core.subject(&account, None, at(T0 + 1));
    let Some(view) = rig.once(step, &keys)? else {
        return Err("no view for ada".to_owned());
    };
    assert_eq!(view.claims().preferred_username().as_str(), "ada");

    let other = AccountId::from_bytes([8; 16]);
    let step = rig.core.subject(&other, None, at(T0 + 1));
    assert_eq!(
        rig.once_of(&other, step, &[Key::Identity(other.clone())])?,
        None
    );
    Ok(())
}

#[test]
fn a_subject_asked_with_a_session_is_none_once_the_session_is_off_the_list() -> Check {
    let mut rig = Rig::new()?;
    let account = rig.account.clone();
    let keys = [
        Key::Identity(account.clone()),
        Key::Sessions(account.clone()),
    ];
    rig.identity(ada(Standing::Active, 3)?)?;
    let entry = |id: u8| SessionEntry {
        id: SessionId::from_bytes([id; 16]),
        secret: Digest::from_bytes([id; 32]),
        last_seen: T0,
    };
    let asked = SessionId::from_bytes([1; 16]);
    for (listed, known) in [
        (None, false),
        (Some(vec![entry(1), entry(2)]), true),
        (Some(vec![entry(2)]), false),
    ] {
        if let Some(entries) = listed {
            rig.set(Key::Sessions(account.clone()), Row::Sessions(entries))?;
        }
        let step = rig.core.subject(&account, Some(&asked), at(T0 + 1));
        assert_eq!(rig.once(step, &keys)?.is_some(), known);
    }
    Ok(())
}

#[test]
fn the_overview_is_the_accounts_own_rows() -> Check {
    let now = T0 + 2 + FRESH_SECS + 1;
    let (mut rig, token) = full()?;
    let account = rig.account.clone();
    let Ok(view) = overview_at(&mut rig, &token, now)? else {
        return Err("no overview of a live session that is not fresh".to_owned());
    };
    graces(&view, &account);
    let [first, second] = view.passkeys() else {
        return Err(format!("passkeys {:?}", view.passkeys()));
    };
    assert_eq!(first.id(), &ok(CredentialId::from_bytes(b"key-two"))?);
    assert_eq!(first.label().as_str(), "Phone");
    assert_eq!(first.added(), at(T0 + 7));
    assert_eq!(second.id(), &ok(CredentialId::from_bytes(b"key-one"))?);
    assert_eq!(second.label().as_str(), "Laptop");
    assert_eq!(second.added(), at(T0 + 5));
    assert_eq!(view.pair(), PairState::Set);
    assert_eq!(view.codes_left(), 3);
    assert_eq!(view.codes_made(), Some(at(T0 + 9)));

    rig.set(Key::Pair(account.clone()), Row::Pair(pair(false)))?;
    let Ok(view) = overview_at(&mut rig, &token, now)? else {
        return Err("no overview with an inactive pair".to_owned());
    };
    graces(&view, &account);
    assert_eq!(view.passkeys().len(), 2);
    assert_eq!(view.pair(), PairState::Unset);
    assert_eq!(view.codes_left(), 3);

    rig.set(Key::Codes(account.clone()), codes(Vec::new(), None))?;
    let Ok(view) = overview_at(&mut rig, &token, now)? else {
        return Err("no overview with no codes".to_owned());
    };
    assert_eq!((view.codes_left(), view.codes_made()), (0, None));
    assert_eq!(view.passkeys().len(), 2);

    let (mut bare, token) = grace_with_session()?;
    let Ok(view) = overview_at(&mut bare, &token, now)? else {
        return Err("no overview of an account with no other row".to_owned());
    };
    graces(&view, &account);
    assert_eq!(view.passkeys(), []);
    assert_eq!(view.pair(), PairState::Unset);
    assert_eq!(view.codes_left(), 0);

    bare.set(Key::PasskeysOf(account), Row::Sessions(Vec::new()))?;
    assert_eq!(overview_at(&mut bare, &token, now)?, Err(Refusal::Busy));
    Ok(())
}

#[test]
fn an_overview_needs_a_live_session() -> Check {
    let (mut rig, token) = full()?;
    let account = rig.account.clone();
    let Ok(view) = overview_at(&mut rig, &token, T0 + 3)? else {
        return Err("no overview of a live session".to_owned());
    };
    assert_eq!(view.username().as_str(), "grace-h");
    let Ok(view) = overview_at(&mut rig, &token, T0 + 2 + SESSION_IDLE_SECS - 1)? else {
        return Err("no overview one second before the idle bound".to_owned());
    };
    assert_eq!(view.username().as_str(), "grace-h");

    let stranger = SessionToken::mint(account.clone(), &mut rig.e);
    assert_eq!(
        overview_at(&mut rig, &stranger, T0 + 3)?,
        Err(Refusal::Anonymous)
    );

    let unlisted = SessionToken::mint(account.clone(), &mut rig.e);
    let mut row = session(u64::MAX);
    row.id = SessionId::from_bytes([10; 16]);
    rig.set(unlisted.key(), Row::Session(row))?;
    assert_eq!(
        overview_at(&mut rig, &unlisted, T0 + 3)?,
        Err(Refusal::Anonymous)
    );

    assert_eq!(
        overview_at(&mut rig, &token, T0 + 2 + SESSION_IDLE_SECS)?,
        Err(Refusal::Anonymous)
    );

    rig.identity(grace(Standing::Active, 5)?)?;
    assert_eq!(
        overview_at(&mut rig, &token, T0 + 3)?,
        Err(Refusal::Anonymous)
    );

    rig.identity(grace(Standing::Disabled, u64::MAX)?)?;
    assert_eq!(
        overview_at(&mut rig, &token, T0 + 3)?,
        Err(Refusal::Anonymous)
    );
    Ok(())
}

const FRESH: u64 = T0 + 2 + FRESH_SECS;

#[derive(Debug, PartialEq, Eq)]
enum Hop {
    Load(Domain, Vec<Key>),
    Commit(Domain),
}

fn removal_keys(token: &SessionToken) -> Vec<Key> {
    let account = token.account().clone();
    vec![
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
        Key::PasskeysOf(account.clone()),
        Key::Pair(account.clone()),
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account),
    ]
}

fn five(token: &SessionToken) -> Vec<Key> {
    let account = token.account().clone();
    vec![
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
        Key::PasskeysOf(account.clone()),
        Key::AuditHead(account),
    ]
}

fn id(bytes: &[u8]) -> Result<CredentialId, String> {
    ok(CredentialId::from_bytes(bytes))
}

fn reservation(bytes: &[u8]) -> Result<Key, String> {
    Ok(Key::Passkey(ident_webauthn_rp::Key::Credential(id(bytes)?)))
}

fn credential_row() -> Result<Row, String> {
    let line = include_str!("../../tests/golden/records.txt")
        .lines()
        .find_map(|line| line.strip_prefix("passkey_credential "))
        .ok_or("no golden credential")?;
    let bytes = ident_testkit::unhex(line);
    Ok(ok(Record::decode(&bytes))?.row().clone())
}

fn home_with(reserved: &[&[u8]]) -> Result<(Rig, SessionToken), String> {
    let (mut rig, token) = grace_with_session()?;
    let account = rig.account.clone();
    rig.set(
        Key::PasskeysOf(account),
        Row::PasskeysOf(vec![
            entry(b"key-two", "Phone", T0 + 7)?,
            entry(b"key-one", "Laptop", T0 + 5)?,
        ]),
    )?;
    for bytes in reserved {
        rig.set(reservation(bytes)?, credential_row()?)?;
    }
    Ok((rig, token))
}

fn home() -> Result<(Rig, SessionToken), String> {
    home_with(&[b"key-two", b"key-one"])
}

fn row_of(rig: &mut Rig, key: &Key) -> Result<Option<Row>, String> {
    let rows = ok(rig.store.load(std::slice::from_ref(key), at(FRESH)))?;
    match rows.get(key) {
        Some(Slot::Absent) => Ok(None),
        Some(Slot::Row(row)) => Ok(Some(row.record().row().clone())),
        other => Err(format!("{key:?} reads {other:?}")),
    }
}

fn audited(account: &AccountId, at: u64, event: AuditEvent) -> Row {
    Row::Audit(AuditRow {
        at,
        event,
        actor: Some(account.clone()),
        session: Some(SessionId::from_bytes([9; 16])),
        client: None,
    })
}

fn trace<T: 'static>(
    rig: &mut Rig,
    mut step: Step<T>,
    commits: Option<usize>,
) -> Result<(Vec<Hop>, Option<T>), String> {
    let (mut hops, mut applied) = (Vec::new(), 0);
    loop {
        step = match step {
            Step::Load(load) => {
                hops.push(Hop::Load(load.domain().clone(), load.keys().to_vec()));
                let rows = ok(rig.store.load(load.keys(), load.now()))?;
                load.resume(rows, &mut rig.e)
            }
            Step::Commit(commit) => {
                if commits == Some(applied) {
                    return Ok((hops, None));
                }
                hops.push(Hop::Commit(commit.domain().clone()));
                let result = ok(rig.store.apply(commit.effect(), commit.now()))?;
                applied += 1;
                commit.resume(result)
            }
            Step::Done(outcome) => {
                let (verdict, followups, signals) = outcome.into_parts();
                assert!(followups.is_empty(), "followups {followups:?}");
                assert!(signals.is_empty(), "signals {signals:?}");
                return Ok((hops, Some(verdict)));
            }
            Step::Fetch(fetch) => return Err(format!("a fetch: {fetch:?}")),
            Step::Hash(wait) => return Err(format!("a hash: {wait:?}")),
        };
    }
}

fn removal(
    rig: &mut Rig,
    token: &SessionToken,
    bytes: &[u8],
    now: u64,
) -> Result<Result<(), Refusal>, String> {
    let step = rig.core.passkey_remove(token, &id(bytes)?, at(now));
    rig.once(step, &removal_keys(token))
}

fn renaming(
    rig: &mut Rig,
    token: &SessionToken,
    bytes: &[u8],
    now: u64,
) -> Result<Result<(), Refusal>, String> {
    let label = ok(CredentialLabel::parse("Work laptop"))?;
    let step = rig.core.passkey_rename(token, &id(bytes)?, label, at(now));
    rig.once(step, &five(token))
}

fn rejected(rig: &mut Rig, credential: &[u8]) -> Result<(), String> {
    let account = rig.account.clone();
    let step = Step::Load(account_step(
        account,
        id(credential)?,
        None,
        Digest::from_bytes([0xb0; 32]),
        None,
        SessionBounds::STANDARD,
        at(FRESH),
    ));
    let out = until_done(&mut rig.store, step)?;
    assert_eq!(out.verdict().as_ref().err(), Some(&Refusal::Rejected));
    assert_eq!(out.signals(), [Signal::Refused]);
    Ok(())
}

#[test]
fn a_removed_passkey_logs_nobody_in() -> Check {
    let (mut rig, token) = home()?;
    let account = rig.account.clone();
    rig.set(Key::AuditHead(account.clone()), Row::AuditHead(41))?;
    let before = (
        row_of(&mut rig, &Key::Identity(account.clone()))?,
        row_of(&mut rig, &token.key())?,
        row_of(&mut rig, &Key::Sessions(account.clone()))?,
    );
    let step = rig.core.passkey_remove(&token, &id(b"key-two")?, at(FRESH));
    let (hops, verdict) = trace(&mut rig, step, None)?;
    assert_eq!(verdict, Some(Ok(())));
    assert_eq!(
        hops,
        [
            Hop::Load(Domain::Account(account.clone()), removal_keys(&token)),
            Hop::Commit(Domain::Account(account.clone())),
            Hop::Load(Domain::Passkeys, vec![reservation(b"key-two")?]),
            Hop::Commit(Domain::Passkeys),
        ]
    );
    assert_eq!(
        row_of(&mut rig, &Key::PasskeysOf(account.clone()))?,
        Some(Row::PasskeysOf(vec![entry(b"key-one", "Laptop", T0 + 5)?]))
    );
    assert_eq!(row_of(&mut rig, &reservation(b"key-two")?)?, None);
    assert_eq!(
        row_of(&mut rig, &reservation(b"key-one")?)?,
        Some(credential_row()?)
    );
    assert_eq!(
        row_of(&mut rig, &Key::Audit(account.clone(), 41))?,
        Some(audited(&account, FRESH, AuditEvent::PasskeyRemoved))
    );
    assert_eq!(
        row_of(&mut rig, &Key::AuditHead(account.clone()))?,
        Some(Row::AuditHead(42))
    );
    let after = (
        row_of(&mut rig, &Key::Identity(account.clone()))?,
        row_of(&mut rig, &token.key())?,
        row_of(&mut rig, &Key::Sessions(account.clone()))?,
    );
    assert_eq!(after, before);
    rejected(&mut rig, b"key-two")?;
    let step = Step::Load(account_step(
        account.clone(),
        id(b"key-one")?,
        None,
        Digest::from_bytes([0xb0; 32]),
        None,
        SessionBounds::STANDARD,
        at(FRESH),
    ));
    let login = step
        .drive(&mut rig.store, &mut |_| None, &mut rig.e)
        .map_err(|e| format!("{e:?}"))?;
    let context = login
        .verdict()
        .as_ref()
        .map(|in_| (in_.context().account().clone(), in_.context().method()));
    assert_eq!(context, Ok((account.clone(), Method::Passkey)));
    assert_eq!(login.signals(), [Signal::Login(Method::Passkey)]);

    let (mut crashed, token) = home()?;
    let step = crashed
        .core
        .passkey_remove(&token, &id(b"key-two")?, at(FRESH));
    let (_, verdict) = trace(&mut crashed, step, Some(1))?;
    assert_eq!(verdict, None);
    assert_eq!(
        row_of(&mut crashed, &reservation(b"key-two")?)?,
        Some(credential_row()?)
    );
    rejected(&mut crashed, b"key-two")?;
    assert_eq!(
        removal(&mut crashed, &token, b"key-two", FRESH)?,
        Err(Refusal::Missing)
    );

    let (mut bare, token) = home_with(&[b"key-one"])?;
    let account = bare.account.clone();
    let step = bare
        .core
        .passkey_remove(&token, &id(b"key-two")?, at(FRESH));
    let (hops, verdict) = trace(&mut bare, step, None)?;
    assert_eq!(verdict, Some(Ok(())));
    assert_eq!(
        hops,
        [
            Hop::Load(Domain::Account(account.clone()), removal_keys(&token)),
            Hop::Commit(Domain::Account(account)),
            Hop::Load(Domain::Passkeys, vec![reservation(b"key-two")?]),
        ]
    );
    Ok(())
}

fn listed(rig: &mut Rig) -> Result<Vec<u8>, String> {
    let index = Key::Sessions(rig.account.clone());
    match row_of(rig, &index)? {
        Some(Row::Sessions(entries)) => Ok(entries
            .iter()
            .filter_map(|entry| entry.id.to_bytes().first().copied())
            .collect()),
        other => Err(format!("{other:?}")),
    }
}

fn session_rows(rig: &Rig) -> usize {
    let rows = rig.store.contents(at(FRESH));
    let sessions = rows.keys().filter(|key| matches!(key, Key::Session(..)));
    sessions.count()
}

fn opened(id: u8, opener: Option<Opener>) -> SessionRow {
    SessionRow {
        id: SessionId::from_bytes([id; 16]),
        made: opener.map(|opener| Made {
            opener,
            browser: None,
        }),
        ..session(u64::MAX)
    }
}

#[test]
fn a_removed_method_ends_the_other_sessions_it_opened() -> Check {
    let (one, two) = (id(b"key-one")?, id(b"key-two")?);
    let (one, two) = (
        || Opener::Passkey(one.clone()),
        || Opener::Passkey(two.clone()),
    );
    let household = |own: Option<Opener>| -> Result<(Rig, SessionToken), String> {
        let (mut rig, _) = home()?;
        let account = rig.account.clone();
        rig.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
        rig.set(Key::Sessions(account), Row::Sessions(Vec::new()))?;
        let token = rig.plant(opened(1, own))?;
        for (id, opener) in [
            (2, Some(two())),
            (3, Some(one())),
            (4, Some(Opener::Pair)),
            (5, None),
        ] {
            rig.plant(opened(id, opener))?;
        }
        let gone = rig.plant(opened(6, Some(one())))?;
        let row = Key::Session(rig.account.clone(), gone.digest());
        let rows = ok(rig.store.load(std::slice::from_ref(&row), at(FRESH)))?;
        let Some(Slot::Row(seen)) = rows.get(&row) else {
            return Err("no row to drop".into());
        };
        let drop = ok(ident_base::Effect::builder(&mut rig.e)
            .delete(row, seen)
            .build())?;
        ok(ok(rig.store.apply(&drop, at(FRESH)))?)?;
        let mut known: Vec<_> = (1..7).map(|n| known(n, &[n])).collect();
        known.push(BrowserEntry {
            browser: Digest::from_bytes([7; 32]),
            sessions: Vec::new(),
        });
        let account = rig.account.clone();
        rig.set(Key::Browsers(account), browsers(known))?;
        Ok((rig, token))
    };
    for own in [Some(two()), Some(one()), Some(Opener::Pair), None] {
        let (mut rig, token) = household(own.clone())?;
        assert_eq!(
            removal_trace(&mut rig, &token, &id(b"key-two")?)?,
            Some(Ok(()))
        );
        assert_eq!(listed(&mut rig)?, [1, 3, 4], "{own:?}");
        let view = until_done(&mut rig.store, rig.core.sessions(&token, at(FRESH)))?;
        let ids = view.verdict().as_ref().map(Vec::len);
        assert_eq!(ids, Ok(3));
        assert_eq!(session_rows(&rig), 4);
        assert_eq!(known_in(&mut rig)?, [1, 3, 4, 6, 7]);

        let (mut rig, token) = household(own)?;
        assert_eq!(pair_trace(&mut rig, &token)?, Some(Ok(())));
        assert_eq!(listed(&mut rig)?, [1, 2, 3]);
        assert_eq!(known_in(&mut rig)?, [1, 2, 3, 6, 7]);
    }
    Ok(())
}

fn known(browser: u8, sessions: &[u8]) -> BrowserEntry {
    BrowserEntry {
        browser: Digest::from_bytes([browser; 32]),
        sessions: sessions
            .iter()
            .map(|n| SessionId::from_bytes([*n; 16]))
            .collect(),
    }
}

fn browsers(known: Vec<BrowserEntry>) -> Row {
    Row::Browsers(BrowsersRow {
        epoch: u64::MAX,
        day: 20_000,
        mailed: 2,
        known,
    })
}

fn known_in(rig: &mut Rig) -> Result<Vec<u8>, String> {
    let key = Key::Browsers(rig.account.clone());
    match row_of(rig, &key)? {
        Some(Row::Browsers(row)) => {
            assert_eq!((row.day, row.mailed), (20_000, 2));
            let first = |entry: &BrowserEntry| entry.browser.as_bytes().first().copied();
            Ok(row.known.iter().filter_map(first).collect())
        }
        other => Err(format!("{other:?}")),
    }
}

#[test]
fn a_removal_forgets_the_asking_browser_with_an_ended_session_of_it() -> Check {
    let (mut rig, token) = home()?;
    let key = Key::Browsers(rig.account.clone());
    rig.plant(opened(1, Some(Opener::Passkey(id(b"key-two")?))))?;
    rig.set(key, browsers(vec![known(1, &[1, 9]), known(2, &[])]))?;
    assert_eq!(
        removal_trace(&mut rig, &token, &id(b"key-two")?)?,
        Some(Ok(()))
    );
    assert_eq!(listed(&mut rig)?, [9]);
    assert_eq!(known_in(&mut rig)?, [2]);
    Ok(())
}

#[test]
fn a_removal_leaves_a_browser_known_whose_session_ran_out() -> Check {
    let (mut rig, token) = home()?;
    let (one, two) = (id(b"key-one")?, id(b"key-two")?);
    let account = rig.account.clone();
    let ran_out = SessionEntry {
        id: SessionId::from_bytes([1; 16]),
        secret: Digest::from_bytes([0xe1; 32]),
        last_seen: T0,
    };
    rig.plant(opened(2, Some(Opener::Passkey(one))))?;
    let list = Key::Sessions(account.clone());
    let Some(Row::Sessions(mut entries)) = row_of(&mut rig, &list)? else {
        return Err("no list".into());
    };
    entries.insert(0, ran_out);
    rig.set(list, Row::Sessions(entries))?;
    rig.set(Key::Browsers(account), browsers(vec![known(1, &[1, 2])]))?;
    assert_eq!(removal_trace(&mut rig, &token, &two)?, Some(Ok(())));
    assert_eq!(listed(&mut rig)?, [9, 2]);
    assert_eq!(known_in(&mut rig)?, [1]);
    Ok(())
}

#[test]
fn a_removal_that_ends_no_session_leaves_the_browsers() -> Check {
    let (mut rig, token) = home()?;
    let key = Key::Browsers(rig.account.clone());
    rig.plant(opened(1, Some(Opener::Passkey(id(b"key-one")?))))?;
    rig.set(key, browsers(vec![known(1, &[1]), known(2, &[9])]))?;
    assert_eq!(
        removal_trace(&mut rig, &token, &id(b"key-two")?)?,
        Some(Ok(()))
    );
    assert_eq!(listed(&mut rig)?, [9, 1]);
    assert_eq!(known_in(&mut rig)?, [1, 2]);
    Ok(())
}

#[test]
fn a_removal_ends_a_full_list_of_sessions_in_one_effect() -> Check {
    for by_pair in [false, true] {
        let (mut rig, token) = home()?;
        let account = rig.account.clone();
        let gone = id(&[0x5a; ident_webauthn_rp::MAX_CREDENTIAL_ID])?;
        let opener = if by_pair {
            rig.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
            Opener::Pair
        } else {
            let listed = vec![
                entry(b"key-one", "Laptop", T0 + 5)?,
                entry(gone.as_bytes(), "Phone", T0 + 7)?,
            ];
            let passkeys = Key::PasskeysOf(account.clone());
            rig.set(passkeys, Row::PasskeysOf(listed))?;
            Opener::Passkey(gone.clone())
        };
        for n in 32..63 {
            rig.plant(opened(n, Some(opener.clone())))?;
        }
        assert_eq!(listed(&mut rig)?.len(), MAX_SESSIONS);
        let mut all: Vec<_> = (32..63).map(|n| known(n, &[n])).collect();
        all.push(known(9, &[9]));
        assert_eq!(all.len(), MAX_BROWSERS);
        rig.set(Key::Browsers(account.clone()), browsers(all))?;
        let done = if by_pair {
            pair_trace(&mut rig, &token)?
        } else {
            removal_trace(&mut rig, &token, &gone)?
        };
        assert_eq!(done, Some(Ok(())));
        assert_eq!(listed(&mut rig)?, [9]);
        assert_eq!(session_rows(&rig), 1);
        assert_eq!(known_in(&mut rig)?, [9]);
    }
    Ok(())
}

#[test]
fn a_removal_is_refused_and_writes_nothing() -> Check {
    let (mut rig, token) = home()?;
    let account = rig.account.clone();
    let stranger = SessionToken::mint(account.clone(), &mut rig.e);
    assert_eq!(
        removal(&mut rig, &stranger, b"key-one", FRESH)?,
        Err(Refusal::Anonymous)
    );
    assert_eq!(
        removal(&mut rig, &token, b"key-one", FRESH + 1)?,
        Err(Refusal::StepUp)
    );
    assert_eq!(
        removal(&mut rig, &token, b"key-three", FRESH + 1)?,
        Err(Refusal::StepUp)
    );
    assert_eq!(
        removal(&mut rig, &token, b"key-three", FRESH)?,
        Err(Refusal::Missing)
    );

    let (mut bare, unlisted) = grace_with_session()?;
    assert_eq!(
        removal(&mut bare, &unlisted, b"key-one", FRESH)?,
        Err(Refusal::Missing)
    );

    for key in [Key::PasskeysOf(account.clone()), Key::Pair(account.clone())] {
        rig.set(key.clone(), Row::Sessions(Vec::new()))?;
        assert_eq!(
            removal(&mut rig, &token, b"key-one", FRESH)?,
            Err(Refusal::Busy),
            "{key:?}"
        );
        rig.set(
            Key::PasskeysOf(account.clone()),
            Row::PasskeysOf(vec![entry(b"key-one", "Laptop", T0 + 5)?]),
        )?;
        rig.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    }

    let (mut lone, token) = home()?;
    lone.set(
        Key::PasskeysOf(account.clone()),
        Row::PasskeysOf(vec![entry(b"key-one", "Laptop", T0 + 5)?]),
    )?;
    assert_eq!(
        removal(&mut lone, &token, b"key-one", FRESH)?,
        Err(Refusal::LastMethod)
    );
    lone.set(Key::Pair(account.clone()), Row::Pair(pair(false)))?;
    assert_eq!(
        removal(&mut lone, &token, b"key-one", FRESH)?,
        Err(Refusal::LastMethod)
    );
    lone.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    let step = lone
        .core
        .passkey_remove(&token, &id(b"key-one")?, at(FRESH));
    let (_, verdict) = trace(&mut lone, step, None)?;
    assert_eq!(verdict, Some(Ok(())));
    assert_eq!(
        row_of(&mut lone, &Key::PasskeysOf(account.clone()))?,
        Some(Row::PasskeysOf(Vec::new()))
    );
    assert_eq!(
        row_of(&mut lone, &Key::Pair(account))?,
        Some(Row::Pair(pair(true)))
    );
    Ok(())
}

#[test]
fn two_removals_never_leave_no_method() -> Check {
    let (mut rig, token) = home()?;
    let (key_one, key_two) = (id(b"key-one")?, id(b"key-two")?);
    assert_eq!(raced(&rig, &token, [&key_one, &key_two]), 2);
    let account = rig.account.clone();
    let listed = Key::PasskeysOf(account.clone());
    assert_eq!(removal_trace(&mut rig, &token, &key_one)?, Some(Ok(())));
    assert_eq!(
        removal_trace(&mut rig, &token, &key_two)?,
        Some(Err(Refusal::LastMethod))
    );
    assert_eq!(
        row_of(&mut rig, &listed)?,
        Some(Row::PasskeysOf(vec![entry(b"key-two", "Phone", T0 + 7)?]))
    );

    let (mut lone, token) = home()?;
    lone.set(
        listed.clone(),
        Row::PasskeysOf(vec![entry(b"key-one", "Laptop", T0 + 5)?]),
    )?;
    lone.set(Key::Pair(account), Row::Pair(pair(true)))?;
    assert_eq!(raced(&lone, &token, [&key_one, &key_one]), 2);
    assert_eq!(removal_trace(&mut lone, &token, &key_one)?, Some(Ok(())));
    assert_eq!(
        removal_trace(&mut lone, &token, &key_one)?,
        Some(Err(Refusal::Missing))
    );
    Ok(())
}

fn raced(rig: &Rig, token: &SessionToken, [one, two]: [&CredentialId; 2]) -> usize {
    let now = at(FRESH);
    let first = deciding(4, || rig.core.passkey_remove(token, one, now));
    let second = deciding(5, || rig.core.passkey_remove(token, two, now));
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&first, &second];
    race(&rig.store, &ops, now)
}

fn removal_trace(
    rig: &mut Rig,
    token: &SessionToken,
    credential: &CredentialId,
) -> Result<Option<Result<(), Refusal>>, String> {
    let step = rig.core.passkey_remove(token, credential, at(FRESH));
    Ok(trace(rig, step, None)?.1)
}

#[test]
fn a_rename_changes_the_label_alone() -> Check {
    let (mut rig, token) = home()?;
    let account = rig.account.clone();
    let label = ok(CredentialLabel::parse("Work laptop"))?;
    let step = rig
        .core
        .passkey_rename(&token, &id(b"key-one")?, label.clone(), at(FRESH + 1));
    let (hops, verdict) = trace(&mut rig, step, None)?;
    assert_eq!(verdict, Some(Ok(())));
    assert_eq!(
        hops,
        [
            Hop::Load(Domain::Account(account.clone()), five(&token)),
            Hop::Commit(Domain::Account(account.clone())),
        ]
    );
    let renamed = Row::PasskeysOf(vec![
        entry(b"key-two", "Phone", T0 + 7)?,
        entry(b"key-one", "Work laptop", T0 + 5)?,
    ]);
    assert_eq!(
        row_of(&mut rig, &Key::PasskeysOf(account.clone()))?,
        Some(renamed.clone())
    );
    assert_eq!(
        row_of(&mut rig, &Key::Audit(account.clone(), 0))?,
        Some(audited(&account, FRESH + 1, AuditEvent::PasskeyRenamed))
    );
    assert_eq!(
        row_of(&mut rig, &Key::AuditHead(account.clone()))?,
        Some(Row::AuditHead(1))
    );
    for bytes in [&b"key-one"[..], b"key-two"] {
        assert_eq!(
            row_of(&mut rig, &reservation(bytes)?)?,
            Some(credential_row()?)
        );
    }

    let step = rig
        .core
        .passkey_rename(&token, &id(b"key-one")?, label, at(FRESH + 1));
    assert_eq!(trace(&mut rig, step, None)?.1, Some(Ok(())));
    assert_eq!(
        row_of(&mut rig, &Key::PasskeysOf(account.clone()))?,
        Some(renamed)
    );
    assert_eq!(
        row_of(&mut rig, &Key::Audit(account.clone(), 1))?,
        Some(audited(&account, FRESH + 1, AuditEvent::PasskeyRenamed))
    );
    assert_eq!(
        row_of(&mut rig, &Key::AuditHead(account.clone()))?,
        Some(Row::AuditHead(2))
    );

    let stranger = SessionToken::mint(account.clone(), &mut rig.e);
    assert_eq!(
        renaming(&mut rig, &stranger, b"key-one", FRESH)?,
        Err(Refusal::Anonymous)
    );
    assert_eq!(
        renaming(&mut rig, &token, b"key-three", FRESH)?,
        Err(Refusal::Missing)
    );
    let (mut bare, unlisted) = grace_with_session()?;
    assert_eq!(
        renaming(&mut bare, &unlisted, b"key-one", FRESH)?,
        Err(Refusal::Missing)
    );
    rig.set(Key::PasskeysOf(account), Row::Sessions(Vec::new()))?;
    assert_eq!(
        renaming(&mut rig, &token, b"key-one", FRESH)?,
        Err(Refusal::Busy)
    );
    Ok(())
}

fn unpairing_keys(token: &SessionToken) -> Vec<Key> {
    let account = token.account().clone();
    vec![
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
        Key::PasskeysOf(account.clone()),
        Key::Pair(account.clone()),
        super::step_key(&account),
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account),
    ]
}

fn attempts_key(account: &AccountId) -> Key {
    Key::Factor(account.clone(), ident_factor::Key::Attempts)
}

fn factor_row(bytes: &[u8]) -> Result<Row, String> {
    Ok(Row::Factor(ok(ident_factor::Record::decode(bytes))?))
}

fn step_row() -> Result<Row, String> {
    let mut bytes = vec![1, 1];
    bytes.extend(7_u64.to_be_bytes());
    factor_row(&bytes)
}

fn attempts_row() -> Result<Row, String> {
    let mut bytes = vec![1, 0];
    bytes.extend(3_u32.to_be_bytes());
    bytes.extend((T0 + 1).to_be_bytes());
    factor_row(&bytes)
}

fn rows_of(rig: &mut Rig, keys: &[Key]) -> Result<Vec<Option<Row>>, String> {
    keys.iter().map(|key| row_of(rig, key)).collect()
}

fn pair_removal(
    rig: &mut Rig,
    token: &SessionToken,
    now: u64,
) -> Result<Result<(), Refusal>, String> {
    let step = rig.core.pair_remove(token, at(now));
    rig.once(step, &unpairing_keys(token))
}

fn pair_trace(rig: &mut Rig, token: &SessionToken) -> Result<Option<Result<(), Refusal>>, String> {
    let step = rig.core.pair_remove(token, at(FRESH));
    Ok(trace(rig, step, None)?.1)
}

#[test]
fn a_removed_pair_takes_its_step_along() -> Check {
    let (mut rig, token) = home()?;
    let account = rig.account.clone();
    let (step, attempts) = (super::step_key(&account), attempts_key(&account));
    rig.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    rig.set(step.clone(), step_row()?)?;
    rig.set(attempts.clone(), attempts_row()?)?;
    rig.set(Key::AuditHead(account.clone()), Row::AuditHead(41))?;
    let kept = [
        attempts.clone(),
        Key::PasskeysOf(account.clone()),
        reservation(b"key-two")?,
        reservation(b"key-one")?,
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
    ];
    let before = rows_of(&mut rig, &kept)?;
    let call = rig.core.pair_remove(&token, at(FRESH));
    let (hops, verdict) = trace(&mut rig, call, None)?;
    assert_eq!(verdict, Some(Ok(())));
    assert_eq!(
        hops,
        [
            Hop::Load(Domain::Account(account.clone()), unpairing_keys(&token)),
            Hop::Commit(Domain::Account(account.clone())),
        ]
    );
    assert_eq!(row_of(&mut rig, &Key::Pair(account.clone()))?, None);
    assert_eq!(row_of(&mut rig, &step)?, None);
    assert_eq!(rows_of(&mut rig, &kept)?, before);
    assert_eq!(row_of(&mut rig, &attempts)?, Some(attempts_row()?));
    assert_eq!(
        row_of(&mut rig, &Key::Audit(account.clone(), 41))?,
        Some(audited(&account, FRESH, AuditEvent::PairRemoved))
    );
    assert_eq!(
        row_of(&mut rig, &Key::AuditHead(account.clone()))?,
        Some(Row::AuditHead(42))
    );

    let (mut bare, token) = home()?;
    bare.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    assert_eq!(pair_trace(&mut bare, &token)?, Some(Ok(())));
    assert_eq!(row_of(&mut bare, &Key::Pair(account.clone()))?, None);
    assert_eq!(
        row_of(&mut bare, &Key::Audit(account.clone(), 0))?,
        Some(audited(&account, FRESH, AuditEvent::PairRemoved))
    );
    assert_eq!(
        row_of(&mut bare, &Key::AuditHead(account.clone()))?,
        Some(Row::AuditHead(1))
    );

    let (mut idle, token) = home()?;
    idle.set(Key::Pair(account.clone()), Row::Pair(pair(false)))?;
    idle.set(step.clone(), step_row()?)?;
    assert_eq!(pair_trace(&mut idle, &token)?, Some(Ok(())));
    assert_eq!(row_of(&mut idle, &Key::Pair(account))?, None);
    assert_eq!(row_of(&mut idle, &step)?, None);
    Ok(())
}

#[test]
fn a_pair_removal_is_refused_and_writes_nothing() -> Check {
    let paired = || -> Result<(Rig, SessionToken), String> {
        let (mut rig, token) = home()?;
        let account = rig.account.clone();
        rig.set(Key::Pair(account), Row::Pair(pair(true)))?;
        Ok((rig, token))
    };
    let (mut rig, token) = paired()?;
    let account = rig.account.clone();
    let stranger = SessionToken::mint(account.clone(), &mut rig.e);
    assert_eq!(
        pair_removal(&mut rig, &stranger, FRESH)?,
        Err(Refusal::Anonymous)
    );
    assert_eq!(
        pair_removal(&mut rig, &token, FRESH + 1)?,
        Err(Refusal::StepUp)
    );

    let (mut bare, token) = home()?;
    assert_eq!(
        pair_removal(&mut bare, &token, FRESH + 1)?,
        Err(Refusal::StepUp)
    );
    assert_eq!(
        pair_removal(&mut bare, &token, FRESH)?,
        Err(Refusal::Missing)
    );

    let (mut lone, token) = grace_with_session()?;
    lone.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    assert_eq!(
        pair_removal(&mut lone, &token, FRESH)?,
        Err(Refusal::LastMethod)
    );
    lone.set(
        Key::PasskeysOf(account.clone()),
        Row::PasskeysOf(Vec::new()),
    )?;
    assert_eq!(
        pair_removal(&mut lone, &token, FRESH)?,
        Err(Refusal::LastMethod)
    );

    for key in [
        Key::PasskeysOf(account.clone()),
        Key::Pair(account.clone()),
        super::step_key(&account),
    ] {
        let (mut odd, token) = paired()?;
        odd.set(key.clone(), Row::Sessions(Vec::new()))?;
        assert_eq!(
            pair_removal(&mut odd, &token, FRESH)?,
            Err(Refusal::Busy),
            "{key:?}"
        );
    }
    Ok(())
}

#[test]
fn never_the_last_method() -> Check {
    let (mut rig, token) = home_with(&[b"key-one"])?;
    let account = rig.account.clone();
    let only = vec![entry(b"key-one", "Laptop", T0 + 5)?];
    rig.set(
        Key::PasskeysOf(account.clone()),
        Row::PasskeysOf(only.clone()),
    )?;
    rig.set(Key::Pair(account.clone()), Row::Pair(pair(true)))?;
    rig.set(super::step_key(&account), step_row()?)?;
    let (now, key_one) = (at(FRESH), id(b"key-one")?);
    let one = deciding(4, || rig.core.passkey_remove(&token, &key_one, now));
    let two = deciding(5, || rig.core.pair_remove(&token, now));
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&one, &two];
    assert_eq!(race(&rig.store, &ops, now), 2);

    let mut first = Rig {
        core: deployed(SessionBounds::STANDARD)?,
        store: rig.store.clone(),
        e: seeded(11),
        account: account.clone(),
    };
    assert_eq!(removal_trace(&mut first, &token, &key_one)?, Some(Ok(())));
    assert_eq!(
        pair_trace(&mut first, &token)?,
        Some(Err(Refusal::LastMethod))
    );
    assert_eq!(
        row_of(&mut first, &Key::Pair(account.clone()))?,
        Some(Row::Pair(pair(true)))
    );

    let mut second = Rig {
        core: deployed(SessionBounds::STANDARD)?,
        store: rig.store.clone(),
        e: seeded(12),
        account: account.clone(),
    };
    assert_eq!(pair_trace(&mut second, &token)?, Some(Ok(())));
    assert_eq!(
        removal_trace(&mut second, &token, &key_one)?,
        Some(Err(Refusal::LastMethod))
    );
    assert_eq!(
        row_of(&mut second, &Key::PasskeysOf(account))?,
        Some(Row::PasskeysOf(only))
    );
    Ok(())
}

fn renewal_keys(token: &SessionToken) -> Vec<Key> {
    let account = token.account().clone();
    vec![
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
        Key::Codes(account.clone()),
        Key::AuditHead(account),
    ]
}

fn with_codes(token: &SessionToken, listed: &[Digest]) -> Vec<Key> {
    let account = token.account().clone();
    let mut keys = renewal_keys(token);
    keys.extend(
        listed
            .iter()
            .map(|digest| super::code_key(&account, *digest)),
    );
    keys
}

fn code_row(digest: Digest) -> Result<Row, String> {
    let mut bytes = vec![1, 2];
    bytes.extend(digest.as_bytes());
    factor_row(&bytes)
}

fn issued(
    verdict: Option<Result<Vec<ident_factor::RecoveryCode>, Refusal>>,
) -> Result<Vec<Digest>, String> {
    let Some(Ok(codes)) = verdict else {
        return Err(format!(
            "not a renewal: {:?}",
            verdict.map(|r| r.map(|c| c.len()))
        ));
    };
    assert_eq!(codes.len(), usize::from(RECOVERY_CODES));
    let mut stored = codes.iter().map(digest_of).collect::<Result<Vec<_>, _>>()?;
    stored.sort_by_key(|digest| *digest.as_bytes());
    Ok(stored)
}

fn renewable() -> Result<(Rig, SessionToken), String> {
    let (mut rig, token) = grace_with_session()?;
    let account = rig.account.clone();
    let [d1, d2, d3] = [
        Digest::from_bytes([1; 32]),
        Digest::from_bytes([2; 32]),
        Digest::from_bytes([3; 32]),
    ];
    rig.set(Key::Codes(account.clone()), codes(vec![d1, d2, d3], None))?;
    rig.set(super::code_key(&account, d1), code_row(d1)?)?;
    rig.set(super::code_key(&account, d3), code_row(d3)?)?;
    rig.set(attempts_key(&account), attempts_row()?)?;
    rig.set(Key::AuditHead(account), Row::AuditHead(41))?;
    Ok((rig, token))
}

fn renewal_trace(rig: &mut Rig, token: &SessionToken) -> Result<(Vec<Hop>, Vec<Digest>), String> {
    let step = rig.core.codes_renew(token, at(FRESH));
    let (hops, verdict) = trace(rig, step, None)?;
    Ok((hops, issued(verdict)?))
}

#[test]
fn a_new_code_set_consumes_the_old() -> Check {
    let (mut rig, token) = renewable()?;
    let account = rig.account.clone();
    let domain = Domain::Account(account.clone());
    let old = digests(3);
    let kept = [
        attempts_key(&account),
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
    ];
    let before = rows_of(&mut rig, &kept)?;
    let (hops, new) = renewal_trace(&mut rig, &token)?;
    assert_eq!(
        hops,
        [
            Hop::Load(domain.clone(), renewal_keys(&token)),
            Hop::Load(domain.clone(), with_codes(&token, &old)),
            Hop::Commit(domain.clone()),
        ]
    );
    assert_eq!(
        row_of(&mut rig, &Key::Codes(account.clone()))?,
        Some(codes(new.clone(), Some(FRESH)))
    );
    for digest in &new {
        assert!(!old.contains(digest), "{digest:?}");
        assert!(matches!(
            row_of(&mut rig, &super::code_key(&account, *digest))?,
            Some(Row::Factor(ident_factor::Record::Recovery(_)))
        ));
    }
    for digest in &old {
        assert_eq!(row_of(&mut rig, &super::code_key(&account, *digest))?, None);
    }
    assert_eq!(
        row_of(&mut rig, &Key::Audit(account.clone(), 41))?,
        Some(audited(&account, FRESH, AuditEvent::CodesRenewed))
    );
    assert_eq!(
        row_of(&mut rig, &Key::AuditHead(account.clone()))?,
        Some(Row::AuditHead(42))
    );
    assert_eq!(rows_of(&mut rig, &kept)?, before);

    let (hops, newer) = renewal_trace(&mut rig, &token)?;
    assert_eq!(
        hops,
        [
            Hop::Load(domain.clone(), renewal_keys(&token)),
            Hop::Load(domain.clone(), with_codes(&token, &new)),
            Hop::Commit(domain.clone()),
        ]
    );
    assert_eq!(
        row_of(&mut rig, &Key::Codes(account.clone()))?,
        Some(codes(newer, Some(FRESH)))
    );
    for digest in &new {
        assert_eq!(row_of(&mut rig, &super::code_key(&account, *digest))?, None);
    }

    for listed in [None, Some(Vec::new())] {
        let (mut bare, token) = grace_with_session()?;
        if let Some(listed) = listed {
            bare.set(Key::Codes(account.clone()), codes(listed, None))?;
        }
        let (hops, first) = renewal_trace(&mut bare, &token)?;
        assert_eq!(
            hops,
            [
                Hop::Load(domain.clone(), renewal_keys(&token)),
                Hop::Commit(domain.clone()),
            ]
        );
        assert_eq!(
            row_of(&mut bare, &Key::Codes(account.clone()))?,
            Some(codes(first, Some(FRESH)))
        );
        assert_eq!(
            row_of(&mut bare, &Key::Audit(account.clone(), 0))?,
            Some(audited(&account, FRESH, AuditEvent::CodesRenewed))
        );
        assert_eq!(
            row_of(&mut bare, &Key::AuditHead(account.clone()))?,
            Some(Row::AuditHead(1))
        );
    }
    Ok(())
}

#[test]
fn a_renewal_is_refused_and_writes_nothing() -> Check {
    let renew = |rig: &mut Rig, token: &SessionToken, now: u64| {
        let step = rig.core.codes_renew(token, at(now));
        rig.once(step, &renewal_keys(token))
    };
    let (mut rig, token) = renewable()?;
    let account = rig.account.clone();
    let stranger = SessionToken::mint(account.clone(), &mut rig.e);
    assert!(matches!(
        renew(&mut rig, &stranger, FRESH)?,
        Err(Refusal::Anonymous)
    ));
    assert!(matches!(
        renew(&mut rig, &token, FRESH + 1)?,
        Err(Refusal::StepUp)
    ));

    let (mut odd, token) = renewable()?;
    odd.set(Key::Codes(account.clone()), Row::Sessions(Vec::new()))?;
    assert!(matches!(
        renew(&mut odd, &token, FRESH)?,
        Err(Refusal::Busy)
    ));

    let (mut odd, token) = renewable()?;
    let old = digests(3);
    let third = super::code_key(&account, Digest::from_bytes([3; 32]));
    odd.set(third, Row::AuditHead(1))?;
    let step = odd.core.codes_renew(&token, at(FRESH));
    let (hops, verdict) = trace(&mut odd, step, None)?;
    assert!(matches!(verdict, Some(Err(Refusal::Busy))));
    let domain = Domain::Account(account.clone());
    assert_eq!(
        hops,
        [
            Hop::Load(domain.clone(), renewal_keys(&token)),
            Hop::Load(domain, with_codes(&token, &old)),
        ]
    );
    assert_eq!(
        row_of(&mut odd, &Key::Codes(account.clone()))?,
        Some(codes(old, None))
    );
    assert_eq!(
        row_of(
            &mut odd,
            &super::code_key(&account, Digest::from_bytes([1; 32]))
        )?,
        Some(code_row(Digest::from_bytes([1; 32]))?)
    );
    assert_eq!(row_of(&mut odd, &Key::Audit(account, 41))?, None);
    Ok(())
}
