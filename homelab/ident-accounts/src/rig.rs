use std::borrow::Borrow;

use ident_base::{Digest, Effect, Entropy, Slot, Store, UnixTime};
use ident_testkit::{MemStore, Seeded, seeded};
use ident_webauthn_rp::{Origin, RpId};

use crate::account::EmailProof;
use crate::bounds::SessionBounds;
use crate::config::{Config, Core, KeyVersion, PepperVersion, Secrets, ServiceName};
use crate::names::{Email, FullName, Groups, Role, Standing, Username};
use crate::step::{BreachRange, Commit, Outcome, Signal, Step};
use crate::store::{Domain, Identity, Key, Record, Row, SessionEntry, SessionRow, Stand};
use crate::token::{SessionToken, SetupToken};

pub(crate) const T0: u64 = 1_000_000;

pub(crate) fn ok<T, E: core::fmt::Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|e| format!("{e:?}"))
}

pub(crate) fn at(secs: u64) -> UnixTime {
    UnixTime::new(secs)
}

pub(crate) fn config(setup: Option<&SetupToken>) -> Result<Config, String> {
    let secrets = Secrets::new(
        KeyVersion::new(1),
        ident_base::Secret::new([1; 32]),
        PepperVersion::new(1),
    );
    Ok(Config::new(
        ok(RpId::parse("example.org"))?,
        ok(Origin::parse("https://example.org"))?,
        ok(ServiceName::parse("Ident"))?,
        secrets,
        setup.map(SetupToken::digest),
    ))
}

pub(crate) fn deployed(bounds: SessionBounds) -> Result<Core, String> {
    Ok(Core::new(config(None)?.session_bounds(bounds)))
}

pub(crate) fn ada(standing: Standing, epoch: u64) -> Result<Identity, String> {
    Ok(Identity {
        username: ok(Username::parse("ada"))?,
        email: ok(Email::parse("ada@example.org"))?,
        name: ok(FullName::parse("Ada"))?,
        groups: ok(Groups::new(Vec::new()))?,
        role: Role::Member,
        standing: Stand::new(standing),
        epoch,
        email_proof: EmailProof::Verified,
    })
}

pub(crate) fn set(
    store: &mut MemStore<Key, Record>,
    e: &mut Seeded,
    key: Key,
    row: Row,
    expiry: Option<UnixTime>,
) -> Result<(), String> {
    let record = Record::from_row(row);
    let rows = ok(store.load(std::slice::from_ref(&key), at(T0)))?;
    let effect = match rows.get(&key) {
        Some(Slot::Row(seen)) => Effect::updated(e, key, seen, record, expiry),
        _ => Effect::created(e, key, record, expiry),
    };
    ok(ok(store.apply(&effect, at(T0)))?)?;
    Ok(())
}

pub(crate) fn plant(
    store: &mut MemStore<Key, Record>,
    e: &mut Seeded,
    token: &SessionToken,
    row: SessionRow,
    expiry: Option<UnixTime>,
) -> Result<(), String> {
    let index = Key::Sessions(token.account().clone());
    let mut entries = match store.contents(at(T0)).get(&index).map(Record::row) {
        Some(Row::Sessions(entries)) => entries.clone(),
        _ => Vec::new(),
    };
    entries.push(SessionEntry {
        id: row.id.clone(),
        secret: token.digest(),
        last_seen: row.last_seen,
    });
    set(store, e, token.key(), Row::Session(row), expiry)?;
    set(store, e, index, Row::Sessions(entries), None)
}

pub(crate) fn run<T: 'static>(
    store: &mut MemStore<Key, Record>,
    step: Step<T>,
    e: &mut impl Entropy,
) -> Result<(T, Vec<Signal>), String> {
    let outcome = ok(step.drive(store, &mut |_: &BreachRange| None, e))?;
    let (verdict, followups, signals) = outcome.into_parts();
    assert!(followups.is_empty(), "followups {followups:?}");
    Ok((verdict, signals))
}

pub(crate) trait Lends {
    fn lent(&self) -> &Effect<Key, Record>;
}

impl Lends for Effect<Key, Record> {
    fn lent(&self) -> &Effect<Key, Record> {
        self
    }
}

impl<T> Lends for Commit<T> {
    fn lent(&self) -> &Effect<Key, Record> {
        self.effect()
    }
}

pub(crate) struct Held(pub(crate) Box<dyn Lends>);

impl Borrow<Effect<Key, Record>> for Held {
    fn borrow(&self) -> &Effect<Key, Record> {
        self.0.lent()
    }
}

pub(crate) fn deciding<T: 'static>(
    seed: u64,
    step: impl Fn() -> Step<T>,
) -> impl Fn(&mut MemStore<Key, Record>, &mut Seeded) -> Option<Held> {
    move |store, _| {
        let (mut next, mut e) = (step(), seeded(seed));
        loop {
            next = match next {
                Step::Load(load) if matches!(load.keys(), [Key::Due(_)]) => {
                    let rows = store.clone().load(load.keys(), load.now()).ok()?;
                    load.resume(rows, &mut e)
                }
                Step::Load(load) => {
                    let rows = store.load(load.keys(), load.now()).ok()?;
                    load.resume(rows, &mut e)
                }
                Step::Commit(commit) if *commit.domain() == Domain::Directory && lists(&commit) => {
                    let applied = store.clone().apply(commit.effect(), commit.now()).ok()?;
                    commit.resume(applied)
                }
                Step::Commit(commit) => return Some(Held(Box::new(commit))),
                _ => return None,
            };
        }
    }
}

fn lists<T>(commit: &Commit<T>) -> bool {
    commit
        .effect()
        .puts()
        .any(|(key, ..)| matches!(key, Key::Due(_)))
}

pub(crate) fn until_done<T: 'static>(
    store: &mut MemStore<Key, Record>,
    mut step: Step<T>,
) -> Result<Outcome<T>, String> {
    let mut e = seeded(40);
    loop {
        step = match step {
            Step::Load(load) => {
                let rows = ok(store.load(load.keys(), load.now()))?;
                load.resume(rows, &mut e)
            }
            Step::Done(outcome) => return Ok(outcome),
            _ => return Err("the decision did not finish".into()),
        };
    }
}

pub(crate) fn digest_of(code: &ident_factor::RecoveryCode) -> Result<Digest, String> {
    match code.key() {
        ident_factor::Key::Recovery(digest) => Ok(digest),
        other => Err(format!("{other:?}")),
    }
}
