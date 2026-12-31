use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use ident_base::{
    Conflict, Effect, Entropy, Pending, REDECIDE, Receipt, Rows, SecretBytes, Slot, Store,
    UnixTime, b64url_decode, b64url_encode,
};
use ident_testkit::{MemStore, seeded};

use super::{
    BreachRange, BreachReply, Followup, HashWait, Load, Mail, MailTemplate, Next, Outcome, Signal,
    Step,
};
use crate::config::PepperVersion;
use crate::names::{AccountId, Email, Username};
use crate::password::{HashReply, HashRequest};
use crate::rig::{at, ok};
use crate::session::Method;
use crate::store::{Domain, Key, Record};
use crate::token::{BrowserToken, EnrolToken, LinkToken, SessionToken, SetupToken};

type Check = Result<(), String>;

fn row() -> Result<Record, String> {
    ok(Record::decode(&[&[1, 16][..], &[1; 16][..]].concat()))
}

fn done(verdict: &'static str) -> Outcome<&'static str> {
    Outcome::new(verdict, vec![], vec![])
}

fn found(now: UnixTime, calls: &Arc<AtomicUsize>, record: Record) -> Load<&'static str> {
    let calls = Arc::clone(calls);
    Load::new(
        Domain::Directory,
        vec![Key::Founded],
        now,
        || done("busy"),
        move |rows: &Rows<Key, Record>, mut e: &mut dyn Entropy| {
            calls.fetch_add(1, Ordering::SeqCst);
            match rows.get(&Key::Founded) {
                Some(Slot::Absent) => Next::commit(
                    Domain::Provider,
                    Effect::created(&mut e, Key::Founded, record.clone(), None),
                    || Step::Done(done("founded")),
                ),
                Some(Slot::Row(_)) => Next::Done(done("taken")),
                _ => Next::Done(done("unreadable")),
            }
        },
    )
}

fn stubborn(now: UnixTime, calls: &Arc<AtomicUsize>, record: Record) -> Load<&'static str> {
    let calls = Arc::clone(calls);
    Load::new(
        Domain::Directory,
        vec![Key::Founded],
        now,
        || done("busy"),
        move |_: &Rows<Key, Record>, mut e: &mut dyn Entropy| {
            calls.fetch_add(1, Ordering::SeqCst);
            Next::commit(
                Domain::Directory,
                Effect::created(&mut e, Key::Founded, record.clone(), None),
                || Step::Done(done("founded")),
            )
        },
    )
}

fn nested(now: UnixTime, calls: &Arc<AtomicUsize>, record: Record) -> Load<&'static str> {
    let inner = Arc::clone(calls);
    Load::new(
        Domain::Directory,
        vec![Key::Roster(1)],
        now,
        || done("outer busy"),
        move |_: &Rows<Key, Record>, _: &mut dyn Entropy| {
            let inner = Arc::clone(&inner);
            Next::Load(Load::new(
                Domain::Provider,
                vec![Key::MailDay(1), Key::MailDay(2)],
                now,
                || done("inner busy"),
                {
                    let record = record.clone();
                    move |_: &Rows<Key, Record>, mut e: &mut dyn Entropy| {
                        inner.fetch_add(1, Ordering::SeqCst);
                        Next::commit(
                            Domain::Directory,
                            Effect::created(&mut e, Key::Founded, record.clone(), None),
                            || Step::Done(done("nested")),
                        )
                    }
                },
            ))
        },
    )
}

fn no_breach(_: &BreachRange) -> Option<Vec<u8>> {
    None
}

struct Spy {
    inner: MemStore<Key, Record>,
    loads: Vec<UnixTime>,
    applies: Vec<UnixTime>,
}

impl Store<Key, Record> for Spy {
    type Error = ident_testkit::Fault;

    fn load(&mut self, keys: &[Key], now: UnixTime) -> Result<Rows<Key, Record>, Self::Error> {
        self.loads.push(now);
        self.inner.load(keys, now)
    }

    fn apply(
        &mut self,
        effect: &Effect<Key, Record>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<Key>>, Self::Error> {
        self.applies.push(now);
        if self.applies.len() > 50 {
            return Err(ident_testkit::Fault::Unguarded);
        }
        self.inner.apply(effect, now)
    }
}

struct Failing {
    applies: usize,
}

impl Store<Key, Record> for Failing {
    type Error = &'static str;

    fn load(&mut self, keys: &[Key], _: UnixTime) -> Result<Rows<Key, Record>, Self::Error> {
        let mut rows = Rows::new();
        for key in keys {
            rows.insert(key.clone(), None);
        }
        Ok(rows)
    }

    fn apply(
        &mut self,
        _: &Effect<Key, Record>,
        _: UnixTime,
    ) -> Result<Result<Receipt, Conflict<Key>>, Self::Error> {
        self.applies += 1;
        Err("unreachable store")
    }
}

fn held(now: UnixTime) -> Result<MemStore<Key, Record>, String> {
    let mut store = MemStore::new();
    let taken = Effect::created(&mut seeded(99), Key::Founded, row()?, None);
    ok(store.apply(&taken, now))?.map_err(|c| format!("{c:?}"))?;
    Ok(store)
}

#[test]
fn a_conflict_loads_again_and_decides_on_the_fresh_rows() -> Check {
    let (now, calls) = (at(1_000), Arc::new(AtomicUsize::new(0)));
    let mut store = MemStore::new();
    let mut e = seeded(1);
    let Step::Load(load) = Step::Load(found(now, &calls, row()?)) else {
        return Err("not a load".into());
    };
    let rows = ok(store.load(load.keys(), now))?;
    let Step::Commit(commit) = load.resume(rows, &mut e) else {
        return Err("not a commit".into());
    };
    let rival = Effect::created(&mut seeded(2), Key::Founded, row()?, None);
    ok(store.apply(&rival, now))?.map_err(|c| format!("{c:?}"))?;
    let result = ok(store.apply(commit.effect(), now))?;
    let Step::Load(again) = commit.resume(result) else {
        return Err("a conflict did not load again".into());
    };
    assert_eq!(again.attempt, 1);
    let rows = ok(store.load(again.keys(), now))?;
    let Step::Done(outcome) = again.resume(rows, &mut e) else {
        return Err("not done".into());
    };
    assert_eq!(outcome.verdict(), &"taken");
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    Ok(())
}

#[test]
fn a_conflict_is_decided_again_redecide_times_then_busy() -> Check {
    let (now, calls) = (at(1_000), Arc::new(AtomicUsize::new(0)));
    let mut spy = Spy {
        inner: held(now)?,
        loads: vec![],
        applies: vec![],
    };
    let step = Step::Load(stubborn(now, &calls, row()?));
    let outcome = ok(step.drive(&mut spy, &mut no_breach, &mut seeded(3)))?;
    assert_eq!(outcome.verdict(), &"busy");
    assert_eq!(calls.load(Ordering::SeqCst), usize::from(REDECIDE) + 1);
    assert_eq!(spy.applies.len(), usize::from(REDECIDE) + 1);
    assert_eq!(spy.loads.len(), usize::from(REDECIDE) + 1);
    Ok(())
}

#[test]
fn every_step_carries_the_first_now() -> Check {
    let (now, calls) = (at(4_242), Arc::new(AtomicUsize::new(0)));
    let load = stubborn(now, &calls, row()?);
    assert_eq!(load.now(), now);
    let mut spy = Spy {
        inner: held(at(1))?,
        loads: vec![],
        applies: vec![],
    };
    let mut e = seeded(4);
    let rows = ok(spy.load(load.keys(), now))?;
    let Step::Commit(commit) = load.resume(rows, &mut e) else {
        return Err("not a commit".into());
    };
    assert_eq!(commit.now(), now);
    assert_eq!(commit.domain(), &Domain::Directory);
    let result = ok(spy.apply(commit.effect(), now))?;
    let Step::Load(again) = commit.resume(result) else {
        return Err("not a load".into());
    };
    assert_eq!(again.now(), now);
    let outcome = ok(Step::Load(again).drive(&mut spy, &mut no_breach, &mut e))?;
    assert_eq!(outcome.verdict(), &"busy");
    assert!(spy.loads.iter().chain(&spy.applies).all(|t| *t == now));
    Ok(())
}

#[test]
fn a_commit_belongs_to_the_load_that_made_it() -> Check {
    let (now, calls) = (at(5), Arc::new(AtomicUsize::new(0)));
    let mut spy = Spy {
        inner: held(now)?,
        loads: vec![],
        applies: vec![],
    };
    let outer = Step::Load(nested(now, &calls, row()?));
    let Step::Load(outer) = outer else {
        return Err("not a load".into());
    };
    assert_eq!(outer.keys(), [Key::Roster(1)]);
    let rows = ok(spy.load(outer.keys(), now))?;
    let Step::Load(inner) = outer.resume(rows, &mut seeded(15)) else {
        return Err("a decision's own load was not handed on".into());
    };
    assert_eq!(inner.keys(), [Key::MailDay(1), Key::MailDay(2)]);
    assert_eq!(inner.domain(), &Domain::Provider);
    let outcome = ok(Step::Load(inner).drive(&mut spy, &mut no_breach, &mut seeded(16)))?;
    assert_eq!(outcome.verdict(), &"inner busy");
    assert_eq!(calls.load(Ordering::SeqCst), usize::from(REDECIDE) + 1);
    let reloaded: Vec<&UnixTime> = spy.loads.iter().collect();
    assert_eq!(reloaded.len(), 2 + usize::from(REDECIDE));
    Ok(())
}

#[test]
fn a_commit_names_its_own_domain_and_a_load_its_keys() -> Check {
    let (now, calls) = (at(7), Arc::new(AtomicUsize::new(0)));
    let load = found(now, &calls, row()?);
    assert_eq!(load.keys(), [Key::Founded]);
    assert_eq!(load.domain(), &Domain::Directory);
    let mut rows = Rows::new();
    rows.insert(Key::Founded, None);
    let Step::Commit(commit) = load.resume(rows, &mut seeded(5)) else {
        return Err("not a commit".into());
    };
    assert_eq!(commit.domain(), &Domain::Provider);
    Ok(())
}

fn asking(now: UnixTime, then_commit: bool, record: Record) -> Load<String> {
    Load::new(
        Domain::Directory,
        vec![],
        now,
        || Outcome::new("busy".to_owned(), vec![], vec![]),
        move |_: &Rows<Key, Record>, _: &mut dyn Entropy| {
            let record = record.clone();
            Next::Fetch(
                BreachRange("ABCDE".to_owned()),
                Box::new(move |reply: BreachReply<'_>, mut e: &mut dyn Entropy| {
                    let seen = match reply {
                        BreachReply::Range(body) => format!("range {}", body.len()),
                        BreachReply::Unavailable => "unavailable".to_owned(),
                    };
                    if then_commit {
                        Next::commit(
                            Domain::Directory,
                            Effect::created(&mut e, Key::Founded, record, None),
                            move || Step::Done(Outcome::new(seen, vec![], vec![])),
                        )
                    } else {
                        Next::Done(Outcome::new(seen, vec![], vec![]))
                    }
                }),
            )
        },
    )
}

#[test]
fn a_fetch_is_asked_for_its_range_and_answered_by_the_host() -> Check {
    let asked = std::cell::RefCell::new(Vec::new());
    let mut store = MemStore::new();
    let mut answer = |range: &BreachRange| {
        asked.borrow_mut().push(range.as_str().to_owned());
        Some(vec![b'x'; 7])
    };
    let step = Step::Load(asking(at(1), false, row()?));
    let outcome = ok(step.drive(&mut store, &mut answer, &mut seeded(6)))?;
    assert_eq!(outcome.verdict(), "range 7");
    assert_eq!(asked.into_inner(), ["ABCDE"]);
    let step = Step::Load(asking(at(1), false, row()?));
    let outcome = ok(step.drive(&mut store, &mut no_breach, &mut seeded(6)))?;
    assert_eq!(outcome.verdict(), "unavailable");
    Ok(())
}

#[test]
fn a_conflict_after_a_fetch_decides_again_from_the_load() -> Check {
    let mut spy = Spy {
        inner: held(at(1))?,
        loads: vec![],
        applies: vec![],
    };
    let fetches = AtomicUsize::new(0);
    let mut answer = |_: &BreachRange| {
        fetches.fetch_add(1, Ordering::SeqCst);
        Some(vec![1])
    };
    let step = Step::Load(asking(at(1), true, row()?));
    let outcome = ok(step.drive(&mut spy, &mut answer, &mut seeded(7)))?;
    assert_eq!(outcome.verdict(), "busy");
    assert_eq!(fetches.load(Ordering::SeqCst), usize::from(REDECIDE) + 1);
    assert_eq!(spy.applies.len(), usize::from(REDECIDE) + 1);
    Ok(())
}

#[test]
fn a_lost_result_is_applied_again_and_a_dead_store_is_the_result() -> Check {
    let (now, calls) = (at(9), Arc::new(AtomicUsize::new(0)));
    let mut store = MemStore::new();
    store.lose_next_result();
    let step = Step::Load(found(now, &calls, row()?));
    let outcome = ok(step.drive(&mut store, &mut no_breach, &mut seeded(8)))?;
    assert_eq!(outcome.verdict(), &"founded");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert_eq!(store.contents(now).len(), 1);

    let mut dead = Failing { applies: 0 };
    let step = Step::Load(found(now, &calls, row()?));
    let result = step.drive(&mut dead, &mut no_breach, &mut seeded(8));
    assert_eq!(result.map(|o| *o.verdict()), Err("unreachable store"));
    assert_eq!(dead.applies, 3);
    Ok(())
}

#[test]
fn a_receipt_for_another_effect_is_the_busy_answer() -> Check {
    let (now, calls) = (at(9), Arc::new(AtomicUsize::new(0)));
    let mut store = MemStore::new();
    let mut rows = Rows::new();
    rows.insert(Key::Founded, None);
    let Step::Commit(commit) = found(now, &calls, row()?).resume(rows, &mut seeded(9)) else {
        return Err("not a commit".into());
    };
    let other = Effect::created(&mut seeded(10), Key::MailDay(1), row()?, None);
    let receipt = ok(store.apply(&other, now))?.map_err(|c| format!("{c:?}"))?;
    let Step::Done(outcome) = commit.resume(Ok(receipt)) else {
        return Err("not done".into());
    };
    assert_eq!(outcome.verdict(), &"busy");
    Ok(())
}

#[test]
fn an_applied_commit_continues_with_its_own_answer() -> Check {
    let (now, calls) = (at(9), Arc::new(AtomicUsize::new(0)));
    let mut store = MemStore::new();
    let step = Step::Load(found(now, &calls, row()?));
    let outcome = ok(step.drive(&mut store, &mut no_breach, &mut seeded(11)))?;
    assert_eq!(outcome.verdict(), &"founded");
    let step = Step::Load(found(now, &calls, row()?));
    let outcome = ok(step.drive(&mut store, &mut no_breach, &mut seeded(12)))?;
    assert_eq!(outcome.verdict(), &"taken");
    Ok(())
}

fn made_elsewhere(
    now: UnixTime,
    decided: &Arc<AtomicUsize>,
    ran: &Arc<AtomicUsize>,
    record: Record,
) -> Load<&'static str> {
    let (decided, ran) = (Arc::clone(decided), Arc::clone(ran));
    Load::new(
        Domain::Directory,
        vec![Key::Founded],
        now,
        || done("busy"),
        move |_: &Rows<Key, Record>, mut e: &mut dyn Entropy| {
            decided.fetch_add(1, Ordering::SeqCst);
            let ran = Arc::clone(&ran);
            Next::hold(
                Domain::Provider,
                Pending::new(
                    7_u32,
                    Effect::created(&mut e, Key::Founded, record.clone(), None),
                ),
                move |verdict| {
                    ran.fetch_add(1, Ordering::SeqCst);
                    Step::Done(done(if verdict == 7 { "seven" } else { "other" }))
                },
            )
        },
    )
}

#[test]
fn a_commit_settles_a_verdict_it_did_not_make() -> Check {
    let (now, decided, ran) = (
        at(9),
        Arc::new(AtomicUsize::new(0)),
        Arc::new(AtomicUsize::new(0)),
    );
    let first = |store: &mut MemStore<Key, Record>| -> Result<_, String> {
        let load = made_elsewhere(now, &decided, &ran, row()?);
        let Step::Commit(commit) = load.resume(Rows::new(), &mut seeded(3)) else {
            return Err("not a commit".into());
        };
        let receipt = ok(store.apply(commit.effect(), now))?.map_err(|c| format!("{c:?}"))?;
        Ok((commit, receipt))
    };
    let (commit, receipt) = first(&mut MemStore::new())?;
    assert_eq!(ran.load(Ordering::SeqCst), 0);
    let Step::Done(outcome) = commit.resume(Ok(receipt)) else {
        return Err("not done".into());
    };
    assert_eq!(outcome.verdict(), &"seven");
    assert_eq!(ran.load(Ordering::SeqCst), 1);

    let (commit, _) = first(&mut MemStore::new())?;
    let other = Effect::created(&mut seeded(10), Key::MailDay(1), row()?, None);
    let wrong = ok(MemStore::new().apply(&other, now))?.map_err(|c| format!("{c:?}"))?;
    let Step::Done(outcome) = commit.resume(Ok(wrong)) else {
        return Err("not done".into());
    };
    assert_eq!(outcome.verdict(), &"busy");
    assert_eq!(ran.load(Ordering::SeqCst), 1);

    let mut store = held(now)?;
    let load = made_elsewhere(now, &decided, &ran, row()?);
    let before = decided.load(Ordering::SeqCst);
    let Step::Commit(commit) = load.resume(Rows::new(), &mut seeded(4)) else {
        return Err("not a commit".into());
    };
    let result = ok(store.apply(commit.effect(), now))?;
    let Step::Load(again) = commit.resume(result) else {
        return Err("not a load".into());
    };
    let Step::Commit(_) = again.resume(Rows::new(), &mut seeded(5)) else {
        return Err("not a commit".into());
    };
    assert_eq!(decided.load(Ordering::SeqCst), before + 2);
    assert_eq!(ran.load(Ordering::SeqCst), 1);
    Ok(())
}

fn mail(link: Option<LinkToken>) -> Result<Mail, String> {
    Ok(Mail {
        template: MailTemplate::Invite,
        to: ok(Email::parse("ada@example.org"))?,
        account: AccountId::from_bytes([1; 16]),
        username: ok(Username::parse("ada"))?,
        link,
        end: None,
    })
}

#[test]
fn an_outcome_hands_over_its_three_parts_in_order() -> Check {
    let account = AccountId::from_bytes([2; 16]);
    let outcome = Outcome::new(
        "verdict",
        vec![
            Followup::Mail(mail(None)?),
            Followup::Purge(account.clone()),
        ],
        vec![Signal::Refused, Signal::MailCapped],
    );
    assert_eq!(outcome.verdict(), &"verdict");
    assert_eq!(outcome.followups().len(), 2);
    assert_eq!(outcome.signals(), [Signal::Refused, Signal::MailCapped]);
    let (verdict, followups, signals) = outcome.into_parts();
    assert_eq!(verdict, "verdict");
    assert!(
        matches!(followups.as_slice(), [Followup::Mail(_), Followup::Purge(a)] if *a == account)
    );
    assert_eq!(signals, [Signal::Refused, Signal::MailCapped]);
    Ok(())
}

#[test]
fn a_mail_names_its_template_recipient_account_username_and_link() -> Check {
    let account = AccountId::from_bytes([1; 16]);
    let secret = b64url_encode(&[0xab; 32]);
    let token = ok(LinkToken::parse(&format!("{account}.{secret}")))?;
    let with = mail(Some(token))?;
    assert_eq!(with.template(), MailTemplate::Invite);
    assert_eq!(with.to().as_str(), "ada@example.org");
    assert_eq!(with.account(), &account);
    assert_eq!(with.username().as_str(), "ada");
    assert_eq!(
        with.link().map(|l| l.display().to_string()),
        Some(format!("{account}.{secret}"))
    );
    assert!(mail(None)?.link().is_none());
    Ok(())
}

const GOLDEN: &str = include_str!("../../tests/golden/hash.txt");

fn golden(name: &str) -> Result<SecretBytes, String> {
    let text = GOLDEN
        .lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .ok_or("no golden")?;
    ok(b64url_decode(text)).map(SecretBytes::new)
}

fn asks_a_hash(now: UnixTime, calls: &Arc<AtomicUsize>, record: Record) -> Load<String> {
    let calls = Arc::clone(calls);
    Load::new(
        Domain::Directory,
        vec![Key::Founded],
        now,
        || Outcome::new("busy".to_owned(), vec![], vec![]),
        move |_: &Rows<Key, Record>, _: &mut dyn Entropy| {
            calls.fetch_add(1, Ordering::SeqCst);
            let record = record.clone();
            let password = SecretBytes::new(b"correct horse battery staple".to_vec());
            let Ok(request) = HashRequest::new(password, [7; 16], PepperVersion::new(3)) else {
                return Next::Done(Outcome::new("no request".to_owned(), vec![], vec![]));
            };
            Next::Hash(
                request,
                Box::new(move |reply: HashReply, mut e: &mut dyn Entropy| {
                    let frame = reply.encode();
                    let golden = golden("reply").is_ok_and(|tag| tag.ct_eq(&frame));
                    let seen = Outcome::new(format!("{reply:?} {golden}"), vec![], vec![]);
                    if !matches!(reply, HashReply::Tag(_)) {
                        return Next::Done(seen);
                    }
                    Next::commit(
                        Domain::Directory,
                        Effect::created(&mut e, Key::Founded, record, None),
                        move || Step::Done(seen),
                    )
                }),
            )
        },
    )
}

fn hash_wait(calls: &Arc<AtomicUsize>) -> Result<HashWait<String>, String> {
    match asks_a_hash(at(1), calls, row()?).resume(Rows::new(), &mut seeded(15)) {
        Step::Hash(wait) => Ok(wait),
        other => Err(format!("not a hash: {other:?}")),
    }
}

#[test]
fn a_hash_is_asked_of_the_host_and_decided_on_its_reply() -> Check {
    let calls = Arc::new(AtomicUsize::new(0));
    let wait = hash_wait(&calls)?;
    assert!(wait.request().encode().ct_eq(&golden("request")?));
    let reply = HashReply::decode(golden("reply")?);
    let Step::Commit(commit) = wait.resume(reply, &mut seeded(16)) else {
        return Err("not a commit".into());
    };
    let receipt = ok(ok(MemStore::new().apply(commit.effect(), at(1)))?)?;
    let Step::Done(outcome) = commit.resume(Ok(receipt)) else {
        return Err("not done".into());
    };
    assert_eq!(outcome.verdict(), "Tag(Secret<32>(redacted)) true");
    for (reply, verdict) in [
        (HashReply::PepperMissing, "PepperMissing false"),
        (HashReply::Unavailable, "Unavailable false"),
    ] {
        let Step::Done(outcome) = hash_wait(&calls)?.resume(reply, &mut seeded(16)) else {
            return Err("not done".into());
        };
        assert_eq!(outcome.verdict(), verdict);
    }
    Ok(())
}

#[test]
fn a_conflict_after_a_hash_asks_for_it_again() -> Check {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut store = held(at(1))?;
    let mut wait = hash_wait(&calls)?;
    for asked in 1..=usize::from(REDECIDE) + 1 {
        assert_eq!(calls.load(Ordering::SeqCst), asked);
        assert!(wait.request().encode().ct_eq(&golden("request")?));
        let reply = HashReply::decode(golden("reply")?);
        let Step::Commit(commit) = wait.resume(reply, &mut seeded(17)) else {
            return Err("not a commit".into());
        };
        let Err(conflict) = ok(store.apply(commit.effect(), at(1)))? else {
            return Err("no conflict".into());
        };
        wait = match commit.resume(Err(conflict)) {
            Step::Load(load) => match load.resume(Rows::new(), &mut seeded(18)) {
                Step::Hash(wait) => wait,
                other => return Err(format!("not a hash: {other:?}")),
            },
            Step::Done(outcome) => {
                assert_eq!(outcome.verdict(), "busy");
                assert_eq!(asked, usize::from(REDECIDE) + 1);
                return Ok(());
            }
            other => return Err(format!("not a load: {other:?}")),
        };
    }
    Err("never busy".into())
}

#[test]
fn a_drive_with_no_hasher_answers_unavailable() -> Check {
    let calls = Arc::new(AtomicUsize::new(0));
    let step = Step::Load(asks_a_hash(at(1), &calls, row()?));
    let mut store = MemStore::new();
    let outcome = ok(step.drive(&mut store, &mut no_breach, &mut seeded(19)))?;
    assert_eq!(outcome.verdict(), "Unavailable false");
    assert_eq!(store.contents(at(1)).len(), 0);
    Ok(())
}

#[test]
fn a_hash_debug_shows_the_pepper_version_and_nothing_else() -> Check {
    let step = Step::Hash(hash_wait(&Arc::new(AtomicUsize::new(0)))?);
    assert_eq!(
        format!("{step:?}"),
        "Hash(HashWait { request: HashRequest { pepper: PepperVersion(3), .. } })"
    );
    Ok(())
}

#[test]
fn debug_shows_no_secret() -> Check {
    let account = AccountId::from_bytes([1; 16]);
    let secret = b64url_encode(&[0xab; 32]);
    let joined = format!("{account}.{secret}");
    let tokens = [
        format!("{:?}", ok(BrowserToken::parse(&secret))?),
        format!("{:?}", ok(SetupToken::parse(&secret))?),
        format!("{:?}", ok(SessionToken::parse(&joined))?),
        format!("{:?}", ok(EnrolToken::parse(&joined))?),
        format!("{:?}", ok(LinkToken::parse(&joined))?),
    ];
    for text in &tokens {
        assert!(text.contains("Secret<32>(redacted)"), "{text}");
        assert!(!text.contains(&secret), "{text}");
        assert!(!text.contains("171"), "{text}");
    }
    assert_eq!(
        tokens.first().map(String::as_str),
        Some("BrowserToken(Secret<32>(redacted))")
    );
    let with_link = mail(Some(ok(LinkToken::parse(&joined))?))?;
    let text = format!("{with_link:?}");
    assert!(
        text.contains("redacted") && !text.contains(&secret) && !text.contains("171"),
        "{text}"
    );
    let outcome = Outcome::new(
        (),
        vec![Followup::Mail(with_link), Followup::Purge(account)],
        vec![Signal::Login(Method::Passkey)],
    );
    assert_eq!(
        format!("{outcome:?}"),
        "Outcome { followups: 2, signals: 1 }"
    );
    let step: Step<()> = Step::Done(outcome);
    assert_eq!(
        format!("{step:?}"),
        "Done(Outcome { followups: 2, signals: 1 })"
    );
    Ok(())
}

#[test]
fn a_wait_state_debug_shows_its_kind_and_its_lengths() -> Check {
    let (now, calls) = (at(1), Arc::new(AtomicUsize::new(0)));
    let load = found(now, &calls, row()?);
    let step = Step::Load(found(now, &calls, row()?));
    assert_eq!(
        format!("{step:?}"),
        "Load(Load { domain: Directory, keys: 1, attempt: 0 })"
    );
    let mut rows = Rows::new();
    rows.insert(Key::Founded, None);
    let commit = load.resume(rows, &mut seeded(13));
    assert_eq!(
        format!("{commit:?}"),
        "Commit(Commit { domain: Provider, attempt: 0 })"
    );
    let Step::Fetch(fetch) = asking(now, false, row()?).resume(Rows::new(), &mut seeded(14)) else {
        return Err("not a fetch".into());
    };
    assert_eq!(fetch.range().as_str(), "ABCDE");
    let step = Step::Fetch(fetch);
    assert_eq!(format!("{step:?}"), "Fetch(Fetch { range: 5 })");
    Ok(())
}
