use core::slice;

use crate::common;

use common::enrol::{FINISH, Jar, challenged, finish_of, linked, opened};
use common::member::Member;
use common::passkey::{Authenticator, run};
use common::ring::{full, seeded_ring};
use common::{Check, Mem, Rig, Script, T0, at, bare, block_on, deployed, ok};
use http::Response;
use http::header::SET_COOKIE;
use ident_accounts::{
    AccountId, EMAIL_LINK_SECS, ENROL_COOKIE, Followup, MailTemplate, NOTICE_PER_DAY,
};
use ident_base::{PURGE_FRAME, UnixTime, b64url_decode, b64url_encode};
use ident_host::{
    Answer, Counter, FOLLOWUP_MAX_AGE_SECS, Notices, Object, OutboxError, QueuedFollowup, Route,
    RpcError, Sweep, followup_wait, queue_followups, run_followup, run_sweep,
};
use ident_testkit::seeded;

/// From `sealed::tests::a_link_is_sealed_as_another_implementation_seals_it`.
const VECTOR: &str = "AAAAAgAAAAAAD0JFAwMDAwMDAwMDAwMDplw9aZMZySpzjpDGpKKvjI_4C_ubFRVcV04_gB6dXSvJDE-xFaxB1WXyi_gnc19-J3yqdLSpt78jpRivkb6PnOEGUX7Wak0z7QGRaquQaBfTUnIqr5FiYHkvX3XRNdHPF7nvAW2MFIv5gIqgo2DLqWGU584ODtNKbcJGaM38";

fn vector() -> Result<Vec<u8>, String> {
    ok(b64url_decode(VECTOR))
}

fn recovered(ready: impl FnOnce(&Mem)) -> Result<(Rig, AccountId, Response<Vec<u8>>), String> {
    let (rig, mut jar) = opened(60)?;
    let first = Authenticator::new().register(&challenged(&rig, &mut jar, 61)?);
    let account = jar.enrol()?.account().clone();
    let got = jar.send(&rig, FINISH, &finish_of("Phone", &first), 62)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(rig.mem.post.sealed(), Vec::<Vec<u8>>::new());

    let link = linked(&rig, &account, [0xab; 32], 4, 63)?;
    let step = rig.core.redeem(&link, &jar.browser()?, rig.mem.clock());
    let enrolment = ok(run(&rig.mem, step, &mut seeded(64))?)?;
    jar.set(ENROL_COOKIE, &format!("{}", enrolment.token().display()));
    let second =
        Authenticator::named(b"second-credential").register(&challenged(&rig, &mut jar, 65)?);
    rig.mem.forget();
    ready(&rig.mem);
    let got = finish(&rig, &mut jar, &finish_of("Key", &second))?;
    Ok((rig, account, got))
}

fn finish(rig: &Rig, jar: &mut Jar, body: &str) -> Result<Response<Vec<u8>>, String> {
    jar.send(rig, FINISH, body, 66)
}

fn notice(keks: &'static [u32]) -> Result<(Rig, AccountId, Vec<u8>), String> {
    let (rig, account, got) = recovered(|mem| mem.post.open(keks))?;
    assert_eq!(got.status().as_u16(), 200);
    let sealed = rig.mem.post.sealed();
    let [one] = sealed.as_slice() else {
        return Err(format!("{} followups", sealed.len()));
    };
    let one = one.clone();
    rig.mem.counted.borrow_mut().clear();
    rig.mem.forget();
    Ok((rig, account, one))
}

fn ran(mem: &Mem, sealed: &[u8]) -> Result<Result<(), OutboxError>, String> {
    block_on(run_followup(mem, &deployed()?, sealed))
}

fn dropped(mem: &Mem, sealed: &[u8], counter: Counter, why: &str) -> Check {
    let (mailed, calls) = (mem.post.mailed.borrow().len(), mem.calls().len());
    mem.counted.borrow_mut().clear();
    assert_eq!(ran(mem, sealed)?, Ok(()), "{why}");
    assert_eq!(*mem.counted.borrow(), [counter], "{why}");
    assert_eq!(mem.post.mailed.borrow().len(), mailed, "{why}");
    assert_eq!(mem.calls().len(), calls, "{why}");
    Ok(())
}

fn lost(mem: &Mem) -> Vec<Counter> {
    let counted = mem.counted.borrow();
    let lost = counted.iter().filter(|one| **one != Counter::LimitUnknown);
    lost.copied().collect()
}

fn purged(mem: &Mem) -> Vec<Object> {
    let calls = mem.calls().into_iter();
    calls
        .filter(|(_, kind)| *kind == "purge")
        .map(|(object, _)| object)
        .collect()
}

fn purge(seed: u64) -> Followup {
    Followup::Purge(AccountId::generate(&mut seeded(seed)))
}

#[test]
fn every_followup_runs_before_the_answer() -> Check {
    let (rig, account, answer) = recovered(|mem| mem.post.open(&[1]))?;
    assert_eq!(answer.status().as_u16(), 200);
    assert_eq!(lost(&rig.mem), []);
    let kinds: Vec<_> = rig.mem.calls().iter().map(|(_, kind)| *kind).collect();
    assert_eq!(kinds.last(), Some(&"apply"));
    let calls = kinds.len() - 2;
    let sent: Vec<usize> = rig.mem.post.sent.borrow().iter().map(|s| s.1).collect();
    assert_eq!(sent, [calls], "once, before the log has the outcome");

    let closed: [fn(&Mem); 2] = [|_| (), |mem| mem.post.hold(&[1])];
    for (close, tried) in closed.into_iter().zip([0, 1]) {
        let (shut, _, got) = recovered(close)?;
        assert_eq!(got.status().as_u16(), 200, "a lost notice fails nothing");
        assert_eq!(
            got.headers().get(SET_COOKIE),
            answer.headers().get(SET_COOKIE)
        );
        assert_eq!(lost(&shut.mem), [Counter::FollowupUnqueued]);
        assert_eq!(shut.mem.post.sealed().len(), tried);
        for object in [Object::Account(account.clone()), Object::Passkeys] {
            let stands = shut.mem.core_contents(&object);
            assert!(!stands.is_empty());
            assert!(stands == rig.mem.core_contents(&object), "{object:?}");
        }
    }

    let mem = Mem::new();
    mem.post.open(&[1]);
    mem.post.fails.set(Some(0));
    let left = [purge(1), purge(2), purge(3)];
    let got = block_on(queue_followups(&mem, &left))?;
    assert_eq!(got, Err(OutboxError::Unavailable));
    for sealed in mem.post.sealed() {
        assert_eq!(ran(&mem, &sealed)?, Ok(()));
    }
    let order: Vec<Object> = purged(&mem);
    let named = [1, 2, 3].map(|seed| Object::Account(AccountId::generate(&mut seeded(seed))));
    assert_eq!(order, named);
    mem.post.fails.set(None);
    assert_eq!(block_on(queue_followups(&mem, &left))?, Ok(Notices::Queued));

    assert_eq!(Route::RecoverEmail.answer(), Answer::BeforeSteps);
    for route in [Route::RecoverCode, Route::EnrolPasskeyFinish, Route::Delete] {
        assert_eq!(route.answer(), Answer::AfterSteps);
    }
    Ok(())
}

#[test]
fn a_queued_followup_is_carried_out_once() -> Check {
    let (rig, account, sealed) = notice(&[1])?;
    let mem = &rig.mem;
    mem.post.mails.set(false);
    assert_eq!(ran(mem, &sealed)?, Err(OutboxError::Unavailable));
    mem.post.mails.set(true);
    assert_eq!(ran(mem, &sealed)?, Ok(()));
    assert_eq!(mem.post.mailed.borrow().len(), 1);
    mem.forget();

    let object = Object::Account(account.clone());
    assert!(!mem.core_contents(&object).is_empty());
    let queued = QueuedFollowup::new(&Followup::Purge(account), mem.clock()).ok_or("no purge")?;
    let sealed = ok(block_on(queued.seal(mem))?)?;
    mem.script(1, Script::Once(RpcError::Store));
    assert_eq!(ran(mem, &sealed)?, Err(OutboxError::Unavailable));
    assert_eq!(purged(mem), slice::from_ref(&object), "one frame");
    assert!(!mem.core_contents(&object).is_empty());
    assert_eq!(ran(mem, &sealed)?, Ok(()));
    assert_eq!(purged(mem), [object.clone(), object.clone()]);
    assert_eq!(mem.frames().last(), Some(&PURGE_FRAME.to_vec()));
    assert!(mem.core_contents(&object).is_empty());
    assert!(!mem.core_contents(&Object::Passkeys).is_empty());
    assert_eq!(mem.post.mailed.borrow().len(), 1);
    assert_eq!(*mem.counted.borrow(), []);
    Ok(())
}

#[test]
fn a_mail_refused_for_good_is_not_tried_again() -> Check {
    let (rig, _, sealed) = notice(&[1, 2])?;
    let mem = &rig.mem;
    mem.post.refuses.set(true);
    for mail in [sealed, vector()?] {
        assert_eq!(ran(mem, &mail)?, Ok(()));
        assert_eq!(mem.counted.take(), [Counter::MailRefused]);
    }
    assert_eq!(Counter::MailRefused.name(), "mail-refused");
    Ok(())
}

#[test]
fn notices_past_their_bound_leave_the_links_theirs() -> Check {
    let (rig, _, sealed) = notice(&[1, 2])?;
    let mem = &rig.mem;
    mem.script(0, Script::Fail(RpcError::Store));
    assert_eq!(ran(mem, &sealed)?, Err(OutboxError::Unavailable));
    assert_eq!(mem.post.mailed.borrow().len(), 0, "none goes uncounted");
    mem.stuck.borrow_mut().clear();

    for nth in 0..NOTICE_PER_DAY {
        mem.seed.set(10_000 + 10 * u64::from(nth));
        mem.post.mails.set(false);
        assert_eq!(ran(mem, &sealed)?, Err(OutboxError::Unavailable));
        mem.post.refuses.set(true);
        mem.seed.set(20_000 + 10 * u64::from(nth));
        assert_eq!(ran(mem, &sealed)?, Ok(()));
        mem.post.refuses.set(false);
    }
    mem.post.mails.set(true);
    mem.counted.take();

    for nth in 0..NOTICE_PER_DAY {
        mem.seed.set(1_000 + u64::from(nth));
        assert_eq!(ran(mem, &sealed)?, Ok(()));
    }
    assert_eq!(mem.counted.take(), []);
    assert_eq!(mem.post.mailed.take().len(), 100);
    mem.seed.set(2_000);
    assert_eq!(ran(mem, &sealed)?, Ok(()));
    assert_eq!(
        mem.counted.take(),
        [Counter::MailCapped, Counter::NoticeCapped]
    );
    assert_eq!(Counter::NoticeCapped.name(), "notice-capped");
    assert_eq!(mem.post.mailed.borrow().len(), 0);

    mem.forget();
    assert_eq!(ran(mem, &vector()?)?, Ok(()));
    assert_eq!(mem.post.mailed.borrow().len(), 1);
    assert_eq!(mem.calls(), [], "a link was counted when it was made");
    Ok(())
}

#[test]
fn a_queued_mail_carries_exactly_what_mails_accessors_gave() -> Check {
    let (rig, account, sealed) = notice(&[1])?;
    assert_eq!(ran(&rig.mem, &sealed)?, Ok(()));
    assert_eq!(
        *rig.mem.post.mailed.borrow(),
        [(
            MailTemplate::Notice,
            "ada@example.org".to_owned(),
            account.to_string(),
            "ada".to_owned(),
            None
        )]
    );
    Ok(())
}

#[test]
fn a_queued_followup_holds_no_token_in_clear() -> Check {
    let (_, account, sealed) = notice(&[1])?;
    let sealed_vector = vector()?;
    let token = format!("{}.{}", b64url_encode(&[7; 16]), b64url_encode(&[0xab; 32]));
    let holds = |bytes: &[u8], text: &[u8]| bytes.windows(text.len()).any(|part| part == text);
    for text in [token.as_bytes(), b"/link#", b"ada@example.org"] {
        assert!(!holds(&sealed_vector, text));
    }
    assert!(!holds(&sealed, b"ada@example.org"));
    assert!(!holds(&sealed, account.as_bytes()));

    let mem = Mem::new();
    mem.post.open(&[2]);
    assert_eq!(ran(&mem, &sealed_vector)?, Ok(()));
    assert_eq!(
        *mem.post.mailed.borrow(),
        [(
            MailTemplate::Recovery,
            "ada@example.org".to_owned(),
            b64url_encode(&[7; 16]),
            "ada".to_owned(),
            Some(format!("/link#{token}"))
        )]
    );
    Ok(())
}

#[test]
fn a_sealed_followup_names_its_version_and_time() -> Check {
    let (rig, _, sealed) = notice(&[1, 2])?;
    let prefix = [&2_u32.to_be_bytes()[..], &T0.to_be_bytes()].concat();
    assert_eq!(sealed.get(..12), Some(prefix.as_slice()));
    let mail = 1 + 1 + 16 + 1 + "ada".len() + 1 + "ada@example.org".len();
    assert_eq!(sealed.len(), 12 + 12 + mail + 16);
    let mut nonce = [0; 12];
    ident_base::Entropy::fill(&mut seeded(3_000_066), &mut nonce);
    assert_eq!(sealed.get(12..24), Some(&nonce[..]));

    for byte in [3, 11, 12, 24, sealed.len().saturating_sub(1)] {
        let mut bent = sealed.clone();
        *bent.get_mut(byte).ok_or("short")? ^= 3;
        let why = format!("byte {byte}");
        dropped(&rig.mem, &bent, Counter::FollowupUnopenable, &why)?;
    }
    dropped(&rig.mem, b"short", Counter::FollowupUnopenable, "short")?;
    assert_eq!(ran(&rig.mem, &sealed)?, Ok(()));
    assert_eq!(rig.mem.post.mailed.borrow().len(), 1);
    Ok(())
}

#[test]
fn a_followup_opens_under_any_held_version() -> Check {
    let (rig, _, sealed) = notice(&[1])?;
    let mem = &rig.mem;
    for (nth, keks) in [&[1][..], &[1, 2], &[1, 3]].into_iter().enumerate() {
        mem.post.hold(keks);
        assert_eq!(ran(mem, &sealed)?, Ok(()));
        assert_eq!(mem.post.mailed.borrow().len(), nth.saturating_add(1));
    }
    mem.post.hold(&[2]);
    let opened = block_on(QueuedFollowup::open(&sealed, mem))?;
    assert_eq!(opened.err(), Some(OutboxError::KekMissing));
    dropped(mem, &sealed, Counter::FollowupUnopenable, "version 1 gone")?;
    assert_eq!(Counter::FollowupUnopenable.name(), "followup-unopenable");

    mem.post.hold(&[1, 2]);
    let mut other = sealed;
    *other.get_mut(3).ok_or("short")? = 2;
    let opened = block_on(QueuedFollowup::open(&other, mem))?;
    assert_eq!(opened.err(), Some(OutboxError::Unopenable));
    Ok(())
}

#[test]
fn an_expired_followup_runs_nothing() -> Check {
    assert_eq!(FOLLOWUP_MAX_AGE_SECS, 86_400);
    let (rig, _, sealed) = notice(&[1])?;
    let mem = &rig.mem;
    mem.now.set(T0 + 86_400);
    assert_eq!(ran(mem, &sealed)?, Ok(()));
    assert_eq!(mem.post.queued.get(), T0, "a late mail tells its own time");
    assert_eq!(mem.post.mailed.borrow().len(), 1);
    assert_eq!(*mem.counted.borrow(), []);

    mem.now.set(T0 + 86_401);
    let opened = block_on(QueuedFollowup::open(&sealed, mem))?;
    assert_eq!(opened.err(), Some(OutboxError::Expired));
    dropped(mem, &sealed, Counter::FollowupExpired, "a second late")?;
    assert_eq!(Counter::FollowupExpired.name(), "followup-expired");
    Ok(())
}

#[test]
fn a_followup_that_fails_is_tried_again_for_most_of_a_day() -> Check {
    let (_, _, sealed) = notice(&[1])?;
    let mut waits = Vec::new();
    let mut now = UnixTime::new(T0);
    for attempts in 1.. {
        let Some(wait) = followup_wait(&sealed, attempts, now) else {
            break;
        };
        waits.push(wait);
        now = now.saturating_add(u64::from(wait));
    }
    assert_eq!(waits.first(), Some(&30));
    assert_eq!(waits.iter().max(), Some(&10_800));
    assert!(waits.is_sorted());
    let last = now.secs() - T0;
    assert!(last > 20 * 3_600 && last < FOLLOWUP_MAX_AGE_SECS, "{last}");

    let limit = T0 + FOLLOWUP_MAX_AGE_SECS;
    let wait = |now| followup_wait(&sealed, 1, UnixTime::new(now));
    assert_eq!((wait(limit - 30), wait(limit - 29)), (Some(30), None));
    Ok(())
}

#[test]
fn a_recovery_is_not_mailed_once_its_link_has_ended() -> Check {
    let mem = Mem::new();
    mem.post.open(&[2]);
    let sealed = vector()?;
    let end = 1_000_005 + EMAIL_LINK_SECS;
    mem.now.set(end - 1);
    assert_eq!(ran(&mem, &sealed)?, Ok(()));
    assert_eq!(mem.post.mailed.borrow().len(), 1);
    mem.now.set(end);
    dropped(&mem, &sealed, Counter::LinkEnded, "at its end")?;
    assert_eq!(Counter::LinkEnded.name(), "link-ended");
    Ok(())
}

#[test]
fn a_deleted_accounts_partition_is_purged() -> Check {
    let member = Member::new()?;
    let mem = member.mem();
    let home = Object::Account(member.account.clone());
    let path = format!("/api/v1/admin/users/{}", member.account);
    let delete = |seed| member.site.delete(&path, &member.site.first, seed);
    mem.post.fails.set(Some(0));
    assert_eq!(delete(810)?.0, 503, "the purge is not queued");
    mem.post.fails.set(None);
    mem.post.sent.take();

    assert_eq!(delete(811)?, bare(204));
    let sealed = mem.post.sealed();
    let [one] = sealed.as_slice() else {
        return Err(format!("{} followups", sealed.len()));
    };
    assert!(!mem.core_contents(&home).is_empty());
    let others = [member.site.home(), Object::Directory, Object::Passkeys];
    let before = others.clone().map(|object| mem.core_contents(&object));
    mem.forget();
    assert_eq!(ran(mem, one)?, Ok(()));
    assert_eq!(purged(mem), slice::from_ref(&home));
    assert!(mem.core_contents(&home).is_empty());
    assert!(others.map(|object| mem.core_contents(&object)) == before);
    assert_eq!(mem.post.mailed.borrow().len(), 0);
    // The normal queue delivery cleared the durable pending purge, so a later sweep does nothing.
    let swept = ok(block_on(run_sweep(
        mem,
        Some(&deployed()?),
        at(T0 + 86_401),
    ))?)?;
    assert_eq!(swept.purged, 0);
    Ok(())
}

#[test]
fn a_purge_lost_after_a_day_is_carried_out_by_a_later_sweep() -> Check {
    let member = Member::new()?;
    let mem = member.mem();
    seeded_ring(mem, &full()?)?;
    let home = Object::Account(member.account.clone());
    let path = format!("/api/v1/admin/users/{}", member.account);
    assert_eq!(
        member.site.delete(&path, &member.site.first, 820)?,
        bare(204)
    );
    let deleted_at = mem.now.get();
    let sealed = mem.post.sealed();
    let [one] = sealed.as_slice() else {
        return Err(format!("{} followups", sealed.len()));
    };
    assert!(!mem.core_contents(&home).is_empty());

    // After a day, the queued followup expires and is dropped without purging.
    mem.now.set(deleted_at + FOLLOWUP_MAX_AGE_SECS + 1);
    mem.counted.borrow_mut().clear();
    assert_eq!(ran(mem, one)?, Ok(()));
    assert_eq!(*mem.counted.borrow(), [Counter::FollowupExpired]);
    assert!(
        !mem.core_contents(&home).is_empty(),
        "expired queue message did not purge"
    );

    // If the deployment is missing on one sweep, it fails cleanly and keeps the purge pending.
    let failed = ok(block_on(run_sweep(
        mem,
        None,
        at(deleted_at + FOLLOWUP_MAX_AGE_SECS + 3_600),
    ))?)?;
    assert_eq!(failed.purged, 0);
    assert!(failed.failed >= 1, "{failed:?}");
    assert!(!mem.core_contents(&home).is_empty());

    // Once a later hourly sweep runs with the deployment ready, the purge is carried out.
    let swept = ok(block_on(run_sweep(
        mem,
        Some(&deployed()?),
        at(deleted_at + FOLLOWUP_MAX_AGE_SECS + 7_200),
    ))?)?;
    assert_eq!(swept.purged, 1, "{swept:?}");
    assert_eq!(swept.failed, 0, "{swept:?}");
    assert!(mem.core_contents(&home).is_empty());

    // Subsequent sweeps have no pending purge left (after due settles too).
    let _ = ok(block_on(run_sweep(
        mem,
        Some(&deployed()?),
        at(deleted_at + FOLLOWUP_MAX_AGE_SECS + 10_800),
    ))?)?;
    let next = ok(block_on(run_sweep(
        mem,
        Some(&deployed()?),
        at(deleted_at + FOLLOWUP_MAX_AGE_SECS + 14_400),
    ))?)?;
    assert_eq!(next, Sweep::default());
    Ok(())
}

#[test]
fn a_purge_whose_queue_send_failed_or_kek_is_gone_is_carried_out_by_sweep() -> Check {
    // 1. Outbox fails on delete (HTTP 503): even without a retry, sweep purges the account.
    let member = Member::new()?;
    let mem = member.mem();
    seeded_ring(mem, &full()?)?;
    let home = Object::Account(member.account.clone());
    let path = format!("/api/v1/admin/users/{}", member.account);
    mem.post.fails.set(Some(0));
    assert_eq!(member.site.delete(&path, &member.site.first, 830)?.0, 503);
    mem.post.fails.set(None);
    let deleted_at = mem.now.get();
    assert!(!mem.core_contents(&home).is_empty());

    let swept = ok(block_on(run_sweep(
        mem,
        Some(&deployed()?),
        at(deleted_at + 3_600),
    ))?)?;
    assert_eq!(swept.purged, 1, "{swept:?}");
    assert_eq!(swept.failed, 0, "{swept:?}");
    assert!(mem.core_contents(&home).is_empty());

    // 2. KEK rotated before queue delivery: message is unopenable, sweep still carries out purge.
    let member = Member::new()?;
    let mem = member.mem();
    seeded_ring(mem, &full()?)?;
    let home = Object::Account(member.account.clone());
    let path = format!("/api/v1/admin/users/{}", member.account);
    assert_eq!(
        member.site.delete(&path, &member.site.first, 831)?,
        bare(204)
    );
    let deleted_at = mem.now.get();
    let sealed = mem.post.sealed();
    let [one] = sealed.as_slice() else {
        return Err(format!("{} followups", sealed.len()));
    };
    mem.post.hold(&[2]);
    mem.counted.borrow_mut().clear();
    assert_eq!(ran(mem, one)?, Ok(()));
    assert_eq!(*mem.counted.borrow(), [Counter::FollowupUnopenable]);
    assert!(!mem.core_contents(&home).is_empty());

    let swept = ok(block_on(run_sweep(
        mem,
        Some(&deployed()?),
        at(deleted_at + 90_000),
    ))?)?;
    assert_eq!(swept.purged, 1, "{swept:?}");
    assert_eq!(swept.failed, 0, "{swept:?}");
    assert!(mem.core_contents(&home).is_empty());
    Ok(())
}

#[test]
fn transient_mail_retries_preserve_notice_cap_and_drop_expired_recovery_links() -> Check {
    // 1. A queued Notice failing transiently does not burn the daily notice cap
    //    and succeeds once the mail binding recovers.
    let (rig, _, sealed_notice) = notice(&[1])?;
    let mem = &rig.mem;
    mem.post.mails.set(false);
    for attempt in 0..5 {
        mem.seed.set(50_000 + attempt);
        assert_eq!(ran(mem, &sealed_notice)?, Err(OutboxError::Unavailable));
    }
    assert_eq!(mem.post.mailed.borrow().len(), 0);
    mem.post.mails.set(true);
    mem.seed.set(50_100);
    assert_eq!(ran(mem, &sealed_notice)?, Ok(()));
    assert_eq!(mem.post.mailed.borrow().len(), 1);
    assert_eq!(mem.counted.take(), []);

    // 2. A queued Recovery link failing transiently retries while valid, then drops
    //    with Counter::LinkEnded if EMAIL_LINK_SECS elapses during the retry backoff.
    let mem = Mem::new();
    mem.post.open(&[2]);
    let sealed_recovery = vector()?;
    let created = 1_000_005;
    mem.now.set(created + 30);
    mem.post.mails.set(false);
    assert_eq!(ran(&mem, &sealed_recovery)?, Err(OutboxError::Unavailable));
    assert_eq!(mem.post.mailed.borrow().len(), 0);
    assert_eq!(mem.counted.take(), []);

    // Mail service recovers after the 15-minute recovery link has already expired.
    mem.post.mails.set(true);
    mem.now.set(created + EMAIL_LINK_SECS);
    dropped(
        &mem,
        &sealed_recovery,
        Counter::LinkEnded,
        "expired during retry delay",
    )?;
    Ok(())
}
