use std::collections::BTreeSet;

use ident_accounts::{
    AccountId, BreachReply, BrowserToken, Core, ENROL_SECS, EnrolToken, ErrorKind, Followup,
    HashReply, HashRequest, Key, KeyVersion, LoggedIn, MAX_SESSIONS, MailTemplate, Method, Older,
    Outcome, PairForm, PasswordChoice, PepperVersion, RECOVERY_CODES, Record, Refusal, Resealed,
    Secrets, Signal, Step,
};
use ident_base::Store as _;
use ident_factor::OtpCode;
use ident_oidc_provider::Ended;
use ident_testkit::{Decide, MemStore, Seeded, race};

use crate::world;

use world::{
    Any, Asked, CODE, Check, Held, LATER_CODE, NOW, OPENED, PASSWORD, RANGE, SESSION, SETUP, STEP,
    Trip, World, at, attempts_row, digest, golden, identity_row, ok, pair_row, peppered, phc,
    phc_under, sealed, step_row,
};

/// The code of the step before `CODE`'s, by node's HMAC.
const EARLIER_CODE: &str = "731029";
const WRONG_CODE: &str = "081805";
const RECOVERY_CODE: u8 = 2;
/// The SHA-1 of `PASSWORD` by node is ABF7AAD6438836DBE526AA231ABDE2D0EEF74D42.
const DIGITS: &str = "ABF7A";
const REST: &str = "AD6438836DBE526AA231ABDE2D0EEF74D42";

fn refusal<T>(outcome: &Outcome<Result<T, Refusal>>) -> Option<Refusal> {
    assert_eq!(outcome.signals(), []);
    outcome.verdict().as_ref().err().copied()
}

fn paired(step: u64) -> Any<(World, EnrolToken)> {
    let mut w = World::new()?;
    let old = pair_row(&phc(&[0x11; 16]), 2, &golden("pair")?, 7);
    w.set(w.pair_key(), &old)?;
    w.set(w.step_key(), &step_row(step))?;
    let enrol = w.enrolment(3, RECOVERY_CODE, None)?;
    Ok((w, enrol))
}

#[test]
fn a_breached_or_unchecked_password_is_not_set() -> Check {
    let listed = format!("{RANGE}{REST}:37\r\n");
    let near = format!("{RANGE}{}3:37\r\n", &REST[..34]);
    let hashers: [fn(&HashRequest) -> HashReply; 3] = [
        |_| HashReply::Tag(ident_base::Secret::new(world::TAG)),
        |_| HashReply::PepperMissing,
        |_| HashReply::Unavailable,
    ];
    let [answers, no_pepper, no_hasher] = hashers;
    for (breach, hashed, refused, hashes) in [
        (Some(listed), answers, Some(Refusal::Breached), 0),
        (None, answers, Some(Refusal::Unavailable), 0),
        (Some(String::new()), answers, Some(Refusal::Unavailable), 0),
        (Some("busy".into()), answers, Some(Refusal::Unavailable), 0),
        (Some(near.clone()), no_pepper, Some(Refusal::Unavailable), 1),
        (Some(near.clone()), no_hasher, Some(Refusal::Unavailable), 1),
        (Some(near), answers, None, 1),
    ] {
        let (mut w, enrol) = paired(STEP)?;
        w.breach = breach.clone().map(String::into_bytes);
        w.hashed = hashed;
        let before = w.rows();
        let (outcome, asked) = w.start(&enrol, PASSWORD, NOW)?;
        assert_eq!(refusal(&outcome), refused, "{breach:?}");
        assert_eq!(outcome.followups().len(), 0);
        assert_eq!(asked.ranges, [DIGITS], "{breach:?}");
        assert_eq!(asked.hashes.len(), hashes, "{breach:?}");
        if refused.is_some() {
            assert_eq!(w.rows(), before, "{breach:?}");
            let done = w.finish(&enrol, CODE, NOW)?;
            assert_eq!(refusal(&done), Some(Refusal::Rejected), "{breach:?}");
        } else {
            let (password, _, pepper, cost) = &asked.hashes[0];
            assert_eq!(password, PASSWORD.as_bytes());
            assert_eq!((*pepper, *cost), (1, [65_536, 3, 4]));
            assert_ne!(w.rows(), before);
        }
    }
    Ok(())
}

#[test]
fn a_password_is_12_to_128_characters_of_any_kind() {
    let kind = |text: &str| PasswordChoice::new(text).err().map(|e| e.kind());
    for (count, refused) in [
        (0, Some(ErrorKind::OutOfRange)),
        (11, Some(ErrorKind::OutOfRange)),
        (12, None),
        (128, None),
        (129, Some(ErrorKind::TooLarge)),
        (513, Some(ErrorKind::TooLarge)),
    ] {
        assert_eq!(kind(&" ".repeat(count)), refused, "{count}");
        assert_eq!(kind(&"\u{1f511}".repeat(count)), refused, "{count}");
    }
}

#[test]
fn a_pair_is_active_only_once_its_code_matched() -> Check {
    let mut w = World::new()?;
    let enrol = w.enrolment(3, SETUP, None)?;
    let early = w.finish(&enrol, CODE, NOW)?;
    assert_eq!(refusal(&early), Some(Refusal::Rejected));
    let (outcome, asked) = w.start(&enrol, PASSWORD, NOW)?;
    assert_eq!(refusal(&outcome), None);
    let offered = w.rows();
    assert_eq!(offered.len(), 2);
    assert!(!offered.contains_key(&w.pair_key()));
    for code in ["081805", "150727", "266759", "07081804"] {
        let wrong = w.finish(&enrol, code, NOW)?;
        assert_eq!(refusal(&wrong), Some(Refusal::Rejected), "{code}");
        assert_eq!(w.rows(), offered, "{code}");
    }
    let done = w.finish(&enrol, CODE, NOW)?;
    assert_eq!(refusal(&done), None);
    let enrolled = ok(done.verdict().as_ref())?;
    assert_eq!(enrolled.account(), &w.account);
    assert_eq!(enrolled.method(), Method::PasswordTotp);
    let codes = enrolled.codes().map(<[_]>::len);
    assert_eq!(codes, Some(usize::from(RECOVERY_CODES)));
    let hash = phc(&asked.hashes[0].1);
    let row = w.row(&w.pair_key()).ok_or("no pair")?;
    let key = &row[row.len() - 57..row.len() - 9];
    assert_eq!(row, pair_row(&hash, 2, key, NOW));
    assert_eq!(w.row(&w.step_key()), Some(step_row(STEP)));
    Ok(())
}

#[test]
fn an_offer_stands_beside_the_active_pair_and_the_last_offer_counts() -> Check {
    let (mut w, enrol) = paired(STEP + 1)?;
    let before = w.rows();
    let first = w.start(&enrol, "another long password", NOW)?;
    assert_eq!(refusal(&first.0), None);
    assert_eq!(first.1.ranges, ["981D8"]);
    let second = w.start(&enrol, PASSWORD, NOW + 1)?;
    assert_eq!(refusal(&second.0), None);
    let changed: Vec<_> = w
        .rows()
        .into_iter()
        .filter(|(key, row)| before.get(key) != Some(row))
        .collect();
    let [(Key::Enrolment(..), row)] = &changed[..] else {
        return Err(format!("{changed:?}").into());
    };
    let hash = phc(&second.1.hashes[0].1);
    assert!(row.windows(hash.len()).any(|part| part == hash.as_bytes()));
    let done = w.finish(&enrol, CODE, NOW + 1)?;
    assert_eq!(refusal(&done), None);
    let pair = w.row(&w.pair_key()).ok_or("no pair")?;
    assert!(pair.windows(hash.len()).any(|part| part == hash.as_bytes()));
    Ok(())
}

#[test]
fn the_pair_lives_and_dies_together() -> Check {
    let (mut w, enrol) = paired(STEP + 1)?;
    let (outcome, asked) = w.start(&enrol, PASSWORD, NOW)?;
    assert_eq!(refusal(&outcome), None);
    let done = w.finish(&enrol, CODE, NOW)?;
    assert_eq!(refusal(&done), None);
    let pair = pair_row(&phc(&asked.hashes[0].1), 2, &golden("pair")?, NOW);
    assert_eq!(w.row(&w.pair_key()), Some(pair));
    assert_eq!(w.row(&w.step_key()), Some(step_row(STEP)));

    let mut w = World::new()?;
    let old = pair_row(&phc(&[0x11; 16]), 2, &golden("pair")?, 7);
    w.set(w.pair_key(), &old)?;
    w.set(w.step_key(), &step_row(STEP))?;
    let passkey = [&[1, 6, 1][..], &[0, 1, 0xaa, 0, 1, b'k'], &[0; 8]].concat();
    w.set(Key::PasskeysOf(w.account.clone()), &passkey)?;
    let session = w.session()?;
    let step = w.core.pair_remove(&session, at(NOW));
    let (outcome, _) = w.drive(step)?;
    assert_eq!(refusal(&outcome), None);
    assert_eq!(w.row(&w.pair_key()), None);
    assert_eq!(w.row(&w.step_key()), None);
    Ok(())
}

#[test]
fn a_pair_ends_its_enrolment_as_the_cause_says() -> Check {
    let candidate = sealed(&phc(&[5; 16]), 2, &golden("enrolment")?);
    for (cause, before, after, event, mails) in [
        (SETUP, (0, 5), (1, 6), 11, 0),
        (RECOVERY_CODE, (1, 5), (1, 6), 17, 1),
    ] {
        let mut w = World::new()?;
        w.identity(before.0, before.1)?;
        let enrol = w.enrolment(3, cause, Some(&candidate))?;
        let done = w.finish(&enrol, LATER_CODE, NOW)?;
        assert_eq!(refusal(&done), None);
        let sent: Vec<_> = done
            .followups()
            .iter()
            .map(|followup| match followup {
                Followup::Mail(mail) => Some(mail.template()),
                _ => None,
            })
            .collect();
        assert_eq!(sent, vec![Some(MailTemplate::Notice); mails]);
        let identity = w.row(&Key::Identity(w.account.clone()));
        assert_eq!(identity, Some(identity_row(after.0, after.1)));
        assert_eq!(w.row(&w.step_key()), Some(step_row(STEP + 1)));
        let audit = w
            .row(&Key::Audit(w.account.clone(), 0))
            .ok_or("no audit row")?;
        assert_eq!(audit[10], event);
        assert!(
            !w.rows()
                .keys()
                .any(|key| matches!(key, Key::Enrolment(..) | Key::Session(..)))
        );
        let again = w.finish(&enrol, LATER_CODE, NOW)?;
        assert_eq!(refusal(&again), Some(Refusal::Gone));
        let (again, asked) = w.start(&enrol, PASSWORD, NOW)?;
        assert_eq!(refusal(&again), Some(Refusal::Gone));
        assert_eq!(asked, Asked::default());
    }
    Ok(())
}

fn gone(w: &mut World, enrol: &EnrolToken, now: u64, what: &str) -> Check {
    let before = w.rows();
    let (start, asked) = w.start(enrol, PASSWORD, now)?;
    assert_eq!(refusal(&start), Some(Refusal::Gone), "{what}");
    assert_eq!(asked, Asked::default(), "{what}");
    let finish = w.finish(enrol, CODE, now)?;
    assert_eq!(refusal(&finish), Some(Refusal::Gone), "{what}");
    assert_eq!(w.rows(), before, "{what}");
    Ok(())
}

#[test]
fn a_pair_is_set_under_an_open_enrolment_only() -> Check {
    let candidate = sealed(&phc(&[5; 16]), 2, &golden("enrolment")?);
    let open = |cause| -> Any<(World, EnrolToken)> {
        let mut w = World::new()?;
        let enrol = w.enrolment(3, cause, Some(&candidate))?;
        Ok((w, enrol))
    };
    let (mut w, enrol) = open(SETUP)?;
    gone(&mut w, &enrol, OPENED + ENROL_SECS, "expired")?;
    w.browser = BrowserToken::parse(&ident_base::b64url_encode(&[2; 32]))?;
    gone(&mut w, &enrol, NOW, "another browser")?;
    let (mut w, enrol) = open(SETUP)?;
    w.identity(1, 6)?;
    gone(&mut w, &enrol, NOW, "another epoch")?;
    let (mut w, enrol) = open(SESSION)?;
    gone(&mut w, &enrol, NOW, "no session named")?;
    let (mut w, _) = open(SETUP)?;
    let unknown = EnrolToken::parse(&w.token(77))?;
    gone(&mut w, &unknown, NOW, "unknown")
}

#[test]
fn a_pair_of_a_session_ends_with_that_session() -> Check {
    for logout in [None, Some("before the start"), Some("before the finish")] {
        let mut w = World::new()?;
        let session = w.session()?;
        let step = w.core.enrol_open(&session, &w.browser, at(NOW));
        let (opened, _) = w.drive(step)?;
        let enrolment = ok(opened.into_parts().0)?;
        let enrol = enrolment.token();
        if logout == Some("before the start") {
            let step = w.core.logout(&session, at(NOW));
            ok(w.drive(step)?.0.into_parts().0)?;
            gone(&mut w, enrol, NOW, "before the start")?;
            continue;
        }
        let (started, _) = w.start(enrol, PASSWORD, NOW)?;
        assert_eq!(refusal(&started), None);
        if logout.is_some() {
            let step = w.core.logout(&session, at(NOW));
            ok(w.drive(step)?.0.into_parts().0)?;
            gone(&mut w, enrol, NOW, "before the finish")?;
            continue;
        }
        let done = w.finish(enrol, CODE, NOW)?;
        assert_eq!(refusal(&done), None);
        assert_eq!(done.followups().len(), 0);
        let audit = w
            .row(&Key::Audit(w.account.clone(), 0))
            .ok_or("no audit row")?;
        assert_eq!(audit[10], 11);
    }
    Ok(())
}

/// Lists one more session, which a passkey opened.
fn by_passkey(w: &mut World) -> Any<Key> {
    let (id, time) = ([6; 16], NOW.to_be_bytes());
    let row = [&[1, 2][..], &id, &[0x80], &time, &time, &time];
    let made = [&5_u64.to_be_bytes()[..], &[1, 0, 1], b"k", &[0]].concat();
    let key = Key::Session(w.account.clone(), digest(60));
    w.set(key.clone(), &[row.concat(), made].concat())?;
    let list = Key::Sessions(w.account.clone());
    let mut listed = w.row(&list).ok_or("no list")?;
    *listed.get_mut(2).ok_or("no count")? += 1;
    listed.extend([&id, &digest(60).as_bytes()[..], &time].concat());
    w.set(list, &listed)?;
    Ok(key)
}

#[test]
fn a_new_password_ends_the_other_sessions_that_the_old_one_opened() -> Check {
    for replaces in [true, false] {
        let mut w = ada_paired()?;
        let mut logins = Vec::new();
        // with the passkey's, as many as an account can have
        for _ in 1..MAX_SESSIONS {
            w.set(w.step_key(), &step_row(1))?;
            logins.push(ok(w.login("ada", PASSWORD, CODE, NOW)?.0.into_parts().0)?);
        }
        let (own, others) = logins.split_first().ok_or("no login")?;
        let passkeys = by_passkey(&mut w)?;
        let step = w.core.enrol_open(own.token(), &w.browser, at(NOW));
        let enrolment = ok(w.drive(step)?.0.into_parts().0)?;
        assert_eq!(refusal(&w.start(enrolment.token(), PASSWORD, NOW)?.0), None);
        w.forget(w.step_key())?;
        if !replaces {
            w.forget(w.pair_key())?;
        }
        let before = w.rows();
        assert_eq!(
            refusal(&w.finish(enrolment.token(), WRONG_CODE, NOW)?),
            Some(Refusal::Rejected)
        );
        assert_eq!(w.rows(), before, "a wrong code ends nothing");
        assert_eq!(refusal(&w.finish(enrolment.token(), CODE, NOW)?), None);

        let step = w.core.sessions(own.token(), at(NOW));
        let left = ok(w.drive(step)?.0.into_parts().0)?.len();
        assert!(w.row(&passkeys).is_some(), "the passkey's session stays");
        let step = Core::untold(&w.account, at(NOW));
        let untold = ok(w.drive(step)?.0.into_parts().0)?;
        if !replaces {
            assert_eq!(left, MAX_SESSIONS, "a first password ends none");
            assert!(untold.is_none());
            continue;
        }
        assert_eq!((left, w.sessions()), (2, 2), "its own and the passkey's");
        let untold = untold.ok_or("nothing to tell")?;
        let told = untold.ended().iter().map(|ended| match ended {
            Ended::Session(sid) => sid.as_str().to_owned(),
            other => format!("{other:?}"),
        });
        let ended = others.iter().map(|one| one.context().session().to_string());
        assert_eq!(told.collect::<BTreeSet<_>>(), ended.collect());
    }
    Ok(())
}

#[test]
fn a_session_that_ends_while_the_hash_is_computed_ends_the_offer() -> Check {
    let mut w = World::new()?;
    let session = w.session()?;
    let step = w.core.enrol_open(&session, &w.browser, at(NOW));
    let (opened, _) = w.drive(step)?;
    let enrolment = ok(opened.into_parts().0)?;
    let choice = PasswordChoice::new(PASSWORD)?;
    let mut step = w
        .core
        .enrol_pair_start(enrolment.token(), choice, &w.browser, at(NOW));
    let wait = loop {
        step = match step {
            Step::Load(load) => {
                let rows = ok(w.store.load(load.keys(), load.now()))?;
                load.resume(rows, &mut w.e)
            }
            Step::Fetch(fetch) => fetch.resume(BreachReply::Range(RANGE.as_bytes()), &mut w.e),
            Step::Hash(wait) => break wait,
            _ => return Err("another step".into()),
        };
    };
    let logout = w.core.logout(&session, at(NOW));
    ok(w.drive(logout)?.0.into_parts().0)?;
    let before = w.rows();
    let reply = (w.hashed)(wait.request());
    let resumed = wait.resume(reply, &mut w.e);
    let (outcome, asked) = w.drive(resumed)?;
    assert_eq!(refusal(&outcome), Some(Refusal::Gone));
    assert_eq!(asked, Asked::default());
    assert_eq!(w.rows(), before);
    Ok(())
}

#[test]
fn of_two_completions_of_one_offer_one_is_gone() -> Check {
    let mut w = World::new()?;
    let candidate = sealed(&phc(&[5; 16]), 2, &golden("enrolment")?);
    let enrol = w.enrolment(3, SETUP, Some(&candidate))?;
    let code = OtpCode::parse(CODE)?;
    let step = w
        .core
        .enrol_pair_finish(&enrol, code, Older::Removed, &w.browser, at(NOW));
    let Step::Load(load) = step else {
        return Err("no load".into());
    };
    let rows = ok(w.store.load(load.keys(), load.now()))?;
    let late = load.resume(rows, &mut w.e);
    assert_eq!(refusal(&w.finish(&enrol, CODE, NOW)?), None);
    let stored = w.rows();
    let (late, _) = w.drive(late)?;
    assert_eq!(refusal(&late), Some(Refusal::Gone));
    assert_eq!(w.rows(), stored);
    Ok(())
}

fn wrong_tag(_: &HashRequest) -> HashReply {
    HashReply::Tag(ident_base::Secret::new([0x7b; 32]))
}

fn ada_paired() -> Any<World> {
    World::paired(peppered(&[1])?, &phc(&[0x11; 16]))
}

fn tried(w: &mut World, code: &str, now: u64) -> Any<(Option<Refusal>, Vec<Signal>)> {
    let (outcome, asked) = w.login("ada", PASSWORD, code, now)?;
    assert_eq!(asked.hashes.len(), 1);
    let (verdict, _, signals) = outcome.into_parts();
    Ok((verdict.err(), signals))
}

#[test]
fn the_session_effect_resets_the_throttle() -> Check {
    let mut w = ada_paired()?;
    w.set(w.attempts_key(), &attempts_row(4, OPENED))?;
    assert_eq!(tried(&mut w, WRONG_CODE, NOW)?.0, Some(Refusal::Rejected));
    assert_eq!(w.attempts(), Some(attempts_row(5, NOW)));
    w.set(w.attempts_key(), &attempts_row(5, OPENED))?;
    let form = PairForm::new("ada", PASSWORD, CODE)?;
    let step = w.core.login_pair(&form, &w.browser, None, at(NOW));
    let first = w.held(step)?;
    let settled = w.commit(first)?;
    assert_eq!(w.attempts(), Some(attempts_row(6, NOW)));
    assert_eq!(w.sessions(), 0);
    let (outcome, _) = w.drive(settled)?;
    ok(outcome.into_parts().0)?;
    assert_eq!(w.attempts(), None);
    assert_eq!(w.sessions(), 1);

    let mut w = ada_paired()?;
    let token = w.session()?;
    w.set(w.attempts_key(), &attempts_row(4, OPENED))?;
    ok(w.step_up(&token, "ada", CODE)?.0.into_parts().0)?;
    assert_eq!(w.attempts(), None);
    Ok(())
}

#[test]
fn the_throttle_counts_every_verdict() -> Check {
    let mut w = ada_paired()?;
    let right: fn(&HashRequest) -> HashReply = w.hashed;
    let wrong: fn(&HashRequest) -> HashReply = wrong_tag;
    let forms = [(wrong, CODE), (right, WRONG_CODE)];
    for (count, (hashed, code)) in (1..).zip(forms.into_iter().cycle().take(5)) {
        w.hashed = hashed;
        let (refused, signals) = tried(&mut w, code, NOW)?;
        assert_eq!(refused, Some(Refusal::Rejected), "{count}");
        assert_eq!(signals, [Signal::Refused], "{count}");
        assert_eq!(w.attempts(), Some(attempts_row(count, NOW)), "{count}");
    }
    for (count, wait) in [
        (4, 0),
        (5, 60),
        (6, 120),
        (7, 240),
        (10, 1_920),
        (11, 3_600),
        (12, 3_600),
        (4_000_000_000, 3_600),
    ] {
        let mut w = ada_paired()?;
        if wait > 0 {
            let closed = attempts_row(count, NOW + 1 - wait);
            w.set(w.attempts_key(), &closed)?;
            let (refused, signals) = tried(&mut w, CODE, NOW)?;
            assert_eq!(refused, Some(Refusal::Rejected), "{count}");
            assert_eq!(signals, [Signal::Refused], "{count}");
            assert_eq!(w.attempts(), Some(closed), "{count}");
            assert_eq!(w.row(&w.step_key()), None, "{count}");
        }
        let open = attempts_row(count, NOW - wait);
        w.set(w.attempts_key(), &open)?;
        assert_eq!(tried(&mut w, WRONG_CODE, NOW)?.0, Some(Refusal::Rejected));
        let longer = attempts_row(count + 1, NOW);
        assert_eq!(w.attempts(), Some(longer), "{count}");
        w.set(w.attempts_key(), &open)?;
        assert_eq!(tried(&mut w, CODE, NOW)?.0, None, "{count}");
    }
    Ok(())
}

#[test]
fn a_name_nobody_holds_is_counted_and_closes_as_an_account_does() -> Check {
    let mut w = ada_paired()?;
    // The first 16 bytes of the SHA-256 of "bob", by node.
    let nobody = AccountId::parse(&ident_base::b64url_encode(&ident_testkit::unhex(
        "81b637d8fcd2c6da6359e6963113a117",
    )))?;
    let key = Key::Factor(nobody, ident_factor::Key::Attempts);
    for (count, last) in [(1, NOW), (2, NOW), (3, NOW), (4, NOW), (5, NOW), (5, NOW)] {
        let (outcome, asked) = w.login("bob", PASSWORD, CODE, NOW)?;
        assert_eq!(outcome.signals(), [Signal::Refused]);
        assert_eq!(asked.hashes.len(), 1);
        assert_eq!(w.row(&key), Some(attempts_row(count, last)));
    }
    let kept = |now| w.store.contents(at(now)).contains_key(&key);
    assert!(kept(NOW + 86_399));
    assert!(!kept(NOW + 86_400));
    let (outcome, _) = w.login("bob", PASSWORD, CODE, NOW + 60)?;
    assert_eq!(outcome.signals(), [Signal::Refused]);
    assert_eq!(w.row(&key), Some(attempts_row(6, NOW + 60)));
    Ok(())
}

#[test]
fn a_sustained_backoff_is_signalled() -> Check {
    let backoff = |w: &World| Signal::Backoff(w.account.clone(), at(NOW + 3_600));
    let fault = |w: &World| Signal::ClockFault(w.account.clone());
    let login = Signal::Login(Method::PasswordTotp);
    let long_ago = NOW - 3_600;
    let ahead = NOW + 86_401;
    for (seen, code, signals, after) in [
        ((9, long_ago), WRONG_CODE, 1, (10, NOW)),
        ((10, long_ago), WRONG_CODE, 2, (11, NOW)),
        ((11, long_ago), WRONG_CODE, 2, (12, NOW)),
        ((11, long_ago + 1), WRONG_CODE, 1, (11, long_ago + 1)),
    ] {
        let mut w = ada_paired()?;
        w.set(w.attempts_key(), &attempts_row(seen.0, seen.1))?;
        let want = [Signal::Refused, backoff(&w)];
        let (refused, left) = tried(&mut w, code, NOW)?;
        assert_eq!(refused, Some(Refusal::Rejected), "{seen:?}");
        assert_eq!(left, want[..signals], "{seen:?}");
        assert_eq!(w.attempts(), Some(attempts_row(after.0, after.1)));
    }
    let mut w = ada_paired()?;
    w.set(w.attempts_key(), &attempts_row(11, long_ago))?;
    assert_eq!(tried(&mut w, CODE, NOW)?, (None, vec![login.clone()]));

    for (count, code, left) in [
        (3, WRONG_CODE, vec![Signal::Refused, fault(&w)]),
        (
            11,
            WRONG_CODE,
            vec![Signal::Refused, fault(&w), backoff(&w)],
        ),
        (11, CODE, vec![login, fault(&w)]),
    ] {
        let mut w = ada_paired()?;
        w.set(w.attempts_key(), &attempts_row(count, ahead))?;
        assert_eq!(tried(&mut w, code, NOW)?.1, left, "{count}");
        let counted = (code == WRONG_CODE).then(|| attempts_row(count + 1, NOW));
        assert_eq!(w.attempts(), counted, "{count}");
    }
    let mut w = ada_paired()?;
    w.set(w.attempts_key(), &attempts_row(11, ahead - 1))?;
    let refused = (Some(Refusal::Rejected), vec![Signal::Refused]);
    assert_eq!(tried(&mut w, CODE, NOW)?, refused);
    Ok(())
}

#[test]
fn a_hash_under_any_held_pepper_version_verifies() -> Check {
    for (held, stored, asked_under) in [
        (&[1][..], 1, vec![1]),
        (&[2, 1], 1, vec![1, 2]),
        (&[3, 2, 1], 1, vec![1, 3]),
        (&[3, 2, 1], 2, vec![2, 3]),
    ] {
        let mut w = World::paired(peppered(held)?, &phc_under(stored, &[0x11; 16]))?;
        let (outcome, asked) = w.login("ada", PASSWORD, CODE, NOW)?;
        ok(outcome.into_parts().0)?;
        let under: Vec<_> = asked.hashes.iter().map(|hash| hash.2).collect();
        assert_eq!(under, asked_under);
        assert_eq!(asked.hashes[0].1, [0x11; 16]);
        assert_eq!(w.sessions(), 1);
    }
    let missing = |w: &World, version| {
        let version = PepperVersion::new(version);
        vec![
            Signal::Refused,
            Signal::PepperMissing(w.account.clone(), version),
        ]
    };
    let mut w = World::paired(peppered(&[2, 1])?, &phc_under(3, &[0x11; 16]))?;
    let (outcome, asked) = w.login("ada", PASSWORD, CODE, NOW)?;
    assert_eq!(outcome.signals(), missing(&w, 3));
    assert_eq!(outcome.verdict().as_ref().err(), Some(&Refusal::Rejected));
    assert_eq!(asked.hashes.len(), 1);
    assert_eq!(asked.hashes[0].2, 2);
    assert_ne!(asked.hashes[0].1, [0x11; 16]);
    assert_eq!(w.attempts(), Some(attempts_row(1, NOW)));

    let mut w = ada_paired()?;
    w.hashed = |_| HashReply::PepperMissing;
    let answer = tried(&mut w, CODE, NOW)?;
    assert_eq!(answer, (Some(Refusal::Rejected), missing(&w, 1)));
    let (outcome, _) = w.login("bob", PASSWORD, CODE, NOW)?;
    assert_eq!(outcome.signals(), [Signal::Refused]);

    let old: [fn(&HashRequest) -> HashReply; 2] = [
        |request| match request.pepper().get() {
            1 => HashReply::Tag(ident_base::Secret::new(world::TAG)),
            _ => HashReply::PepperMissing,
        },
        |request| match request.pepper().get() {
            1 => HashReply::Tag(ident_base::Secret::new(world::TAG)),
            _ => HashReply::Unavailable,
        },
    ];
    for hashed in old {
        let mut w = World::paired(peppered(&[2, 1])?, &phc(&[0x11; 16]))?;
        w.hashed = hashed;
        let before = w.row(&w.pair_key());
        let (outcome, asked) = w.login("ada", PASSWORD, CODE, NOW)?;
        ok(outcome.into_parts().0)?;
        assert_eq!(asked.hashes.len(), 2);
        assert_eq!(w.row(&w.pair_key()), before);
    }
    Ok(())
}

#[test]
fn totp_is_confirmed_before_it_is_active() -> Check {
    let mut w = World::paired(peppered(&[1])?, &phc(&[0x11; 16]))?;
    w.forget(w.pair_key())?;
    let enrol = w.enrolment(3, SETUP, None)?;
    assert_eq!(refusal(&w.start(&enrol, PASSWORD, NOW)?.0), None);
    let rejected = Some(Refusal::Rejected);
    assert_eq!(tried(&mut w, CODE, NOW)?.0, rejected);
    assert_eq!(refusal(&w.finish(&enrol, CODE, NOW)?), None);
    assert_eq!(tried(&mut w, CODE, NOW)?.0, rejected);
    assert_eq!(tried(&mut w, EARLIER_CODE, NOW)?.0, rejected);
    assert_eq!(tried(&mut w, LATER_CODE, NOW)?.0, None);
    assert_eq!(w.row(&w.step_key()), Some(step_row(STEP + 1)));
    for (code, step) in [
        ("150727", None),
        (EARLIER_CODE, Some(STEP - 1)),
        (CODE, Some(STEP)),
        (LATER_CODE, Some(STEP + 1)),
        ("266759", None),
    ] {
        let mut w = ada_paired()?;
        let refused = tried(&mut w, code, NOW)?.0;
        assert_eq!(refused, step.map_or(rejected, |_| None), "{code}");
        assert_eq!(w.row(&w.step_key()), step.map(step_row), "{code}");
    }
    Ok(())
}

fn resealed(w: &mut World) -> Result<Result<Resealed, Refusal>, Box<dyn std::error::Error>> {
    let (outcome, asked) = w.drive(w.core.reseal(&w.account, at(NOW)))?;
    assert_eq!(outcome.signals(), []);
    assert_eq!(asked, Asked::default());
    Ok(outcome.into_parts().0)
}

const fn current(moved: bool) -> Result<Resealed, Refusal> {
    Ok(Resealed::Current {
        moved,
        pepper: Some(PepperVersion::new(1)),
    })
}

#[test]
fn reseal_moves_a_key_to_the_current_version() -> Check {
    let hash = phc(&[0x11; 16]);
    let retiring = pair_row(&hash, 1, &golden("retiring_pair")?, 7);
    let mut w = ada_paired()?;
    w.set(w.pair_key(), &retiring)?;
    assert_eq!(tried(&mut w, CODE, NOW)?.0, None);
    assert_eq!(w.row(&w.pair_key()), Some(retiring.clone()));

    let mut w = ada_paired()?;
    w.set(w.pair_key(), &retiring)?;
    assert_eq!(resealed(&mut w)?, current(true));
    assert_eq!(w.trips, [Trip::Load(1), Trip::Commit(1, 1)]);
    let moved = w.row(&w.pair_key()).ok_or("no pair")?;
    let key = &moved[moved.len() - 57..moved.len() - 9];
    assert_eq!(moved, pair_row(&hash, 2, key, 7));
    assert_eq!(resealed(&mut w)?, current(false));
    assert_eq!(w.trips, [Trip::Load(1)]);
    assert_eq!(w.row(&w.pair_key()), Some(moved.clone()));
    let secrets = Secrets::new(
        KeyVersion::new(2),
        ident_base::Secret::new([0x51; 32]),
        PepperVersion::new(1),
    );
    let mut later = World::paired(secrets, &hash)?;
    later.set(later.pair_key(), &moved)?;
    assert_eq!(tried(&mut later, CODE, NOW)?.0, None);

    later.set(later.pair_key(), &retiring)?;
    let shut = |made| {
        Ok(Resealed::Shut {
            made: KeyVersion::new(made),
            pepper: Some(PepperVersion::new(1)),
        })
    };
    assert_eq!(resealed(&mut later)?, shut(1));
    assert_eq!(later.trips, [Trip::Load(1)]);
    later.forget(later.pair_key())?;
    assert_eq!(resealed(&mut later)?, Ok(Resealed::Nothing));
    assert_eq!(later.trips, [Trip::Load(1)]);
    let mut damaged = ada_paired()?;
    damaged.set(damaged.pair_key(), &pair_row(&hash, 1, &golden("pair")?, 7))?;
    assert_eq!(resealed(&mut damaged)?, shut(1));

    let mut w = ada_paired()?;
    w.set(w.pair_key(), &retiring)?;
    let step = w.core.reseal(&w.account, at(NOW));
    let held = w.held(step)?;
    let newer = pair_row(&phc(&[0x12; 16]), 2, &golden("pair")?, 8);
    w.set(w.pair_key(), &newer)?;
    let (outcome, _) = w.release(held)?;
    assert_eq!(outcome.signals(), []);
    assert_eq!(outcome.into_parts().0, current(false));
    assert_eq!(w.row(&w.pair_key()), Some(newer));
    Ok(())
}

type Login = Held<Result<LoggedIn, Refusal>>;
type Op<'a> = Decide<'a, Key, Record, Login>;

fn guess(
    w: &World,
    code: &'static str,
    tag: [u8; 32],
) -> impl Fn(&mut MemStore<Key, Record>, &mut Seeded) -> Option<Login> {
    move |store, e| {
        let form = PairForm::new("ada", PASSWORD, code).ok()?;
        world::deciding(
            store,
            e,
            Some(tag),
            w.core.login_pair(&form, &w.browser, None, at(NOW)),
        )
    }
}

fn raced(w: &World, [one, two]: [(&'static str, [u8; 32]); 2]) -> usize {
    let one = guess(w, one.0, one.1);
    let two = guess(w, two.0, two.1);
    let ops: [Op<'_>; 2] = [&one, &two];
    race(&w.store, &ops, at(NOW))
}

#[test]
fn two_guesses_one_count() -> Check {
    let mut w = ada_paired()?;
    let guesses = [(WRONG_CODE, world::TAG), (CODE, [0x7b; 32])];
    assert_eq!(raced(&w, guesses), 2);

    let form = PairForm::new("ada", PASSWORD, WRONG_CODE)?;
    let step = w.core.login_pair(&form, &w.browser, None, at(NOW));
    let late = w.held(step)?;
    assert_eq!(tried(&mut w, WRONG_CODE, NOW)?.0, Some(Refusal::Rejected));
    assert_eq!(w.attempts(), Some(attempts_row(1, NOW)));
    let (late, _) = w.release(late)?;
    assert_eq!(late.verdict().as_ref().err(), Some(&Refusal::Rejected));
    assert_eq!(w.attempts(), Some(attempts_row(2, NOW)));
    Ok(())
}

#[test]
fn one_totp_code_two_logins() -> Check {
    for step in [None, Some(STEP - 1)] {
        let mut w = ada_paired()?;
        if let Some(step) = step {
            w.set(w.step_key(), &step_row(step))?;
        }
        assert_eq!(raced(&w, [(CODE, world::TAG); 2]), 2);

        let form = PairForm::new("ada", PASSWORD, CODE)?;
        let login = w.core.login_pair(&form, &w.browser, None, at(NOW));
        let late = w.held(login)?;
        assert_eq!(tried(&mut w, CODE, NOW)?.0, None);
        let (late, _) = w.release(late)?;
        assert_eq!(late.verdict().as_ref().err(), Some(&Refusal::Rejected));
        assert_eq!(late.signals(), [Signal::Refused]);
        assert_eq!(w.sessions(), 1);
        assert_eq!(w.row(&w.step_key()), Some(step_row(STEP)));
    }
    Ok(())
}

#[test]
fn a_settled_proof_makes_no_session_once_its_step_or_its_pair_is_past() -> Check {
    let newer = pair_row(&phc(&[0x11; 16]), 2, &golden("pair")?, 8);
    let changes: [&dyn Fn(&mut World) -> Check; 4] = [
        &|w| tried(w, LATER_CODE, NOW).map(|(refused, _)| assert_eq!(refused, None)),
        &|w| w.set(w.pair_key(), &newer),
        &|w| w.forget(w.pair_key()),
        &|w| w.forget(w.step_key()),
    ];
    for (change, sessions) in changes.into_iter().zip([1, 0, 0, 0]) {
        for early in [true, false] {
            let mut w = ada_paired()?;
            let form = PairForm::new("ada", PASSWORD, CODE)?;
            let login = w.core.login_pair(&form, &w.browser, None, at(NOW));
            let first = w.held(login)?;
            let settled = w.commit(first)?;
            let (late, _) = if early {
                change(&mut w)?;
                w.drive(settled)?
            } else {
                let second = w.held(settled)?;
                change(&mut w)?;
                w.release(second)?
            };
            assert_eq!(late.verdict().as_ref().err(), Some(&Refusal::Rejected));
            assert_eq!(late.signals(), [Signal::Refused]);
            assert_eq!(w.sessions(), sessions);
        }
    }
    Ok(())
}
