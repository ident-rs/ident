use ident_accounts::{
    BrowserToken, Cause, Core, CredentialLabel, Domain, EMAIL_LINK_SECS, ENROL_SECS, Email,
    EnrolToken, Enrolled, Enrolment, Followup, Identifier, Key, LinkToken, MAIL_PER_DAY,
    MAX_PASSKEYS, MailTemplate, NOTICE_PER_DAY, Older, Outcome, RECOVERY_CODES,
    RECOVERY_MAIL_PER_DAY, Refusal, Signal, Step, THROTTLE_CAP_SECS, THROTTLE_FIRST_SECS,
    THROTTLE_FREE,
};
use ident_factor::{OtpCode, RecoveryCode};
use ident_testkit::{Decide, MemStore, Seeded, race, seeded};
use ident_webauthn_rp::CredentialId;

use crate::world;

use world::authenticator::{CREDENTIAL, registration};
use world::{
    Any, CODE, Check, Held, NOW, PASSWORD, Trip, World, at, attempts_row, field, golden_file,
    identity_row, ok, peppered, phc,
};

const FIRST: &str = "000000-000000-000000-000000";
/// The SHA-256 of 15 zero bytes, which `FIRST` shows.
const FIRST_DIGEST: &str = "5322fecfc92a5e3248a297a3df3eddfb9bd9049504272e4f572b87fa36d4b3bd";
const SECOND: &str = "000000-000000-000000-000001";
const WRONG: &str = "000000-000000-000000-000002";
const ADDRESS: &str = "ada@example.org";
/// 1,111,111,109 is in day 12,860.
const DAY: u32 = 12_860;
const DROPPED: u64 = 12_862 * 86_400;

type Tried = Outcome<Result<Enrolment, Refusal>>;

fn digest(code: &str) -> Any<[u8; 32]> {
    match RecoveryCode::parse(code)?.key() {
        ident_factor::Key::Recovery(digest) => Ok(*digest.as_bytes()),
        _ => Err("no code".into()),
    }
}

fn code_key(w: &World, code: &str) -> Any<Key> {
    let key = RecoveryCode::parse(code)?.key();
    Ok(Key::Factor(w.account.clone(), key))
}

fn codes_row(codes: &[&str]) -> Any<Vec<u8>> {
    let made = 500_u64.to_be_bytes();
    let mut row = [&[1, 8, 0x80][..], &made, &[u8::try_from(codes.len())?]].concat();
    for code in codes {
        row.extend(digest(code)?);
    }
    Ok(row)
}

fn ada_with(codes: &[&str]) -> Any<World> {
    let mut w = World::paired(peppered(&[1])?, &phc(&[0x11; 16]))?;
    w.addressed()?;
    let set = Key::Codes(w.account.clone());
    w.set(set, &codes_row(codes)?)?;
    for code in codes {
        let row = [&[1, 9, 1, 2][..], &digest(code)?].concat();
        w.set(code_key(&w, code)?, &row)?;
    }
    Ok(w)
}

fn using(
    core: &Core,
    who: &str,
    code: &str,
    browser: &BrowserToken,
    now: u64,
) -> Any<Step<Result<Enrolment, Refusal>>> {
    let (who, code) = (Identifier::parse(who)?, RecoveryCode::parse(code)?);
    Ok(core.recover_with_code(&who, code, browser, at(now)))
}

fn tried(w: &mut World, who: &str, code: &str, now: u64) -> Any<Tried> {
    let step = using(&w.core, who, code, &w.browser, now)?;
    Ok(w.drive(step)?.0)
}

fn refused(outcome: &Tried) -> Option<Refusal> {
    assert_eq!(outcome.followups().len(), 0);
    outcome.verdict().as_ref().err().copied()
}

fn audit_row(w: &World, event: u8) -> Any<Vec<u8>> {
    let account = ident_base::b64url_decode(&w.account.to_string())?;
    let time = NOW.to_be_bytes();
    Ok([&[1, 12][..], &time, &[event, 1], &account, &[0, 0]].concat())
}

fn head_row(next: u64) -> Vec<u8> {
    [&[1, 11][..], &next.to_be_bytes()].concat()
}

#[test]
fn a_code_opens_one_enrolment_once() -> Check {
    for who in ["ada", ADDRESS] {
        let mut w = ada_with(&[FIRST, SECOND])?;
        assert_eq!(digest(FIRST)?.to_vec(), ident_testkit::unhex(FIRST_DIGEST));
        let mut expected = w.rows();
        let outcome = tried(&mut w, who, FIRST, NOW)?;
        let trips = [Trip::Load(1), Trip::Load(5), Trip::Commit(6, 7)];
        assert_eq!(w.trips, trips);
        assert_eq!(outcome.signals(), []);
        assert_eq!(outcome.followups().len(), 0);
        let enrolment = ok(outcome.into_parts().0)?;
        assert_eq!(enrolment.cause(), Cause::RecoveryCode);
        assert_eq!(enrolment.username().as_str(), "ada");
        assert_eq!(enrolment.token().account(), &w.account);

        let opened = w.rows();
        let is_enrolment = |key: &&Key| matches!(key, Key::Enrolment(..));
        let key = opened.keys().find(is_enrolment).ok_or("no enrolment")?;
        let row = [
            &[1, 4][..],
            w.browser.binding().digest().as_bytes(),
            &[2],
            &5_u64.to_be_bytes(),
            &NOW.to_be_bytes(),
            &[0, 0, 1],
            &digest(SECOND)?,
        ]
        .concat();
        expected.insert(key.clone(), row);
        expected.remove(&code_key(&w, FIRST)?);
        expected.insert(Key::Codes(w.account.clone()), codes_row(&[SECOND])?);
        expected.insert(w.attempts_key(), attempts_row(1, NOW));
        expected.insert(Key::Audit(w.account.clone(), 0), audit_row(&w, 14)?);
        expected.insert(Key::AuditHead(w.account.clone()), head_row(1));
        assert_eq!(opened, expected);
        let ended = w.store.contents(at(NOW + ENROL_SECS));
        assert!(!ended.into_iter().any(|(key, _)| is_enrolment(&&key)));

        let again = tried(&mut w, who, FIRST, NOW)?;
        assert_eq!(refused(&again), Some(Refusal::Rejected));
        assert_eq!(again.signals(), [Signal::Refused]);
        expected.insert(w.attempts_key(), attempts_row(2, NOW));
        assert_eq!(w.rows(), expected);
    }
    Ok(())
}

#[test]
fn a_code_leaves_the_rest_of_its_set_until_its_enrolment_issues_another() -> Check {
    for codes in [&[FIRST][..], &[FIRST, SECOND]] {
        let mut w = ada_with(codes)?;
        let enrolment = ok(tried(&mut w, "ada", FIRST, NOW)?.into_parts().0)?;
        let left = w.row(&Key::Codes(w.account.clone()));
        assert_eq!(left, Some(codes_row(codes.get(1..).unwrap_or_default())?));
        ok(w.start(enrolment.token(), PASSWORD, NOW)?.0.into_parts().0)?;
        let done = w.finish(enrolment.token(), CODE, NOW)?;
        let enrolled = ok(done.into_parts().0)?;
        let fresh = enrolled.codes().map(<[RecoveryCode]>::len);
        assert_eq!(fresh, Some(usize::from(RECOVERY_CODES)));
        let identity = w.row(&Key::Identity(w.account.clone()));
        assert_eq!(identity, Some(identity_row(1, 6)));
        assert_eq!(w.sessions(), 0);
    }
    Ok(())
}

type Prepare = fn(&mut World) -> Check;

type Refusing = (
    &'static str,
    &'static str,
    &'static str,
    Prepare,
    (u32, u64),
);

const REFUSALS: [Refusing; 7] = [
    ("a wrong code", "ada", WRONG, |_| Ok(()), (1, NOW)),
    (
        "a disabled account",
        "ada",
        FIRST,
        |w| w.identity(2, 5),
        (1, NOW),
    ),
    (
        "a pending account",
        "ada",
        FIRST,
        |w| w.identity(0, 5),
        (1, NOW),
    ),
    (
        "a code its set does not list",
        "ada",
        FIRST,
        |w| w.set(Key::Codes(w.account.clone()), &codes_row(&[SECOND])?),
        (1, NOW),
    ),
    (
        "a code whose row is gone",
        "ada",
        FIRST,
        |w| w.forget(code_key(w, FIRST)?),
        (1, NOW),
    ),
    (
        "an account with no codes",
        "ada",
        FIRST,
        |w| {
            w.forget(Key::Codes(w.account.clone()))?;
            w.forget(code_key(w, FIRST)?)
        },
        (1, NOW),
    ),
    (
        "a closed throttle",
        "ada",
        FIRST,
        |w| w.set(w.attempts_key(), &attempts_row(THROTTLE_FREE, NOW)),
        (THROTTLE_FREE, NOW),
    ),
];

#[test]
fn every_code_refusal_answers_alike_and_changes_the_count_alone() -> Check {
    for (what, who, code, prepare, (count, last)) in REFUSALS {
        let mut w = ada_with(&[FIRST])?;
        prepare(&mut w)?;
        let mut expected = w.rows();
        expected.insert(w.attempts_key(), attempts_row(count, last));
        let outcome = tried(&mut w, who, code, NOW)?;
        assert_eq!(refused(&outcome), Some(Refusal::Rejected), "{what}");
        assert_eq!(outcome.signals(), [Signal::Refused], "{what}");
        let trips = [Trip::Load(1), Trip::Load(5), Trip::Commit(1, 5)];
        assert_eq!(w.trips, trips, "{what}");
        assert_eq!(w.rows(), expected, "{what}");
    }
    Ok(())
}

#[test]
fn a_name_nobody_holds_is_counted_on_its_own_and_closes() -> Check {
    let mut w = ada_with(&[FIRST])?;
    let before = w.rows();
    for round in 1..=THROTTLE_FREE + 1 {
        let outcome = tried(&mut w, "bob", FIRST, NOW)?;
        assert_eq!(refused(&outcome), Some(Refusal::Rejected), "{round}");
        assert_eq!(outcome.signals(), [Signal::Refused], "{round}");
        let trips = [Trip::Load(1), Trip::Load(5), Trip::Commit(1, 5)];
        assert_eq!(w.trips, trips, "{round}");
        let mut rows = w.rows();
        rows.retain(|key, _| !before.contains_key(key));
        let counted: Vec<_> = rows.into_values().collect();
        assert_eq!(counted, [attempts_row(round.min(THROTTLE_FREE), NOW)]);
    }
    for who in ["bob@example.org", "Bob@example.org"] {
        let outcome = tried(&mut w, who, FIRST, NOW)?;
        assert_eq!(outcome.signals(), [Signal::Refused], "{who}");
    }
    assert_eq!(w.rows().len(), before.len() + 2, "one count for each name");
    let later = w.store.contents(at(NOW + 86_400));
    assert_eq!(later.len(), before.len());

    let mut rows = w.rows();
    rows.retain(|key, _| !before.contains_key(key));
    for nobody in rows.into_keys() {
        w.set(nobody, &attempts_row(20, NOW - THROTTLE_CAP_SECS))?;
    }
    let outcome = tried(&mut w, "bob", FIRST, NOW)?;
    assert_eq!(outcome.signals(), [Signal::Refused]);
    Ok(())
}

#[test]
fn a_code_waits_for_the_throttle_the_pair_shares() -> Check {
    let mut w = ada_with(&[FIRST])?;
    for _ in 0..THROTTLE_FREE {
        let (outcome, _) = w.login("ada", PASSWORD, "081805", NOW)?;
        assert_eq!(outcome.verdict().as_ref().err(), Some(&Refusal::Rejected));
    }
    let opens = NOW + THROTTLE_FIRST_SECS;
    let early = tried(&mut w, "ada", FIRST, opens - 1)?;
    assert_eq!(refused(&early), Some(Refusal::Rejected));
    assert_eq!(w.attempts(), Some(attempts_row(THROTTLE_FREE, NOW)));
    ok(tried(&mut w, "ada", FIRST, opens)?.into_parts().0)?;
    let counted = attempts_row(THROTTLE_FREE + 1, opens);
    assert_eq!(w.attempts(), Some(counted));

    for (code, verdict) in [(FIRST, None), (WRONG, Some(Refusal::Rejected))] {
        let mut w = ada_with(&[FIRST])?;
        w.set(w.attempts_key(), &attempts_row(20, NOW - THROTTLE_CAP_SECS))?;
        let outcome = tried(&mut w, "ada", code, NOW)?;
        assert_eq!(outcome.verdict().as_ref().err().copied(), verdict);
        let backoff = Signal::Backoff(w.account.clone(), at(NOW + THROTTLE_CAP_SECS));
        let refusal = verdict.map(|_| Signal::Refused).into_iter();
        let signals: Vec<_> = refusal.chain([backoff]).collect();
        assert_eq!(outcome.signals(), signals);
    }
    Ok(())
}

#[test]
fn a_row_that_is_not_the_codes_own_opens_nothing() -> Check {
    let other = [&[1, 9, 1, 2][..], &digest(SECOND)?].concat();
    for row in [other, attempts_row(1, NOW)] {
        let mut w = ada_with(&[FIRST])?;
        w.set(code_key(&w, FIRST)?, &row)?;
        let before = w.rows();
        let outcome = tried(&mut w, "ada", FIRST, NOW)?;
        assert_eq!(refused(&outcome), Some(Refusal::Busy));
        assert_eq!(outcome.signals(), []);
        assert_eq!(w.rows(), before);
    }
    Ok(())
}

type Op<'a, T> = Decide<'a, Key, ident_accounts::Record, Held<T>>;

fn deciding<T: 'static>(
    seed: u64,
    step: impl Fn() -> Any<Step<T>>,
) -> impl Fn(&mut MemStore<Key, ident_accounts::Record>, &mut Seeded) -> Option<Held<T>> {
    move |store, _| world::deciding(store, &mut seeded(seed), None, step().ok()?)
}

#[test]
fn one_code_twice() -> Check {
    let mut w = ada_with(&[FIRST, SECOND])?;
    for other in [FIRST, SECOND] {
        let (core, browser) = (&w.core, &w.browser);
        let code = |seed, code| deciding(seed, move || using(core, "ada", code, browser, NOW));
        let (one, two) = (code(1, FIRST), code(2, other));
        let ops: [Op<'_, Result<Enrolment, Refusal>>; 2] = [&one, &two];
        assert_eq!(race(&w.store, &ops, at(NOW)), 2, "{other}");
    }

    let step = using(&w.core, "ada", FIRST, &w.browser, NOW)?;
    let late = w.held(step)?;
    ok(tried(&mut w, "ada", FIRST, NOW)?.into_parts().0)?;
    let (late, _) = w.release(late)?;
    assert_eq!(refused(&late), Some(Refusal::Rejected));
    assert_eq!(w.attempts(), Some(attempts_row(2, NOW)));
    let rows = w.rows();
    let enrolments = rows.keys().filter(|key| matches!(key, Key::Enrolment(..)));
    assert_eq!(enrolments.count(), 1);
    Ok(())
}

fn mail_day() -> Key {
    Key::MailDay(DAY)
}

fn gate_key(w: &World) -> Key {
    Key::MailGate(w.account.clone())
}

fn day_row(sent: u32) -> Vec<u8> {
    [&[1, 18][..], &sent.to_be_bytes()].concat()
}

fn gate_row(day: u32, sent: u32) -> Vec<u8> {
    [&[1, 10][..], &day.to_be_bytes(), &sent.to_be_bytes()].concat()
}

fn admin(w: &mut World) -> Check {
    let mut row = identity_row(1, 5);
    let role = row.len() - 12;
    *row.get_mut(role).ok_or("no role")? = 1;
    w.set(Key::Identity(w.account.clone()), &row)
}

fn mailing(w: &World, address: &str, now: u64) -> Any<Step<ident_accounts::Accepted>> {
    Ok(w.core.recover_by_email(&Email::parse(address)?, at(now)))
}

fn asked(w: &mut World, address: &str, now: u64) -> Any<Outcome<ident_accounts::Accepted>> {
    let step = mailing(w, address, now)?;
    Ok(w.drive(step)?.0)
}

fn mailed(w: &World, outcome: Outcome<ident_accounts::Accepted>) -> Any<LinkToken> {
    assert_eq!(outcome.signals(), []);
    let [Followup::Mail(mail)] = outcome.followups() else {
        return Err("no mail".into());
    };
    assert_eq!(mail.template(), MailTemplate::Recovery);
    assert_eq!(mail.to().as_str(), ADDRESS);
    assert_eq!(mail.account(), &w.account);
    let link = mail.link().ok_or("no link")?;
    assert_eq!(link.account(), &w.account);
    Ok(LinkToken::parse(&link.display().to_string())?)
}

const SILENT: [(&str, &str, Prepare); 5] = [
    ("an unknown address", "bob@example.org", |_| Ok(())),
    ("a disabled account", ADDRESS, |w| w.identity(2, 5)),
    ("a pending account", ADDRESS, |w| w.identity(0, 5)),
    ("an admin", ADDRESS, admin),
    ("an account that holds another address", ADDRESS, |w| {
        let mut row = identity_row(1, 5);
        let at = row.iter().position(|byte| *byte == b'@').ok_or("no @")?;
        *row.get_mut(at - 1).ok_or("no a")? = b'b';
        w.set(Key::Identity(w.account.clone()), &row)
    }),
];

const CAPPED: [(&str, &str, Prepare); 2] = [
    ("a full bound of the account", ADDRESS, |w| {
        w.set(gate_key(w), &gate_row(DAY, RECOVERY_MAIL_PER_DAY))
    }),
    ("a full bound of the deployment", ADDRESS, |w| {
        w.set(mail_day(), &day_row(MAIL_PER_DAY))
    }),
];

#[test]
fn every_address_answers_alike() -> Check {
    let mut w = ada_with(&[FIRST])?;
    let sent = asked(&mut w, "Ada@example.org", NOW)?;
    let accepted = *sent.verdict();
    mailed(&w, sent)?;
    let silent = SILENT.map(|case| (case, &[][..]));
    let capped = CAPPED.map(|case| (case, &[Signal::MailCapped][..]));
    for ((what, address, prepare), signals) in silent.into_iter().chain(capped) {
        let mut w = ada_with(&[FIRST])?;
        prepare(&mut w)?;
        let mut before = w.rows();
        if before.contains_key(&mail_day()) {
            before.insert(gate_key(&w), gate_row(DAY, 1));
        }
        let outcome = asked(&mut w, address, NOW)?;
        assert_eq!(outcome.verdict(), &accepted, "{what}");
        assert_eq!(outcome.followups().len(), 0, "{what}");
        assert_eq!(outcome.signals(), signals, "{what}");
        assert_eq!(w.trips.get(..2), Some(&[Trip::Load(1), Trip::Load(2)][..]));
        assert_eq!(w.rows(), before, "{what}");
    }
    Ok(())
}

#[test]
fn what_stands_behind_an_address_changes_nothing_of_who_gets_a_mail() -> Check {
    for proof in 0..=2 {
        let mut w = ada_with(&[])?;
        let mut row = identity_row(1, 5);
        *row.last_mut().ok_or("no proof")? = proof;
        w.set(Key::Identity(w.account.clone()), &row)?;
        let outcome = asked(&mut w, ADDRESS, NOW)?;
        mailed(&w, outcome)?;
        admin(&mut w)?;
        let outcome = asked(&mut w, ADDRESS, NOW)?;
        assert_eq!(outcome.followups().len(), 0, "{proof}");
    }
    Ok(())
}

#[test]
fn an_admin_address_gets_no_mail() -> Check {
    let mut w = ada_with(&[FIRST])?;
    admin(&mut w)?;
    let before = w.rows();
    let mut answers = Vec::new();
    for address in [ADDRESS, "bob@example.org"] {
        let outcome = asked(&mut w, address, NOW)?;
        assert_eq!(outcome.followups().len(), 0, "{address}");
        assert_eq!(outcome.signals(), [], "{address}");
        assert_eq!(w.trips, [Trip::Load(1), Trip::Load(2)], "{address}");
        assert_eq!(w.rows(), before, "{address}");
        answers.push(*outcome.verdict());
    }
    assert_eq!(answers.first(), answers.last());
    let code = tried(&mut w, "ada", FIRST, NOW)?;
    assert_eq!(ok(code.into_parts().0)?.cause(), Cause::RecoveryCode);
    Ok(())
}

#[test]
fn mail_is_counted_before_it_is_sent() -> Check {
    let mut w = ada_with(&[FIRST])?;
    let mut expected = w.rows();
    let step = mailing(&w, ADDRESS, NOW)?;
    let own = Domain::Account(w.account.clone());
    let counts = [
        (own.clone(), gate_key(&w), gate_row(DAY, 1)),
        (Domain::Provider, mail_day(), day_row(1)),
    ];
    let mut step = step;
    for (domain, key, row) in counts {
        let held = w.held(step)?;
        assert_eq!(held.0.domain(), &domain);
        let puts = held.0.effect().puts();
        let puts: Vec<_> = puts.map(|(key, _, end)| (key.clone(), end)).collect();
        assert_eq!(puts, [(key.clone(), Some(at(DROPPED)))]);
        step = w.commit(held)?;
        expected.insert(key, row);
        assert_eq!(w.rows(), expected);
    }
    let last = w.held(step)?;
    assert_eq!(last.0.domain(), &own);
    let Step::Done(outcome) = w.commit(last)? else {
        return Err("another step".into());
    };
    let link = mailed(&w, outcome)?;
    let rows = w.rows();
    let is_link = |key: &&Key| matches!(key, Key::Link(..));
    let key = rows.keys().find(is_link).ok_or("no link row")?;
    let (epoch, issued) = (5_u64.to_be_bytes(), NOW.to_be_bytes());
    expected.insert(key.clone(), [&[1, 5, 4][..], &epoch, &issued].concat());
    expected.insert(Key::Audit(w.account.clone(), 0), audit_row(&w, 15)?);
    expected.insert(Key::AuditHead(w.account.clone()), head_row(1));
    assert_eq!(rows, expected);
    let ended = w.store.contents(at(NOW + EMAIL_LINK_SECS));
    assert!(!ended.into_iter().any(|(key, _)| is_link(&&key)));
    let step = w.core.redeem(&link, &w.browser, at(NOW));
    let enrolment = ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(enrolment.cause(), Cause::EmailLink);
    Ok(())
}

#[test]
fn requests_for_one_address_at_once_are_counted_as_often_as_they_send_a_mail() -> Check {
    let mut w = ada_with(&[FIRST])?;
    let mut at_once = Vec::new();
    for _ in 0..10 {
        let step = mailing(&w, ADDRESS, NOW)?;
        at_once.push(w.held(step)?);
    }
    let mut mails = 0;
    for held in at_once {
        mails += w.release(held)?.0.followups().len();
    }
    assert_eq!(mails, 3);
    assert_eq!(w.row(&gate_key(&w)), Some(gate_row(DAY, 3)));
    assert_eq!(w.row(&mail_day()), Some(day_row(3)));
    Ok(())
}

#[test]
fn a_full_bound_sends_nothing_until_the_next_day() -> Check {
    let mut w = ada_with(&[FIRST])?;
    w.set(mail_day(), &day_row(MAIL_PER_DAY - RECOVERY_MAIL_PER_DAY))?;
    for sent in 1..=RECOVERY_MAIL_PER_DAY {
        let outcome = asked(&mut w, ADDRESS, NOW)?;
        mailed(&w, outcome)?;
        assert_eq!(w.row(&gate_key(&w)), Some(gate_row(DAY, sent)));
    }
    let before = w.rows();
    assert_eq!(before.get(&mail_day()), Some(&day_row(MAIL_PER_DAY)));
    let outcome = asked(&mut w, ADDRESS, NOW)?;
    assert_eq!(outcome.signals(), [Signal::MailCapped]);
    assert_eq!(outcome.followups().len(), 0);
    assert_eq!(w.rows(), before);

    let next = u64::from(DAY + 1) * 86_400;
    let late = asked(&mut w, ADDRESS, next - 1)?;
    assert_eq!(late.signals(), [Signal::MailCapped]);
    let outcome = asked(&mut w, ADDRESS, next)?;
    mailed(&w, outcome)?;
    assert_eq!(w.row(&gate_key(&w)), Some(gate_row(DAY + 1, 1)));
    assert_eq!(w.row(&Key::MailDay(DAY + 1)), Some(day_row(1)));
    Ok(())
}

#[test]
fn notices_have_a_bound_of_their_own() -> Check {
    let mut w = ada_with(&[FIRST])?;
    let notices = Key::NoticeDay(DAY);
    w.set(mail_day(), &day_row(MAIL_PER_DAY))?;
    w.set(notices.clone(), &day_row(NOTICE_PER_DAY - 1))?;
    let mut expected = w.rows();
    expected.insert(notices.clone(), day_row(NOTICE_PER_DAY));
    let (last, _) = w.drive(Core::count_notice(at(NOW)))?;
    assert_eq!(last.verdict(), &Ok(()));
    assert_eq!(w.rows(), expected, "the notices' row alone");

    let (full, _) = w.drive(Core::count_notice(at(NOW)))?;
    assert_eq!(full.verdict(), &Err(Refusal::Full));
    assert_eq!(full.signals(), [Signal::MailCapped]);
    assert_eq!(w.rows(), expected);
    w.set(mail_day(), &day_row(0))?;
    let recovery = asked(&mut w, ADDRESS, NOW)?;
    mailed(&w, recovery)?;

    let next = u64::from(DAY + 1) * 86_400;
    let (tomorrow, _) = w.drive(Core::count_notice(at(next)))?;
    assert_eq!(tomorrow.verdict(), &Ok(()));
    assert_eq!(w.row(&Key::NoticeDay(DAY + 1)), Some(day_row(1)));

    for left in [NOTICE_PER_DAY - 1, NOTICE_PER_DAY - 2] {
        let (back, _) = w.drive(Core::uncount_notice(at(NOW), at(next)))?;
        assert_eq!(back.verdict(), &Ok(()));
        assert_eq!(
            w.row(&notices),
            Some(day_row(left)),
            "the day it counted on"
        );
        assert_eq!(w.row(&Key::NoticeDay(DAY + 1)), Some(day_row(1)));
    }
    w.set(notices, &day_row(0))?;
    let before = w.rows();
    for counted in [NOW, next + 86_400] {
        let (none, _) = w.drive(Core::uncount_notice(at(counted), at(next)))?;
        assert_eq!(none.verdict(), &Ok(()));
        assert_eq!(w.rows(), before, "none is taken from none");
    }
    Ok(())
}

#[test]
fn an_account_that_changes_after_the_counts_gets_no_mail() -> Check {
    for (what, _, prepare) in SILENT.into_iter().skip(1) {
        let mut w = ada_with(&[FIRST])?;
        let step = mailing(&w, ADDRESS, NOW)?;
        let step = w.cut(step, 1)?;
        let held = w.held(step)?;
        prepare(&mut w)?;
        let mut expected = w.rows();
        expected.insert(mail_day(), day_row(1));
        let (outcome, _) = w.release(held)?;
        assert_eq!(outcome.followups().len(), 0, "{what}");
        assert_eq!(outcome.signals(), [], "{what}");
        assert_eq!(w.rows(), expected, "{what}");
    }
    Ok(())
}

fn offered(w: &mut World, step: Step<Result<Enrolment, Refusal>>) -> Any<EnrolToken> {
    let enrolment = ok(w.drive(step)?.0.into_parts().0)?;
    let token = EnrolToken::parse(&enrolment.token().display().to_string())?;
    ok(w.start(&token, PASSWORD, NOW)?.0.into_parts().0)?;
    Ok(token)
}

#[test]
fn recovery_then_stale_enrolment() -> Check {
    type Open = fn(&mut World) -> Any<Step<Result<Enrolment, Refusal>>>;
    let from_session: Open = |w| {
        let session = w.session()?;
        Ok(w.core.enrol_open(&session, &w.browser, at(NOW)))
    };
    let from_link: Open = |w| {
        let outcome = asked(w, ADDRESS, NOW)?;
        let link = mailed(w, outcome)?;
        Ok(w.core.redeem(&link, &w.browser, at(NOW)))
    };
    let from_code: Open = |w| using(&w.core, "ada", SECOND, &w.browser, NOW);
    for open in [from_session, from_link, from_code] {
        let mut w = ada_with(&[FIRST, SECOND])?;
        let step = open(&mut w)?;
        let stale = offered(&mut w, step)?;
        let step = using(&w.core, "ada", FIRST, &w.browser, NOW)?;
        let recovery = offered(&mut w, step)?;

        {
            let finish = |seed, enrol: &EnrolToken| {
                let text = enrol.display().to_string();
                let (core, browser) = (&w.core, &w.browser);
                deciding(seed, move || {
                    let (enrol, code) = (EnrolToken::parse(&text)?, OtpCode::parse(CODE)?);
                    Ok(core.enrol_pair_finish(&enrol, code, Older::Removed, browser, at(NOW)))
                })
            };
            let (one, two) = (finish(1, &recovery), finish(2, &stale));
            let ops: [Op<'_, Result<Enrolled, Refusal>>; 2] = [&one, &two];
            assert_eq!(race(&w.store, &ops, at(NOW)), 2);
        }

        let code = OtpCode::parse(CODE)?;
        let step = w
            .core
            .enrol_pair_finish(&stale, code, Older::Removed, &w.browser, at(NOW));
        let late = w.held(step)?;
        let recovered = w.finish(&recovery, CODE, NOW)?;
        ok(recovered.into_parts().0)?;
        let rows = w.rows();
        assert_eq!(
            rows.get(&Key::Identity(w.account.clone())),
            Some(&identity_row(1, 6))
        );
        let (late, _) = w.release(late)?;
        assert_eq!(late.verdict().as_ref().err(), Some(&Refusal::Gone));
        assert_eq!(late.followups().len(), 0);
        assert_eq!(w.rows(), rows);
    }
    Ok(())
}

const OLD: [u8; 2] = [0xb0, 0xb1];

fn reserved(id: &[u8]) -> Any<Key> {
    let id = CredentialId::from_bytes(id)?;
    Ok(Key::Passkey(ident_webauthn_rp::Key::Credential(id)))
}

fn passkeys_row(ids: &[&[u8]]) -> Any<Vec<u8>> {
    let mut row = vec![1, 6, u8::try_from(ids.len())?];
    for id in ids {
        row.extend([&field(id)[..], &field(b"Phone"), &NOW.to_be_bytes()].concat());
    }
    Ok(row)
}

fn regained(w: &mut World, by_mail: bool) -> Any<Enrolment> {
    let step = if by_mail {
        let outcome = asked(w, ADDRESS, NOW)?;
        let link = mailed(w, outcome)?;
        w.core.redeem(&link, &w.browser, at(NOW))
    } else {
        using(&w.core, "ada", FIRST, &w.browser, NOW)?
    };
    ok(w.drive(step)?.0.into_parts().0)
}

fn ended(
    w: &mut World,
    enrol: &EnrolToken,
    passkey: bool,
    older: Older,
) -> Any<Outcome<Result<Enrolled, Refusal>>> {
    let step = if passkey {
        let step = w.core.enrol_passkey_start(enrol, &w.browser, at(NOW));
        ok(w.drive(step)?.0.into_parts().0)?;
        let (made, label) = (registration(&w.e.last)?, CredentialLabel::parse("Phone")?);
        w.core
            .enrol_passkey_finish(enrol, made, label, older, &w.browser, at(NOW))
    } else {
        ok(w.start(enrol, PASSWORD, NOW)?.0.into_parts().0)?;
        let code = OtpCode::parse(CODE)?;
        w.core
            .enrol_pair_finish(enrol, code, older, &w.browser, at(NOW))
    };
    Ok(w.drive(step)?.0)
}

#[test]
fn a_recovery_removes_or_keeps_the_older_ways_in_the_step_that_adds_the_new_one() -> Check {
    let listed = OLD.map(|id| [id]);
    let old: Vec<&[u8]> = listed.iter().map(|id| &id[..]).collect();
    let records = golden_file(include_str!("../golden/records.txt"));
    for (by_mail, passkey, older) in [
        (false, true, Older::Removed),
        (false, true, Older::Kept),
        (false, false, Older::Removed),
        (false, false, Older::Kept),
        (true, true, Older::Removed),
        (true, false, Older::Kept),
    ] {
        let what = format!("by mail {by_mail}, a passkey {passkey}, {older:?}");
        let mut w = ada_with(&[FIRST, SECOND])?;
        let list = Key::PasskeysOf(w.account.clone());
        w.set(list.clone(), &passkeys_row(&old)?)?;
        for id in &old {
            w.set(
                reserved(id)?,
                records.get("passkey_credential").ok_or("no golden")?,
            )?;
        }
        let first_pair = w.row(&w.pair_key());
        let enrolment = regained(&mut w, by_mail)?;
        assert!(enrolment.recovers(), "{what}");
        let events = w.row(&Key::AuditHead(w.account.clone()));
        assert_eq!(events, Some(head_row(1)), "{what}");

        let done = ended(&mut w, enrolment.token(), passkey, older)?;
        let sent = done.followups();
        assert!(matches!(sent, [Followup::Mail(m)] if m.template() == MailTemplate::Notice));
        let enrolled = ok(done.into_parts().0)?;
        let removed = older == Older::Removed;
        let before = enrolled.before().ok_or("nothing was there")?;
        assert_eq!(before.older(), older, "{what}");
        assert_eq!(before.passkeys(), 2, "{what}");
        assert_eq!(before.pair(), passkey || removed, "{what}");

        let mut ids = if removed { Vec::new() } else { old.clone() };
        ids.extend(passkey.then_some(CREDENTIAL));
        let left = (!ids.is_empty()).then(|| passkeys_row(&ids)).transpose()?;
        assert_eq!(w.row(&list), left, "{what}");
        for id in &old {
            assert_eq!(w.row(&reserved(id)?).is_none(), removed, "{what}");
        }
        let pair = w.row(&w.pair_key());
        match (passkey, removed) {
            (true, true) => assert_eq!(pair, None, "{what}"),
            (true, false) => assert_eq!(pair, first_pair, "{what}"),
            (false, _) => assert!(pair.is_some() && pair != first_pair, "{what}"),
        }

        let (mut log, gone) = (vec![17], [10, 10, 12]);
        if removed {
            log.extend(gone.iter().take(if passkey { 3 } else { 2 }));
        }
        for (event, at) in log.iter().zip(1..) {
            let row = w.row(&Key::Audit(w.account.clone(), at));
            assert_eq!(row, Some(audit_row(&w, *event)?), "{what}");
        }
        let next = 1 + u64::try_from(log.len())?;
        let head = w.row(&Key::AuditHead(w.account.clone()));
        assert_eq!(head, Some(head_row(next)), "{what}");

        let codes = enrolled.codes().ok_or("no codes")?;
        assert_eq!(codes.len(), usize::from(RECOVERY_CODES), "{what}");
        let rows = w.rows();
        let is_code = |key: &&Key| matches!(key, Key::Factor(_, ident_factor::Key::Recovery(_)));
        assert_eq!(rows.keys().filter(is_code).count(), codes.len(), "{what}");
        for code in [FIRST, SECOND] {
            let outcome = tried(&mut w, "ada", code, NOW)?;
            assert_eq!(refused(&outcome), Some(Refusal::Rejected), "{what}");
        }
        let fresh = codes.first().ok_or("no code")?.display().to_string();
        ok(tried(&mut w, "ada", &fresh, NOW)?.into_parts().0)?;
    }
    Ok(())
}

#[test]
fn a_recovery_clears_the_wrong_tries_so_that_the_new_password_is_taken_at_once() -> Check {
    for passkey in [false, true] {
        let mut w = ada_with(&[FIRST])?;
        let enrolment = regained(&mut w, true)?;
        for _ in 0..THROTTLE_FREE {
            drop(w.login("ada", PASSWORD, "081805", NOW)?);
        }
        assert_eq!(w.attempts(), Some(attempts_row(THROTTLE_FREE, NOW)));
        ok(ended(&mut w, enrolment.token(), passkey, Older::Removed)?
            .into_parts()
            .0)?;
        assert_eq!(w.attempts(), None, "a passkey {passkey}");
    }
    Ok(())
}

#[test]
fn a_count_of_wrong_tries_that_does_not_read_stops_no_recovery() -> Check {
    let mut w = ada_with(&[FIRST])?;
    let enrolment = regained(&mut w, true)?;
    drop(w.login("ada", PASSWORD, "081805", NOW)?);
    w.garble(w.attempts_key())?;
    ok(ended(&mut w, enrolment.token(), true, Older::Removed)?
        .into_parts()
        .0)?;
    Ok(())
}

#[test]
fn a_full_list_of_passkeys_stops_no_recovery_that_removes_them() -> Check {
    let listed: Vec<[u8; 1]> = (0..u8::try_from(MAX_PASSKEYS)?).map(|n| [n]).collect();
    let old: Vec<&[u8]> = listed.iter().map(|id| &id[..]).collect();
    let mut w = ada_with(&[FIRST])?;
    let list = Key::PasskeysOf(w.account.clone());
    w.set(list.clone(), &passkeys_row(&old)?)?;
    let enrolment = regained(&mut w, false)?;
    let full = ended(&mut w, enrolment.token(), true, Older::Kept)?;
    assert_eq!(full.verdict().as_ref().err(), Some(&Refusal::Full));
    assert_eq!(w.row(&list), Some(passkeys_row(&old)?));

    assert_eq!(w.row(&reserved(CREDENTIAL)?), None);
    let done = ended(&mut w, enrolment.token(), true, Older::Removed)?;
    ok(done.into_parts().0)?;
    assert_eq!(w.row(&list), Some(passkeys_row(&[CREDENTIAL])?));
    Ok(())
}

#[test]
fn a_recovery_by_a_code_ends_with_the_set_of_that_code() -> Check {
    for started in [false, true] {
        let mut w = ada_with(&[FIRST, SECOND])?;
        let session = w.session()?;
        let enrolment = regained(&mut w, false)?;
        ok(tried(&mut w, "ada", SECOND, NOW)?.into_parts().0)?;
        let enrol = enrolment.token();
        ok(w.start(enrol, PASSWORD, NOW)?.0.into_parts().0)?;

        let code = OtpCode::parse(CODE)?;
        let step = w
            .core
            .enrol_pair_finish(enrol, code, Older::Removed, &w.browser, at(NOW));
        let held = if started { Some(w.held(step)?) } else { None };
        let step = w.core.codes_renew(&session, at(NOW));
        ok(w.drive(step)?.0.into_parts().0)?;
        let rows = w.rows();
        if let Some(held) = held {
            let (late, _) = w.release(held)?;
            assert_eq!(late.verdict().as_ref().err(), Some(&Refusal::Gone));
        }
        let start = w.start(enrol, PASSWORD, NOW)?.0;
        assert_eq!(start.verdict().as_ref().err(), Some(&Refusal::Gone));
        let step = w.core.enrol_passkey_start(enrol, &w.browser, at(NOW));
        let start = w.drive(step)?.0;
        assert_eq!(start.verdict().as_ref().err(), Some(&Refusal::Gone));
        let done = w.finish(enrol, CODE, NOW)?;
        assert_eq!(done.verdict().as_ref().err(), Some(&Refusal::Gone));
        assert_eq!(done.followups().len(), 0);
        let mut left = w.rows();
        let listed = left.remove(&Key::Due(0)).is_some();
        assert_eq!((listed, left), (started, rows));
    }
    Ok(())
}
