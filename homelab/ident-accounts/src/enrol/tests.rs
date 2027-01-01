use std::borrow::Borrow;
use std::collections::BTreeMap;
use std::sync::Arc;

use ident_base::{Digest, Effect, Guard, Store, UnixTime};
use ident_testkit::{Authenticator, Decide, MemStore, Seeded, race, seeded};
use ident_webauthn_rp::{
    AuthenticationResponse, CredentialDescriptor, CredentialId, DisplayName, RegistrationOptions,
    RegistrationResponse, Requirement, ResidentKey, Timeout, UserEntity, UserHandle, UserName,
};

use super::ceremony::{Offered, Plan, sealing};
use super::door::Opened;
use super::{Cause, CodesRow, Completed, Enrolment, Founder, Older, Seen};
use crate::account::EmailProof;
use crate::audit::AuditEvent;
use crate::bounds::SessionBounds;
use crate::config::Core;

use crate::error::Refusal;
use crate::names::{
    AccountId, CredentialLabel, Email, FullName, Groups, Role, SessionId, Standing, Username,
};
use crate::passkey::PASSKEY_CEREMONY_SECS;
use crate::passkey::tests::{Fixed, ID, ceremony_key, passkey, sha};
use crate::password::PasswordChoice;
use crate::rig::{self, Held, T0, at, config, deciding, digest_of, ok, until_done};
use crate::session::{Caller, Method, finished, renew};
use crate::step::{BreachRange, Commit, Followup, Load, MailTemplate, Outcome, Signal, Step};
use crate::store::{
    AuditRow, Domain, EnrolmentRow, Hold, Identity, Key, LinkRow, LooseRow, PasskeyEntry, Record,
    Row, SessionRow, Stand,
};
use crate::token::{BrowserToken, EnrolToken, LinkToken, SessionToken, SetupToken};
use crate::{
    ADMIN_LINK_SECS, DEVICE_LINK_SECS, EMAIL_LINK_SECS, ENROL_SECS, FRESH_SECS, INVITE_SECS,
    MAX_PASSKEYS, RECOVERY_CODES, SESSION_MIN_SECS,
};

type Check = Result<(), String>;

fn founder(name: &str) -> Result<Founder, String> {
    founder_at(name, name)
}

fn founder_at(name: &str, mailbox: &str) -> Result<Founder, String> {
    Ok(Founder::new(
        ok(Username::parse(name))?,
        ok(Email::parse(&format!("{mailbox}@example.org")))?,
        ok(FullName::parse("Ada"))?,
    ))
}

fn key_of(text: &str) -> Digest {
    Digest::from_bytes(sha(text.as_bytes()))
}

fn identity() -> Result<Identity, String> {
    Ok(Identity {
        username: ok(Username::parse("ada"))?,
        email: ok(Email::parse("ada@example.org"))?,
        name: ok(FullName::parse("Ada"))?,
        groups: ok(Groups::new(Vec::new()))?,
        role: Role::Admin,
        standing: Stand::new(Standing::Pending),
        epoch: 0,
        email_proof: EmailProof::Unverified,
    })
}

fn core(setup: Option<&SetupToken>) -> Result<Core, String> {
    Ok(Core::new(config(setup)?))
}

fn bounded(bounds: SessionBounds) -> Result<Core, String> {
    Ok(Core::new(config(None)?.session_bounds(bounds)))
}

struct World {
    core: Core,
    store: MemStore<Key, Record>,
    token: SetupToken,
    browser: BrowserToken,
    e: Seeded,
    round: u64,
}

impl World {
    fn new() -> Result<Self, String> {
        let token = SetupToken::generate(&mut seeded(11));
        Ok(Self {
            core: core(Some(&token))?,
            store: MemStore::new(),
            token,
            browser: BrowserToken::generate(&mut seeded(1)),
            e: seeded(8),
            round: 100,
        })
    }

    fn run<T: 'static>(
        &mut self,
        step: Step<T>,
        e: &mut impl ident_base::Entropy,
    ) -> Result<(T, Vec<Signal>), String> {
        rig::run(&mut self.store, step, e)
    }

    fn setup(&mut self, name: &str) -> Result<(Opened, Vec<Signal>), String> {
        self.setup_as(founder(name)?)
    }

    fn setup_as(&mut self, founder: Founder) -> Result<(Opened, Vec<Signal>), String> {
        let step = self.core.setup(&self.token, founder, &self.browser, at(T0));
        self.round += 1;
        self.run(step, &mut seeded(self.round))
    }

    fn opened(&mut self) -> Result<Enrolment, String> {
        let (verdict, signals) = self.setup("ada")?;
        assert_eq!(signals, Vec::<Signal>::new());
        ok(verdict)
    }

    fn rows(&self) -> BTreeMap<Key, Record> {
        self.store.contents(at(T0))
    }

    fn set(&mut self, key: Key, row: Row, expiry: Option<UnixTime>) -> Check {
        rig::set(&mut self.store, &mut self.e, key, row, expiry)
    }

    fn start(
        &mut self,
        enrol: &EnrolToken,
        browser: &BrowserToken,
        now: u64,
    ) -> Result<(Offered, Vec<Signal>), String> {
        let step = self.core.enrol_passkey_start(enrol, browser, at(now));
        self.run(step, &mut seeded(6))
    }

    fn own(&self) -> Result<BrowserToken, String> {
        ok(BrowserToken::parse(&self.browser.display().to_string()))
    }

    fn offer(&mut self, enrol: &EnrolToken, challenge: [u8; 32], now: u64) -> Check {
        let own = self.own()?;
        self.round += 1;
        let step = self.core.enrol_passkey_start(enrol, &own, at(now));
        let mut e = Fixed(challenge.to_vec(), seeded(self.round));
        let (verdict, signals) = self.run(step, &mut e)?;
        ok(verdict)?;
        assert_eq!(signals, Vec::<Signal>::new());
        Ok(())
    }

    fn complete(
        &mut self,
        enrol: &EnrolToken,
        response: RegistrationResponse,
        now: u64,
    ) -> Result<Outcome<Completed>, String> {
        let own = self.own()?;
        self.round += 1;
        let step = self.core.enrol_passkey_finish(
            enrol,
            response,
            ok(CredentialLabel::parse("Phone"))?,
            Older::Removed,
            &own,
            at(now),
        );
        ok(step.drive(
            &mut self.store,
            &mut |_: &BreachRange| None,
            &mut seeded(self.round),
        ))
    }

    fn refused(&mut self, enrol: &EnrolToken, browser: &BrowserToken, now: u64) -> Check {
        self.refused_with(enrol, browser, now, Refusal::Gone)
    }

    fn refused_with(
        &mut self,
        enrol: &EnrolToken,
        browser: &BrowserToken,
        now: u64,
        refusal: Refusal,
    ) -> Check {
        let before = self.rows();
        let (verdict, signals) = self.start(enrol, browser, now)?;
        assert_eq!(verdict.err(), Some(refusal));
        assert_eq!(signals, Vec::<Signal>::new());
        assert_eq!(self.rows(), before);
        Ok(())
    }
}

fn expected(
    account: &AccountId,
    enrol: &EnrolToken,
    browser: &BrowserToken,
) -> Result<BTreeMap<Key, Record>, String> {
    let row = |row| Record::from_row(row);
    let done = |event| {
        row(Row::Audit(AuditRow {
            at: T0,
            event,
            actor: Some(account.clone()),
            session: None,
            client: None,
        }))
    };
    Ok(BTreeMap::from([
        (Key::Founded, row(Row::Founded(account.clone()))),
        (
            Key::Username(key_of("ada")),
            row(Row::Username(Some(account.clone()))),
        ),
        (
            Key::Email(key_of("ada@example.org")),
            row(Row::Email(account.clone())),
        ),
        (
            Key::Roster(0),
            row(Row::Roster(vec![(
                account.clone(),
                ok(Username::parse("ada"))?,
            )])),
        ),
        (
            Key::Identity(account.clone()),
            row(Row::Identity(Identity {
                email_proof: EmailProof::Vouched,
                ..identity()?
            })),
        ),
        (
            enrol.key(),
            row(Row::Enrolment(EnrolmentRow {
                browser: browser.binding().digest(),
                cause: Cause::Setup,
                epoch: 0,
                opened: T0,
                opener: None,
                rest: Vec::new(),
                candidate: None,
            })),
        ),
        (Key::AuditHead(account.clone()), row(Row::AuditHead(2))),
        (Key::Audit(account.clone(), 0), done(AuditEvent::Founded)),
        (
            Key::Audit(account.clone(), 1),
            done(AuditEvent::EmailVouched),
        ),
    ]))
}

#[test]
fn setup_founds_once() -> Check {
    let mut w = World::new()?;
    w.core = core(None)?;
    let (verdict, signals) = w.setup("ada")?;
    assert_eq!(verdict.err(), Some(Refusal::Gone));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.rows(), BTreeMap::new());

    let (token, other) = (w.token, SetupToken::generate(&mut seeded(12)));
    w.token = other;
    w.core = core(Some(&token))?;
    let (verdict, signals) = w.setup("ada")?;
    assert_eq!(verdict.err(), Some(Refusal::Gone));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.rows(), BTreeMap::new());

    w.token = token;
    let enrolment = w.opened()?;
    assert_eq!(enrolment.cause(), Cause::Setup);
    assert_eq!(enrolment.username().as_str(), "ada");
    let account = enrolment.token().account().clone();
    let want = expected(&account, enrolment.token(), &w.browser)?;
    assert_eq!(w.rows(), want);
    let key = enrolment.token().key();
    assert!(w.store.contents(at(T0 + ENROL_SECS - 1)).contains_key(&key));
    assert!(!w.store.contents(at(T0 + ENROL_SECS)).contains_key(&key));
    assert!(!w.rows().keys().any(|key| matches!(key, Key::Session(..))));

    for name in ["ada", "grace"] {
        let (verdict, signals) = w.setup(name)?;
        assert_eq!(verdict.err(), Some(Refusal::Gone), "{name}");
        assert_eq!(signals, Vec::<Signal>::new());
        assert_eq!(w.rows(), want, "{name}");
    }

    let mut half = World::new()?;
    let step = half
        .core
        .setup(&half.token, founder("ada")?, &half.browser, at(T0));
    let Step::Load(load) = step else {
        return Err("not a load".into());
    };
    let rows = ok(half.store.load(load.keys(), load.now()))?;
    let Step::Commit(commit) = load.resume(rows, &mut seeded(5)) else {
        return Err("not a commit".into());
    };
    assert_eq!(commit.domain(), &Domain::Directory);
    ok(ok(half.store.apply(commit.effect(), at(T0)))?)?;
    let before = half.rows();
    assert_eq!(before.len(), 4);
    let (verdict, signals) = half.setup("ada")?;
    assert_eq!(verdict.err(), Some(Refusal::Gone));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(half.rows(), before);
    assert!(
        !half
            .rows()
            .keys()
            .any(|key| matches!(key, Key::Identity(..)))
    );

    let other = AccountId::generate(&mut seeded(40));
    let mine = |email: &str| -> Result<Founder, String> {
        Ok(Founder::new(
            ok(Username::parse("ada"))?,
            ok(Email::parse(email))?,
            ok(FullName::parse("Ada"))?,
        ))
    };
    for (key, row, who) in [
        (
            Key::Username(key_of("ada")),
            Row::Username(Some(other.clone())),
            mine("ada@example.org")?,
        ),
        (
            Key::Email(key_of("grace@example.org")),
            Row::Email(other.clone()),
            mine("grace@example.org")?,
        ),
    ] {
        let mut taken = World::new()?;
        taken.set(key, row, None)?;
        let before = taken.rows();
        let step = taken.core.setup(&taken.token, who, &taken.browser, at(T0));
        let (verdict, signals) = taken.run(step, &mut seeded(5))?;
        assert_eq!(verdict.err(), Some(Refusal::Taken));
        assert_eq!(signals, Vec::<Signal>::new());
        assert_eq!(taken.rows(), before);
    }
    Ok(())
}

#[test]
fn setup_twice() -> Check {
    let w = World::new()?;
    let first = || {
        founder("ada").map_or_else(
            |_| Step::Done(crate::session::finished(Err(Refusal::Busy))),
            |f| w.core.setup(&w.token, f, &w.browser, at(T0)),
        )
    };
    let second = || {
        founder("grace").map_or_else(
            |_| Step::Done(crate::session::finished(Err(Refusal::Busy))),
            |f| w.core.setup(&w.token, f, &w.browser, at(T0)),
        )
    };
    let (one, two) = (deciding(4, first), deciding(5, second));
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&one, &two];
    assert_eq!(race(&w.store, &ops, at(T0)), 2);

    let mut won = w.store.clone();
    let mut e: Seeded = seeded(9);
    let Some(winner) = one(&mut won, &mut e) else {
        return Err("no decision".into());
    };
    ok(ok(won.apply(
        Borrow::<Effect<Key, Record>>::borrow(&winner),
        at(T0),
    ))?)?;
    let outcome = until_done(&mut won, second())?;
    assert_eq!(outcome.verdict().as_ref().err(), Some(&Refusal::Gone));
    assert_eq!(outcome.signals(), []);
    assert_eq!(won.contents(at(T0)).len(), 4);
    Ok(())
}

impl World {
    fn new_link(&mut self, seed: u64) -> Check {
        self.token = SetupToken::generate(&mut seeded(seed));
        self.core = core(Some(&self.token))?;
        Ok(())
    }

    fn by(&mut self, name: &str) -> Result<Enrolment, String> {
        ok(self.setup(name)?.0)
    }

    fn gone(&mut self, why: &str) -> Check {
        let before = self.rows();
        for name in ["ada", "grace"] {
            let (verdict, _) = self.setup(name)?;
            assert_eq!(verdict.err(), Some(Refusal::Gone), "{why}, {name}");
            assert_eq!(self.rows(), before, "{why}, {name}");
        }
        Ok(())
    }

    fn finish(&mut self, founder: &Enrolment) -> Result<Authenticator, String> {
        let device = passkey(3);
        self.offer(founder.token(), [0x42; 32], T0 + 1)?;
        let made = registration(&device, &[0x42; 32], true)?;
        let outcome = self.complete(founder.token(), made, T0 + 2)?;
        assert_eq!(refusal_of(&outcome), None);
        Ok(device)
    }

    /// Runs a setup until its commit after the first `applied`.
    fn stopped(&mut self, name: &str, applied: usize) -> Result<Commit<Opened>, String> {
        let mut step = self
            .core
            .setup(&self.token, founder(name)?, &self.browser, at(T0));
        self.round += 1;
        let (mut e, mut left) = (seeded(self.round), applied);
        loop {
            step = match step {
                Step::Load(load) => {
                    let rows = ok(self.store.load(load.keys(), load.now()))?;
                    load.resume(rows, &mut e)
                }
                Step::Commit(commit) if left == 0 => return Ok(commit),
                Step::Commit(commit) => {
                    left -= 1;
                    let result = ok(self.store.apply(commit.effect(), commit.now()))?;
                    commit.resume(result)
                }
                _ => return Err("no further commit".into()),
            };
        }
    }

    fn resumed(&mut self, commit: Commit<Opened>) -> Result<Opened, String> {
        let result = ok(self.store.apply(commit.effect(), commit.now()))?;
        self.round += 1;
        Ok(self.run(commit.resume(result), &mut seeded(self.round))?.0)
    }

    fn directory(&self) -> BTreeMap<Key, Record> {
        let mut rows = self.rows();
        rows.retain(|key, _| key.domain() == Domain::Directory);
        rows
    }
}

fn directory_of(
    account: &AccountId,
    name: &str,
    mailbox: &str,
) -> Result<BTreeMap<Key, Record>, String> {
    let rows = [
        (Key::Founded, Row::Founded(account.clone())),
        (
            Key::Username(key_of(name)),
            Row::Username(Some(account.clone())),
        ),
        (
            Key::Email(key_of(&format!("{mailbox}@example.org"))),
            Row::Email(account.clone()),
        ),
        (
            Key::Roster(0),
            Row::Roster(vec![(account.clone(), ok(Username::parse(name))?)]),
        ),
    ];
    Ok(rows
        .map(|(key, row)| (key, Record::from_row(row)))
        .into_iter()
        .collect())
}

#[test]
fn a_new_link_takes_over_a_founder_who_never_finished() -> Check {
    for (name, mailbox) in [
        ("ada", "ada"),
        ("grace", "grace"),
        ("ada", "grace"),
        ("grace", "ada"),
    ] {
        let mut w = World::new()?;
        let old = w.opened()?;
        w.offer(old.token(), [0x41; 32], T0 + 1)?;
        w.new_link(12)?;
        let new = ok(w.setup_as(founder_at(name, mailbox)?)?.0)?;
        let account = new.token().account().clone();
        assert_ne!(&account, old.token().account());
        assert_eq!(w.directory(), directory_of(&account, name, mailbox)?);

        let own = w.own()?;
        w.refused(old.token(), &own, T0 + 1)?;
        let made = registration(&passkey(4), &[0x41; 32], true)?;
        let outcome = w.complete(old.token(), made, T0 + 2)?;
        assert_eq!(refusal_of(&outcome), Some(Refusal::Gone));
        w.new_link(11)?;
        w.gone("the old link")?;

        let mut device = w.finish(&new)?;
        logs_in(&mut w, &mut device, &account)?;
        w.new_link(13)?;
        w.gone("once the new founder finished")?;
    }
    Ok(())
}

#[test]
fn a_founder_who_finished_is_never_taken_over() -> Check {
    let standing = |standing, epoch| -> Result<Row, String> {
        Ok(Row::Identity(Identity {
            standing: Stand::new(standing),
            epoch,
            ..identity()?
        }))
    };
    for (why, identity) in [
        ("active", standing(Standing::Active, 1)?),
        ("turned off", standing(Standing::Disabled, 2)?),
        ("held by a restore", standing(Standing::Held, 2)?),
        (
            "restored without a passkey",
            standing(Standing::Pending, 2)?,
        ),
    ] {
        let mut w = World::new()?;
        let account = w.opened()?.token().account().clone();
        w.set(Key::Identity(account), identity, None)?;
        w.new_link(12)?;
        w.gone(why)?;
    }

    for deleted in [false, true] {
        let mut w = World::new()?;
        let founder = w.opened()?;
        w.finish(&founder)?;
        let account = founder.token().account().clone();
        let key = Key::Identity(account.clone());
        let rows = ok(w.store.load(std::slice::from_ref(&key), at(T0)))?;
        let Some(ident_base::Slot::Row(row)) = rows.get(&key) else {
            return Err("no identity".into());
        };
        let builder = Effect::builder(&mut w.e).delete(key.clone(), row);
        let effect = ok(builder.build())?;
        ok(ok(w.store.apply(&effect, at(T0)))?)?;
        if deleted {
            let other = AccountId::generate(&mut seeded(40));
            let listed = vec![(other, ok(Username::parse("grace"))?)];
            w.set(Key::Roster(0), Row::Roster(listed), None)?;
        } else {
            let loose = LooseRow {
                hold: Hold::Deleted,
                username: key_of("ada"),
                emails: vec![key_of("ada@example.org")],
            };
            w.set(Key::Loose(account), Row::Loose(loose), None)?;
        }
        w.new_link(12)?;
        w.gone(if deleted { "deleted" } else { "half deleted" })?;
    }
    Ok(())
}

#[test]
fn a_passkey_made_just_before_the_takeover_keeps_the_account() -> Check {
    let mut w = World::new()?;
    let old = w.opened()?;
    w.new_link(12)?;
    let takeover = w.stopped("grace", 0)?;
    let mut device = w.finish(&old)?;
    let before = w.rows();
    assert_eq!(w.resumed(takeover)?.err(), Some(Refusal::Gone));
    assert_eq!(w.rows(), before);
    logs_in(&mut w, &mut device, old.token().account())
}

#[test]
fn a_takeover_that_stopped_is_done_by_the_same_link_or_the_next() -> Check {
    for (applied, seed) in [(0, 12), (1, 12), (2, 13), (3, 13)] {
        let mut w = World::new()?;
        w.opened()?;
        w.new_link(12)?;
        if applied < 3 {
            let _ = w.stopped("grace", applied)?;
        } else {
            w.by("grace")?;
        }
        w.new_link(seed)?;
        let new = w.by("joan")?;
        let account = new.token().account().clone();
        let mut want = directory_of(&account, "joan", "joan")?;
        if applied == 2 {
            // nothing but the directory knew the address yet
            let stray = Key::Email(key_of("grace@example.org"));
            let held = w.directory().remove(&stray).ok_or("no stray address")?;
            want.insert(stray, held);
        }
        assert_eq!(w.directory(), want, "after {applied}");
        let mut device = w.finish(&new)?;
        logs_in(&mut w, &mut device, &account)?;
    }
    Ok(())
}

#[test]
fn a_founding_overtaken_half_way_makes_no_account() -> Check {
    let mut w = World::new()?;
    let slow = w.stopped("ada", 1)?;
    w.new_link(12)?;
    let new = w.by("ada")?;
    assert_eq!(w.resumed(slow)?.err(), Some(Refusal::Busy));
    let people: Vec<_> = w
        .rows()
        .into_keys()
        .filter(|key| matches!(key, Key::Identity(_)))
        .collect();
    assert_eq!(people, [Key::Identity(new.token().account().clone())]);
    Ok(())
}

#[test]
fn of_two_who_use_a_new_link_at_once_one_founds() -> Check {
    let mut w = World::new()?;
    w.opened()?;
    w.new_link(12)?;
    let slow = w.stopped("grace", 1)?;
    let new = w.by("ada")?;
    let before = w.rows();
    assert_eq!(w.resumed(slow)?.err(), Some(Refusal::Gone));
    assert_eq!(w.rows(), before);
    w.finish(&new)?;
    Ok(())
}

#[test]
fn an_enrolment_is_of_one_browser_and_unexpired() -> Check {
    let mut w = World::new()?;
    let enrolment = w.opened()?;
    let account = enrolment.token().account().clone();
    let own =
        BrowserToken::parse(&w.browser.display().to_string()).map_err(|e| format!("{e:?}"))?;

    w.refused(
        enrolment.token(),
        &BrowserToken::generate(&mut seeded(99)),
        T0 + 1,
    )?;
    w.refused(
        &EnrolToken::mint(account.clone(), &mut seeded(98)),
        &own,
        T0 + 1,
    )?;

    let mut disabled = identity()?;
    disabled.standing = Stand::new(Standing::Disabled);
    w.set(
        Key::Identity(account.clone()),
        Row::Identity(disabled),
        None,
    )?;
    w.refused(enrolment.token(), &own, T0 + 1)?;

    let mut raised = identity()?;
    raised.epoch = 1;
    w.set(Key::Identity(account.clone()), Row::Identity(raised), None)?;
    w.refused(enrolment.token(), &own, T0 + 1)?;

    w.set(
        Key::Identity(account.clone()),
        Row::Identity(identity()?),
        None,
    )?;
    let row = EnrolmentRow {
        browser: own.binding().digest(),
        cause: Cause::Setup,
        epoch: 0,
        opened: T0,
        opener: None,
        rest: Vec::new(),
        candidate: None,
    };
    w.set(enrolment.token().key(), Row::Enrolment(row), None)?;
    w.refused(enrolment.token(), &own, T0 + ENROL_SECS)?;
    let before = w.rows().len();
    let (verdict, signals) = w.start(enrolment.token(), &own, T0 + ENROL_SECS - 1)?;
    ok(verdict)?;
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.rows().len(), before + 1);

    let unreadable = Row::Founded(account.clone());
    w.set(Key::Identity(account.clone()), unreadable.clone(), None)?;
    w.refused_with(enrolment.token(), &own, T0 + 1, Refusal::Busy)?;
    w.set(
        Key::Identity(account.clone()),
        Row::Identity(identity()?),
        None,
    )?;
    w.set(enrolment.token().key(), unreadable, None)?;
    w.refused_with(enrolment.token(), &own, T0 + 1, Refusal::Busy)?;
    Ok(())
}

fn entries(count: usize) -> Result<Vec<PasskeyEntry>, String> {
    let mut listed = Vec::new();
    for n in 0..count {
        listed.push(PasskeyEntry {
            id: ok(CredentialId::from_bytes(&[
                7,
                u8::try_from(n).map_err(|e| e.to_string())?,
            ]))?,
            label: ok(CredentialLabel::parse("Laptop"))?,
            added: T0,
        });
    }
    Ok(listed)
}

fn offered(w: &mut World, listed: &[PasskeyEntry]) -> Check {
    let enrolment = w.opened()?;
    let account = enrolment.token().account().clone();
    let own =
        BrowserToken::parse(&w.browser.display().to_string()).map_err(|e| format!("{e:?}"))?;
    if !listed.is_empty() {
        w.set(
            Key::PasskeysOf(account.clone()),
            Row::PasskeysOf(listed.to_vec()),
            None,
        )?;
    }
    let now = at(T0 + 1);
    let challenge = [0x42; 32];
    let mut e = Fixed(challenge.to_vec(), seeded(21));
    let Step::Load(load) = w.core.enrol_passkey_start(enrolment.token(), &own, now) else {
        return Err("not a load".into());
    };
    assert_eq!(load.domain(), &Domain::Account(account.clone()));
    assert_eq!(
        load.keys(),
        [
            enrolment.token().key(),
            Key::Identity(account.clone()),
            Key::PasskeysOf(account.clone()),
            Key::Codes(account.clone())
        ]
    );
    let rows = ok(w.store.load(load.keys(), load.now()))?;
    let Step::Load(load) = load.resume(rows, &mut e) else {
        return Err("not a second load".into());
    };
    let slot = Key::Passkey(ident_webauthn_rp::Key::Ceremony(own.binding().digest()));
    assert_eq!(load.domain(), &Domain::Passkeys);
    assert_eq!(load.keys(), std::slice::from_ref(&slot));
    let rows = ok(w.store.load(load.keys(), load.now()))?;
    let Step::Commit(commit) = load.resume(rows, &mut e) else {
        return Err("not a commit".into());
    };
    assert_eq!(commit.domain(), &Domain::Passkeys);

    let rp = ok(crate::passkey::relying_party(w.core.config()).ok_or("rp"))?;
    let entity = UserEntity::new(
        ok(UserHandle::from_stored(account.as_bytes()))?,
        ok(UserName::parse("ada"))?,
        ok(DisplayName::parse("Ada"))?,
    );
    let exclude: Vec<CredentialDescriptor> = listed
        .iter()
        .map(|entry| CredentialDescriptor::new(entry.id.clone(), &[]))
        .collect();
    let options = RegistrationOptions::new(
        Requirement::Required,
        ResidentKey::Required,
        ok(Timeout::from_secs(PASSKEY_CEREMONY_SECS))?,
    )
    .algorithm(ident_webauthn_rp::CoseAlgorithm::Es256)
    .algorithm(ident_webauthn_rp::CoseAlgorithm::Rs256);
    let (creation, start) = ok(rp.start_registration(
        &entity,
        &exclude,
        &options,
        &own.binding(),
        now,
        &mut Fixed(challenge.to_vec(), seeded(21)),
    ))?;
    let start = crate::passkey::lifted(start).ok_or("lift")?;

    let effect = commit.effect();
    let puts: Vec<_> = effect.puts().collect();
    assert_eq!(puts, start.puts().collect::<Vec<_>>());
    let [(key, _, expiry)] = puts.as_slice() else {
        return Err(format!("{} puts", puts.len()));
    };
    assert_eq!(**key, ceremony_key(&challenge));
    assert_eq!(
        *expiry,
        Some(now.saturating_add(u64::from(PASSKEY_CEREMONY_SECS)))
    );
    assert_eq!(effect.deletes().count(), 0);
    let guards: Vec<_> = effect.guards().collect();
    assert_eq!(guards.len(), 2);
    assert!(guards.contains(&Guard::Absent(&ceremony_key(&challenge))));
    assert!(guards.contains(&Guard::Absent(&slot)));

    let receipt = ok(ok(w.store.apply(effect, now))?)?;
    let Step::Done(outcome) = commit.resume(Ok(receipt)) else {
        return Err("not done".into());
    };
    let Ok(offer) = outcome.verdict() else {
        return Err("the start was refused".into());
    };
    assert_eq!(format!("{:?}", offer.options()), format!("{creation:?}"));
    assert_eq!(outcome.signals(), []);
    assert_eq!(outcome.followups().len(), 0);
    Ok(())
}

#[test]
fn registration_policy() -> Check {
    offered(&mut World::new()?, &[])?;
    offered(&mut World::new()?, &entries(1)?)?;

    let mut w = World::new()?;
    let enrolment = w.opened()?;
    let own =
        BrowserToken::parse(&w.browser.display().to_string()).map_err(|e| format!("{e:?}"))?;
    let account = enrolment.token().account().clone();
    let key = Key::PasskeysOf(account.clone());
    w.set(key.clone(), Row::PasskeysOf(entries(MAX_PASSKEYS)?), None)?;
    let before = w.rows();
    let (verdict, signals) = w.start(enrolment.token(), &own, T0 + 1)?;
    assert_eq!(verdict.err(), Some(Refusal::Full));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.rows(), before);

    w.set(key, Row::PasskeysOf(entries(MAX_PASSKEYS - 1)?), None)?;
    let (verdict, _) = w.start(enrolment.token(), &own, T0 + 1)?;
    ok(verdict)?;
    Ok(())
}

fn registration(
    device: &Authenticator,
    challenge: &[u8],
    uv: bool,
) -> Result<RegistrationResponse, String> {
    let made = device.create(challenge, uv);
    ok(RegistrationResponse::new(
        ID,
        &made.client_data,
        &made.attestation_object,
        &[],
    ))
}

fn reservation() -> Result<Key, String> {
    Ok(Key::Passkey(ident_webauthn_rp::Key::Credential(ok(
        CredentialId::from_bytes(ID),
    )?)))
}

fn refusal_of(outcome: &Outcome<Completed>) -> Option<Refusal> {
    outcome.verdict().as_ref().err().cloned()
}

fn account_rows(rows: &BTreeMap<Key, Record>) -> BTreeMap<Key, Record> {
    rows.iter()
        .filter(|(key, _)| !matches!(key, Key::Passkey(_)))
        .map(|(key, record)| (key.clone(), record.clone()))
        .collect()
}

fn logs_in(w: &mut World, device: &mut Authenticator, account: &AccountId) -> Check {
    let own = w.own()?;
    let challenge = [0x43; 32];
    let step = w.core.passkey_start(&own, at(T0 + 3));
    let (offer, signals) = w.run(step, &mut Fixed(challenge.to_vec(), seeded(20)))?;
    ok(offer)?;
    assert_eq!(signals, Vec::<Signal>::new());
    let signed = device.get(&challenge, true);
    let assertion = ok(AuthenticationResponse::new(
        ID,
        &signed.client_data,
        &signed.authenticator_data,
        &signed.signature,
        Some(account.as_bytes()),
    ))?;
    let step = w.core.login_passkey(assertion, &own, None, at(T0 + 4));
    let (login, signals) = w.run(step, &mut seeded(30))?;
    assert_eq!(signals, vec![Signal::Login(Method::Passkey)]);
    assert_eq!(ok(login)?.context().account(), account);
    Ok(())
}

#[test]
fn a_passkey_that_answers_cred_protect_enrols_and_logs_in() -> Check {
    let mut w = World::new()?;
    let enrolment = w.opened()?;
    let mut device = passkey(3);
    device.extensions = b"\xa1\x6bcredProtect\x02".to_vec();
    w.offer(enrolment.token(), [0x42; 32], T0 + 1)?;
    let made = registration(&device, &[0x42; 32], true)?;
    let outcome = w.complete(enrolment.token(), made, T0 + 2)?;
    assert_eq!(refusal_of(&outcome), None);
    logs_in(&mut w, &mut device, enrolment.token().account())
}

#[test]
fn an_enrolled_passkey_logs_in() -> Check {
    let mut w = World::new()?;
    let enrolment = w.opened()?;
    let account = enrolment.token().account().clone();
    let mut device = passkey(3);
    w.offer(enrolment.token(), [0x42; 32], T0 + 1)?;
    let outcome = w.complete(
        enrolment.token(),
        registration(&device, &[0x42; 32], true)?,
        T0 + 2,
    )?;
    assert_eq!(outcome.followups().len(), 0);
    assert_eq!(outcome.signals(), []);
    let Ok(enrolled) = outcome.verdict() else {
        return Err(format!("refused: {:?}", outcome.verdict()));
    };
    assert_eq!(enrolled.account(), &account);
    assert_eq!(enrolled.method(), Method::Passkey);
    assert_eq!(
        enrolled.codes().map(<[_]>::len),
        Some(usize::from(RECOVERY_CODES))
    );

    let own = w.own()?;
    logs_in(&mut w, &mut device, &account)?;

    let again = w.complete(
        enrolment.token(),
        registration(&device, &[0x42; 32], true)?,
        T0 + 5,
    )?;
    assert_eq!(refusal_of(&again), Some(Refusal::Rejected));
    assert_eq!(again.signals(), []);
    assert_eq!(again.followups().len(), 0);
    w.refused(enrolment.token(), &own, T0 + 6)?;
    Ok(())
}

#[test]
fn a_refused_registration_is_rejected_alike() -> Check {
    let mut w = World::new()?;
    let enrolment = w.opened()?;
    let token = enrolment.token();
    let own = w.own()?;
    let device = passkey(3);
    let challenge = [0x42; 32];
    w.offer(token, challenge, T0 + 1)?;
    let (ceremony, credential) = (ceremony_key(&challenge), reservation()?);
    let before = w.rows();

    let unknown = w.complete(token, registration(&device, &[0x99; 32], true)?, T0 + 2)?;
    assert_eq!(refusal_of(&unknown), Some(Refusal::Rejected));
    assert_eq!(unknown.signals(), []);
    assert_eq!(unknown.followups().len(), 0);
    assert_eq!(w.rows(), before);

    let label = ok(CredentialLabel::parse("Phone"))?;
    let response = registration(&device, &challenge, false)?;
    let step =
        w.core
            .enrol_passkey_finish(token, response, label, Older::Removed, &own, at(T0 + 2));
    let load = foreseen(&mut w.store, step)?;
    assert_eq!(load.keys(), [ceremony.clone(), credential.clone()]);
    let rows = ok(w.store.load(load.keys(), load.now()))?;
    let Step::Commit(commit) = load.resume(rows, &mut seeded(7)) else {
        return Err("not a commit".into());
    };
    let effect = commit.effect();
    assert_eq!(effect.puts().count(), 0);
    assert_eq!(effect.deletes().collect::<Vec<_>>(), [&ceremony]);
    let guards: Vec<_> = effect.guards().collect();
    assert_eq!(guards.len(), 2);
    assert!(guards.contains(&Guard::Absent(&credential)));
    assert_eq!(
        guards
            .iter()
            .filter(|guard| matches!(guard, Guard::Unchanged(key, _) if **key == ceremony))
            .count(),
        1
    );
    let receipt = ok(ok(w.store.apply(effect, at(T0 + 2)))?)?;
    let Step::Done(refused) = commit.resume(Ok(receipt)) else {
        return Err("not done".into());
    };
    assert_eq!(refusal_of(&refused), Some(Refusal::Rejected));
    assert_eq!(refused.signals(), []);
    assert_eq!(refused.followups().len(), 0);
    let after = w.rows();
    assert!(!after.contains_key(&ceremony));
    assert!(!after.contains_key(&credential));
    assert_eq!(account_rows(&after), account_rows(&before));

    w.offer(token, [0x44; 32], T0 + 3)?;
    let done = w.complete(token, registration(&device, &[0x44; 32], true)?, T0 + 4)?;
    assert_eq!(
        done.verdict().as_ref().map(|e| e.account()),
        Ok(token.account())
    );
    Ok(())
}

fn planted(standing: Standing, epoch: u64) -> Result<Identity, String> {
    Ok(Identity {
        standing: Stand::new(standing),
        epoch,
        ..identity()?
    })
}

fn scene(
    cause: Cause,
    link: bool,
    epoch: u64,
    codes: Option<Vec<Digest>>,
) -> Result<(World, EnrolToken, AccountId), String> {
    let mut w = World::new()?;
    let account = AccountId::from_bytes([9; 16]);
    let token = EnrolToken::mint(account.clone(), &mut seeded(3));
    let standing = if matches!(cause, Cause::Setup | Cause::Invite) {
        Standing::Pending
    } else {
        Standing::Active
    };
    w.set(
        Key::Identity(account.clone()),
        Row::Identity(planted(standing, epoch)?),
        None,
    )?;
    let opener = if cause == Cause::Session {
        let session = SessionToken::mint(account.clone(), &mut seeded(41));
        sign_in(&mut w, &session, 5)?;
        Some(session.digest())
    } else {
        link.then(|| key_of("link"))
    };
    let row = EnrolmentRow {
        browser: w.browser.binding().digest(),
        cause,
        epoch,
        opened: T0,
        opener,
        rest: Vec::new(),
        candidate: None,
    };
    w.set(token.key(), Row::Enrolment(row), Some(at(T0 + ENROL_SECS)))?;
    w.set(Key::AuditHead(account.clone()), Row::AuditHead(5), None)?;
    let codes = codes.or_else(|| (cause == Cause::RecoveryCode).then(Vec::new));
    if let Some(codes) = codes {
        w.set(
            Key::Codes(account.clone()),
            Row::Codes(CodesRow {
                digests: codes,
                made: Some(T0),
            }),
            None,
        )?;
    }
    Ok((w, token, account))
}

#[test]
fn completion_by_cause() -> Check {
    let device = passkey(3);
    let challenge = [0x42; 32];
    for cause in [
        Cause::Setup,
        Cause::Invite,
        Cause::RecoveryCode,
        Cause::AdminLink,
        Cause::EmailLink,
        Cause::Session,
    ] {
        let pending = matches!(cause, Cause::Setup | Cause::Invite);
        let recovery = matches!(
            cause,
            Cause::RecoveryCode | Cause::AdminLink | Cause::EmailLink
        );
        let epoch = if pending { 0 } else { 3 };
        let (mut w, token, account) = scene(cause, false, epoch, None)?;
        w.offer(&token, challenge, T0 + 1)?;
        let outcome = w.complete(&token, registration(&device, &challenge, true)?, T0 + 2)?;
        let Ok(enrolled) = outcome.verdict() else {
            return Err(format!("{cause:?}: {:?}", outcome.verdict()));
        };
        assert_eq!(outcome.signals(), [], "{cause:?}");
        assert_eq!(enrolled.account(), &account, "{cause:?}");
        let rows = w.rows();
        assert!(!rows.contains_key(&token.key()), "{cause:?}");
        let entry = PasskeyEntry {
            id: ok(CredentialId::from_bytes(ID))?,
            label: ok(CredentialLabel::parse("Phone"))?,
            added: T0 + 2,
        };
        assert_eq!(
            rows.get(&Key::PasskeysOf(account.clone())),
            Some(&Record::from_row(Row::PasskeysOf(vec![entry]))),
            "{cause:?}"
        );
        let mut want = planted(Standing::Active, epoch)?;
        if cause != Cause::Session {
            want.epoch += 1;
        }
        if cause == Cause::EmailLink {
            want.email_proof = EmailProof::Verified;
        }
        assert_eq!(
            rows.get(&Key::Identity(account.clone())),
            Some(&Record::from_row(Row::Identity(want.clone()))),
            "{cause:?}"
        );
        let session = (cause == Cause::Session).then_some(SessionId::from_bytes([5; 16]));
        let event = if recovery {
            AuditEvent::Recovered
        } else {
            AuditEvent::PasskeyAdded
        };
        assert_eq!(
            rows.get(&Key::Audit(account.clone(), 5)),
            Some(&Record::from_row(Row::Audit(AuditRow {
                at: T0 + 2,
                event,
                actor: Some(account.clone()),
                session,
                client: None,
            }))),
            "{cause:?}"
        );
        assert_eq!(
            rows.get(&Key::AuditHead(account.clone())),
            Some(&Record::from_row(Row::AuditHead(6))),
            "{cause:?}"
        );
        if recovery {
            let [Followup::Mail(mail)] = outcome.followups() else {
                return Err(format!("{cause:?}: {:?}", outcome.followups()));
            };
            assert_eq!(mail.template(), MailTemplate::Notice);
            assert_eq!(mail.to(), &want.email);
            assert_eq!(mail.account(), &account);
            assert!(mail.link().is_none());
        } else {
            assert_eq!(outcome.followups().len(), 0, "{cause:?}");
        }
        let issued = enrolled.codes().ok_or("no codes")?;
        assert_eq!(issued.len(), usize::from(RECOVERY_CODES));
        let mut digests = issued
            .iter()
            .map(digest_of)
            .collect::<Result<Vec<_>, _>>()?;
        digests.sort();
        let Some(Row::Codes(held)) = rows
            .get(&Key::Codes(account.clone()))
            .map(|record| record.row().clone())
        else {
            return Err("no codes row".into());
        };
        assert_eq!(held.made, Some(T0 + 2), "{cause:?}");
        let mut held = held.digests;
        held.sort();
        assert_eq!(held, digests, "{cause:?}");
        for code in issued {
            assert!(
                rows.contains_key(&Key::Factor(account.clone(), code.key())),
                "{cause:?}"
            );
        }
        let sessions = rows.keys().filter(|key| matches!(key, Key::Session(..)));
        assert_eq!(sessions.count(), usize::from(cause == Cause::Session));
    }

    let kept = vec![key_of("kept")];
    let (mut w, token, account) = scene(Cause::Session, false, 3, Some(kept.clone()))?;
    w.offer(&token, challenge, T0 + 1)?;
    let outcome = w.complete(&token, registration(&device, &challenge, true)?, T0 + 2)?;
    let Ok(enrolled) = outcome.verdict() else {
        return Err(format!("{:?}", outcome.verdict()));
    };
    assert!(enrolled.codes().is_none());
    let rows = w.rows();
    assert!(!rows.keys().any(|key| matches!(key, Key::Factor(..))));
    assert_eq!(
        rows.get(&Key::Codes(account.clone())),
        Some(&Record::from_row(Row::Codes(CodesRow {
            digests: kept,
            made: Some(T0)
        })))
    );

    let (mut w, token, _) = scene(Cause::Session, false, 3, Some(Vec::new()))?;
    w.offer(&token, challenge, T0 + 1)?;
    let outcome = w.complete(&token, registration(&device, &challenge, true)?, T0 + 2)?;
    let issued = outcome.verdict().as_ref().ok().and_then(|e| e.codes());
    assert_eq!(issued.map(<[_]>::len), Some(usize::from(RECOVERY_CODES)));

    for (cause, link, epoch) in [
        (Cause::AdminLink, false, u64::MAX),
        (Cause::AdminLink, true, 3),
    ] {
        let (mut w, token, account) = scene(cause, link, epoch, None)?;
        if link {
            // it is gone between the offer and the end
            let row = LinkRow {
                cause,
                epoch,
                issued: T0,
                mailed: false,
            };
            let key = Key::Link(account.clone(), key_of("link"));
            w.set(key, Row::Link(row), Some(at(T0 + 2)))?;
        }
        w.offer(&token, challenge, T0 + 1)?;
        let before = account_rows(&w.rows());
        let outcome = w.complete(&token, registration(&device, &challenge, true)?, T0 + 2)?;
        let want = if link { Refusal::Gone } else { Refusal::Busy };
        assert_eq!(refusal_of(&outcome), Some(want), "{cause:?}");
        assert_eq!(outcome.signals(), []);
        assert_eq!(outcome.followups().len(), 0);
        assert_eq!(account_rows(&w.rows()), before, "{cause:?} {account:?}");
    }
    Ok(())
}

fn foreseen(
    store: &mut MemStore<Key, Record>,
    mut step: Step<Completed>,
) -> Result<Load<Completed>, String> {
    loop {
        let Step::Load(load) = step else {
            return Err("not a load".into());
        };
        if load.domain() == &Domain::Passkeys {
            return Ok(load);
        }
        let rows = ok(store.load(load.keys(), load.now()))?;
        step = load.resume(rows, &mut seeded(60));
    }
}

fn first(
    w: &mut World,
    token: &EnrolToken,
    response: RegistrationResponse,
    now: u64,
) -> Result<Commit<Completed>, String> {
    let own = w.own()?;
    let label = ok(CredentialLabel::parse("Phone"))?;
    let step = w
        .core
        .enrol_passkey_finish(token, response, label, Older::Removed, &own, at(now));
    let load = foreseen(&mut w.store, step)?;
    let rows = ok(w.store.load(load.keys(), load.now()))?;
    let Step::Commit(commit) = load.resume(rows, &mut seeded(61)) else {
        return Err("not a commit".into());
    };
    Ok(commit)
}

fn names_id(rows: &BTreeMap<Key, Record>) -> bool {
    rows.values().any(|record| {
        matches!(record.row(), Row::PasskeysOf(listed) if listed.iter().any(|entry| entry.id.as_bytes() == ID))
    })
}

fn inert(w: &mut World, device: &mut Authenticator, account: &AccountId) -> Check {
    let own = w.own()?;
    let challenge = [0x77; 32];
    let step = w.core.passkey_start(&own, at(T0 + 8));
    let (offer, _) = w.run(step, &mut Fixed(challenge.to_vec(), seeded(80)))?;
    ok(offer)?;
    let signed = device.get(&challenge, true);
    let assertion = ok(AuthenticationResponse::new(
        ID,
        &signed.client_data,
        &signed.authenticator_data,
        &signed.signature,
        Some(account.as_bytes()),
    ))?;
    let step = w.core.login_passkey(assertion, &own, None, at(T0 + 9));
    let (login, signals) = w.run(step, &mut seeded(81))?;
    assert_eq!(login.err(), Some(Refusal::Rejected));
    assert_eq!(signals, vec![Signal::Refused]);
    assert!(!w.rows().keys().any(|key| matches!(key, Key::Session(..))));
    assert!(!names_id(&w.rows()));
    assert!(w.rows().contains_key(&reservation()?));
    Ok(())
}

#[test]
fn a_reservation_without_a_grant_is_inert() -> Check {
    let challenge = [0x42; 32];
    let mut w = World::new()?;
    let enrolment = w.opened()?;
    let (token, account) = (enrolment.token(), enrolment.token().account().clone());
    let mut device = passkey(3);
    w.offer(token, challenge, T0 + 1)?;
    let before = w.rows();
    let commit = first(
        &mut w,
        token,
        registration(&device, &challenge, true)?,
        T0 + 2,
    )?;
    let (ceremony, reserved) = (ceremony_key(&challenge), reservation()?);
    let effect = commit.effect();
    assert_eq!(effect.deletes().collect::<Vec<_>>(), [&ceremony]);
    assert_eq!(
        effect.puts().map(|(key, _, _)| key).collect::<Vec<_>>(),
        [&reserved]
    );
    let guards: Vec<_> = effect.guards().collect();
    assert!(guards.contains(&Guard::Absent(&reserved)));
    assert!(
        guards
            .iter()
            .any(|guard| matches!(guard, Guard::Unchanged(key, _) if **key == ceremony))
    );
    let receipt = ok(ok(w.store.apply(effect, at(T0 + 2)))?)?;
    let Step::Commit(second) = commit.resume(Ok(receipt)) else {
        return Err("not a second commit".into());
    };
    assert_eq!(account_rows(&w.rows()), account_rows(&before));
    inert(&mut w, &mut device, &account)?;

    assert_eq!(second.domain(), &Domain::Account(account.clone()));
    let seven = [
        token.key(),
        Key::Identity(account.clone()),
        Key::PasskeysOf(account.clone()),
        Key::Codes(account.clone()),
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account.clone()),
    ];
    let guarded: Vec<Key> = second
        .effect()
        .guards()
        .map(|g| (**g.key()).clone())
        .collect();
    for key in &seven {
        assert!(guarded.contains(key), "{key:?} is not guarded");
    }
    let expiring: Vec<_> = second
        .effect()
        .puts()
        .filter(|(_, _, expiry)| expiry.is_some())
        .map(|(key, _, _)| key.clone())
        .collect();
    assert_eq!(expiring, [Key::Audit(account.clone(), 2)]);
    Ok(())
}

#[test]
fn a_refusal_after_the_reservation_deletes_it() -> Check {
    let challenge = [0x42; 32];
    for want in [Refusal::Gone, Refusal::Full, Refusal::Busy] {
        let mut w = World::new()?;
        let enrolment = w.opened()?;
        let (token, account) = (enrolment.token(), enrolment.token().account().clone());
        w.offer(token, challenge, T0 + 1)?;
        let response = registration(&passkey(3), &challenge, true)?;
        let commit = first(&mut w, token, response, T0 + 2)?;
        let receipt = ok(ok(w.store.apply(commit.effect(), at(T0 + 2)))?)?;
        assert!(w.rows().contains_key(&reservation()?), "{want:?}");
        let mut step = commit.resume(Ok(receipt));
        if want == Refusal::Gone {
            let raised = planted(Standing::Active, 1)?;
            w.set(Key::Identity(account.clone()), Row::Identity(raised), None)?;
        }
        if want == Refusal::Full {
            let full = Row::PasskeysOf(entries(MAX_PASSKEYS)?);
            w.set(Key::PasskeysOf(account.clone()), full, None)?;
        }
        let mut e = seeded(62);
        let outcome = loop {
            step = match step {
                Step::Load(load) => {
                    let rows = ok(w.store.load(load.keys(), load.now()))?;
                    load.resume(rows, &mut e)
                }
                Step::Commit(commit) => {
                    if want == Refusal::Busy && *commit.domain() != Domain::Passkeys {
                        w.set(Key::AuditHead(account.clone()), Row::AuditHead(2), None)?;
                    }
                    let applied = ok(w.store.apply(commit.effect(), commit.now()))?;
                    commit.resume(applied)
                }
                Step::Done(outcome) => break outcome,
                _ => return Err("another step".into()),
            };
        };
        assert_eq!(refusal_of(&outcome), Some(want));
        assert_eq!(outcome.signals(), []);
        assert_eq!(outcome.followups().len(), 0);
        assert!(!w.rows().contains_key(&reservation()?), "{want:?}");
        assert!(!names_id(&w.rows()), "{want:?}");
    }
    Ok(())
}

#[test]
fn a_finish_that_names_another_account_reserves_nothing() -> Check {
    let challenge = [0x42; 32];
    for open in [false, true] {
        let mut w = World::new()?;
        let enrolment = w.opened()?;
        let b = AccountId::from_bytes([9; 16]);
        let token_b = EnrolToken::mint(b.clone(), &mut seeded(3));
        if open {
            let pending = Row::Identity(planted(Standing::Pending, 0)?);
            w.set(Key::Identity(b), pending, None)?;
            let row = enrolment_row(&w.browser, Cause::Setup, 0, T0, None);
            let ends = at(T0 + ENROL_SECS);
            w.set(token_b.key(), row.row().clone(), Some(ends))?;
        }
        w.offer(enrolment.token(), challenge, T0 + 1)?;
        let before = account_rows(&w.rows());
        let response = registration(&passkey(3), &challenge, true)?;
        let outcome = w.complete(&token_b, response, T0 + 2)?;
        assert_eq!(refusal_of(&outcome), Some(Refusal::Rejected), "{open}");
        assert_eq!(outcome.signals(), []);
        assert_eq!(w.rows(), before, "{open}");
    }
    Ok(())
}

#[test]
fn a_ceremony_from_before_the_last_place_was_taken_reserves_nothing() -> Check {
    let (mut w, session, account) = signed_in(Standing::Active, 3, true)?;
    let list = Key::PasskeysOf(account);
    w.set(
        list.clone(),
        Row::PasskeysOf(entries(MAX_PASSKEYS - 1)?),
        None,
    )?;
    let (one, two) = ([0x42; 32], [0x43; 32]);
    let enrolment = reopened(&mut w, &session, T0 + 1)?;
    w.offer(enrolment.token(), one, T0 + 1)?;
    w.offer(enrolment.token(), two, T0 + 1)?;
    let id = b"another-credential";
    let other = Authenticator::new("example.org", "https://example.org", id, &[4; 32]);
    let made = other.create(&one, true);
    let response = ok(RegistrationResponse::new(
        id,
        &made.client_data,
        &made.attestation_object,
        &[],
    ))?;
    let outcome = w.complete(enrolment.token(), response, T0 + 2)?;
    assert_eq!(refusal_of(&outcome), None);

    let step = w.core.enrol_open(&session, &w.own()?, at(T0 + 3));
    let enrolment = ok(w.run(step, &mut seeded(10))?.0)?;
    let before = w.rows();
    let response = registration(&passkey(3), &two, true)?;
    let commit = first(&mut w, enrolment.token(), response, T0 + 3)?;
    assert_eq!(commit.effect().puts().count(), 0);
    let receipt = ok(ok(w.store.apply(commit.effect(), at(T0 + 3)))?)?;
    let outcome = until_done(&mut w.store, commit.resume(Ok(receipt)))?;
    assert_eq!(refusal_of(&outcome), Some(Refusal::Full));
    let mut want = before;
    want.remove(&ceremony_key(&two)).ok_or("no ceremony")?;
    assert_eq!(w.rows(), want);
    Ok(())
}

#[test]
fn one_credential_two_accounts() -> Check {
    let mut w = World::new()?;
    let first_account = w.opened()?;
    let (token_a, a) = (
        first_account.token(),
        first_account.token().account().clone(),
    );
    let b = AccountId::from_bytes([9; 16]);
    let token_b = EnrolToken::mint(b.clone(), &mut seeded(3));
    let browser_b = BrowserToken::generate(&mut seeded(2));
    w.set(
        Key::Identity(b.clone()),
        Row::Identity(planted(Standing::Pending, 0)?),
        None,
    )?;
    let row = EnrolmentRow {
        browser: browser_b.binding().digest(),
        cause: Cause::Setup,
        epoch: 0,
        opened: T0,
        opener: None,
        rest: Vec::new(),
        candidate: None,
    };
    w.set(
        token_b.key(),
        Row::Enrolment(row),
        Some(at(T0 + ENROL_SECS)),
    )?;
    let (device_a, device_b) = (passkey(3), passkey(4));
    let (ca, cb) = ([0x42; 32], [0x45; 32]);
    w.offer(token_a, ca, T0 + 1)?;
    let step = w.core.enrol_passkey_start(&token_b, &browser_b, at(T0 + 1));
    let (offer, _) = w.run(step, &mut Fixed(cb.to_vec(), seeded(91)))?;
    ok(offer)?;

    let own_a = w.own()?;
    let now = at(T0 + 2);
    let label = || ok(CredentialLabel::parse("Phone"));
    let step_a = || match (registration(&device_a, &ca, true), label()) {
        (Ok(response), Ok(label)) => {
            w.core
                .enrol_passkey_finish(token_a, response, label, Older::Removed, &own_a, now)
        }
        _ => Step::Done(finished(Err(Refusal::Busy))),
    };
    let step_b = || match (registration(&device_b, &cb, true), label()) {
        (Ok(response), Ok(label)) => {
            w.core
                .enrol_passkey_finish(&token_b, response, label, Older::Removed, &browser_b, now)
        }
        _ => Step::Done(finished(Err(Refusal::Busy))),
    };
    let start = w.store.clone();
    let past = |step| {
        let load = foreseen(&mut start.clone(), step);
        load.map_or_else(|_| Step::Done(finished(Err(Refusal::Busy))), Step::Load)
    };
    let (one, two) = (
        deciding(4, || past(step_a())),
        deciding(5, || past(step_b())),
    );
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&one, &two];
    assert_eq!(race(&start, &ops, now), 2);

    let mut after = start.clone();
    let winner = one(&mut after, &mut seeded(0)).ok_or("no commit")?;
    let effect: &Effect<Key, Record> = winner.borrow();
    ok(ok(after.apply(effect, now))?)?;
    let loser = until_done(&mut after, step_b())?;
    assert_eq!(refusal_of(&loser), Some(Refusal::Rejected));
    let record = after
        .contents(now)
        .get(&reservation()?)
        .cloned()
        .ok_or("no reservation")?;
    let Row::Passkey(ident_webauthn_rp::Record::Credential(held)) = record.row().clone() else {
        return Err("not a credential".into());
    };
    assert_eq!(held.user().as_bytes(), a.as_bytes());
    Ok(())
}

fn linked(
    w: &mut World,
    account: &AccountId,
    cause: Cause,
    epoch: u64,
    seed: u64,
) -> Result<LinkToken, String> {
    let link = unplanted(account, seed)?;
    let row = LinkRow {
        cause,
        epoch,
        issued: T0,
        mailed: false,
    };
    w.set(link.key(), Row::Link(row), None)?;
    Ok(link)
}

fn unplanted(account: &AccountId, seed: u64) -> Result<LinkToken, String> {
    let minted = EnrolToken::mint(account.clone(), &mut seeded(seed));
    ok(LinkToken::parse(&minted.display().to_string()))
}

fn redeemed(
    w: &mut World,
    link: &LinkToken,
    browser: &BrowserToken,
    now: u64,
) -> Result<(Opened, Vec<Signal>), String> {
    w.round += 1;
    let mut e = seeded(w.round);
    let step = w.core.redeem(link, browser, at(now));
    w.run(step, &mut e)
}

fn enrolment_row(
    browser: &BrowserToken,
    cause: Cause,
    epoch: u64,
    opened: u64,
    opener: Option<Digest>,
) -> Record {
    Record::from_row(Row::Enrolment(EnrolmentRow {
        browser: browser.binding().digest(),
        cause,
        epoch,
        opened,
        opener,
        rest: Vec::new(),
        candidate: None,
    }))
}

fn committing<T: 'static>(
    w: &mut World,
    step: Step<T>,
    now: u64,
) -> Result<(Vec<Key>, Outcome<T>), String> {
    let (mut step, mut e, mut unchanged) = (step, seeded(7), Vec::new());
    loop {
        step = match step {
            Step::Load(load) => {
                let rows = ok(w.store.load(load.keys(), load.now()))?;
                load.resume(rows, &mut e)
            }
            Step::Commit(commit) => {
                unchanged.extend(
                    commit
                        .effect()
                        .guards()
                        .filter(|guard| matches!(guard, Guard::Unchanged(..)))
                        .map(|guard| (**guard.key()).clone()),
                );
                let receipt = ok(ok(w.store.apply(commit.effect(), at(now)))?)?;
                commit.resume(Ok(receipt))
            }
            Step::Done(outcome) => {
                unchanged.sort();
                return Ok((unchanged, outcome));
            }
            Step::Fetch(_) => return Err("a fetch".into()),
            Step::Hash(_) => return Err("a hash".into()),
        };
    }
}

fn refused_redeem(
    w: &mut World,
    link: &LinkToken,
    browser: &BrowserToken,
    now: u64,
    refusal: Refusal,
) -> Check {
    let before = w.rows();
    let (verdict, signals) = redeemed(w, link, browser, now)?;
    assert_eq!(verdict.err(), Some(refusal));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.rows(), before);
    Ok(())
}

fn account_of(w: &mut World, standing: Standing, epoch: u64) -> Result<AccountId, String> {
    let account = AccountId::from_bytes([9; 16]);
    w.set(
        Key::Identity(account.clone()),
        Row::Identity(planted(standing, epoch)?),
        None,
    )?;
    Ok(account)
}

fn finished_by(
    w: &mut World,
    enrolment: &Enrolment,
    challenge: [u8; 32],
    now: u64,
) -> Result<Outcome<Completed>, String> {
    let device = passkey(3);
    w.offer(enrolment.token(), challenge, now)?;
    w.complete(
        enrolment.token(),
        registration(&device, &challenge, true)?,
        now + 1,
    )
}

#[test]
fn a_link_is_spent_by_completion_only() -> Check {
    let ada = ok(Username::parse("ada"))?;
    for (cause, standing, life) in [
        (Cause::Invite, Standing::Pending, INVITE_SECS),
        (Cause::AdminLink, Standing::Active, ADMIN_LINK_SECS),
        (Cause::EmailLink, Standing::Active, EMAIL_LINK_SECS),
    ] {
        let mut w = World::new()?;
        let account = account_of(&mut w, standing, 3)?;
        let identity = Key::Identity(account.clone());
        let link = linked(&mut w, &account, cause, 3, 21)?;
        let browser = BrowserToken::generate(&mut seeded(31));

        refused_redeem(&mut w, &link, &browser, T0 + life, Refusal::Gone)?;
        let absent = unplanted(&account, 22)?;
        refused_redeem(&mut w, &absent, &browser, T0 + 1, Refusal::Gone)?;
        w.set(
            absent.key(),
            Row::Identity(planted(Standing::Active, 3)?),
            None,
        )?;
        refused_redeem(&mut w, &absent, &browser, T0 + 1, Refusal::Busy)?;
        let wrong = linked(&mut w, &account, Cause::Session, 3, 23)?;
        refused_redeem(&mut w, &wrong, &browser, T0 + 1, Refusal::Busy)?;
        w.set(
            identity.clone(),
            Row::Identity(planted(Standing::Disabled, 3)?),
            None,
        )?;
        refused_redeem(&mut w, &link, &browser, T0 + 1, Refusal::Gone)?;
        w.set(identity.clone(), Row::Identity(planted(standing, 3)?), None)?;

        let before = w.rows();
        let now = T0 + life - 1;
        let step = w.core.redeem(&link, &browser, at(now));
        let (unchanged, outcome) = committing(&mut w, step, now)?;
        let (verdict, followups, signals) = outcome.into_parts();
        assert!(followups.is_empty(), "{cause:?}");
        assert_eq!(signals, Vec::<Signal>::new());
        let opened = ok(verdict)?;
        assert_eq!(opened.cause(), cause);
        assert_eq!(opened.username(), &ada);
        let mut want = before.clone();
        want.insert(
            opened.token().key(),
            enrolment_row(&browser, cause, 3, now, Some(link.digest())),
        );
        assert_eq!(w.rows(), want, "{cause:?}");
        let mut guarded = vec![link.key(), identity];
        guarded.sort();
        assert_eq!(unchanged, guarded, "{cause:?}");
        let key = opened.token().key();
        assert!(
            w.store
                .contents(at(now + ENROL_SECS - 1))
                .contains_key(&key)
        );
        assert!(!w.store.contents(at(now + ENROL_SECS)).contains_key(&key));
    }

    let mut w = World::new()?;
    let account = account_of(&mut w, Standing::Pending, 3)?;
    let link = linked(&mut w, &account, Cause::Invite, 3, 21)?;
    let (own, other) = (w.own()?, BrowserToken::generate(&mut seeded(32)));
    let planted_link = w.rows().get(&link.key()).cloned();
    let first = ok(redeemed(&mut w, &link, &own, T0 + 1)?.0)?;
    let second = ok(redeemed(&mut w, &link, &other, T0 + 1)?.0)?;
    assert_ne!(first.token().key(), second.token().key());
    assert_eq!(w.rows().get(&link.key()), planted_link.as_ref());
    let outcome = finished_by(&mut w, &first, [0x42; 32], T0 + 2)?;
    let Ok(enrolled) = outcome.verdict() else {
        return Err(format!("refused: {:?}", outcome.verdict()));
    };
    assert_eq!(enrolled.account(), &account);
    let rows = w.rows();
    assert!(!rows.contains_key(&link.key()));
    assert!(!rows.contains_key(&first.token().key()));
    assert!(rows.contains_key(&second.token().key()));
    refused_redeem(&mut w, &link, &other, T0 + 5, Refusal::Gone)?;

    let mut w = World::new()?;
    let account = account_of(&mut w, Standing::Active, 3)?;
    let link = linked(&mut w, &account, Cause::EmailLink, 3, 21)?;
    let own = w.own()?;
    let opened = T0 + EMAIL_LINK_SECS - 1;
    let enrolment = ok(redeemed(&mut w, &link, &own, opened)?.0)?;
    let device = passkey(3);
    w.offer(enrolment.token(), [0x42; 32], opened)?;
    let before = account_rows(&w.rows());
    let outcome = w.complete(
        enrolment.token(),
        registration(&device, &[0x42; 32], true)?,
        T0 + EMAIL_LINK_SECS,
    )?;
    assert_eq!(refusal_of(&outcome), Some(Refusal::Gone));
    assert_eq!(outcome.signals(), []);
    assert_eq!(outcome.followups().len(), 0);
    assert_eq!(account_rows(&w.rows()), before);
    assert!(w.rows().contains_key(&link.key()));
    Ok(())
}

#[test]
fn an_admins_link_ends_the_codes_of_a_pending_account() -> Check {
    let mut w = World::new()?;
    let account = account_of(&mut w, Standing::Pending, 3)?;
    let old = key_of("old");
    w.set(
        Key::Codes(account.clone()),
        Row::Codes(CodesRow {
            digests: vec![old],
            made: Some(T0),
        }),
        None,
    )?;
    let link = linked(&mut w, &account, Cause::AdminLink, 3, 21)?;
    let own = w.own()?;
    let enrolment = ok(redeemed(&mut w, &link, &own, T0 + 1)?.0)?;
    assert!(!enrolment.recovers());
    let outcome = finished_by(&mut w, &enrolment, [0x42; 32], T0 + 2)?;
    assert_eq!(outcome.followups().len(), 0);
    let enrolled = outcome.verdict().as_ref().map_err(|e| format!("{e:?}"))?;
    let issued = enrolled.codes().ok_or("no codes")?;
    assert_eq!(issued.len(), usize::from(RECOVERY_CODES));
    let rows = w.rows();
    let held = rows.get(&Key::Codes(account)).map(Record::row);
    let Some(Row::Codes(held)) = held else {
        return Err("no codes row".into());
    };
    assert_eq!(held.made, Some(T0 + 3));
    assert_eq!(held.digests.len(), usize::from(RECOVERY_CODES));
    assert!(!held.digests.contains(&old));
    Ok(())
}

fn plan_of(
    account: &AccountId,
    token: &EnrolToken,
    browser: &BrowserToken,
    now: u64,
) -> Result<Arc<Plan>, String> {
    Ok(Arc::new(Plan {
        seen: Seen::of(token, SessionBounds::STANDARD),
        account: account.clone(),
        label: ok(CredentialLabel::parse("Phone"))?,
        older: Older::Removed,
        binding: browser.binding(),
        now: at(now),
    }))
}

#[test]
fn an_enrolment_is_of_one_browser_and_once() -> Check {
    let mut w = World::new()?;
    let account = account_of(&mut w, Standing::Pending, 3)?;
    let link = linked(&mut w, &account, Cause::Invite, 3, 21)?;
    let own = w.own()?;
    let enrolment = ok(redeemed(&mut w, &link, &own, T0 + 1)?.0)?;
    let token = enrolment.token();
    w.refused(token, &BrowserToken::generate(&mut seeded(99)), T0 + 2)?;
    let outcome = finished_by(&mut w, &enrolment, [0x42; 32], T0 + 2)?;
    let Ok(enrolled) = outcome.verdict() else {
        return Err(format!("refused: {:?}", outcome.verdict()));
    };
    assert_eq!(enrolled.account(), &account);
    w.refused(token, &own, T0 + 4)?;

    let rows = w.rows();
    let plan = plan_of(&account, token, &own, T0 + 4)?;
    let another = ok(CredentialId::from_bytes(b"another-credential"))?;
    let outcome = until_done(
        &mut w.store,
        Step::Load(sealing(&plan, another, Vec::new())),
    )?;
    assert_eq!(refusal_of(&outcome), Some(Refusal::Gone));
    assert_eq!(outcome.signals(), []);
    assert_eq!(w.rows(), rows);
    Ok(())
}

#[test]
fn one_link_two_completions() -> Check {
    let mut w = World::new()?;
    let account = account_of(&mut w, Standing::Pending, 3)?;
    let link = linked(&mut w, &account, Cause::Invite, 3, 21)?;
    let (one_browser, two_browser) = (w.own()?, BrowserToken::generate(&mut seeded(32)));
    let one = ok(redeemed(&mut w, &link, &one_browser, T0 + 1)?.0)?;
    let two = ok(redeemed(&mut w, &link, &two_browser, T0 + 1)?.0)?;
    let now = at(T0 + 2);
    let (plan_a, plan_b) = (
        plan_of(&account, one.token(), &one_browser, T0 + 2)?,
        plan_of(&account, two.token(), &two_browser, T0 + 2)?,
    );
    let (id_a, id_b) = (
        ok(CredentialId::from_bytes(b"credential-a"))?,
        ok(CredentialId::from_bytes(b"credential-b"))?,
    );
    let step_a = || Step::Load(sealing(&plan_a, id_a.clone(), Vec::new()));
    let step_b = || Step::Load(sealing(&plan_b, id_b.clone(), Vec::new()));
    let start = w.store.clone();

    for (step, token) in [(step_a(), one.token()), (step_b(), two.token())] {
        let mut store = start.clone();
        let read = vec![
            token.key(),
            Key::Identity(account.clone()),
            Key::PasskeysOf(account.clone()),
            Key::Codes(account.clone()),
            Key::Browsers(account.clone()),
            Key::AuditHead(account.clone()),
            Key::Untold(account.clone()),
            link.key(),
            Key::AdminLink(account.clone()),
        ];
        let Step::Load(first) = step else {
            return Err("not a load".into());
        };
        assert_eq!(first.keys(), &read[..7]);
        let rows = ok(store.load(first.keys(), first.now()))?;
        let Step::Load(second) = first.resume(rows, &mut seeded(51)) else {
            return Err("not a second load".into());
        };
        assert_eq!(second.domain(), &Domain::Account(account.clone()));
        assert_eq!(second.keys(), read.as_slice());
        let rows = ok(store.load(second.keys(), second.now()))?;
        let Step::Commit(commit) = second.resume(rows, &mut seeded(52)) else {
            return Err("not a commit".into());
        };
        let guarded: Vec<Key> = commit
            .effect()
            .guards()
            .map(|guard| (**guard.key()).clone())
            .collect();
        for key in &read {
            assert!(guarded.contains(key), "{key:?} is not guarded");
        }
    }

    let (first, second) = (deciding(4, &step_a), deciding(5, &step_b));
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&first, &second];
    assert_eq!(race(&start, &ops, now), 2);

    let mut after = start.clone();
    let winner = first(&mut after, &mut seeded(0)).ok_or("no commit")?;
    let effect: &Effect<Key, Record> = winner.borrow();
    ok(ok(after.apply(effect, now))?)?;
    let loser = until_done(&mut after, step_b())?;
    assert_eq!(refusal_of(&loser), Some(Refusal::Gone));
    assert_eq!(loser.signals(), []);
    let rows = after.contents(now);
    assert!(!rows.contains_key(&link.key()));
    let entry = PasskeyEntry {
        id: id_a.clone(),
        label: ok(CredentialLabel::parse("Phone"))?,
        added: T0 + 2,
    };
    assert_eq!(
        rows.get(&Key::PasskeysOf(account)),
        Some(&Record::from_row(Row::PasskeysOf(vec![entry])))
    );
    Ok(())
}

#[test]
fn an_epoch_rise_ends_every_link_and_enrolment() -> Check {
    let mut w = World::new()?;
    let account = account_of(&mut w, Standing::Active, 3)?;
    let admin = linked(&mut w, &account, Cause::AdminLink, 3, 21)?;
    let email = linked(&mut w, &account, Cause::EmailLink, 3, 22)?;
    let (own, other) = (w.own()?, BrowserToken::generate(&mut seeded(32)));
    let first = ok(redeemed(&mut w, &admin, &own, T0 + 1)?.0)?;
    let second = ok(redeemed(&mut w, &email, &other, T0 + 1)?.0)?;
    let held = (
        w.rows().get(&email.key()).cloned(),
        w.rows().get(&second.token().key()).cloned(),
    );
    assert!(held.0.is_some() && held.1.is_some());

    let outcome = finished_by(&mut w, &first, [0x42; 32], T0 + 2)?;
    let Ok(enrolled) = outcome.verdict() else {
        return Err(format!("refused: {:?}", outcome.verdict()));
    };
    assert_eq!(enrolled.account(), &account);
    assert_eq!(
        w.rows().get(&Key::Identity(account.clone())),
        Some(&Record::from_row(Row::Identity(planted(
            Standing::Active,
            4
        )?)))
    );

    refused_redeem(&mut w, &email, &other, T0 + 5, Refusal::Gone)?;
    w.refused(second.token(), &other, T0 + 5)?;
    assert_eq!(w.rows().get(&email.key()), held.0.as_ref());
    assert_eq!(w.rows().get(&second.token().key()), held.1.as_ref());
    Ok(())
}

fn handed(w: &mut World, token: &SessionToken, now: u64) -> Result<LinkToken, String> {
    w.round += 1;
    let mut e = seeded(w.round);
    let step = w.core.device_link(token, at(now));
    let (outcome, _) = w.run(step, &mut e)?;
    ok(outcome)
}

#[test]
fn a_link_for_another_device_adds_a_passkey_and_takes_nothing() -> Check {
    for codes in [None, Some(vec![key_of("kept")])] {
        let (mut w, token, account) = signed_in(Standing::Active, 3, true)?;
        let old = entries(1)?;
        w.set(
            Key::PasskeysOf(account.clone()),
            Row::PasskeysOf(old.clone()),
            None,
        )?;
        if let Some(digests) = codes {
            let made = Some(T0);
            let row = Row::Codes(CodesRow { digests, made });
            w.set(Key::Codes(account.clone()), row, None)?;
        }
        let before = w.rows();
        let link = handed(&mut w, &token, T0)?;
        let own = w.own()?;
        let enrolment = ok(redeemed(&mut w, &link, &own, T0 + 1)?.0)?;
        assert_eq!(enrolment.cause(), Cause::Device);
        assert!(!enrolment.recovers());
        let outcome = finished_by(&mut w, &enrolment, [0x42; 32], T0 + 2)?;
        let [Followup::Mail(mail)] = outcome.followups() else {
            return Err(format!("{:?}", outcome.followups()));
        };
        assert_eq!(mail.template(), MailTemplate::DeviceAdded);
        assert_eq!(mail.to(), &identity()?.email);
        let enrolled = outcome.verdict().as_ref().map_err(|e| format!("{e:?}"))?;
        assert!(enrolled.codes().is_none());
        assert_eq!(enrolled.before(), None);

        let after = w.rows();
        for (key, row) in &before {
            if !matches!(key, Key::PasskeysOf(_) | Key::AuditHead(_)) {
                assert_eq!(after.get(key), Some(row), "{key:?}");
            }
        }
        assert_eq!(
            after.contains_key(&Key::Codes(account.clone())),
            before.contains_key(&Key::Codes(account.clone()))
        );
        let Some(Row::PasskeysOf(listed)) = after
            .get(&Key::PasskeysOf(account.clone()))
            .map(Record::row)
        else {
            return Err("no list".into());
        };
        assert_eq!(listed.len(), 2);
        assert_eq!(listed.first(), old.first());
        let events: Vec<_> = after
            .values()
            .filter_map(|record| match record.row() {
                Row::Audit(row) => Some(row.event.clone()),
                _ => None,
            })
            .collect();
        let told = [AuditEvent::DeviceLinkIssued, AuditEvent::PasskeyAdded];
        assert_eq!(events, told);
        refused_redeem(&mut w, &link, &own, T0 + 5, Refusal::Gone)?;
    }
    Ok(())
}

#[test]
fn a_link_for_another_device_ends_with_a_newer_one_its_session_and_its_time() -> Check {
    for ending in ["newer", "logout", "all", "another's logout", "time"] {
        let (mut w, token, account) = signed_in(Standing::Active, 3, true)?;
        let other = also_signed_in(&mut w, &account)?;
        let link = handed(&mut w, &token, T0)?;
        let own = w.own()?;
        let enrolment = ok(redeemed(&mut w, &link, &own, T0 + 1)?.0)?;
        w.offer(enrolment.token(), [0x42; 32], T0 + 2)?;
        let mut now = T0 + 3;
        match ending {
            "newer" => drop(handed(&mut w, &other, now)?),
            "logout" => {
                let step = w.core.logout(&token, at(now));
                ok(w.run(step, &mut seeded(10))?.0)?;
            }
            "all" => {
                let step = w.core.sessions_end(&other, at(now));
                ok(w.run(step, &mut seeded(10))?.0)?;
            }
            "time" => {
                now = T0 + DEVICE_LINK_SECS;
                let last = w.store.contents(at(now - 1));
                assert!(last.contains_key(&link.key()));
                w.offer(enrolment.token(), [0x43; 32], now - 1)?;
            }
            _ => {
                let step = w.core.logout(&other, at(now));
                ok(w.run(step, &mut seeded(10))?.0)?;
            }
        }
        if ending != "another's logout" {
            w.refused(enrolment.token(), &own, now)?;
        }
        let challenge = if ending == "time" { 0x43 } else { 0x42 };
        let made = registration(&passkey(3), &[challenge; 32], true)?;
        let outcome = w.complete(enrolment.token(), made, now)?;
        if ending == "another's logout" {
            assert_eq!(refusal_of(&outcome), None);
            continue;
        }
        assert_eq!(refusal_of(&outcome), Some(Refusal::Gone), "{ending}");
        assert_eq!(outcome.followups().len(), 0, "{ending}");
        assert!(!names_id(&w.rows()), "{ending}");
        refused_redeem(&mut w, &link, &own, now + 1, Refusal::Gone)?;
    }
    Ok(())
}

#[test]
fn nothing_is_asked_for_once_the_link_is_replaced() -> Check {
    let mut w = World::new()?;
    let account = account_of(&mut w, Standing::Active, 3)?;
    let link = linked(&mut w, &account, Cause::AdminLink, 3, 21)?;
    let newest = Key::AdminLink(account.clone());
    w.set(newest.clone(), Row::AdminLink(link.digest()), None)?;
    let own = w.own()?;
    let enrolment = ok(redeemed(&mut w, &link, &own, T0 + 1)?.0)?;
    assert_eq!(enrolment.until(), Some(at(T0 + ADMIN_LINK_SECS)));
    w.offer(enrolment.token(), [0x42; 32], T0 + 2)?;

    let newer = unplanted(&account, 22)?;
    w.set(newest, Row::AdminLink(newer.digest()), None)?;
    w.refused(enrolment.token(), &own, T0 + 3)?;
    let choice = ok(PasswordChoice::new("correct horse battery"))?;
    let step = w
        .core
        .enrol_pair_start(enrolment.token(), choice, &own, at(T0 + 3));
    let (verdict, _) = w.run(step, &mut seeded(10))?;
    assert_eq!(verdict.err(), Some(Refusal::Gone));
    Ok(())
}

#[test]
fn a_full_account_gets_no_link_for_another_device() -> Check {
    let (mut w, token, account) = signed_in(Standing::Active, 3, true)?;
    let key = Key::PasskeysOf(account);
    w.set(key, Row::PasskeysOf(entries(MAX_PASSKEYS)?), None)?;
    let before = w.rows();
    let step = w.core.device_link(&token, at(T0));
    let (verdict, _) = w.run(step, &mut seeded(10))?;
    assert_eq!(verdict.err(), Some(Refusal::Full));
    assert_eq!(w.rows(), before);
    Ok(())
}

fn signed_in(
    standing: Standing,
    epoch: u64,
    listed: bool,
) -> Result<(World, SessionToken, AccountId), String> {
    let mut w = World::new()?;
    let account = AccountId::from_bytes([9; 16]);
    w.set(
        Key::Identity(account.clone()),
        Row::Identity(planted(standing, epoch)?),
        None,
    )?;
    let token = SessionToken::mint(account.clone(), &mut seeded(41));
    sign_in(&mut w, &token, 5)?;
    if !listed {
        w.set(
            Key::Sessions(account.clone()),
            Row::Sessions(Vec::new()),
            None,
        )?;
    }
    Ok((w, token, account))
}

#[test]
fn a_fresh_session_opens_an_enrolment() -> Check {
    let (mut w, token, account) = signed_in(Standing::Active, 3, true)?;
    let own = w.own()?;
    let now = T0 + FRESH_SECS;
    let before = w.rows();
    let step = w.core.enrol_open(&token, &own, at(now));
    let (unchanged, outcome) = committing(&mut w, step, now)?;
    let (verdict, followups, signals) = outcome.into_parts();
    assert!(followups.is_empty());
    assert_eq!(signals, Vec::<Signal>::new());
    let opened = ok(verdict)?;
    assert_eq!(opened.cause(), Cause::Session);
    assert_eq!(opened.username(), &ok(Username::parse("ada"))?);
    let mut want = before.clone();
    want.insert(
        opened.token().key(),
        enrolment_row(&own, Cause::Session, 3, now, Some(token.digest())),
    );
    assert_eq!(w.rows(), want);
    let mut guarded = vec![
        Key::Identity(account.clone()),
        token.key(),
        Key::Sessions(account.clone()),
    ];
    guarded.sort();
    assert_eq!(unchanged, guarded);
    let key = opened.token().key();
    assert!(
        w.store
            .contents(at(now + ENROL_SECS - 1))
            .contains_key(&key)
    );
    assert!(!w.store.contents(at(now + ENROL_SECS)).contains_key(&key));
    let (offer, _) = w.start(opened.token(), &own, now)?;
    ok(offer)?;

    for (standing, epoch, listed, at_secs, refusal) in [
        (
            Standing::Active,
            3,
            true,
            T0 + FRESH_SECS + 1,
            Refusal::StepUp,
        ),
        (
            Standing::Active,
            3,
            false,
            T0 + FRESH_SECS,
            Refusal::Anonymous,
        ),
        (
            Standing::Active,
            4,
            true,
            T0 + FRESH_SECS,
            Refusal::Anonymous,
        ),
        (
            Standing::Disabled,
            3,
            true,
            T0 + FRESH_SECS,
            Refusal::Anonymous,
        ),
    ] {
        let (mut w, token, _) = signed_in(standing, epoch, listed)?;
        let own = w.own()?;
        let before = w.rows();
        let step = w.core.enrol_open(&token, &own, at(at_secs));
        let (verdict, signals) = w.run(step, &mut seeded(9))?;
        assert_eq!(
            verdict.err(),
            Some(refusal),
            "{standing:?} {epoch} {listed}"
        );
        assert_eq!(signals, Vec::<Signal>::new());
        assert_eq!(w.rows(), before);
    }
    Ok(())
}

fn sign_in(w: &mut World, token: &SessionToken, id: u8) -> Check {
    let row = SessionRow {
        id: SessionId::from_bytes([id; 16]),
        method: Method::Passkey,
        created: T0,
        auth_time: T0,
        last_seen: T0,
        epoch: 3,
        made: None,
    };
    rig::plant(&mut w.store, &mut w.e, token, row, None)
}

fn also_signed_in(w: &mut World, account: &AccountId) -> Result<SessionToken, String> {
    let token = SessionToken::mint(account.clone(), &mut seeded(42));
    sign_in(w, &token, 6)?;
    Ok(token)
}

fn reopened(w: &mut World, token: &SessionToken, now: u64) -> Result<Enrolment, String> {
    let own = w.own()?;
    let step = w.core.enrol_open(token, &own, at(now));
    ok(w.run(step, &mut seeded(9))?.0)
}

#[test]
fn an_enrolment_ends_with_the_session_that_opened_it() -> Check {
    let (device, challenge, now) = (passkey(3), [0x42; 32], T0 + FRESH_SECS);
    for ending in ["logout", "revoke", "the other's logout"] {
        let (mut w, token, account) = signed_in(Standing::Active, 3, true)?;
        let other = also_signed_in(&mut w, &account)?;
        let enrolment = reopened(&mut w, &token, now)?;
        w.offer(enrolment.token(), challenge, now + 1)?;
        let step = match ending {
            "logout" => w.core.logout(&token, at(now + 2)),
            "revoke" => {
                let opener = SessionId::from_bytes([5; 16]);
                w.core.session_revoke(&other, &opener, at(now + 2))
            }
            _ => w.core.logout(&other, at(now + 2)),
        };
        ok(w.run(step, &mut seeded(10))?.0)?;
        let before = account_rows(&w.rows());
        let response = registration(&device, &challenge, true)?;
        let outcome = w.complete(enrolment.token(), response, now + 3)?;
        assert_eq!(outcome.signals(), [], "{ending}");
        assert_eq!(outcome.followups().len(), 0, "{ending}");
        if ending == "the other's logout" {
            let enrolled = outcome.verdict().as_ref().map(super::Enrolled::account);
            assert_eq!(enrolled.ok(), Some(&account));
            assert!(w.rows().contains_key(&Key::PasskeysOf(account)));
            continue;
        }
        assert_eq!(refusal_of(&outcome), Some(Refusal::Gone), "{ending}");
        assert_eq!(account_rows(&w.rows()), before, "{ending}");
        let own = w.own()?;
        w.refused(enrolment.token(), &own, now + 4)?;
    }
    Ok(())
}

#[test]
fn an_enrolment_needs_its_session_listed_and_live() -> Check {
    let minimal = ok(SessionBounds::builder()
        .passkey_absolute(SESSION_MIN_SECS)
        .passkey_idle(SESSION_MIN_SECS)
        .build())?;
    let (device, challenge) = (passkey(3), [0x42; 32]);
    let now = T0 + FRESH_SECS;
    for (case, refusal) in [
        ("lives", None),
        ("stepped up", Some(Refusal::Gone)),
        ("past the deployment's bounds", Some(Refusal::Gone)),
        ("named by no digest", Some(Refusal::Gone)),
        ("an unreadable session", Some(Refusal::Busy)),
        ("an unreadable index", Some(Refusal::Busy)),
    ] {
        let (mut w, token, account) = signed_in(Standing::Active, 3, true)?;
        let own = w.own()?;
        let enrolment = reopened(&mut w, &token, now)?;
        let enrol = enrolment.token();
        w.offer(enrol, challenge, now + 1)?;
        let index = Key::Sessions(account.clone());
        match case {
            "stepped up" => {
                let caller = Caller::of(&token, SessionBounds::STANDARD);
                let keys = [
                    Key::Identity(account.clone()),
                    token.key(),
                    index,
                    Key::AuditHead(account.clone()),
                    crate::session::attempts_key(&account),
                ];
                let rows = ok(w.store.load(&keys, at(now + 1)))?;
                let mut e = seeded(12);
                let up = renew(
                    &rows,
                    &caller,
                    Method::Passkey,
                    at(now + 1),
                    &mut e,
                    |_, _| (),
                );
                ok(ok(w.store.apply(ok(up)?.effect(), at(now + 1)))?)?;
            }
            "past the deployment's bounds" => {
                let mut row = match w.rows().get(&token.key()).map(Record::row) {
                    Some(Row::Session(row)) => row.clone(),
                    _ => return Err("no session".into()),
                };
                row.auth_time = now + 2 - SESSION_MIN_SECS;
                w.set(token.key(), Row::Session(row), None)?;
                w.core = bounded(minimal)?;
            }
            "named by no digest" => {
                let row = EnrolmentRow {
                    browser: own.binding().digest(),
                    cause: Cause::Session,
                    epoch: 3,
                    opened: now,
                    opener: None,
                    rest: Vec::new(),
                    candidate: None,
                };
                w.set(enrol.key(), Row::Enrolment(row), None)?;
            }
            "an unreadable session" => w.set(token.key(), Row::AuditHead(0), None)?,
            "an unreadable index" => w.set(index, Row::AuditHead(0), None)?,
            _ => {}
        }
        let before = account_rows(&w.rows());
        let response = registration(&device, &challenge, true)?;
        if let Some(refusal) = refusal {
            w.refused_with(enrol, &own, now + 2, refusal)?;
        }
        let outcome = w.complete(enrol, response, now + 2)?;
        assert_eq!(refusal_of(&outcome), refusal, "{case}");
        assert_eq!(
            account_rows(&w.rows()) == before,
            refusal.is_some(),
            "{case}"
        );
    }
    Ok(())
}

#[test]
fn a_revocation_and_a_completion_never_both_pass_unseen() -> Check {
    let (mut w, token, account) = signed_in(Standing::Active, 3, true)?;
    let other = also_signed_in(&mut w, &account)?;
    let own = w.own()?;
    let enrolment = reopened(&mut w, &token, T0 + 1)?;
    let now = at(T0 + 2);
    let plan = plan_of(&account, enrolment.token(), &own, T0 + 2)?;
    let id = ok(CredentialId::from_bytes(b"credential-a"))?;
    let finish = || Step::Load(sealing(&plan, id.clone(), Vec::new()));
    let opener = SessionId::from_bytes([5; 16]);
    let revoke = || w.core.session_revoke(&other, &opener, now);
    let start = w.store.clone();

    let (one, two) = (deciding(4, &finish), deciding(5, &revoke));
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&one, &two];
    assert_eq!(race(&start, &ops, now), 2);

    let mut first = start.clone();
    let finished = one(&mut first, &mut seeded(0)).ok_or("no commit")?;
    let effect: &Effect<Key, Record> = finished.borrow();
    for key in [token.key(), Key::Sessions(account.clone())] {
        let mut guards = effect.guards();
        assert!(
            guards.any(|guard| matches!(guard, Guard::Unchanged(k, _) if *k == key)),
            "{key:?} is not guarded"
        );
    }

    let mut after = start;
    let revoked = two(&mut after, &mut seeded(0)).ok_or("no commit")?;
    let effect: &Effect<Key, Record> = revoked.borrow();
    ok(ok(after.apply(effect, now))?)?;
    let loser = until_done(&mut after, finish())?;
    assert_eq!(refusal_of(&loser), Some(Refusal::Gone));
    assert!(!after.contents(now).contains_key(&Key::PasskeysOf(account)));
    Ok(())
}
