use std::collections::BTreeMap;

use ident_base::{
    Conflict, Digest, Effect, Entropy, Failure, Guard, Receipt, Rows, Slot, Store, UnixTime,
};
use ident_testkit::{Asserted, Authenticator, Decide, MemStore, Seeded, race, seeded};
use ident_webauthn_rp::{
    AuthenticationResponse, Credential, CredentialId, DisplayName, RegistrationCeremony,
    RegistrationOptions, RegistrationResponse, Requirement, ResidentKey, Timeout, TrustDecision,
    TrustQuery, TrustSource, UserEntity, UserHandle, UserName,
};
use sha2::{Digest as _, Sha256};

use super::{Login, PASSKEY_CEREMONY_SECS, account_step, passkey_of};

use crate::audit::AuditEvent;
use crate::bounds::SessionBounds;
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, CredentialLabel, Standing};
use crate::rig::{self, Held, T0, ada, at, deciding, deployed, ok, until_done};
use crate::session::{Caller, LoggedIn, Method, Visit, finished};
use crate::step::{BreachRange, Followup, MailTemplate, Signal, Step};
use crate::store::{
    AuditRow, Domain, Identity, Key, PasskeyEntry, Record, Row, SessionEntry, SessionRow,
};
use crate::token::{BrowserToken, SessionToken};
use crate::{SESSION_IDLE_SECS, SESSION_MIN_SECS, names::SessionId};

type Check = Result<(), String>;

pub(crate) const ID: &[u8] = b"virtual-credential";

pub(crate) fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) struct Fixed(pub(crate) Vec<u8>, pub(crate) Seeded);

impl Entropy for Fixed {
    fn fill(&mut self, out: &mut [u8]) {
        if out.len() == self.0.len() {
            out.copy_from_slice(&self.0);
        } else {
            self.1.fill(out);
        }
    }
}

struct Unknown;

impl TrustSource for Unknown {
    fn decide(&self, _: &TrustQuery<'_>) -> TrustDecision<'_> {
        TrustDecision::Unknown
    }
}

pub(crate) fn passkey(seed: u8) -> Authenticator {
    Authenticator::new("example.org", "https://example.org", ID, &[seed; 32])
}

fn core() -> Result<Core, String> {
    deployed(SessionBounds::STANDARD)
}

fn wanted(login: &Login) -> Result<&LoggedIn, String> {
    login.as_ref().map_err(|r| format!("{r:?}"))
}

fn passkey_key(key: ident_webauthn_rp::Key) -> Key {
    Key::Passkey(key)
}

pub(crate) fn ceremony_key(challenge: &[u8]) -> Key {
    passkey_key(ident_webauthn_rp::Key::Ceremony(Digest::from_bytes(sha(
        challenge,
    ))))
}

struct Conflicting(MemStore<Key, Record>, usize);

const RUNAWAY: usize = 64;

impl Store<Key, Record> for Conflicting {
    type Error = ident_testkit::Fault;

    fn load(&mut self, keys: &[Key], now: UnixTime) -> Result<Rows<Key, Record>, Self::Error> {
        self.0.load(keys, now)
    }

    fn apply(
        &mut self,
        effect: &Effect<Key, Record>,
        _: UnixTime,
    ) -> Result<Result<Receipt, Conflict<Key>>, Self::Error> {
        self.1 += 1;
        if self.1 > RUNAWAY {
            return Err(ident_testkit::Fault::Unguarded);
        }
        Ok(Err(effect.guards().next().map_or_else(
            || Conflict::new(Key::Founded, Failure::Changed),
            |guard| Conflict::new((*guard.key()).clone(), Failure::Changed),
        )))
    }
}

pub(crate) struct World {
    pub(crate) core: Core,
    pub(crate) store: MemStore<Key, Record>,
    pub(crate) e: Seeded,
    pub(crate) account: AccountId,
    browser: BrowserToken,
    device: Authenticator,
    round: u8,
}

pub(crate) type Answer = (Login, Vec<Signal>);

impl World {
    pub(crate) fn new() -> Result<Self, String> {
        Self::registered(true)
    }

    fn registered(uv: bool) -> Result<Self, String> {
        let mut w = Self {
            core: core()?,
            store: MemStore::new(),
            e: seeded(7),
            account: AccountId::from_bytes([7; 16]),
            browser: BrowserToken::generate(&mut seeded(1)),
            device: passkey(3),
            round: 0,
        };
        w.enrol(uv)?;
        w.set(
            Key::Identity(w.account.clone()),
            Row::Identity(ada(Standing::Active, 3)?),
        )?;
        w.set(
            Key::PasskeysOf(w.account.clone()),
            Row::PasskeysOf(vec![w.entry(ID)?]),
        )?;
        Ok(w)
    }

    fn entry(&self, id: &[u8]) -> Result<PasskeyEntry, String> {
        Ok(PasskeyEntry {
            id: ok(CredentialId::from_bytes(id))?,
            label: ok(CredentialLabel::parse("Laptop"))?,
            added: T0,
        })
    }

    pub(crate) fn set(&mut self, key: Key, row: Row) -> Check {
        rig::set(&mut self.store, &mut self.e, key, row, None)
    }

    fn enrol(&mut self, uv: bool) -> Check {
        let rp = ok(super::relying_party(self.core.config()).ok_or("rp"))?;
        let challenge = [1; 32];
        let mut ent = Fixed(challenge.to_vec(), seeded(2));
        let binding = self.browser.binding();
        let entity = UserEntity::new(
            ok(UserHandle::from_stored(self.account.as_bytes()))?,
            ok(UserName::parse("ada"))?,
            ok(DisplayName::parse("Ada"))?,
        );
        let options = RegistrationOptions::new(
            Requirement::Preferred,
            ResidentKey::Preferred,
            ok(Timeout::from_secs(60))?,
        );
        let (_, start) =
            ok(rp.start_registration(&entity, &[], &options, &binding, at(T0), &mut ent))?;
        let start = ok(start.lift(Key::Passkey, |r| Record::from_row(Row::Passkey(r))))?;
        ok(ok(self.store.apply(&start, at(T0)))?)?;
        let made = self.device.create(&challenge, uv);
        let response = ok(RegistrationResponse::new(
            ID,
            &made.client_data,
            &made.attestation_object,
            &[],
        ))?;
        let key = ceremony_key(&challenge);
        let rows = ok(self.store.load(std::slice::from_ref(&key), at(T0)))?;
        let Some(Slot::Row(found)) = rows.get(&key) else {
            return Err("no registration ceremony".into());
        };
        let state = ok(RegistrationCeremony::from_row(found, |r| {
            passkey_of(r.row())
        }))?;
        let verdict = rp
            .finish_registration(state, &response, &binding, &Unknown, at(T0), &mut ent)
            .lift(Key::Passkey, |r| Record::from_row(Row::Passkey(r)));
        let verdict = ok(verdict)?;
        let receipt = ok(ok(self.store.apply(verdict.effect(), at(T0)))?)?;
        ok(ok(verdict.settle(receipt))?)?;
        Ok(())
    }

    pub(crate) fn run<T: 'static>(
        &mut self,
        step: Step<T>,
        e: &mut impl Entropy,
    ) -> Result<(T, Vec<Signal>), String> {
        rig::run(&mut self.store, step, e)
    }

    fn start(&mut self, now: u64) -> Result<[u8; 32], String> {
        self.started(now, 20)
    }

    fn started(&mut self, now: u64, seed: u64) -> Result<[u8; 32], String> {
        self.round += 1;
        let challenge = [10 + self.round; 32];
        let step = self.core.passkey_start(&self.browser, at(now));
        let (answer, signals) = self.run(step, &mut Fixed(challenge.to_vec(), seeded(seed)))?;
        assert_eq!(signals, Vec::<Signal>::new());
        ok(answer)?;
        Ok(challenge)
    }

    fn sign(&mut self, challenge: &[u8], uv: bool) -> Asserted {
        self.device.get(challenge, uv)
    }

    fn respond(&self, signed: &Asserted, id: &[u8]) -> Result<AuthenticationResponse, String> {
        ok(AuthenticationResponse::new(
            id,
            &signed.client_data,
            &signed.authenticator_data,
            &signed.signature,
            Some(self.account.as_bytes()),
        ))
    }

    fn login(
        &mut self,
        response: AuthenticationResponse,
        browser: &BrowserToken,
        now: u64,
    ) -> Result<Answer, String> {
        let step = self.core.login_passkey(response, browser, None, at(now));
        self.run(step, &mut seeded(30))
    }

    fn fresh(&mut self, uv: bool, now: u64) -> Result<(Vec<u8>, AuthenticationResponse), String> {
        let challenge = self.start(now)?;
        let signed = self.sign(&challenge, uv);
        Ok((challenge.to_vec(), self.respond(&signed, ID)?))
    }

    pub(crate) fn rows(&self) -> BTreeMap<Key, Record> {
        self.store.contents(at(T0))
    }

    fn sessions(&self) -> usize {
        self.rows()
            .keys()
            .filter(|key| matches!(key, Key::Session(..)))
            .count()
    }

    fn logins_audited(&self) -> usize {
        self.rows()
            .values()
            .filter(|record| matches!(record.row(), Row::Audit(row) if row.event == AuditEvent::LoggedIn))
            .count()
    }

    fn has(&self, key: &Key) -> bool {
        self.rows().contains_key(key)
    }

    fn credential(&self) -> Result<Credential, String> {
        let key = passkey_key(ident_webauthn_rp::Key::Credential(ok(
            CredentialId::from_bytes(ID),
        )?));
        let record = self.rows().get(&key).cloned().ok_or("no credential row")?;
        let Row::Passkey(ident_webauthn_rp::Record::Credential(found)) = record.row().clone()
        else {
            return Err("not a credential".into());
        };
        Ok(found)
    }

    pub(crate) fn visit(&mut self, login: &LoggedIn, now: u64) -> Result<Visit, String> {
        let step = self.core.visit(login.token(), at(now));
        Ok(self.run(step, &mut seeded(31))?.0)
    }

    pub(crate) fn browser(&self) -> Result<BrowserToken, String> {
        ok(BrowserToken::parse(&format!("{}", self.browser.display())))
    }

    fn remove(&mut self, key: Key) -> Check {
        let rows = ok(self.store.load(std::slice::from_ref(&key), at(T0)))?;
        let Some(Slot::Row(seen)) = rows.get(&key) else {
            return Err(format!("no row at {key:?}"));
        };
        let effect = ok(Effect::builder(&mut self.e)
            .delete(key.clone(), seen)
            .build())?;
        ok(ok(self.store.apply(&effect, at(T0)))?)?;
        Ok(())
    }

    pub(crate) fn another(
        &mut self,
        now: u64,
    ) -> Result<(Vec<u8>, AuthenticationResponse), String> {
        let challenge = self.started(now, 300 + u64::from(self.round))?;
        let signed = self.sign(&challenge, true);
        Ok((challenge.to_vec(), self.respond(&signed, ID)?))
    }

    pub(crate) fn logged(&mut self, started: u64, now: u64) -> Result<LoggedIn, String> {
        let (_, response) = self.another(started)?;
        let browser = self.browser()?;
        let step = self.core.login_passkey(response, &browser, None, at(now));
        let (verdict, signals) = self.run(step, &mut seeded(100 + u64::from(self.round)))?;
        assert_eq!(signals, vec![Signal::Login(Method::Passkey)]);
        ok(verdict)
    }

    pub(crate) fn step_up(
        &mut self,
        token: &SessionToken,
        response: AuthenticationResponse,
        now: u64,
    ) -> Result<Answer, String> {
        let browser = self.browser()?;
        let step = self
            .core
            .step_up_passkey(token, response, &browser, at(now));
        self.run(step, &mut seeded(200 + u64::from(self.round)))
    }

    fn apart(&self) -> BTreeMap<Key, Record> {
        let mut rows = self.rows();
        rows.retain(|key, _| !matches!(key, Key::Passkey(..)));
        rows
    }

    fn rejected(&mut self, response: AuthenticationResponse, now: u64) -> Check {
        let browser = self.browser()?;
        let (verdict, signals) = self.login(response, &browser, now)?;
        assert_eq!(verdict.as_ref().err(), Some(&Refusal::Rejected));
        assert_eq!(signals, vec![Signal::Refused]);
        assert_eq!(self.sessions(), 0);
        Ok(())
    }
}

#[test]
fn a_passkey_login_needs_the_accounts_own_row() -> Check {
    let mut w = World::new()?;
    let (_, response) = w.fresh(true, T0 + 1)?;
    let browser = w.browser()?;
    let (verdict, signals) = w.login(response, &browser, T0 + 2)?;
    let login = wanted(&verdict)?;
    assert_eq!(signals, vec![Signal::Login(Method::Passkey)]);
    let Visit::Session(session) = w.visit(login, T0 + 3)? else {
        return Err("no session".into());
    };
    assert_eq!(session.context().method(), Method::Passkey);
    assert_eq!(session.context().auth_time(), at(T0 + 2));
    assert_eq!(w.logins_audited(), 1);

    let account = w.account.clone();
    for name in [
        "no passkeys row",
        "another credential",
        "disabled",
        "pending",
        "no identity",
    ] {
        let mut w = World::new()?;
        match name {
            "no passkeys row" => w.remove(Key::PasskeysOf(account.clone()))?,
            "another credential" => {
                let other = w.entry(b"another-credential")?;
                w.set(
                    Key::PasskeysOf(account.clone()),
                    Row::PasskeysOf(vec![other]),
                )?;
            }
            "disabled" => w.set(
                Key::Identity(account.clone()),
                Row::Identity(ada(Standing::Disabled, 3)?),
            )?,
            "pending" => w.set(
                Key::Identity(account.clone()),
                Row::Identity(ada(Standing::Pending, 3)?),
            )?,
            _ => w.remove(Key::Identity(account.clone()))?,
        }
        let (_, response) = w.fresh(true, T0 + 1)?;
        w.rejected(response, T0 + 2)?;
    }
    Ok(())
}

#[test]
fn user_verification_is_required() -> Check {
    let mut w = World::new()?;
    let (_, response) = w.fresh(false, T0 + 1)?;
    w.rejected(response, T0 + 2)?;
    let mut w = World::registered(false)?;
    let before = w.credential()?.uv_initialized();
    let (_, response) = w.fresh(true, T0 + 1)?;
    w.rejected(response, T0 + 2)?;
    assert_eq!(w.credential()?.uv_initialized(), before);
    Ok(())
}

#[test]
fn a_counter_that_does_not_rise_is_rejected_and_spends_only_the_ceremony() -> Check {
    for (case, count) in [("stands still", 1), ("goes back", 0)] {
        let mut w = World::new()?;
        w.logged(T0 + 1, T0 + 2)?;
        w.logged(T0 + 2, T0 + 3)?;
        assert_eq!(w.device.count, 2);
        w.device.count = count;
        let (challenge, response) = w.fresh(true, T0 + 4)?;
        let mut before = w.rows();
        assert!(before.remove(&ceremony_key(&challenge)).is_some());
        let browser = w.browser()?;
        let (verdict, signals) = w.login(response, &browser, T0 + 5)?;
        assert_eq!(verdict.as_ref().err(), Some(&Refusal::Rejected), "{case}");
        assert_eq!(signals, vec![Signal::Refused], "{case}");
        assert_eq!(w.rows(), before, "{case}");
    }
    Ok(())
}

#[test]
fn a_ceremony_is_of_one_browser_unexpired_and_once() -> Check {
    let mut w = World::new()?;
    let other = BrowserToken::generate(&mut seeded(2));
    let (challenge, response) = w.fresh(true, T0 + 1)?;
    let (verdict, signals) = w.login(response, &other, T0 + 2)?;
    assert_eq!(verdict.as_ref().err(), Some(&Refusal::Rejected));
    assert_eq!(signals, vec![Signal::Refused]);
    assert!(!w.has(&ceremony_key(&challenge)));
    let secs = u64::from(PASSKEY_CEREMONY_SECS);
    for (now, live) in [(T0 + 1 + secs - 1, true), (T0 + 1 + secs, false)] {
        let mut w = World::new()?;
        let (_, response) = w.fresh(true, T0 + 1)?;
        let browser = w.browser()?;
        let (verdict, _) = w.login(response, &browser, now)?;
        if live {
            wanted(&verdict)?;
        } else {
            assert_eq!(verdict.as_ref().err(), Some(&Refusal::Rejected), "at {now}");
        }
    }
    let mut w = World::new()?;
    let challenge = w.start(T0 + 1)?;
    let signed = w.sign(&challenge, true);
    let browser = w.browser()?;
    let (first, _) = w.login(w.respond(&signed, ID)?, &browser, T0 + 2)?;
    wanted(&first)?;
    let (again, signals) = w.login(w.respond(&signed, ID)?, &browser, T0 + 3)?;
    assert_eq!(again.as_ref().err(), Some(&Refusal::Rejected));
    assert_eq!(signals, vec![Signal::Refused]);
    assert_eq!(w.sessions(), 1);
    Ok(())
}

fn raced_twice(w: &World, signed: &Asserted, id: &[u8], now: UnixTime) -> Result<usize, String> {
    let browser = w.browser()?;
    let start = w.store.clone();
    let step = || match w.respond(signed, id) {
        Ok(response) => w.core.login_passkey(response, &browser, None, now),
        Err(_) => Step::Done(finished(Err(Refusal::Busy))),
    };
    let (one, two) = (deciding(4, &step), deciding(5, &step));
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&one, &two];
    Ok(race(&start, &ops, now))
}

#[test]
fn an_unknown_credential_or_a_bad_signature_is_rejected_alike() -> Check {
    let mut answers = Vec::new();
    for case in [
        "an unknown credential",
        "another key",
        "flipped authenticator data",
    ] {
        let mut w = World::new()?;
        let challenge = w.start(T0 + 1)?;
        let mut signed = w.sign(&challenge, true);
        let mut id: &[u8] = ID;
        match case {
            "an unknown credential" => id = b"no-such-credential",
            "another key" => {
                signed = w.device.get_signed_by(&passkey(4), &challenge, true);
            }
            _ => {
                if let Some(last) = signed.authenticator_data.last_mut() {
                    *last ^= 1;
                }
            }
        }
        assert_eq!(raced_twice(&w, &signed, id, at(T0 + 2))?, 2, "{case}");
        let response = w.respond(&signed, id)?;
        let browser = w.browser()?;
        let (verdict, signals) = w.login(response, &browser, T0 + 2)?;
        assert!(!w.has(&ceremony_key(&challenge)), "{case}");
        assert_eq!(w.sessions(), 0, "{case}");
        answers.push((verdict.err(), signals));
    }
    let alike = (Some(Refusal::Rejected), vec![Signal::Refused]);
    for answer in &answers {
        assert_eq!(answer, &alike);
    }
    Ok(())
}

#[test]
fn a_passkey_login_or_step_up_resets_the_attempt_row_and_a_refused_one_does_not() -> Check {
    let mut w = World::new()?;
    let key = super::attempts_key(&w.account);
    let bytes = [1, 0, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0, 1];
    let row = Row::Factor(ok(ident_factor::Record::decode(&bytes))?);
    w.set(key.clone(), row.clone())?;
    let (_, response) = w.fresh(false, T0 + 1)?;
    let browser = w.browser()?;
    let refused = w.login(response, &browser, T0 + 2)?;
    assert_eq!(refused.0.err(), Some(Refusal::Rejected));
    assert!(w.has(&key));
    let login = w.logged(T0 + 1, T0 + 2)?;
    assert!(!w.has(&key));
    w.set(key.clone(), row)?;
    let (_, response) = w.another(T0 + 3)?;
    ok(w.step_up(login.token(), response, T0 + 4)?.0)?;
    assert!(!w.has(&key));
    Ok(())
}

#[test]
fn a_passkey_login_in_another_browser_is_told_by_mail() -> Check {
    let mut w = World::new()?;
    w.logged(T0 + 1, T0 + 2)?;
    for (told, now) in [(1, T0 + 3), (0, T0 + 5)] {
        w.browser = BrowserToken::generate(&mut seeded(2));
        let (_, response) = w.another(now)?;
        let step = w
            .core
            .login_passkey(response, &w.browser, None, at(now + 1));
        let outcome = ok(step.drive(&mut w.store, &mut |_| None, &mut seeded(now)))?;
        let mails = outcome.followups().iter().filter(|followup| {
            matches!(followup, Followup::Mail(mail) if mail.template() == MailTemplate::NewBrowser)
        });
        assert_eq!(mails.count(), told);
        assert_eq!(outcome.followups().len(), told);
        ok(outcome.into_parts().0)?;
    }
    Ok(())
}

#[test]
fn a_passkey_removed_before_the_commit_logs_nobody_in() -> Check {
    let w = World::new()?;
    let start = w.store.clone();
    let now = at(T0 + 2);
    let account = w.account.clone();
    let credential = ok(CredentialId::from_bytes(ID))?;
    let login = deciding(4, || {
        Step::Load(account_step(
            account.clone(),
            credential.clone(),
            None,
            Digest::from_bytes([0xb0; 32]),
            None,
            SessionBounds::STANDARD,
            now,
        ))
    });
    let listed = Key::PasskeysOf(account.clone());
    let other = w.entry(b"another-credential")?;
    let remove = |store: &mut MemStore<Key, Record>, e: &mut Seeded| -> Option<Held> {
        let rows = store.load(std::slice::from_ref(&listed), now).ok()?;
        let Some(Slot::Row(seen)) = rows.get(&listed) else {
            return None;
        };
        let left = Record::from_row(Row::PasskeysOf(vec![other.clone()]));
        Some(Held(Box::new(Effect::updated(
            e,
            listed.clone(),
            seen,
            left,
            None,
        ))))
    };
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&login, &remove];
    assert_eq!(race(&start, &ops, now), 1);

    let mut after = start.clone();
    let removal = remove(&mut after, &mut seeded(0)).ok_or("no removal")?;
    ok(ok(after.apply(removal.0.lent(), now))?)?;
    let again = until_done(
        &mut after,
        Step::Load(account_step(
            account.clone(),
            credential.clone(),
            None,
            Digest::from_bytes([0xb0; 32]),
            None,
            SessionBounds::STANDARD,
            now,
        )),
    )?;
    assert_eq!(again.verdict().as_ref().err(), Some(&Refusal::Rejected));
    assert_eq!(again.signals(), [Signal::Refused]);
    assert!(
        after
            .contents(now)
            .keys()
            .all(|key| !matches!(key, Key::Session(..)))
    );
    Ok(())
}

#[test]
fn a_start_writes_one_ceremony_that_expires() -> Check {
    let mut w = World::new()?;
    let now = at(T0 + 1);
    let slot = Key::Passkey(ident_webauthn_rp::Key::Ceremony(
        w.browser.binding().digest(),
    ));
    let mut e = seeded(9);
    let mut ceremonies = Vec::new();
    for _ in 0..2 {
        let Step::Load(load) = w.core.passkey_start(&w.browser, now) else {
            return Err("not a load".into());
        };
        assert_eq!(load.domain(), &Domain::Passkeys);
        assert_eq!(load.keys(), std::slice::from_ref(&slot));
        let rows = ok(w.store.load(load.keys(), load.now()))?;
        let Step::Commit(commit) = load.resume(rows, &mut e) else {
            return Err("not a commit".into());
        };
        assert_eq!(commit.domain(), &Domain::Passkeys);
        let effect = commit.effect();
        let puts: Vec<_> = effect.puts().collect();
        let [(key, record, expiry)] = puts.as_slice() else {
            return Err(format!("{} puts", puts.len()));
        };
        assert!(matches!(
            key,
            Key::Passkey(ident_webauthn_rp::Key::Ceremony(_))
        ));
        assert!(matches!(
            record.row(),
            Row::Passkey(ident_webauthn_rp::Record::Authentication(_))
        ));
        assert_eq!(
            *expiry,
            Some(now.saturating_add(u64::from(PASSKEY_CEREMONY_SECS)))
        );
        assert_eq!(effect.deletes().count(), 0);
        let guards: Vec<_> = effect.guards().collect();
        assert_eq!(guards.len(), 2);
        assert!(guards.contains(&Guard::Absent(key)));
        assert!(guards.contains(&Guard::Absent(&slot)));
        ceremonies.push((*key).clone());
        let receipt = ok(ok(w.store.apply(effect, now))?)?;
        let Step::Done(outcome) = commit.resume(Ok(receipt)) else {
            return Err("not done".into());
        };
        let Ok(challenge) = outcome.verdict() else {
            return Err("the start was refused".into());
        };
        assert!(format!("{:?}", challenge.options()).contains("Required"));
        assert_eq!(outcome.signals(), []);
        assert_eq!(outcome.followups().len(), 0);
        assert!(!w.has(&slot));
    }
    assert_eq!(ceremonies.len(), 2);
    assert_ne!(ceremonies.first(), ceremonies.get(1));
    assert!(ceremonies.iter().all(|key| w.has(key)));

    w.set(slot.clone(), Row::PasskeysOf(Vec::new()))?;
    let before = w.rows();
    let step = w.core.passkey_start(&w.browser, now);
    let (verdict, signals) = w.run(step, &mut seeded(3))?;
    assert_eq!(verdict.err(), Some(Refusal::Busy));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.rows(), before);
    Ok(())
}

#[test]
fn an_unreadable_account_row_answers_busy_and_makes_no_session() -> Check {
    let mut w = World::new()?;
    let listed = Key::PasskeysOf(w.account.clone());
    w.set(listed, Row::Identity(ada(Standing::Active, 3)?))?;
    let (_, response) = w.fresh(true, T0 + 1)?;
    let browser = w.browser()?;
    let (verdict, signals) = w.login(response, &browser, T0 + 2)?;
    assert_eq!(verdict.err(), Some(Refusal::Busy));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.sessions(), 0);
    Ok(())
}

#[test]
fn contention_answers_busy_and_writes_nothing() -> Check {
    let mut w = World::new()?;
    let (_, response) = w.fresh(true, T0 + 1)?;
    let before = w.rows();
    let mut store = Conflicting(w.store.clone(), 0);
    let started = w.core.passkey_start(&w.browser, at(T0 + 2));
    let (verdict, followups, signals) =
        ok(started.drive(&mut store, &mut |_: &BreachRange| None, &mut seeded(5)))?.into_parts();
    assert_eq!(verdict.err(), Some(Refusal::Busy));
    assert_eq!((followups.len(), signals), (0, Vec::new()));
    let login = w.core.login_passkey(response, &w.browser, None, at(T0 + 2));
    let (verdict, followups, signals) =
        ok(login.drive(&mut store, &mut |_: &BreachRange| None, &mut seeded(6)))?.into_parts();
    assert_eq!(verdict.err(), Some(Refusal::Busy));
    assert_eq!((followups.len(), signals), (0, Vec::new()));
    assert_eq!(store.0.contents(at(T0)), before);
    Ok(())
}

#[test]
fn a_step_up_rotates_the_secret_and_keeps_the_sid() -> Check {
    let mut w = World::new()?;
    let first = w.logged(T0 + 1, T0 + 2)?;
    let second = w.logged(T0 + 2, T0 + 3)?;
    let account = w.account.clone();
    let challenge = w.started(T0 + 100, 400)?;
    let signed = w.sign(&challenge, true);
    let response = w.respond(&signed, ID)?;
    let earlier = SessionRow {
        id: first.context().session().clone(),
        method: Method::PasswordTotp,
        created: T0 + 2,
        auth_time: T0 + 2,
        last_seen: T0 + 2,
        epoch: 3,
        made: None,
    };
    w.set(first.token().key(), Row::Session(earlier))?;
    let before = w.rows();
    let head = Key::AuditHead(account.clone());
    assert_eq!(
        before.get(&head),
        Some(&Record::from_row(Row::AuditHead(2)))
    );

    let (verdict, signals) = w.step_up(first.token(), response, T0 + 101)?;
    let up = wanted(&verdict)?;
    assert_eq!(signals, vec![Signal::Login(Method::Passkey)]);
    let id = first.context().session().clone();
    let context = up.context();
    assert_eq!(context.account(), &account);
    assert_eq!(context.session(), &id);
    assert_eq!(context.epoch(), first.context().epoch());
    assert_eq!(context.auth_time(), at(T0 + 101));
    assert_eq!(context.method(), Method::Passkey);
    assert_ne!(
        up.token().display().to_string(),
        first.token().display().to_string()
    );

    let after = w.rows();
    let (old, new, kept) = (first.token().key(), up.token().key(), second.token().key());
    assert!(!after.contains_key(&old));
    let stored = SessionRow {
        id: id.clone(),
        method: Method::Passkey,
        created: T0 + 2,
        auth_time: T0 + 101,
        last_seen: T0 + 101,
        epoch: 3,
        made: None,
    };
    assert_eq!(
        after.get(&new),
        Some(&Record::from_row(Row::Session(stored)))
    );
    assert_eq!(w.sessions(), 2);
    assert!(after.contains_key(&kept));
    assert_eq!(after.get(&kept), before.get(&kept));
    let entries = vec![
        SessionEntry {
            id: id.clone(),
            secret: up.token().digest(),
            last_seen: T0 + 101,
        },
        SessionEntry {
            id: second.context().session().clone(),
            secret: second.token().digest(),
            last_seen: T0 + 3,
        },
    ];
    assert_eq!(
        after.get(&Key::Sessions(account.clone())),
        Some(&Record::from_row(Row::Sessions(entries)))
    );
    for key in [
        Key::Identity(account.clone()),
        Key::PasskeysOf(account.clone()),
    ] {
        assert!(after.contains_key(&key));
        assert_eq!(after.get(&key), before.get(&key));
    }
    let audited = AuditRow {
        at: T0 + 101,
        event: AuditEvent::SteppedUp,
        actor: Some(account.clone()),
        session: Some(id),
        client: None,
    };
    assert_eq!(
        after.get(&Key::Audit(account.clone(), 2)),
        Some(&Record::from_row(Row::Audit(audited)))
    );
    assert_eq!(after.get(&head), Some(&Record::from_row(Row::AuditHead(3))));
    assert_eq!(w.logins_audited(), 2);

    assert!(matches!(w.visit(&first, T0 + 102)?, Visit::Anonymous));
    let Visit::Session(seen) = w.visit(up, T0 + 102)? else {
        return Err("the new cookie has no session".into());
    };
    assert_eq!(seen.context().auth_time(), at(T0 + 101));

    let again = w.respond(&signed, ID)?;
    let settled = w.rows();
    let (verdict, signals) = w.step_up(up.token(), again, T0 + 103)?;
    assert_eq!(verdict.err(), Some(Refusal::Rejected));
    assert_eq!(signals, vec![Signal::Refused]);
    assert_eq!(w.rows(), settled);

    let Visit::Session(late) = w.visit(up, T0 + 101 + SESSION_IDLE_SECS - 1)? else {
        return Err("the idle bound did not restart".into());
    };
    assert_eq!(late.context().auth_time(), at(T0 + 101));
    Ok(())
}

#[test]
fn a_step_up_needs_its_own_live_session() -> Check {
    let mut w = World::new()?;
    let _own = w.logged(T0 + 1, T0 + 2)?;
    let other = AccountId::from_bytes([8; 16]);
    let planted = SessionToken::mint(other.clone(), &mut seeded(50));
    let row = SessionRow {
        id: SessionId::from_bytes([9; 16]),
        method: Method::Passkey,
        created: T0 + 2,
        auth_time: T0 + 2,
        last_seen: T0 + 2,
        epoch: 3,
        made: None,
    };
    w.set(
        Key::Identity(other.clone()),
        Row::Identity(ada(Standing::Active, 3)?),
    )?;
    w.set(
        Key::PasskeysOf(other.clone()),
        Row::PasskeysOf(vec![w.entry(ID)?]),
    )?;
    rig::plant(&mut w.store, &mut w.e, &planted, row, None)?;
    let (challenge, response) = w.another(T0 + 3)?;
    let before = w.apart();
    let (verdict, signals) = w.step_up(&planted, response, T0 + 4)?;
    assert_eq!(verdict.err(), Some(Refusal::Rejected));
    assert_eq!(signals, vec![Signal::Refused]);
    assert_eq!(w.apart(), before);
    assert!(!w.has(&ceremony_key(&challenge)));

    for case in ["logout", "next epoch", "disabled", "idle bound"] {
        let mut w = World::new()?;
        let login = w.logged(T0 + 1, T0 + 2)?;
        let account = w.account.clone();
        let mut now = T0 + 4;
        let mut started = T0 + 3;
        match case {
            "logout" => {
                let step = w.core.logout(login.token(), at(T0 + 3));
                let (done, _) = w.run(step, &mut seeded(33))?;
                ok(done)?;
            }
            "next epoch" => {
                let raised = Identity {
                    epoch: 4,
                    ..ada(Standing::Active, 3)?
                };
                w.set(Key::Identity(account.clone()), Row::Identity(raised))?;
            }
            "disabled" => w.set(
                Key::Identity(account.clone()),
                Row::Identity(ada(Standing::Disabled, 3)?),
            )?,
            _ => {
                now = T0 + 2 + SESSION_IDLE_SECS;
                started = now - 1;
            }
        }
        let (challenge, response) = w.another(started)?;
        let before = w.apart();
        let (verdict, signals) = w.step_up(login.token(), response, now)?;
        assert_eq!(verdict.err(), Some(Refusal::Anonymous), "{case}");
        assert_eq!(signals, Vec::<Signal>::new(), "{case}");
        assert_eq!(w.apart(), before, "{case}");
        assert!(!w.has(&ceremony_key(&challenge)), "{case}");
    }

    let mut w = World::new()?;
    let login = w.logged(T0 + 1, T0 + 2)?;
    let account = w.account.clone();
    let (_, response) = w.another(T0 + 3)?;
    let unlisted = w.entry(b"another-credential")?;
    w.set(Key::PasskeysOf(account), Row::PasskeysOf(vec![unlisted]))?;
    let before = w.apart();
    let (verdict, signals) = w.step_up(login.token(), response, T0 + 4)?;
    assert_eq!(verdict.err(), Some(Refusal::Rejected));
    assert_eq!(signals, vec![Signal::Refused]);
    assert_eq!(w.apart(), before);
    assert!(matches!(w.visit(&login, T0 + 5)?, Visit::Session(_)));
    Ok(())
}

#[test]
fn a_login_and_a_step_up_take_the_deployments_bounds() -> Check {
    const DAY: u64 = 86_400;
    let bounds = ok(SessionBounds::builder()
        .passkey_absolute(90 * DAY)
        .passkey_idle(80 * DAY)
        .build())?;
    let mut w = World::new()?;
    w.core = deployed(bounds)?;
    let login = w.logged(T0 + 1, T0 + 2)?;
    assert_eq!(login.absolute(), 90 * DAY);
    let stepped = T0 + 2 + 80 * DAY - 1;
    let (_, response) = w.another(stepped - 1)?;
    let (verdict, signals) = w.step_up(login.token(), response, stepped)?;
    let up = wanted(&verdict)?;
    assert_eq!(signals, vec![Signal::Login(Method::Passkey)]);
    assert_eq!(up.absolute(), 90 * DAY);
    let Visit::Session(late) = w.visit(up, stepped + 80 * DAY - 1)? else {
        return Err("the step-up did not take the idle bound".into());
    };
    assert_eq!(late.context().session(), login.context().session());
    assert_eq!(late.context().auth_time(), at(stepped));
    let Visit::Session(last) = w.visit(up, stepped + 90 * DAY - 1)? else {
        return Err("the step-up did not take the absolute bound".into());
    };
    assert_eq!(last.context().auth_time(), at(stepped));
    assert!(matches!(w.visit(up, stepped + 90 * DAY)?, Visit::Anonymous));

    let mut w = World::new()?;
    w.core = deployed(bounds)?;
    let login = w.logged(T0 + 1, T0 + 2)?;
    let lowered = ok(SessionBounds::builder()
        .passkey_idle(SESSION_MIN_SECS)
        .build())?;
    w.core = deployed(lowered)?;
    let now = T0 + 2 + SESSION_MIN_SECS;
    let (_, response) = w.another(now - 1)?;
    let before = w.apart();
    let (verdict, signals) = w.step_up(login.token(), response, now)?;
    assert_eq!(verdict.err(), Some(Refusal::Anonymous));
    assert_eq!(signals, Vec::<Signal>::new());
    assert_eq!(w.apart(), before);
    Ok(())
}

#[test]
fn two_step_ups_of_one_session_rotate_once() -> Check {
    let mut w = World::new()?;
    let login = w.logged(T0 + 1, T0 + 2)?;
    let start = w.store.clone();
    let now = at(T0 + 101);
    let account = w.account.clone();
    let caller = Caller::of(login.token(), SessionBounds::STANDARD);
    let credential = ok(CredentialId::from_bytes(ID))?;
    let step = || {
        Step::Load(account_step(
            account.clone(),
            credential.clone(),
            Some(caller.clone()),
            Digest::from_bytes([0xb0; 32]),
            None,
            SessionBounds::STANDARD,
            now,
        ))
    };
    let (one, two) = (deciding(4, &step), deciding(5, &step));
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&one, &two];
    assert_eq!(race(&start, &ops, now), 2);

    let mut after = start.clone();
    let winner = one(&mut after, &mut seeded(0)).ok_or("no commit")?;
    let effect = winner.0.lent();
    let old = login.token().key();
    assert_eq!(effect.deletes().collect::<Vec<_>>(), vec![&old]);
    let puts: Vec<_> = effect.puts().collect();
    let renewed: Vec<_> = puts
        .iter()
        .filter(|(key, _, _)| matches!(key, Key::Session(..)))
        .collect();
    let [(new, _, expiry)] = renewed.as_slice() else {
        return Err(format!("{} session puts", renewed.len()));
    };
    assert_ne!(*new, &old);
    assert_eq!(*expiry, Some(now.saturating_add(SESSION_IDLE_SECS)));
    let mut expiring: Vec<_> = puts
        .iter()
        .filter(|(_, _, expiry)| expiry.is_some())
        .map(|(key, _, _)| (*key).clone())
        .collect();
    expiring.sort();
    assert_eq!(expiring.len(), 2);
    assert!(expiring.contains(new));
    assert!(expiring.iter().any(|key| matches!(key, Key::Audit(..))));
    ok(ok(after.apply(effect, now))?)?;

    let again = until_done(&mut after, step())?;
    assert_eq!(again.verdict().as_ref().err(), Some(&Refusal::Anonymous));
    assert_eq!(again.signals(), []);
    let sessions = after
        .contents(now)
        .keys()
        .filter(|key| matches!(key, Key::Session(..)))
        .count();
    assert_eq!(sessions, 1);
    Ok(())
}
