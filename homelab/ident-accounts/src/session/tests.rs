use std::collections::BTreeMap;

use ident_base::{Conflict, Digest, Effect, Failure, Receipt, Rows, Slot, Store, UnixTime};
use ident_testkit::{Decide, Fault, MemStore, Seeded, race, seeded};
use ident_webauthn_rp::CredentialId;

use super::{
    AuthnContext, Caller, Entrance, Epoch, Freshness, LoggedIn, Method, Opener, Session,
    SessionInfo, Visit, ask, begin, busy, done, finished, renew,
};

use crate::audit::AuditEvent;
use crate::bounds::SessionBounds;
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, BrowserName, CredentialLabel, FullName, Role, SessionId, Standing};
use crate::rig::{self, Held, T0, ada as identity, at, deciding, deployed, ok};
use crate::step::{BreachRange, Load, Next, Outcome, Step};
use crate::store::{AuditRow, Domain, Key, Made, Record, Row, SessionEntry, SessionRow};
use crate::token::{BrowserToken, SessionToken};
use crate::{
    AUDIT_SECS, FRESH_SECS, MAX_SESSIONS, SESSION_ABSOLUTE_SECS, SESSION_IDLE_SECS,
    SESSION_MIN_SECS, SESSION_TOUCH_SECS,
};

type Check = Result<(), String>;
type Login = Result<LoggedIn, Refusal>;

const DAY: u64 = 86_400;

fn sid(n: u8) -> SessionId {
    SessionId::from_bytes([n; 16])
}

fn core() -> Result<Core, String> {
    deployed(SessionBounds::STANDARD)
}

fn household() -> Result<SessionBounds, String> {
    ok(SessionBounds::builder()
        .passkey_absolute(90 * DAY)
        .passkey_idle(90 * DAY)
        .pair_absolute(3 * DAY)
        .pair_idle(2 * DAY)
        .build())
}

fn strict() -> Result<SessionBounds, String> {
    ok(SessionBounds::builder()
        .passkey_absolute(DAY)
        .passkey_idle(SESSION_MIN_SECS)
        .build())
}

fn row(id: u8, auth: u64, last: u64, epoch: u64) -> SessionRow {
    SessionRow {
        id: sid(id),
        method: Method::Passkey,
        created: auth,
        auth_time: auth,
        last_seen: last,
        epoch,
        made: None,
    }
}

fn settle<T>(outcome: Outcome<T>) -> Result<T, String> {
    let (verdict, followups, signals) = outcome.into_parts();
    if followups.is_empty() && signals.is_empty() {
        Ok(verdict)
    } else {
        Err(format!("followups {followups:?}, signals {signals:?}"))
    }
}

/// Refusals past which a retry loop counts as endless.
const RUNAWAY: usize = 64;

struct Probe {
    inner: MemStore<Key, Record>,
    applies: usize,
    refuse: bool,
    refused: usize,
    corrupt: Vec<Key>,
}

impl Store<Key, Record> for Probe {
    type Error = Fault;

    fn load(&mut self, keys: &[Key], now: UnixTime) -> Result<Rows<Key, Record>, Fault> {
        let mut rows = self.inner.load(keys, now)?;
        for key in keys.iter().filter(|key| self.corrupt.contains(key)) {
            rows.corrupt(key.clone());
        }
        Ok(rows)
    }

    fn apply(
        &mut self,
        effect: &Effect<Key, Record>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<Key>>, Fault> {
        self.applies += 1;
        match effect.guards().next() {
            Some(guard) if self.refuse => {
                self.refused += 1;
                if self.refused > RUNAWAY {
                    return Err(Fault::Unguarded);
                }
                Ok(Err(Conflict::new((*guard.key()).clone(), Failure::Changed)))
            }
            _ => self.inner.apply(effect, now),
        }
    }
}

struct World {
    core: Core,
    store: Probe,
    e: Seeded,
    account: AccountId,
}

impl World {
    fn new(standing: Standing, epoch: u64) -> Result<Self, String> {
        let mut world = Self {
            core: core()?,
            store: Probe {
                inner: MemStore::new(),
                applies: 0,
                refuse: false,
                refused: 0,
                corrupt: Vec::new(),
            },
            e: seeded(7),
            account: AccountId::from_bytes([7; 16]),
        };
        world.set(
            Key::Identity(world.account.clone()),
            Row::Identity(identity(standing, epoch)?),
            None,
        )?;
        Ok(world)
    }

    fn under(bounds: SessionBounds) -> Result<Self, String> {
        let mut world = Self::new(Standing::Active, 3)?;
        world.core = deployed(bounds)?;
        Ok(world)
    }

    fn set(&mut self, key: Key, row: Row, expires: Option<UnixTime>) -> Check {
        rig::set(&mut self.store.inner, &mut self.e, key, row, expires)
    }

    fn run<T: 'static>(&mut self, step: Step<T>) -> Result<T, String> {
        let outcome = ok(step.drive(&mut self.store, &mut |_: &BreachRange| None, &mut self.e))?;
        settle(outcome)
    }

    fn plant(
        &mut self,
        session: SessionRow,
        listed: bool,
        expires: Option<UnixTime>,
    ) -> Result<SessionToken, String> {
        let token = SessionToken::mint(self.account.clone(), &mut self.e);
        if listed {
            rig::plant(&mut self.store.inner, &mut self.e, &token, session, expires)?;
        } else {
            self.set(token.key(), Row::Session(session), expires)?;
            let index = Key::Sessions(self.account.clone());
            self.set(index, Row::Sessions(self.index()), None)?;
        }
        Ok(token)
    }

    fn disable(&mut self, standing: Standing, epoch: u64) -> Check {
        self.set(
            Key::Identity(self.account.clone()),
            Row::Identity(identity(standing, epoch)?),
            None,
        )
    }

    fn rows(&self) -> BTreeMap<Key, Record> {
        self.store.inner.contents(at(T0))
    }

    fn row_at(&self, key: &Key) -> Option<Row> {
        self.rows().get(key).map(|record| record.row().clone())
    }

    fn index(&self) -> Vec<SessionEntry> {
        match self.row_at(&Key::Sessions(self.account.clone())) {
            Some(Row::Sessions(entries)) => entries,
            _ => Vec::new(),
        }
    }

    fn stored(&self, token: &SessionToken) -> Option<SessionRow> {
        match self.row_at(&token.key()) {
            Some(Row::Session(row)) => Some(row),
            _ => None,
        }
    }

    fn audit(&self) -> Vec<AuditRow> {
        self.rows()
            .into_iter()
            .filter_map(|(key, record)| match (key, record.row()) {
                (Key::Audit(..), Row::Audit(row)) => Some(row.clone()),
                _ => None,
            })
            .collect()
    }

    fn present(&mut self, key: &Key, now: u64) -> Result<bool, String> {
        let rows = ok(self.store.inner.load(std::slice::from_ref(key), at(now)))?;
        Ok(matches!(rows.get(key), Some(Slot::Row(_))))
    }

    fn try_login(&mut self, method: Method, now: u64) -> Result<Login, String> {
        let step = login_step(
            &self.account,
            made(method)?,
            self.core.config().sessions(),
            at(now),
        );
        self.run(step)
    }

    fn login(&mut self, method: Method, now: u64) -> Result<LoggedIn, String> {
        ok(self.try_login(method, now)?)
    }

    fn step_up(
        &mut self,
        token: &SessionToken,
        method: Method,
        now: u64,
    ) -> Result<LoggedIn, String> {
        let caller = Caller::of(token, self.core.config().sessions());
        let keys = vec![
            caller.identity(),
            caller.row.clone(),
            caller.index(),
            caller.head(),
            caller.untold(),
            super::attempts_key(&caller.account),
        ];
        let now = at(now);
        let step = Step::Load(ask(
            &caller,
            keys,
            now,
            busy,
            move |rows, own, mut e| match renew(rows, own, method, now, &mut e, |login, _| login) {
                Ok(pending) => Next::hold(Domain::Account(own.account.clone()), pending, answered),
                Err(refusal) => done(Err(refusal)),
            },
        ));
        ok(self.run(step)?)
    }

    fn visit(&mut self, token: &SessionToken, now: u64) -> Result<Visit, String> {
        let step = self.core.visit(token, at(now));
        self.run(step)
    }

    fn seen(&mut self, token: &SessionToken, now: u64) -> Result<Option<Session>, String> {
        match self.visit(token, now)? {
            Visit::Session(session) => Ok(Some(session)),
            Visit::Anonymous => Ok(None),
            Visit::Busy => Err("busy".into()),
        }
    }

    fn logout(&mut self, token: &SessionToken, now: u64) -> Result<Result<(), Refusal>, String> {
        let step = self.core.logout(token, at(now));
        self.run(step)
    }

    fn sessions(
        &mut self,
        token: &SessionToken,
        now: u64,
    ) -> Result<Result<Vec<SessionInfo>, Refusal>, String> {
        let step = self.core.sessions(token, at(now));
        self.run(step)
    }

    fn revoke(
        &mut self,
        token: &SessionToken,
        target: &SessionId,
        now: u64,
    ) -> Result<Result<(), Refusal>, String> {
        let step = self.core.session_revoke(token, target, at(now));
        self.run(step)
    }

    fn end(&mut self, token: &SessionToken, now: u64) -> Result<Result<(), Refusal>, String> {
        let step = self.core.sessions_end(token, at(now));
        self.run(step)
    }
}

fn answered(login: LoggedIn) -> Step<Login> {
    Step::Done(finished(Ok(login)))
}

fn made(method: Method) -> Result<Made, String> {
    Ok(Made {
        opener: match method {
            Method::Passkey => Opener::Passkey(ok(CredentialId::from_bytes(b"key"))?),
            Method::PasswordTotp => Opener::Pair,
        },
        browser: Some(ok(BrowserName::parse("Firefox on Linux"))?),
    })
}

fn login_step(
    account: &AccountId,
    made: Made,
    bounds: SessionBounds,
    now: UnixTime,
) -> Step<Login> {
    let account = account.clone();
    let keys = vec![
        Key::Identity(account.clone()),
        Key::Sessions(account.clone()),
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account.clone()),
        super::attempts_key(&account),
    ];
    Step::Load(Load::new(
        Domain::Account(account.clone()),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, mut e| {
            let entrance = Entrance {
                account: &account,
                made: made.clone(),
                browser: Digest::from_bytes([0xb0; 32]),
                bounds: &bounds,
                now,
            };
            match begin(rows, entrance, &mut e, |login, _| login) {
                Ok(pending) => Next::hold(Domain::Account(account.clone()), pending, answered),
                Err(refusal) => done(Err(refusal)),
            }
        },
    ))
}

type Listed = (SessionId, u64, u64, u64, Method);

fn infos(list: Vec<SessionInfo>) -> Vec<Listed> {
    list.into_iter()
        .map(|i| {
            (
                i.id().clone(),
                i.created().secs(),
                i.auth_time().secs(),
                i.last_seen().secs(),
                i.method(),
            )
        })
        .collect()
}

fn who(seen: Option<Session>) -> Option<(SessionId, u64, Method, u64)> {
    seen.map(|s| {
        (
            s.id().clone(),
            s.context().auth_time().secs(),
            s.context().method(),
            s.context().epoch().get(),
        )
    })
}

#[test]
fn each_bound_and_its_neighbour() -> Check {
    for (now, live) in [
        (T0 + SESSION_ABSOLUTE_SECS - 1, true),
        (T0 + SESSION_ABSOLUTE_SECS, false),
    ] {
        let mut w = World::new(Standing::Active, 3)?;
        let token = w.plant(row(1, T0, now, 3), true, None)?;
        let want = live.then(|| (sid(1), T0, Method::Passkey, 3));
        assert_eq!(who(w.seen(&token, now)?), want, "absolute bound at {now}");
        assert_eq!(w.store.applies, 0);
    }
    for (now, live) in [
        (T0 + SESSION_IDLE_SECS - 1, true),
        (T0 + SESSION_IDLE_SECS, false),
    ] {
        let mut w = World::new(Standing::Active, 3)?;
        let token = w.plant(row(1, T0, T0, 3), true, None)?;
        let want = live.then(|| (sid(1), T0, Method::Passkey, 3));
        assert_eq!(who(w.seen(&token, now)?), want, "idle bound at {now}");
    }
    for (standing, live) in [
        (Standing::Active, true),
        (Standing::Disabled, false),
        (Standing::Pending, false),
    ] {
        let mut w = World::new(standing, 3)?;
        let token = w.plant(row(1, T0, T0, 3), true, None)?;
        let want = live.then(|| (sid(1), T0, Method::Passkey, 3));
        assert_eq!(who(w.seen(&token, T0 + 1)?), want, "{standing:?}");
    }
    for (epoch, live) in [(2, false), (3, true), (4, false)] {
        let mut w = World::new(Standing::Active, 3)?;
        let token = w.plant(row(1, T0, T0, epoch), true, None)?;
        let want = live.then(|| (sid(1), T0, Method::Passkey, epoch));
        assert_eq!(who(w.seen(&token, T0 + 1)?), want, "row epoch {epoch}");
    }
    let mut w = World::new(Standing::Active, 3)?;
    let token = SessionToken::mint(w.account.clone(), &mut w.e);
    assert_eq!(who(w.seen(&token, T0)?), None);
    assert_eq!(w.store.applies, 0);
    for (auth, last) in [(T0, T0 + 1), (T0 + 1, T0)] {
        let mut w = World::new(Standing::Active, 3)?;
        let token = w.plant(row(1, auth, last, 3), true, None)?;
        let want = Some((sid(1), auth, Method::Passkey, 3));
        assert_eq!(who(w.seen(&token, T0)?), want, "stamps {auth} and {last}");
        assert_eq!(w.store.applies, 0);
    }
    Ok(())
}

#[test]
fn a_session_lives_by_the_bounds_of_its_own_method() -> Check {
    for (method, absolute, idle) in [
        (Method::Passkey, 90 * DAY, 90 * DAY),
        (Method::PasswordTotp, 3 * DAY, 2 * DAY),
    ] {
        let mut w = World::under(household()?)?;
        let login = w.login(method, T0)?;
        let token = login.token();
        let want = Some((login.context().session().clone(), T0, method, 3));
        assert_eq!(login.absolute(), absolute, "{method:?}");
        assert!(w.present(&token.key(), T0 + idle - 1)?, "{method:?}");
        assert!(!w.present(&token.key(), T0 + idle)?, "{method:?}");
        assert_eq!(who(w.seen(token, T0 + idle)?), None, "{method:?}");
        assert_eq!(who(w.seen(token, T0 + idle - 1)?), want, "{method:?}");
        assert_eq!(who(w.seen(token, T0 + absolute - 1)?), want, "{method:?}");
        assert!(w.present(&token.key(), T0 + absolute - 1)?, "{method:?}");
        assert_eq!(who(w.seen(token, T0 + absolute)?), None, "{method:?}");
        assert!(!w.present(&token.key(), T0 + absolute)?, "{method:?}");
    }
    Ok(())
}

#[test]
fn a_pair_session_of_365_days_ends_at_its_last_second() -> Check {
    let bounds = SessionBounds::builder()
        .pair_absolute(365 * DAY)
        .pair_idle(365 * DAY);
    let mut w = World::under(ok(bounds.build())?)?;
    let login = w.login(Method::PasswordTotp, T0)?;
    let token = login.token();
    let want = Some((
        login.context().session().clone(),
        T0,
        Method::PasswordTotp,
        3,
    ));
    assert_eq!(login.absolute(), 365 * DAY);
    assert!(w.present(&token.key(), T0 + 365 * DAY - 1)?);
    assert!(!w.present(&token.key(), T0 + 365 * DAY)?);
    assert_eq!(who(w.seen(token, T0 + 365 * DAY)?), None);
    assert_eq!(who(w.seen(token, T0 + 365 * DAY - 1)?), want);
    Ok(())
}

#[test]
fn changed_bounds_hold_at_the_next_read_and_revive_no_removed_row() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let login = w.login(Method::Passkey, T0)?;
    let token = login.token();
    let want = Some((login.context().session().clone(), T0, Method::Passkey, 3));
    let (rows, applies) = (w.rows(), w.store.applies);
    w.core = deployed(strict()?)?;
    assert_eq!(who(w.seen(token, T0 + SESSION_MIN_SECS)?), None);
    assert_eq!(w.rows(), rows);
    assert_eq!(w.store.applies, applies);
    assert!(w.present(&token.key(), T0 + SESSION_MIN_SECS)?);
    w.core = deployed(household()?)?;
    assert_eq!(who(w.seen(token, T0 + 7 * DAY - 1)?), want);
    assert_eq!(who(w.seen(token, T0 + 90 * DAY - 1)?), want);
    assert_eq!(who(w.seen(token, T0 + 90 * DAY)?), None);

    let mut w = World::new(Standing::Active, 3)?;
    let login = w.login(Method::Passkey, T0)?;
    w.core = deployed(household()?)?;
    assert_eq!(who(w.seen(login.token(), T0 + 7 * DAY)?), None);

    let mut w = World::under(household()?)?;
    let login = w.login(Method::Passkey, T0)?;
    let token = login.token();
    let want = Some((login.context().session().clone(), T0, Method::Passkey, 3));
    w.core = deployed(strict()?)?;
    let touch = T0 + SESSION_TOUCH_SECS + 1;
    assert_eq!(who(w.seen(token, touch)?), want);
    assert!(w.present(&token.key(), touch + SESSION_MIN_SECS - 1)?);
    assert!(!w.present(&token.key(), touch + SESSION_MIN_SECS)?);
    Ok(())
}

fn ten(w: &mut World, token: &SessionToken, now: u64) -> Result<[Option<Refusal>; 10], String> {
    let passkey = ok(CredentialId::from_bytes(b"virtual-credential"))?;
    let label = ok(CredentialLabel::parse("Laptop"))?;
    let browser = BrowserToken::generate(&mut seeded(1));
    let overview = w.core.overview(token, at(now));
    let name = w.core.rename(token, ok(FullName::parse("Ada L"))?, at(now));
    let rename = w.core.passkey_rename(token, &passkey, label, at(now));
    let remove = w.core.passkey_remove(token, &passkey, at(now));
    let unpair = w.core.pair_remove(token, at(now));
    let codes = w.core.codes_renew(token, at(now));
    let enrol = w.core.enrol_open(token, &browser, at(now));
    Ok([
        w.run(overview)?.err(),
        w.run(name)?.err(),
        w.run(rename)?.err(),
        w.run(remove)?.err(),
        w.run(unpair)?.err(),
        w.run(codes)?.err(),
        w.run(enrol)?.err(),
        w.sessions(token, now)?.err(),
        w.revoke(token, &sid(99), now)?.err(),
        w.end(token, now)?.err(),
    ])
}

#[test]
fn every_operation_of_a_session_reads_the_deployments_bounds() -> Check {
    let mut w = World::under(household()?)?;
    let login = w.login(Method::Passkey, T0)?;
    let now = T0 + SESSION_MIN_SECS;
    let (rows, applies) = (w.rows(), w.store.applies);
    w.core = deployed(strict()?)?;
    assert_eq!(
        ten(&mut w, login.token(), now)?,
        [Some(Refusal::Anonymous); 10]
    );
    assert_eq!(w.rows(), rows);
    assert_eq!(w.store.applies, applies);
    w.core = core()?;
    assert_eq!(
        ten(&mut w, login.token(), now)?,
        [
            None,
            None,
            Some(Refusal::Missing),
            Some(Refusal::StepUp),
            Some(Refusal::StepUp),
            Some(Refusal::StepUp),
            Some(Refusal::StepUp),
            None,
            Some(Refusal::Missing),
            None,
        ]
    );
    Ok(())
}

#[test]
fn a_step_up_takes_the_bounds_of_its_own_method() -> Check {
    let passkey = (Method::Passkey, 90 * DAY, 90 * DAY);
    let pair = (Method::PasswordTotp, 3 * DAY, 2 * DAY);
    for (first, second) in [(passkey, pair), (pair, passkey)] {
        let (method, absolute, idle) = second;
        let mut w = World::under(household()?)?;
        let login = w.login(first.0, T0)?;
        assert_eq!(login.absolute(), first.1, "{method:?}");
        let from = T0 + DAY;
        let up = w.step_up(login.token(), method, from)?;
        let token = up.token();
        let want = Some((login.context().session().clone(), from, method, 3));
        assert_eq!(up.absolute(), absolute, "{method:?}");
        assert!(w.present(&token.key(), from + idle - 1)?, "{method:?}");
        assert!(!w.present(&token.key(), from + idle)?, "{method:?}");
        assert_eq!(who(w.seen(token, from + idle)?), None, "{method:?}");
        assert_eq!(who(w.seen(token, from + idle - 1)?), want, "{method:?}");
        assert_eq!(who(w.seen(token, from + absolute - 1)?), want, "{method:?}");
        assert_eq!(who(w.seen(token, from + absolute)?), None, "{method:?}");
    }
    Ok(())
}

#[test]
fn a_session_the_index_does_not_list_is_anonymous() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let listed = w.plant(row(1, T0, T0, 3), true, None)?;
    let unlisted = w.plant(row(2, T0, T0, 3), false, None)?;
    assert_eq!(
        who(w.seen(&listed, T0 + 1)?),
        Some((sid(1), T0, Method::Passkey, 3))
    );
    assert_eq!(who(w.seen(&unlisted, T0 + 1)?), None);
    let another_digest = SessionEntry {
        id: sid(2),
        secret: Digest::from_bytes([9; 32]),
        last_seen: T0,
    };
    let another_id = SessionEntry {
        id: sid(3),
        secret: unlisted.digest(),
        last_seen: T0,
    };
    for entry in [another_digest, another_id] {
        let mut entries = w.index();
        entries.push(entry);
        w.set(
            Key::Sessions(w.account.clone()),
            Row::Sessions(entries),
            None,
        )?;
        assert_eq!(who(w.seen(&unlisted, T0 + 1)?), None);
    }
    let mut lone = World::new(Standing::Active, 3)?;
    let token = lone.plant(row(1, T0, T0, 3), false, None)?;
    assert_eq!(who(lone.seen(&token, T0 + 1)?), None);
    assert_eq!(lone.store.applies, 0);
    Ok(())
}

#[test]
fn a_visit_touches_at_most_hourly() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let login = w.login(Method::PasswordTotp, T0)?;
    let token = login.token();
    let want = Some((
        login.context().session().clone(),
        T0,
        Method::PasswordTotp,
        3,
    ));
    assert_eq!(who(w.seen(token, T0 + SESSION_TOUCH_SECS)?), want);
    assert_eq!(w.store.applies, 1);
    let touched = T0 + SESSION_TOUCH_SECS + 1;
    assert_eq!(who(w.seen(token, touched)?), want);
    assert_eq!(w.store.applies, 2);
    let stored = w.stored(token).ok_or("row")?;
    assert_eq!(
        (stored.last_seen, stored.auth_time, stored.created),
        (touched, T0, T0)
    );
    let listed: Vec<u64> = w.index().iter().map(|e| e.last_seen).collect();
    assert_eq!(listed, vec![touched]);
    assert!(w.present(&token.key(), touched + SESSION_IDLE_SECS - 1)?);
    assert!(!w.present(&token.key(), touched + SESSION_IDLE_SECS)?);
    assert_eq!(who(w.seen(token, touched + SESSION_TOUCH_SECS)?), want);
    assert_eq!(w.store.applies, 2);
    assert_eq!(who(w.seen(token, touched + SESSION_TOUCH_SECS + 1)?), want);
    assert_eq!(w.store.applies, 3);
    near_the_absolute_bound()
}

fn near_the_absolute_bound() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let last = T0 + SESSION_ABSOLUTE_SECS - 2 * SESSION_TOUCH_SECS;
    let token = w.plant(
        row(1, T0, last, 3),
        true,
        Some(at(last + SESSION_IDLE_SECS)),
    )?;
    let now = T0 + SESSION_ABSOLUTE_SECS - 1;
    assert_eq!(
        who(w.seen(&token, now)?),
        Some((sid(1), T0, Method::Passkey, 3))
    );
    assert_eq!(w.store.applies, 1);
    assert!(w.present(&token.key(), now)?);
    assert!(!w.present(&token.key(), T0 + SESSION_ABSOLUTE_SECS)?);
    Ok(())
}

#[test]
fn a_touch_that_loses_decides_again() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let login = w.login(Method::Passkey, T0)?;
    let token = login.token();
    let now = at(T0 + SESSION_TOUCH_SECS + 1);
    let start = w.store.inner.clone();
    let (core, other) = (core()?, core()?);
    let touch = deciding(1, || core.visit(token, now));
    let again = deciding(2, || other.visit(token, now));
    let out = deciding(3, || other.logout(token, now));
    let against_logout: [Decide<'_, Key, Record, Held>; 2] = [&touch, &out];
    assert_eq!(race(&start, &against_logout, now), 2);
    let two_touches: [Decide<'_, Key, Record, Held>; 2] = [&touch, &again];
    assert_eq!(race(&start, &two_touches, now), 2);
    Ok(())
}

#[test]
fn the_session_effect_creates_guards_and_caps() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let first = w.login(Method::PasswordTotp, T0)?;
    let second = w.login(Method::Passkey, T0 + 1)?;
    let (a, b) = (first.token(), second.token());
    assert_eq!((a.account(), b.account()), (&w.account, &w.account));
    assert_ne!(a.digest(), b.digest());
    assert_ne!(a.display().to_string(), b.display().to_string());
    assert_ne!(first.context().session(), second.context().session());
    let id = first.context().session().clone();
    assert_eq!(
        w.stored(a),
        Some(SessionRow {
            id: id.clone(),
            method: Method::PasswordTotp,
            created: T0,
            auth_time: T0,
            last_seen: T0,
            epoch: 3,
            made: Some(made(Method::PasswordTotp)?),
        })
    );
    assert_eq!(first.context().epoch(), Epoch(3));
    assert!(w.present(&a.key(), T0 + SESSION_IDLE_SECS - 1)?);
    assert!(!w.present(&a.key(), T0 + SESSION_IDLE_SECS)?);
    let listed: Vec<_> = w
        .index()
        .into_iter()
        .map(|e| (e.id, e.secret, e.last_seen))
        .collect();
    assert_eq!(
        listed,
        vec![
            (id.clone(), a.digest(), T0),
            (second.context().session().clone(), b.digest(), T0 + 1)
        ]
    );
    let audit = w.audit();
    assert_eq!(
        audit,
        vec![
            AuditRow {
                at: T0,
                event: AuditEvent::LoggedIn,
                actor: Some(w.account.clone()),
                session: Some(id),
                client: None
            },
            AuditRow {
                at: T0 + 1,
                event: AuditEvent::LoggedIn,
                actor: Some(w.account.clone()),
                session: Some(second.context().session().clone()),
                client: None
            }
        ]
    );
    let head = Key::AuditHead(w.account.clone());
    assert_eq!(w.row_at(&head), Some(Row::AuditHead(2)));
    assert!(w.present(&Key::Audit(w.account.clone(), 0), T0 + AUDIT_SECS - 1)?);
    assert!(!w.present(&Key::Audit(w.account.clone(), 0), T0 + AUDIT_SECS)?);
    refuses_an_account_that_is_not_active()?;
    the_cap_ends_the_session_seen_longest_ago()
}

fn refuses_an_account_that_is_not_active() -> Check {
    for standing in [Standing::Disabled, Standing::Pending] {
        let mut w = World::new(standing, 3)?;
        let before = w.rows();
        assert_eq!(
            who_login(w.try_login(Method::Passkey, T0)?),
            Err(Refusal::Rejected)
        );
        assert_eq!((w.rows(), w.store.applies), (before, 0));
    }
    let mut gone = World::new(Standing::Active, 3)?;
    gone.store.inner = MemStore::new();
    assert_eq!(
        who_login(gone.try_login(Method::Passkey, T0)?),
        Err(Refusal::Rejected)
    );
    assert_eq!(gone.store.applies, 0);
    Ok(())
}

fn who_login(login: Login) -> Result<(), Refusal> {
    login.map(|_| ())
}

fn fill(w: &mut World, count: usize) -> Result<Vec<LoggedIn>, String> {
    let mut made = Vec::new();
    for n in 0..count {
        made.push(w.login(
            Method::Passkey,
            T0 + u64::try_from(n).map_err(|e| e.to_string())?,
        )?);
    }
    Ok(made)
}

fn the_cap_ends_the_session_seen_longest_ago() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let mut made = fill(&mut w, MAX_SESSIONS)?;
    assert_eq!(w.index().len(), MAX_SESSIONS);
    let later = T0 + SESSION_TOUCH_SECS + 100;
    let first = made.first().ok_or("none")?;
    assert!(w.seen(first.token(), later)?.is_some());
    let newest = w.login(Method::PasswordTotp, later + 1)?;
    let ids: Vec<SessionId> = w.index().into_iter().map(|e| e.id).collect();
    assert_eq!(ids.len(), MAX_SESSIONS);
    let mut want: Vec<SessionId> = made.iter().map(|l| l.context().session().clone()).collect();
    let evicted = want.remove(1);
    want.push(newest.context().session().clone());
    assert_eq!(ids, want);
    made.push(newest);
    for (n, login) in made.iter().enumerate() {
        let live = w.seen(login.token(), later + 2)?.is_some();
        assert_eq!(live, n != 1, "session {n}");
    }
    assert_eq!(made.get(1).map(|l| l.context().session()), Some(&evicted));
    Ok(())
}

#[test]
fn two_logins_at_the_cap_keep_the_cap() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    fill(&mut w, MAX_SESSIONS)?;
    let now = at(T0 + u64::try_from(MAX_SESSIONS).map_err(|e| e.to_string())?);
    let start = w.store.inner.clone();
    let account = w.account.clone();
    let (passkey, pair) = (made(Method::Passkey)?, made(Method::PasswordTotp)?);
    let one = deciding(4, || {
        login_step(&account, passkey.clone(), SessionBounds::STANDARD, now)
    });
    let two = deciding(5, || {
        login_step(&account, pair.clone(), SessionBounds::STANDARD, now)
    });
    let ops: [Decide<'_, Key, Record, Held>; 2] = [&one, &two];
    assert_eq!(race(&start, &ops, now), 2);
    let mut serial = w;
    serial.store.inner = start;
    serial.login(Method::Passkey, now.secs())?;
    serial.login(Method::PasswordTotp, now.secs())?;
    assert_eq!(serial.index().len(), MAX_SESSIONS);
    Ok(())
}

#[test]
fn auth_time_is_the_decisions_now() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let login = w.login(Method::PasswordTotp, T0 + 5)?;
    assert_eq!(login.context().auth_time(), at(T0 + 5));
    assert_eq!(login.context().epoch().get(), 3);
    assert_eq!(login.context().method(), Method::PasswordTotp);
    assert_eq!(login.context().account(), &w.account);
    let later = T0 + 5 + 3 * SESSION_TOUCH_SECS;
    let seen = w.seen(login.token(), later)?.ok_or("anonymous")?;
    assert_eq!(seen.context(), login.context());
    assert_eq!(seen.account(), &w.account);
    assert_eq!(seen.id(), login.context().session());
    assert_eq!(seen.role(), Role::Member);
    assert_eq!(
        w.stored(login.token()).map(|r| (r.created, r.auth_time)),
        Some((T0 + 5, T0 + 5))
    );
    Ok(())
}

#[test]
fn fresh_from_auth_time_through_fresh_secs() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let login = w.login(Method::Passkey, T0)?;
    let context: &AuthnContext = login.context();
    for (now, want) in [
        (T0 - 1, Freshness::Stale),
        (T0, Freshness::Fresh),
        (T0 + 1, Freshness::Fresh),
        (T0 + FRESH_SECS, Freshness::Fresh),
        (T0 + FRESH_SECS + 1, Freshness::Stale),
    ] {
        assert_eq!(context.freshness(at(now)), want, "now {now}");
    }
    let ahead = w.plant(row(9, T0 + 50, T0, 3), true, None)?;
    let seen = w.seen(&ahead, T0)?.ok_or("anonymous")?;
    assert_eq!(seen.context().freshness(at(T0)), Freshness::Stale);
    assert_eq!(seen.context().freshness(at(T0 + 50)), Freshness::Fresh);
    Ok(())
}

#[test]
fn a_login_at_the_last_second_is_fresh_at_it() {
    assert!(crate::session::fresh(u64::MAX, u64::MAX));
}

#[test]
fn an_epoch_rise_ends_every_session() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let made = fill(&mut w, 3)?;
    let caller = made.get(1).ok_or("none")?;
    let listed = w.index();
    assert_eq!(w.end(caller.token(), T0 + 10)?, Ok(()));
    for login in &made {
        assert!(w.seen(login.token(), T0 + 11)?.is_none());
    }
    assert_eq!(
        w.row_at(&Key::Sessions(w.account.clone())),
        Some(Row::Sessions(Vec::new()))
    );
    assert_eq!(w.row_at(&caller.token().key()), None);
    assert_eq!(
        w.row_at(&Key::Identity(w.account.clone())),
        Some(Row::Identity(identity(Standing::Active, 4)?))
    );
    assert_eq!(
        w.audit().last().cloned(),
        Some(AuditRow {
            at: T0 + 10,
            event: AuditEvent::SessionsRevoked,
            actor: Some(w.account.clone()),
            session: Some(caller.context().session().clone()),
            client: None
        })
    );
    w.set(
        Key::Sessions(w.account.clone()),
        Row::Sessions(listed),
        None,
    )?;
    for login in &made {
        assert!(w.seen(login.token(), T0 + 11)?.is_none());
    }
    let again = w.login(Method::Passkey, T0 + 12)?;
    assert_eq!(again.context().epoch().get(), 4);
    assert!(w.seen(again.token(), T0 + 13)?.is_some());
    assert_eq!(
        w.end(made.first().ok_or("none")?.token(), T0 + 14)?,
        Err(Refusal::Anonymous)
    );
    an_epoch_that_cannot_rise_is_busy_and_writes_nothing()
}

fn an_epoch_that_cannot_rise_is_busy_and_writes_nothing() -> Check {
    let mut w = World::new(Standing::Active, u64::MAX)?;
    let login = w.login(Method::Passkey, T0)?;
    let before = w.rows();
    let applies = w.store.applies;
    assert_eq!(w.end(login.token(), T0 + 1)?, Err(Refusal::Busy));
    assert_eq!((w.rows(), w.store.applies), (before, applies));
    Ok(())
}

fn event(at: u64, event: AuditEvent, account: &AccountId, session: &SessionId) -> AuditRow {
    AuditRow {
        at,
        event,
        actor: Some(account.clone()),
        session: Some(session.clone()),
        client: None,
    }
}

#[test]
fn a_revoked_session_ends_only_the_cookie_session() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let (a, b) = (
        w.login(Method::Passkey, T0)?,
        w.login(Method::PasswordTotp, T0 + 1)?,
    );
    let (ida, idb) = (a.context().session().clone(), b.context().session().clone());
    assert_eq!(
        w.revoke(a.token(), &sid(200), T0 + 2)?,
        Err(Refusal::Missing)
    );
    assert_eq!(w.store.applies, 2);
    assert_eq!(w.revoke(a.token(), &idb, T0 + 3)?, Ok(()));
    assert_eq!(
        w.index().into_iter().map(|e| e.id).collect::<Vec<_>>(),
        vec![ida.clone()]
    );
    assert!(w.seen(a.token(), T0 + 4)?.is_some());
    assert!(w.seen(b.token(), T0 + 4)?.is_none());
    assert!(w.stored(b.token()).is_some());
    assert_eq!(
        w.audit().last().cloned(),
        Some(event(T0 + 3, AuditEvent::SessionRevoked, &w.account, &idb))
    );
    assert_eq!(w.logout(b.token(), T0 + 5)?, Ok(()));
    assert_eq!(w.stored(b.token()), None);
    assert_eq!(w.index().len(), 1);
    assert_eq!(w.revoke(b.token(), &ida, T0 + 6)?, Err(Refusal::Anonymous));
    assert_eq!(w.revoke(a.token(), &ida, T0 + 7)?, Ok(()));
    assert_eq!(w.stored(a.token()), None);
    assert_eq!(w.index(), Vec::new());
    let c = w.login(Method::Passkey, T0 + 8)?;
    let idc = c.context().session().clone();
    assert_eq!(w.logout(c.token(), T0 + 9)?, Ok(()));
    assert_eq!((w.stored(c.token()), w.index()), (None, Vec::new()));
    assert_eq!(
        w.audit().last().cloned(),
        Some(event(T0 + 9, AuditEvent::LoggedOut, &w.account, &idc))
    );
    let (applies, rows) = (w.store.applies, w.rows());
    assert_eq!(w.logout(c.token(), T0 + 10)?, Ok(()));
    assert_eq!((w.store.applies, w.rows()), (applies, rows));
    let kinds: Vec<AuditEvent> = w.audit().into_iter().map(|r| r.event).collect();
    assert_eq!(
        kinds,
        vec![
            AuditEvent::LoggedIn,
            AuditEvent::LoggedIn,
            AuditEvent::SessionRevoked,
            AuditEvent::LoggedOut,
            AuditEvent::SessionRevoked,
            AuditEvent::LoggedIn,
            AuditEvent::LoggedOut
        ]
    );
    Ok(())
}

#[test]
fn the_live_sessions_are_listed() -> Check {
    let mut w = World::new(Standing::Active, 3)?;
    let a = w.login(Method::Passkey, T0)?;
    let b = w.login(Method::PasswordTotp, T0 + 10)?;
    let c = w.login(Method::Passkey, T0 + 20)?;
    let ida = a.context().session().clone();
    let stale = w.plant(row(50, T0, T0, 2), true, None)?;
    assert_eq!(w.revoke(a.token(), c.context().session(), T0 + 30)?, Ok(()));
    let touched = T0 + SESSION_IDLE_SECS - 100;
    assert!(w.seen(a.token(), touched)?.is_some());
    let now = T0 + 10 + SESSION_IDLE_SECS;
    let want = vec![(ida.clone(), T0, T0, touched, Method::Passkey)];
    assert_eq!(w.sessions(a.token(), now)?.map(infos), Ok(want));
    assert!(w.seen(b.token(), now)?.is_none());
    assert!(w.seen(&stale, now)?.is_none());
    let now = T0 + 40;
    let mut w2 = World::new(Standing::Active, 3)?;
    let first = w2.login(Method::PasswordTotp, T0)?;
    let second = w2.login(Method::Passkey, T0 + 7)?;
    let want = vec![
        (
            first.context().session().clone(),
            T0,
            T0,
            T0,
            Method::PasswordTotp,
        ),
        (
            second.context().session().clone(),
            T0 + 7,
            T0 + 7,
            T0 + 7,
            Method::Passkey,
        ),
    ];
    assert_eq!(
        w2.sessions(second.token(), now)?.map(infos),
        Ok(want.clone())
    );
    assert_eq!(w2.sessions(first.token(), now)?.map(infos), Ok(want));
    let stranger = SessionToken::mint(w2.account.clone(), &mut w2.e);
    assert_eq!(
        w2.sessions(&stranger, now)?.map(infos),
        Err(Refusal::Anonymous)
    );
    w2.disable(Standing::Disabled, 3)?;
    assert_eq!(
        w2.sessions(first.token(), now)?.map(infos),
        Err(Refusal::Anonymous)
    );
    Ok(())
}

fn contended(standing_epoch: u64) -> Result<(World, LoggedIn), String> {
    let mut w = World::new(Standing::Active, standing_epoch)?;
    let login = w.login(Method::Passkey, T0)?;
    w.store.applies = 0;
    w.store.refuse = true;
    Ok((w, login))
}

#[test]
fn contention_answers_busy_and_writes_nothing() -> Check {
    let tries = usize::from(ident_base::REDECIDE) + 1;
    let late = T0 + SESSION_TOUCH_SECS + 1;
    let (mut w, login) = contended(3)?;
    let before = w.rows();
    assert!(matches!(w.visit(login.token(), late)?, Visit::Busy));
    assert_eq!(w.store.applies, tries);
    assert!(matches!(w.visit(login.token(), T0 + 1)?, Visit::Session(_)));
    assert_eq!(w.store.applies, tries);
    assert_eq!(w.logout(login.token(), late)?, Err(Refusal::Busy));
    assert_eq!(w.store.applies, 2 * tries);
    assert_eq!(
        w.revoke(login.token(), login.context().session(), late)?,
        Err(Refusal::Busy)
    );
    assert_eq!(w.store.applies, 3 * tries);
    assert_eq!(w.end(login.token(), late)?, Err(Refusal::Busy));
    assert_eq!(w.store.applies, 4 * tries);
    assert_eq!(
        w.sessions(login.token(), T0 + 1)?
            .map(infos)
            .map(|l| l.len()),
        Ok(1)
    );
    assert_eq!(w.store.applies, 4 * tries);
    assert_eq!(w.rows(), before);
    Ok(())
}

#[test]
fn an_unreadable_row_is_never_live_and_never_written() -> Check {
    let late = T0 + SESSION_TOUCH_SECS + 1;
    let broken = |w: &mut World, key: Key| -> Check {
        w.store.corrupt = vec![key];
        Ok(())
    };
    for pick in 0..3 {
        let mut w = World::new(Standing::Active, 3)?;
        let login = w.login(Method::Passkey, T0)?;
        let token = login.token();
        let key = [
            Key::Sessions(w.account.clone()),
            token.key(),
            Key::Identity(w.account.clone()),
        ][pick]
            .clone();
        broken(&mut w, key)?;
        let (before, applies) = (w.rows(), w.store.applies);
        assert!(w.seen(token, late)?.is_none(), "visit {pick}");
        assert_eq!(w.sessions(token, late)?.map(infos), Err(Refusal::Anonymous));
        assert_eq!(w.end(token, late)?, Err(Refusal::Anonymous));
        assert_eq!(
            w.revoke(token, login.context().session(), late)?,
            Err(Refusal::Anonymous)
        );
        assert_eq!(
            (w.rows(), w.store.applies),
            (before, applies),
            "pick {pick}"
        );
    }
    for pick in 0..3 {
        let mut w = World::new(Standing::Active, 3)?;
        let login = w.login(Method::Passkey, T0)?;
        let key = [
            Key::Sessions(w.account.clone()),
            Key::AuditHead(w.account.clone()),
            login.token().key(),
        ][pick]
            .clone();
        broken(&mut w, key)?;
        let (before, applies) = (w.rows(), w.store.applies);
        assert_eq!(
            w.logout(login.token(), late)?,
            Err(Refusal::Busy),
            "logout {pick}"
        );
        assert_eq!(
            (w.rows(), w.store.applies),
            (before, applies),
            "logout {pick}"
        );
    }
    for wrong in [
        Key::AuditHead(AccountId::from_bytes([7; 16])),
        Key::Sessions(AccountId::from_bytes([7; 16])),
    ] {
        let mut w = World::new(Standing::Active, 3)?;
        w.set(
            wrong.clone(),
            Row::Identity(identity(Standing::Active, 3)?),
            None,
        )?;
        assert_eq!(
            who_login(w.try_login(Method::Passkey, T0)?),
            Err(Refusal::Busy)
        );
        assert_eq!(w.store.applies, 0);
    }
    let mut w = World::new(Standing::Active, 3)?;
    let head = Key::AuditHead(w.account.clone());
    w.set(head.clone(), Row::AuditHead(u64::MAX), None)?;
    assert_eq!(
        who_login(w.try_login(Method::Passkey, T0)?),
        Err(Refusal::Busy)
    );
    assert_eq!(w.row_at(&head), Some(Row::AuditHead(u64::MAX)));
    assert_eq!(w.store.applies, 0);
    Ok(())
}

struct Mod {
    id: SessionId,
    method: Method,
    created: u64,
    auth: u64,
    last: u64,
    epoch: u64,
    row: bool,
    listed: bool,
}

struct Model {
    epoch: u64,
    active: bool,
    all: Vec<Mod>,
    order: Vec<usize>,
}

type Who = (SessionId, u64, Method, u64);

impl Model {
    fn present(&self, i: usize, now: u64) -> bool {
        self.all.get(i).is_some_and(|s| {
            s.row
                && now < s.auth.saturating_add(SESSION_ABSOLUTE_SECS)
                && now < s.last.saturating_add(SESSION_IDLE_SECS)
        })
    }

    fn alive(&self, i: usize, now: u64) -> bool {
        self.present(i, now)
            && self.active
            && self
                .all
                .get(i)
                .is_some_and(|s| s.listed && s.epoch == self.epoch)
    }

    fn visit(&mut self, i: usize, now: u64) -> Option<Who> {
        if !self.alive(i, now) {
            return None;
        }
        let s = self.all.get_mut(i)?;
        if now.saturating_sub(s.last) > SESSION_TOUCH_SECS {
            s.last = now;
        }
        Some((s.id.clone(), s.auth, s.method, s.epoch))
    }

    fn login(&mut self, id: SessionId, method: Method, now: u64) {
        if self.order.len() >= MAX_SESSIONS {
            let victim = self
                .order
                .iter()
                .copied()
                .enumerate()
                .min_by_key(|(_, i)| self.all.get(*i).map_or(u64::MAX, |s| s.last));
            if let Some((at, i)) = victim {
                self.order.remove(at);
                if let Some(s) = self.all.get_mut(i) {
                    s.listed = false;
                }
            }
        }
        self.order.push(self.all.len());
        self.all.push(Mod {
            id,
            method,
            created: now,
            auth: now,
            last: now,
            epoch: self.epoch,
            row: true,
            listed: true,
        });
    }

    fn unlist(&mut self, i: usize) {
        self.order.retain(|j| *j != i);
        if let Some(s) = self.all.get_mut(i) {
            s.listed = false;
        }
    }

    fn logout(&mut self, i: usize, now: u64) {
        if self.present(i, now) {
            self.unlist(i);
            if let Some(s) = self.all.get_mut(i) {
                s.row = false;
            }
        }
    }

    fn revoke(&mut self, i: usize, target: Option<usize>, now: u64) -> Result<(), Refusal> {
        if !self.alive(i, now) {
            return Err(Refusal::Anonymous);
        }
        let Some(j) = target.filter(|j| self.all.get(*j).is_some_and(|s| s.listed)) else {
            return Err(Refusal::Missing);
        };
        self.unlist(j);
        if j == i
            && let Some(s) = self.all.get_mut(i)
        {
            s.row = false;
        }
        Ok(())
    }

    fn end(&mut self, i: usize, now: u64) -> Result<(), Refusal> {
        if !self.alive(i, now) {
            return Err(Refusal::Anonymous);
        }
        self.epoch += 1;
        self.order.clear();
        for s in &mut self.all {
            s.listed = false;
        }
        if let Some(s) = self.all.get_mut(i) {
            s.row = false;
        }
        Ok(())
    }

    fn listing(&self, i: usize, now: u64) -> Result<Vec<Listed>, Refusal> {
        if !self.alive(i, now) {
            return Err(Refusal::Anonymous);
        }
        Ok(self
            .order
            .iter()
            .filter(|j| self.alive(**j, now))
            .filter_map(|j| self.all.get(*j))
            .map(|s| (s.id.clone(), s.created, s.auth, s.last, s.method))
            .collect())
    }
}

fn draw(e: &mut Seeded, n: usize) -> usize {
    let mut bytes = [0; 8];
    ident_base::Entropy::fill(e, &mut bytes);
    let n = u64::try_from(n).unwrap_or(1).max(1);
    usize::try_from(u64::from_le_bytes(bytes).checked_rem(n).unwrap_or(0)).unwrap_or(0)
}

fn pick<T: Copy>(e: &mut Seeded, from: &[T]) -> Option<T> {
    from.get(draw(e, from.len())).copied()
}

const SMALL: [u64; 5] = [
    0,
    1,
    SESSION_TOUCH_SECS - 1,
    SESSION_TOUCH_SECS,
    SESSION_TOUCH_SECS + 1,
];
const LARGE: [u64; 6] = [
    SESSION_IDLE_SECS - 1,
    SESSION_IDLE_SECS,
    SESSION_IDLE_SECS + 1,
    SESSION_ABSOLUTE_SECS - 1,
    SESSION_ABSOLUTE_SECS,
    SESSION_ABSOLUTE_SECS + 1,
];
const LONG: [u64; 4] = [
    SESSION_TOUCH_SECS + 1,
    SESSION_IDLE_SECS - 1,
    SESSION_IDLE_SECS - 1,
    SESSION_IDLE_SECS - 1,
];
const SCHEDULES: u64 = 24;
const STEPS: usize = 90;

fn agree(w: &mut World, m: &mut Model, tokens: &[LoggedIn], now: u64, ctx: &str) -> Check {
    for (i, login) in tokens.iter().enumerate() {
        let real = who(w.seen(login.token(), now)?);
        assert_eq!(real, m.visit(i, now), "{ctx}: token {i} at {now}");
    }
    let stored: Vec<SessionId> = w.index().into_iter().map(|e| e.id).collect();
    let listed: Vec<SessionId> = m
        .order
        .iter()
        .filter_map(|i| m.all.get(*i).map(|s| s.id.clone()))
        .collect();
    assert_eq!(stored, listed, "{ctx}: the listed ids");
    Ok(())
}

fn schedule(seed: u64) -> Check {
    let mut w = World::new(Standing::Active, 0)?;
    w.e = seeded(seed);
    let mut dice = seeded(seed + 1_000);
    let mut m = Model {
        epoch: 0,
        active: true,
        all: Vec::new(),
        order: Vec::new(),
    };
    let mut tokens: Vec<LoggedIn> = Vec::new();
    let mut now = T0;
    for step in 0..MAX_SESSIONS + 2 + STEPS {
        let ctx = format!("schedule {seed} step {step}");
        let roll = if step < MAX_SESSIONS + 2 {
            0
        } else {
            draw(&mut dice, 100)
        };
        let any = |dice: &mut Seeded, n: usize| draw(dice, n.max(1));
        match roll {
            0..=24 => {
                let method = if draw(&mut dice, 2) == 0 {
                    Method::Passkey
                } else {
                    Method::PasswordTotp
                };
                match w.try_login(method, now)? {
                    Ok(login) => {
                        assert!(m.active, "{ctx}: a login of a disabled account");
                        m.login(login.context().session().clone(), method, now);
                        tokens.push(login);
                    }
                    Err(refusal) => {
                        assert_eq!((m.active, refusal), (false, Refusal::Rejected), "{ctx}");
                    }
                }
            }
            25..=44 => {
                let i = any(&mut dice, tokens.len());
                if let Some(login) = tokens.get(i) {
                    let real = who(w.seen(login.token(), now)?);
                    assert_eq!(real, m.visit(i, now), "{ctx}: visit {i}");
                }
            }
            45..=54 => {
                let i = any(&mut dice, tokens.len());
                if let Some(login) = tokens.get(i) {
                    assert_eq!(w.logout(login.token(), now)?, Ok(()), "{ctx}");
                    m.logout(i, now);
                }
            }
            55..=66 => {
                let (i, j) = (
                    any(&mut dice, tokens.len()),
                    any(&mut dice, tokens.len() + 1),
                );
                if let Some(login) = tokens.get(i) {
                    let target = tokens
                        .get(j)
                        .map_or(sid(250), |t| t.context().session().clone());
                    let real = w.revoke(login.token(), &target, now)?;
                    assert_eq!(
                        real,
                        m.revoke(i, (j < tokens.len()).then_some(j), now),
                        "{ctx}: revoke {i} {j}"
                    );
                }
            }
            67..=69 => {
                let i = any(&mut dice, tokens.len());
                if let Some(login) = tokens.get(i) {
                    assert_eq!(w.end(login.token(), now)?, m.end(i, now), "{ctx}: end {i}");
                }
            }
            70..=77 => {
                let i = any(&mut dice, tokens.len());
                if let Some(login) = tokens.get(i) {
                    let real = w.sessions(login.token(), now)?.map(infos);
                    assert_eq!(real, m.listing(i, now), "{ctx}: sessions {i}");
                }
            }
            78..=95 => {
                let from: &[u64] = if seed.is_multiple_of(4) {
                    &LONG
                } else if draw(&mut dice, 5) == 0 {
                    &LARGE
                } else {
                    &SMALL
                };
                now += pick(&mut dice, from).unwrap_or(1);
            }
            _ => {
                m.active = !m.active;
                w.disable(
                    if m.active {
                        Standing::Active
                    } else {
                        Standing::Disabled
                    },
                    m.epoch,
                )?;
            }
        }
        agree(&mut w, &mut m, &tokens, now, &ctx)?;
        if step < MAX_SESSIONS + 2 {
            now += u64::try_from(draw(&mut dice, 2)).unwrap_or(0);
        }
    }
    Ok(())
}

#[test]
fn the_model_agrees_on_every_schedule() -> Check {
    for seed in 1..=SCHEDULES {
        schedule(seed)?;
    }
    Ok(())
}
