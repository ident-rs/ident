use std::sync::{Arc, Mutex, OnceLock};

use ident_base::{Builder, Digest, Effect, Entropy, Pending, Row as Seen, Rows, Secret, UnixTime};
use ident_factor::{
    Attempts, Backoff, Cap, Closed, Digits, FreeAttempts, LoginMatch, OtpAlg, OtpKey, PepperId,
    Period, Permit, Phc, Recipe, Rehash, Rejected, Skew, Throttle, Totp, TotpStep, Wait,
    login_settle,
};

use super::deciding::{self, Against, Facts, Tally};
use super::{HashReply, HashRequest, PairForm, STEP_SECS, drawn, one_cost};
use crate::account::{held_or_absent, pair_of, step_key};
use crate::bounds::SessionBounds;
use crate::config::{Core, KeyVersion, PepperVersion, Secrets};
use crate::error::Refusal;
use crate::names::{AccountId, BrowserName};
use crate::seal;
use crate::session::{
    Caller, Entrance, Held, LoggedIn, Method, Opener, attempts_key, attempts_of, begin, done,
    finished, identity_of, is_live, read, renew, seen,
};
use crate::step::{Followup, Load, Next, Outcome, Signal, Step};
use crate::store::{Domain, Key, Made, PairRow, Record, Row, SealedIn};
use crate::token::{BrowserToken, SessionToken};
use crate::{THROTTLE_CAP_SECS, THROTTLE_FIRST_SECS, THROTTLE_FREE};

type Login = Result<LoggedIn, Refusal>;
type Told = (LoggedIn, Vec<Followup>);

const DECOY: &str = "$argon2id$v=19$m=65536,t=3,p=4,keyid=AA$aWRlbnQtZGVjb3ktLS0tLQ$//////////////////////////////////////////8";
const DECOY_KEY: [u8; 20] = [0x5a; 20];
const NOBODY_SECS: u64 = 86_400;

struct Try {
    form: PairForm,
    account: AccountId,
    named: bool,
    way: Way,
    bounds: SessionBounds,
    now: UnixTime,
    secrets: Arc<Secrets>,
    replied: Mutex<Option<(Recipe, HashReply)>>,
    again: OnceLock<Option<Phc>>,
}

#[derive(Clone)]
enum Way {
    Login(Digest, Option<BrowserName>),
    StepUp(Caller),
}

impl Way {
    const fn caller(&self) -> Option<&Caller> {
        match self {
            Self::Login(..) => None,
            Self::StepUp(own) => Some(own),
        }
    }
}

#[derive(Clone, Default)]
struct Alerts(Vec<Signal>);

impl Alerts {
    fn beside(&self, signal: Option<Signal>, verdict: Login) -> Outcome<Login> {
        let signals = signal.into_iter().chain(self.0.iter().cloned()).collect();
        Outcome::new(verdict, Vec::new(), signals)
    }

    fn rejected(&self) -> Outcome<Login> {
        self.beside(Some(Signal::Refused), Err(Refusal::Rejected))
    }

    fn refused(&self, refusal: Refusal) -> Outcome<Login> {
        match refusal {
            Refusal::Rejected => self.rejected(),
            other => self.beside(None, Err(other)),
        }
    }
}

impl Core {
    pub fn login_pair(
        &self,
        form: &PairForm,
        browser: &BrowserToken,
        name: Option<BrowserName>,
        now: UnixTime,
    ) -> Step<Login> {
        self.pair_proof(form, now, Way::Login(browser.binding().digest(), name))
    }

    pub fn step_up_pair(
        &self,
        token: &SessionToken,
        form: &PairForm,
        now: UnixTime,
    ) -> Step<Login> {
        let caller = Caller::of(token, self.config().sessions());
        self.pair_proof(form, now, Way::StepUp(caller))
    }

    fn pair_proof(&self, form: &PairForm, now: UnixTime, way: Way) -> Step<Login> {
        let (form, bounds) = (PairForm(Arc::clone(&form.0)), self.config().sessions());
        let secrets = Arc::clone(self.config().secrets());
        let key = form.0.who.key();
        Step::Load(Load::new(
            Domain::Directory,
            vec![key.clone()],
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, _| {
                let Some(found) = named_by(rows, &key) else {
                    return done(Err(Refusal::Busy));
                };
                let account = match (way.caller(), &found) {
                    (Some(own), _) => own.account.clone(),
                    (None, Some(account)) => account.clone(),
                    (None, None) => form.0.who.nobody(),
                };
                Next::Load(checking(Arc::new(Try {
                    form: PairForm(Arc::clone(&form.0)),
                    named: found.as_ref() == Some(&account),
                    account,
                    way: way.clone(),
                    bounds,
                    now,
                    secrets: Arc::clone(&secrets),
                    replied: Mutex::new(None),
                    again: OnceLock::new(),
                })))
            },
        ))
    }

    /// Moves the sealed TOTP key to the current version; run it over all accounts before an older
    /// version goes.
    pub fn reseal(&self, account: &AccountId, now: UnixTime) -> Step<Result<Resealed, Refusal>> {
        let (account, secrets) = (account.clone(), Arc::clone(self.config().secrets()));
        let key = Key::Pair(account.clone());
        Step::Load(Load::new(
            Domain::Account(account.clone()),
            vec![key.clone()],
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, e| {
                let (seen, pair) = match held_or_absent(read(rows, &key, pair_of)) {
                    Some(Some(held)) => held,
                    Some(None) => return done(Ok(Resealed::Nothing)),
                    None => return done(Err(Refusal::Busy)),
                };
                let pepper = Phc::parse(&pair.hash).ok().and_then(|phc| phc.pepper());
                let pepper = pepper.map(|id| PepperVersion::new(u32::from(id.byte())));
                let made = KeyVersion::new(pair.seal_version);
                if made == secrets.sealing().0 {
                    let moved = false;
                    return done(Ok(Resealed::Current { moved, pepper }));
                }
                let Some(row) = resealed(&secrets, &account, pair, e) else {
                    return done(Ok(Resealed::Shut { made, pepper }));
                };
                Next::commit(
                    Domain::Account(account.clone()),
                    Effect::updated(&mut &mut *e, key.clone(), seen, row, None),
                    move || {
                        let moved = true;
                        Step::Done(finished(Ok(Resealed::Current { moved, pepper })))
                    },
                )
            },
        ))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resealed {
    Nothing,
    Current {
        moved: bool,
        pepper: Option<PepperVersion>,
    },
    /// The key does not open.
    Shut {
        /// The version its row names.
        made: KeyVersion,
        pepper: Option<PepperVersion>,
    },
}

fn resealed(
    secrets: &Secrets,
    account: &AccountId,
    pair: &PairRow,
    mut e: &mut dyn Entropy,
) -> Option<Record> {
    let made = KeyVersion::new(pair.seal_version);
    let key = seal::open(secrets, account, SealedIn::Pair, made, &pair.sealed)?;
    let (version, sealed) = seal::seal(secrets, account, SealedIn::Pair, &key, &mut e)?;
    Some(Record::from_row(Row::Pair(PairRow {
        seal_version: version.get(),
        sealed,
        ..pair.clone()
    })))
}

const fn claim_of(row: &Row) -> Option<&Row> {
    match row {
        Row::Username(_) | Row::Email(_) => Some(row),
        _ => None,
    }
}

fn claimant(row: &Row) -> Option<AccountId> {
    match row {
        Row::Username(account) => account.clone(),
        Row::Email(account) => Some(account.clone()),
        _ => None,
    }
}

pub(crate) fn named_by(rows: &Rows<Key, Record>, key: &Key) -> Option<Option<AccountId>> {
    held_or_absent(read(rows, key, claim_of)).map(|found| found.and_then(|(_, row)| claimant(row)))
}

const fn totp_step_of(row: &Row) -> Option<&TotpStep> {
    match row {
        Row::Factor(ident_factor::Record::TotpStep(step)) => Some(step),
        _ => None,
    }
}

fn throttle() -> Option<Throttle> {
    let free = FreeAttempts::new(THROTTLE_FREE).ok()?;
    let first = Wait::new(THROTTLE_FIRST_SECS).ok()?;
    let cap = Cap::new(THROTTLE_CAP_SECS).ok()?;
    Some(Throttle::new(Backoff::new(free, first, cap)))
}

pub(crate) fn permitted(
    attempts: Option<Held<'_, Attempts>>,
    now: UnixTime,
) -> Option<Result<Permit, Closed>> {
    let seen = attempts.map(|(seen, attempts)| Seen::new(attempts, seen.version()));
    Some(throttle()?.check(seen, now))
}

pub(crate) fn raised(
    account: &AccountId,
    attempts: Option<Held<'_, Attempts>>,
    now: UnixTime,
    fault: bool,
) -> Vec<Signal> {
    let end = counted(attempts, now, fault).sustained().map(UnixTime::new);
    fault
        .then(|| Signal::ClockFault(account.clone()))
        .into_iter()
        .chain(end.map(|end| Signal::Backoff(account.clone(), end)))
        .collect()
}

struct Target {
    phc: Phc,
    pepper: PepperVersion,
    totp: Totp,
}

impl Target {
    fn new(phc: Phc, pepper: PepperVersion, key: OtpKey) -> Option<Self> {
        let period = Period::new(STEP_SECS).ok()?;
        Some(Self {
            phc,
            pepper,
            totp: Totp::new(key, OtpAlg::Sha1, Digits::Six, period, Skew::One),
        })
    }

    fn decoy(secrets: &Secrets) -> Option<Self> {
        let key = OtpKey::import(DECOY_KEY.to_vec()).ok()?;
        Self::new(Phc::parse(DECOY).ok()?, secrets.hashing(), key)
    }

    fn request(&self, form: &PairForm) -> Option<(Recipe, HashRequest)> {
        let recipe = self.phc.recipe()?;
        let request = HashRequest::again(&form.0.password, &recipe, self.pepper)?;
        Some((recipe, request))
    }
}

struct Account<'a> {
    live: bool,
    active: bool,
    pair: Option<Held<'a, PairRow>>,
    attempts: Option<Held<'a, Attempts>>,
    step: Option<Held<'a, TotpStep>>,
    guards: Vec<(Key, Option<Seen<Record>>)>,
}

fn first_keys(t: &Try) -> Vec<Key> {
    let account = &t.account;
    let mut keys = vec![Key::Identity(account.clone()), Key::Pair(account.clone())];
    if let Some(own) = t.way.caller() {
        keys.extend([own.row.clone(), Key::Sessions(account.clone())]);
    }
    keys
}

fn account_of<'a>(t: &Try, rows: &'a Rows<Key, Record>) -> Option<Account<'a>> {
    let account = &t.account;
    let identity = held_or_absent(read(rows, &Key::Identity(account.clone()), identity_of))?;
    let guards = first_keys(t).into_iter().map(|key| {
        let seen = held_or_absent(read(rows, &key, Some))?.map(|(seen, _)| seen.clone());
        Some((key, seen))
    });
    Some(Account {
        live: t.way.caller().is_none_or(|own| is_live(rows, own, t.now)),
        active: identity.is_some_and(|(_, row)| row.standing.active(t.now)),
        pair: held_or_absent(read(rows, &Key::Pair(account.clone()), pair_of))?,
        attempts: held_or_absent(read(rows, &attempts_key(account), attempts_of))?,
        step: held_or_absent(read(rows, &step_key(account), totp_step_of))?,
        guards: guards.collect::<Option<_>>()?,
    })
}

fn target(t: &Try, found: &Account<'_>) -> (Option<Target>, Option<Signal>) {
    let pair = found.pair.map(|(_, pair)| pair).filter(|pair| pair.active);
    let phc = pair
        .and_then(|pair| Phc::parse(&pair.hash).ok())
        .filter(|phc| HashRequest::fits(phc.recipe().as_ref()));
    let version = phc
        .as_ref()
        .and_then(Phc::pepper)
        .map(|id| PepperVersion::new(u32::from(id.byte())));
    let key = pair.and_then(|pair| {
        let made = KeyVersion::new(pair.seal_version);
        seal::open(&t.secrets, &t.account, SealedIn::Pair, made, &pair.sealed)
    });
    let facts = Facts {
        named: t.named,
        active: found.active,
        pair: phc.is_some(),
        pepper: version.is_some_and(|version| t.secrets.holds_pepper(version)),
        key: key.is_some(),
    };
    match (deciding::against(&facts), phc, version, key) {
        (Against::Stored, Some(phc), Some(version), Some(key)) => {
            (Target::new(phc, version, key), None)
        }
        (Against::Unpeppered, _, Some(version), _) => (
            None,
            Some(Signal::PepperMissing(t.account.clone(), version)),
        ),
        _ => (None, None),
    }
}

fn checking(t: Arc<Try>) -> Load<Login> {
    let mut keys = first_keys(&t);
    keys.extend([attempts_key(&t.account), step_key(&t.account)]);
    Load::new(
        Domain::Account(t.account.clone()),
        keys,
        t.now,
        || finished(Err(Refusal::Busy)),
        move |rows, e| {
            account_of(&t, rows)
                .and_then(|found| asking(&t, &found, e))
                .unwrap_or_else(|| done(Err(Refusal::Busy)))
        },
    )
}

enum Then {
    Settle(Box<Settling>),
    Drop(Effect<Key, Record>),
    Anonymous,
}

struct Settling {
    permit: Permit,
    stored: Option<Target>,
    decoy: Target,
    last: Option<Seen<TotpStep>>,
    set: u64,
    guards: Effect<Key, Record>,
}

fn asking(t: &Arc<Try>, found: &Account<'_>, e: &mut dyn Entropy) -> Option<Next<Login>> {
    let decoy = Target::decoy(&t.secrets)?;
    let (stored, missing) = target(t, found);
    let (recipe, request) = stored.as_ref().unwrap_or(&decoy).request(&t.form)?;
    let mut alerts = Alerts(missing.into_iter().collect());
    let permit = permitted(found.attempts, t.now)?;
    let then = if !found.live {
        alerts = Alerts::default();
        Then::Anonymous
    } else if t.way.caller().is_none() && !t.named {
        Then::Drop(kept(t, found, permit.ok().as_ref(), true, e)?)
    } else {
        match permit {
            Err(_) => Then::Drop(kept(t, found, None, false, e)?),
            Ok(permit) => {
                let raised = raised(&t.account, found.attempts, t.now, permit.clock_fault());
                alerts.0.extend(raised);
                Then::Settle(Box::new(Settling {
                    permit,
                    stored,
                    decoy,
                    last: found
                        .step
                        .map(|(seen, step)| Seen::new(*step, seen.version())),
                    set: found.pair.map_or(0, |(_, pair)| pair.set),
                    guards: guarded(found, e).build().ok()?,
                }))
            }
        }
    };
    let had = t.replied.lock().ok()?.take_if(|(made, _)| *made == recipe);
    let t = Arc::clone(t);
    let decide = move |reply: HashReply, e: &mut dyn Entropy| {
        let next = answered(&t, then, alerts, &reply, e);
        if let Ok(mut replied) = t.replied.lock() {
            *replied = Some((recipe, reply));
        }
        next.unwrap_or_else(|| done(Err(Refusal::Busy)))
    };
    Some(match had {
        Some((_, reply)) => decide(reply, e),
        None => Next::Hash(request, Box::new(decide)),
    })
}

fn guarded(found: &Account<'_>, mut e: &mut dyn Entropy) -> Builder<Key, Record> {
    let builder = Effect::builder(&mut e);
    found
        .guards
        .iter()
        .fold(builder, |builder, (key, seen)| match seen {
            Some(seen) => builder.expect(key.clone(), seen),
            None => builder.expect_absent(key.clone()),
        })
}

fn counted(attempts: Option<Held<'_, Attempts>>, now: UnixTime, fault: bool) -> Tally {
    let seen = attempts
        .and_then(|(_, attempts)| Tally::read(&ident_factor::Record::Attempts(*attempts).encode()));
    Tally::counted(seen, now.secs(), fault)
}

pub(crate) fn attempted(
    builder: Builder<Key, Record>,
    account: &AccountId,
    attempts: Option<Held<'_, Attempts>>,
    permit: Option<&Permit>,
    nobody: bool,
    now: UnixTime,
) -> Option<Builder<Key, Record>> {
    let expiry = nobody.then(|| now.saturating_add(NOBODY_SECS));
    let record = match (permit, attempts) {
        (None, Some((seen, _))) => seen.record().clone(),
        (permit, _) => {
            let tally = counted(attempts, now, permit.is_some_and(Permit::clock_fault));
            let record = ident_factor::Record::decode(&tally.bytes()).ok()?;
            Record::from_row(Row::Factor(record))
        }
    };
    let key = attempts_key(account);
    Some(match attempts {
        Some((seen, _)) => builder.update(key, seen, record, expiry),
        None => builder.create(key, record, expiry),
    })
}

fn kept(
    t: &Try,
    found: &Account<'_>,
    permit: Option<&Permit>,
    nobody: bool,
    e: &mut dyn Entropy,
) -> Option<Effect<Key, Record>> {
    let builder = guarded(found, e);
    let builder = attempted(builder, &t.account, found.attempts, permit, nobody, t.now)?;
    seen(builder, step_key(&t.account), found.step).build().ok()
}

fn answered(
    t: &Arc<Try>,
    then: Then,
    mut alerts: Alerts,
    reply: &HashReply,
    mut e: &mut dyn Entropy,
) -> Option<Next<Login>> {
    let settling = match then {
        Then::Anonymous => return Some(done(Err(Refusal::Anonymous))),
        _ if matches!(reply, HashReply::Unavailable) => {
            return Some(done(Err(Refusal::Unavailable)));
        }
        Then::Drop(effect) => {
            let domain = Domain::Account(t.account.clone());
            return Some(Next::commit(domain, effect, move || {
                Step::Done(alerts.rejected())
            }));
        }
        Then::Settle(settling) => *settling,
    };
    let Settling {
        permit,
        stored,
        decoy,
        last,
        set,
        guards,
    } = settling;
    let nothing = Secret::new([0; 32]);
    let (target, tag) = match (reply, &stored) {
        (HashReply::Tag(tag), Some(stored)) => (stored, tag),
        (HashReply::Tag(_), None) => (&decoy, &nothing),
        (HashReply::PepperMissing | HashReply::Unavailable, stored) => {
            let missing = |own: &Target| Signal::PepperMissing(t.account.clone(), own.pepper);
            alerts.0.extend(stored.as_ref().map(missing));
            (&decoy, &nothing)
        }
    };
    let current = PepperId::new(u8::try_from(t.secrets.hashing().get()).ok()?);
    let last = last
        .as_ref()
        .map(|last| Seen::new(last.record(), last.version()));
    let held = ident_factor::Held::new(&target.phc, &target.totp, last);
    let code = &t.form.0.code;
    let pending = login_settle(permit, tag, code, &held, one_cost()?, current, &mut e).ok()?;
    let account = t.account.clone();
    let pending = pending
        .lift(
            |key| Key::Factor(account.clone(), key),
            |record| Record::from_row(Row::Factor(record)),
        )
        .and_then(|pending| pending.join(Pending::new((), guards)))
        .ok()?;
    let t = Arc::clone(t);
    Some(Next::hold(
        Domain::Account(account),
        pending,
        move |(verdict, ()): (Result<LoginMatch, Rejected>, ())| match verdict {
            Ok(matched) => Step::Load(entering(
                t,
                Proven {
                    set,
                    step: matched.otp().step(),
                    behind: matches!(matched.password().rehash(), Rehash::Behind(_)),
                },
                alerts,
            )),
            Err(_) => Step::Done(alerts.rejected()),
        },
    ))
}

#[derive(Clone, Copy)]
struct Proven {
    set: u64,
    step: u64,
    behind: bool,
}

fn entering(t: Arc<Try>, proven: Proven, alerts: Alerts) -> Load<Login> {
    let mut keys = first_keys(&t);
    if t.way.caller().is_none() {
        keys.extend([
            Key::Sessions(t.account.clone()),
            Key::Browsers(t.account.clone()),
        ]);
    }
    keys.extend([
        Key::AuditHead(t.account.clone()),
        Key::Untold(t.account.clone()),
        attempts_key(&t.account),
        step_key(&t.account),
    ]);
    let (domain, now, busy) = (Domain::Account(t.account.clone()), t.now, alerts.clone());
    Load::new(
        domain,
        keys,
        now,
        move || busy.refused(Refusal::Busy),
        move |rows, e| {
            entered(&t, proven, &alerts, rows, e)
                .unwrap_or_else(|refusal| Next::Done(alerts.refused(refusal)))
        },
    )
}

fn entered(
    t: &Arc<Try>,
    proven: Proven,
    alerts: &Alerts,
    rows: &Rows<Key, Record>,
    mut e: &mut dyn Entropy,
) -> Result<Next<Login>, Refusal> {
    let (pair_key, step_key) = (Key::Pair(t.account.clone()), step_key(&t.account));
    let pair = held_or_absent(read(rows, &pair_key, pair_of)).ok_or(Refusal::Busy)?;
    let step = held_or_absent(read(rows, &step_key, totp_step_of)).ok_or(Refusal::Busy)?;
    let (Some((pair_seen, pair)), Some((step_seen, step))) = (pair, step) else {
        return Err(Refusal::Rejected);
    };
    let accepted = [&[1, 1][..], &proven.step.to_be_bytes()].concat();
    let found = deciding::Standing {
        active: pair.active,
        set: (pair.set, proven.set),
        step: ident_factor::Record::TotpStep(*step).encode() == accepted,
    };
    if !deciding::stands(&found) {
        return Err(Refusal::Rejected);
    }
    let session = match &t.way {
        Way::Login(browser, name) => {
            let made = Made {
                opener: Opener::Pair,
                browser: name.clone(),
            };
            let entrance = Entrance {
                account: &t.account,
                made,
                browser: *browser,
                bounds: &t.bounds,
                now: t.now,
            };
            begin(rows, entrance, &mut e, |login, told| (login, told))
        }
        Way::StepUp(own) => renew(
            rows,
            own,
            Method::PasswordTotp,
            t.now,
            &mut e,
            |login, told| (login, told),
        ),
    }?;
    let moved = Effect::updated(
        &mut e,
        step_key,
        step_seen,
        step_seen.record().clone(),
        None,
    );
    let session = session
        .join(Pending::new((), moved))
        .map_err(|_| Refusal::Busy)?;
    let entry = Entry {
        domain: Domain::Account(t.account.clone()),
        session,
        pair_key,
        seen: pair_seen.clone(),
        alerts: alerts.clone(),
    };
    let pair = pair.clone();
    let under = move |phc: &Phc| {
        Record::from_row(Row::Pair(PairRow {
            hash: phc.as_str().to_owned(),
            ..pair
        }))
    };
    let wanted = proven.behind && t.again.get().is_none();
    let drawn = wanted.then(|| drawn(&t.form.0.password, t.secrets.hashing(), e));
    let Some((hash, request)) = drawn.flatten() else {
        let again = t.again.get().and_then(Option::as_ref).map(under);
        return entry.made(again, e).ok_or(Refusal::Busy);
    };
    let t = Arc::clone(t);
    Ok(Next::Hash(
        request,
        Box::new(move |reply, e| {
            let made = match reply {
                HashReply::Tag(tag) => hash.phc(&tag).ok(),
                HashReply::PepperMissing | HashReply::Unavailable => None,
            };
            let again = t.again.get_or_init(|| made).as_ref().map(under);
            let alerts = entry.alerts.clone();
            entry
                .made(again, e)
                .unwrap_or_else(|| Next::Done(alerts.refused(Refusal::Busy)))
        }),
    ))
}

struct Entry {
    domain: Domain,
    session: Pending<(Told, ()), Key, Record>,
    pair_key: Key,
    seen: Seen<Record>,
    alerts: Alerts,
}

impl Entry {
    fn made(self, again: Option<Record>, mut e: &mut dyn Entropy) -> Option<Next<Login>> {
        let builder = Effect::builder(&mut e);
        let pair = match again {
            Some(record) => builder.update(self.pair_key, &self.seen, record, None),
            None => builder.expect(self.pair_key, &self.seen),
        };
        let pending = self
            .session
            .join(Pending::new((), pair.build().ok()?))
            .ok()?;
        let Alerts(mut signals) = self.alerts;
        signals.retain(|signal| !matches!(signal, Signal::Backoff(..)));
        Some(Next::hold(
            self.domain,
            pending,
            move |(((login, told), ()), ())| {
                let login_signal = Signal::Login(Method::PasswordTotp);
                signals.insert(0, login_signal);
                Step::Done(Outcome::new(Ok(login), told, signals))
            },
        ))
    }
}
