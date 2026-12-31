#![allow(dead_code, reason = "each file of tests uses part of this")]
use ident_base::{Effect, Entropy, Row, Slot, Store, UnixTime};
use ident_factor::{
    Attempts, Backoff, Cap, Cost, Digits, ErrorKind, FreeAttempts, Key, Lanes, Memory, OtpAlg,
    OtpCode, OtpKey, OtpMatch, Passes, Pepper, PepperId, Period, Permit, Record, RecoveryCode,
    RecoveryCount, RecoveryHash, Rejected, Skew, Throttle, Totp, Wait, recovery_generate,
};
use ident_testkit::{MemStore, Seeded, seeded};
use serde::Deserialize;

pub(crate) type Mem = MemStore<Key, Record>;
pub(crate) type Boxed = Box<dyn std::error::Error>;

pub(crate) fn kind<T>(r: Result<T, ident_factor::Error>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

pub(crate) fn cost(kib: u32, passes: u32, lanes: u32) -> Result<Cost, ident_factor::Error> {
    Cost::new(Memory::kib(kib), Passes::new(passes), Lanes::new(lanes))
}

#[derive(Clone, Deserialize)]
pub(crate) struct Case {
    pub(crate) id: String,
    pub(crate) secret: String,
    pub(crate) alg: String,
    pub(crate) digits: u8,
    pub(crate) step: u32,
    pub(crate) time: u64,
    pub(crate) window: u8,
    pub(crate) last_step: Option<u64>,
    pub(crate) code: String,
    pub(crate) expect: Expect,
}

#[derive(Clone, Deserialize)]
pub(crate) struct Expect {
    pub(crate) ok: bool,
    pub(crate) step: Option<u64>,
    pub(crate) kind: Option<String>,
}

pub(crate) fn totp(c: &Case) -> Option<Totp> {
    let alg = match c.alg.as_str() {
        "sha1" => OtpAlg::Sha1,
        "sha256" => OtpAlg::Sha256,
        "sha512" => OtpAlg::Sha512,
        _ => return None,
    };
    let digits = if c.digits == 6 {
        Digits::Six
    } else {
        Digits::Eight
    };
    let skew = if c.window == 0 {
        Skew::Exact
    } else {
        Skew::One
    };
    let key = OtpKey::import(ident_testkit::unhex(&c.secret)).ok()?;
    Some(Totp::new(key, alg, digits, Period::new(c.step).ok()?, skew))
}

pub(crate) fn step_record(step: u64) -> Option<Record> {
    Record::decode(&[&[1, 1][..], &step.to_be_bytes()].concat()).ok()
}

pub(crate) fn applied(
    store: &mut Mem,
    effect: &Effect<Key, Record>,
    now: UnixTime,
) -> Option<ident_base::Receipt> {
    store.apply(effect, now).ok()?.ok()
}

pub(crate) fn seed_step(store: &mut Mem, e: &mut Seeded, step: u64) -> Option<()> {
    let effect = Effect::created(e, Key::TotpStep, step_record(step)?, None);
    applied(store, &effect, UnixTime::new(0)).map(drop)
}

pub(crate) fn stored(store: &mut Mem, key: Key) -> Option<Row<Record>> {
    let rows = store.load(&[key], UnixTime::new(0)).ok()?;
    match rows.get(&key)? {
        Slot::Row(r) => Some(Row::new(r.record().clone(), r.version())),
        _ => None,
    }
}

pub(crate) fn last(store: &mut Mem) -> Option<Row<ident_factor::TotpStep>> {
    let row = stored(store, Key::TotpStep)?;
    match row.record() {
        Record::TotpStep(s) => Some(Row::new(*s, row.version())),
        _ => None,
    }
}

pub(crate) fn attempts(store: &mut Mem) -> Option<Vec<u8>> {
    stored(store, Key::Attempts).map(|r| r.record().encode())
}

pub(crate) fn attempts_row(store: &mut Mem) -> Option<Row<Attempts>> {
    let row = stored(store, Key::Attempts)?;
    match row.record() {
        Record::Attempts(a) => Some(Row::new(*a, row.version())),
        _ => None,
    }
}

pub(crate) fn recovery_row(store: &mut Mem, code: &RecoveryCode) -> Option<Row<RecoveryHash>> {
    let row = stored(store, code.key())?;
    match row.record() {
        Record::Recovery(h) => Some(Row::new(*h, row.version())),
        _ => None,
    }
}

pub(crate) fn recovery_codes(
    store: &mut Mem,
    n: u8,
    e: &mut impl Entropy,
    now: UnixTime,
) -> Result<Vec<RecoveryCode>, Boxed> {
    let pending = recovery_generate(RecoveryCount::new(n)?, e)?;
    let receipt = applied(store, pending.effect(), now).ok_or("apply")?;
    Ok(pending.settle(receipt)?)
}

pub(crate) fn count(store: &mut Mem) -> Option<u32> {
    let bytes = stored(store, Key::Attempts)?.record().encode();
    bytes.get(2..6)?.try_into().ok().map(u32::from_be_bytes)
}

pub(crate) fn seen<T>(row: &Row<T>) -> Row<&T> {
    Row::new(row.record(), row.version())
}

pub(crate) fn permit(attempts: Option<Row<&Attempts>>, now: UnixTime) -> Option<Permit> {
    let policy = Backoff::new(
        FreeAttempts::new(10).ok()?,
        Wait::new(1).ok()?,
        Cap::new(3_600).ok()?,
    );
    Throttle::new(policy).check(attempts, now).ok()
}

pub(crate) fn verify_once(
    store: &mut Mem,
    e: &mut Seeded,
    totp: &Totp,
    code: &OtpCode,
    now: UnixTime,
) -> Option<Result<OtpMatch, Rejected>> {
    let (attempts, step) = (attempts_row(store), last(store));
    let permit = permit(attempts.as_ref().map(seen), now)?;
    let pending = totp.verify(permit, code, step.as_ref().map(seen), e).ok()?;
    let receipt = applied(store, pending.effect(), now)?;
    pending.settle(receipt).ok()
}

pub(crate) fn rfc6238() -> Vec<Case> {
    let mut cases = Vec::new();
    let tally = ident_testkit::vectors::run(
        ident_testkit::vector!("rfc6238/totp.json"),
        1,
        |c: &Case| {
            cases.push(c.clone());
            ident_testkit::vectors::Outcome::Checked
        },
    );
    assert_eq!(tally.checked(), tally.total());
    cases
}

pub(crate) enum Outcome {
    Unparsed(ErrorKind),
    Verdict(Result<OtpMatch, Rejected>),
}

pub(crate) fn run(c: &Case) -> Option<(Outcome, Mem)> {
    let (mut store, mut e) = (Mem::new(), seeded(1));
    if let Some(step) = c.last_step {
        seed_step(&mut store, &mut e, step)?;
    }
    let Ok(code) = OtpCode::parse(&c.code) else {
        return OtpCode::parse(&c.code)
            .err()
            .map(|err| (Outcome::Unparsed(err.kind()), store));
    };
    let verdict = verify_once(&mut store, &mut e, &totp(c)?, &code, UnixTime::new(c.time))?;
    Some((Outcome::Verdict(verdict), store))
}

pub(crate) const PEPPER_KEY: [u8; 32] = [0x42; 32];

pub(crate) const RETIRED_KEY: [u8; 32] = [0x24; 32];

pub(crate) fn pepper(id: u8, key: &[u8]) -> Result<Pepper, ident_factor::Error> {
    Pepper::new(PepperId::new(id), key.to_vec())
}
