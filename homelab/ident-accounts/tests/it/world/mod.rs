use std::borrow::Borrow;
use std::collections::BTreeMap;

use ident_accounts::{
    AccountId, BreachReply, BrowserToken, Commit, Config, Core, Domain, EnrolToken, HashReply,
    HashRequest, Key, KeyVersion, Load, LoggedIn, Older, Outcome, PairForm, PasswordChoice,
    PepperVersion, Record, Refusal, Secrets, ServiceName, SessionToken, Step,
};
use ident_base::{
    Digest, Effect, Entropy, Rows, Secret, Slot, Store as _, UnixTime, Version, b64url_decode,
    b64url_encode,
};
use ident_expose::Expose as _;
use ident_factor::OtpCode;
use ident_testkit::{MemStore, unhex};
use ident_webauthn_rp::{Origin, RpId};
use sha2::{Digest as _, Sha256};

pub(crate) mod authenticator;
pub(crate) mod office;

pub(crate) type Any<T> = Result<T, Box<dyn std::error::Error>>;
pub(crate) type Check = Any<()>;

pub(crate) const PASSWORD: &str = "correct horse battery staple";
/// The key of RFC 6238 appendix B, whose code at `NOW` is in its table.
pub(crate) const TOTP_KEY: &[u8; 20] = b"12345678901234567890";
pub(crate) const OPENED: u64 = 1_111_111_000;
pub(crate) const NOW: u64 = 1_111_111_109;
pub(crate) const CODE: &str = "081804";
pub(crate) const STEP: u64 = 37_037_036;
/// RFC 6238 appendix B: the code of the next step.
pub(crate) const LATER_CODE: &str = "050471";
/// The SHA-256 of "ada", by node.
const ADA: &str = "fdee430d40bd57deeac186cd9790033d0f06f909a8806e7ce6e717ab7c7d5029";
pub(crate) const RANGE: &str = "0018A45C4D1DEF81644B54AB7F969B88D65:1\r\n";
pub(crate) const TAG: [u8; 32] = [0x7a; 32];

pub(crate) const SETUP: u8 = 0;
pub(crate) const SESSION: u8 = 5;

type Hash = (Vec<u8>, [u8; 16], u32, [u32; 3]);

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Asked {
    pub(crate) ranges: Vec<String>,
    pub(crate) hashes: Vec<Hash>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Trip {
    Load(usize),
    Hash,
    Commit(usize, usize),
}

pub(crate) type Tried = Any<(Outcome<Result<LoggedIn, Refusal>>, Asked)>;

pub(crate) struct Held<T>(pub(crate) Box<Commit<T>>);

pub(crate) fn deciding<T: 'static>(
    store: &mut MemStore<Key, Record>,
    e: &mut impl Entropy,
    tag: Option<[u8; 32]>,
    mut step: Step<T>,
) -> Option<Held<T>> {
    loop {
        step = match step {
            Step::Load(load) => {
                let rows = if load.domain() == &Domain::Directory {
                    store.clone().load(load.keys(), load.now())
                } else {
                    store.load(load.keys(), load.now())
                };
                load.resume(rows.ok()?, e)
            }
            Step::Hash(wait) => wait.resume(HashReply::Tag(Secret::new(tag?)), e),
            Step::Commit(commit) if commit.domain() == &Domain::Directory && lists(&commit) => {
                let applied = store.clone().apply(commit.effect(), commit.now()).ok()?;
                commit.resume(applied)
            }
            Step::Commit(commit) => return Some(Held(Box::new(commit))),
            _ => return None,
        };
    }
}

fn lists<T>(commit: &Commit<T>) -> bool {
    let mut puts = commit.effect().puts();
    puts.any(|(key, ..)| matches!(key, Key::Due(_)))
}

impl<T> Borrow<Effect<Key, Record>> for Held<T> {
    fn borrow(&self) -> &Effect<Key, Record> {
        self.0.effect()
    }
}

pub(crate) struct Draws {
    nonce: u8,
    other: u16,
    pub(crate) last: [u8; 32],
}

impl Entropy for Draws {
    fn fill(&mut self, dest: &mut [u8]) {
        if dest.len() == TOTP_KEY.len() {
            dest.copy_from_slice(TOTP_KEY);
        } else if dest.len() == 12 {
            self.nonce += 1;
            dest.fill(self.nonce);
        } else {
            self.other += 1;
            let [high, low] = self.other.to_be_bytes();
            dest.fill(low);
            if let Some(first) = dest.first_mut() {
                *first ^= high;
            }
            if let Ok(drawn) = <[u8; 32]>::try_from(&*dest) {
                self.last = drawn;
            }
        }
    }
}

pub(crate) struct World {
    pub(crate) account: AccountId,
    pub(crate) core: Core,
    pub(crate) store: MemStore<Key, Record>,
    pub(crate) browser: BrowserToken,
    pub(crate) breach: Option<Vec<u8>>,
    pub(crate) hashed: fn(&HashRequest) -> HashReply,
    pub(crate) trips: Vec<Trip>,
    pub(crate) e: Draws,
    unread: Option<(Key, Version)>,
}

pub(crate) fn ok<T, E: std::fmt::Debug>(result: Result<T, E>) -> Any<T> {
    result.map_err(|e| format!("{e:?}").into())
}

pub(crate) fn at(secs: u64) -> UnixTime {
    UnixTime::new(secs)
}

/// AES-256-GCM of RFC 6238's key by node's `createCipheriv`.
pub(crate) fn golden(name: &str) -> Any<Vec<u8>> {
    let mut file = golden_file(include_str!("../../golden/seal.txt"));
    Ok(file.remove(name).ok_or("no golden")?)
}

pub(crate) fn golden_file(text: &'static str) -> BTreeMap<&'static str, Vec<u8>> {
    text.lines()
        .filter_map(|line| {
            let (name, hex) = line.split_once(' ')?;
            Some((name, unhex(hex)))
        })
        .collect()
}

pub(crate) fn digest(secret: u8) -> Digest {
    Secret::new([secret; 32]).digest()
}

pub(crate) fn field(bytes: &[u8]) -> Vec<u8> {
    let length = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    [&length.to_be_bytes()[..], bytes].concat()
}

pub(crate) fn phc(salt: &[u8]) -> String {
    phc_under(1, salt)
}

pub(crate) fn phc_under(pepper: u8, salt: &[u8]) -> String {
    let text = |bytes: &[u8]| b64url_encode(bytes).replace('-', "+").replace('_', "/");
    let (salt, tag) = (text(salt), text(&TAG));
    let pepper = text(&[pepper]);
    format!("$argon2id$v=19$m=65536,t=3,p=4,keyid={pepper}${salt}${tag}")
}

pub(crate) fn sealed(hash: &str, version: u32, sealed: &[u8]) -> Vec<u8> {
    [
        field(hash.as_bytes()),
        version.to_be_bytes().to_vec(),
        field(sealed),
    ]
    .concat()
}

pub(crate) fn pair_row(hash: &str, version: u32, key: &[u8], set: u64) -> Vec<u8> {
    [
        &[1, 7][..],
        &sealed(hash, version, key),
        &[1],
        &set.to_be_bytes(),
    ]
    .concat()
}

pub(crate) fn step_row(step: u64) -> Vec<u8> {
    [&[1, 9, 1, 1][..], &step.to_be_bytes()].concat()
}

pub(crate) fn attempts_row(count: u32, last: u64) -> Vec<u8> {
    let (count, last) = (count.to_be_bytes(), last.to_be_bytes());
    [&[1, 9, 1, 0][..], &count, &last].concat()
}

pub(crate) fn ada() -> Any<Key> {
    let digest = <[u8; 32]>::try_from(unhex(ADA)).map_err(|_| "no digest")?;
    Ok(Key::Username(Digest::from_bytes(digest)))
}

pub(crate) fn peppered(versions: &[u32]) -> Any<Secrets> {
    let (current, older) = versions.split_first().ok_or("no pepper")?;
    let current = PepperVersion::new(*current);
    let secrets = Secrets::new(KeyVersion::new(2), Secret::new([0x51; 32]), current)
        .retiring_seal(KeyVersion::new(1), Secret::new([0x50; 32]))?;
    older.iter().try_fold(secrets, |secrets, version| {
        Ok(secrets.older_pepper(PepperVersion::new(*version))?)
    })
}

impl World {
    pub(crate) fn newcomer(&mut self) -> AccountId {
        AccountId::generate(&mut self.e)
    }

    pub(crate) fn new() -> Any<Self> {
        Self::over(peppered(&[1])?)
    }

    pub(crate) fn paired(secrets: Secrets, hash: &str) -> Any<Self> {
        let mut w = Self::over(secrets)?;
        let account = b64url_decode(&w.account.to_string())?;
        w.set(ada()?, &[&[1, 15, 1][..], &account].concat())?;
        w.set(w.pair_key(), &pair_row(hash, 2, &golden("pair")?, 7))?;
        Ok(w)
    }

    pub(crate) fn over(secrets: Secrets) -> Any<Self> {
        let config = Config::new(
            RpId::parse("example.org")?,
            Origin::parse("https://example.org")?,
            ServiceName::parse("Example & Co")?,
            secrets,
            None,
        );
        let mut w = Self {
            account: AccountId::parse(&b64url_encode(&[9; 16]))?,
            core: Core::new(config),
            store: MemStore::new(),
            browser: BrowserToken::parse(&b64url_encode(&[1; 32]))?,
            breach: Some(RANGE.into()),
            hashed: |_| HashReply::Tag(Secret::new(TAG)),
            trips: Vec::new(),
            e: Draws {
                nonce: 0,
                other: 0,
                last: [0; 32],
            },
            unread: None,
        };
        w.identity(1, 5)?;
        Ok(w)
    }

    pub(crate) fn addressed(&mut self) -> Check {
        let account = b64url_decode(&self.account.to_string())?;
        let address = Key::Email(Digest::from_bytes(
            Sha256::digest(b"ada@example.org").into(),
        ));
        self.set(address, &[&[1, 14][..], &account].concat())
    }

    pub(crate) fn pair_key(&self) -> Key {
        Key::Pair(self.account.clone())
    }

    pub(crate) fn step_key(&self) -> Key {
        Key::Factor(self.account.clone(), ident_factor::Key::TotpStep)
    }

    pub(crate) fn attempts_key(&self) -> Key {
        Key::Factor(self.account.clone(), ident_factor::Key::Attempts)
    }

    pub(crate) fn attempts(&self) -> Option<Vec<u8>> {
        self.row(&self.attempts_key())
    }

    pub(crate) fn sessions(&self) -> usize {
        let rows = self.rows();
        let sessions = rows.keys().filter(|key| matches!(key, Key::Session(..)));
        sessions.count()
    }

    pub(crate) fn token(&self, secret: u8) -> String {
        format!("{}.{}", self.account, b64url_encode(&[secret; 32]))
    }

    pub(crate) fn identity(&mut self, standing: u8, epoch: u64) -> Check {
        let row = identity_row(standing, epoch);
        self.set(Key::Identity(self.account.clone()), &row)
    }

    pub(crate) fn set(&mut self, key: Key, bytes: &[u8]) -> Check {
        let record = Record::decode(bytes)?;
        let rows = ok(self.store.load(std::slice::from_ref(&key), at(OPENED)))?;
        let effect = match rows.get(&key) {
            Some(Slot::Row(seen)) => Effect::updated(&mut self.e, key, seen, record, None),
            _ => Effect::created(&mut self.e, key, record, None),
        };
        ok(ok(self.store.apply(&effect, at(OPENED)))?)?;
        Ok(())
    }

    pub(crate) fn forget(&mut self, key: Key) -> Check {
        let rows = ok(self.store.load(std::slice::from_ref(&key), at(OPENED)))?;
        let Some(Slot::Row(seen)) = rows.get(&key) else {
            return Err("no row".into());
        };
        let effect = Effect::deleted(&mut self.e, key, seen);
        ok(ok(self.store.apply(&effect, at(OPENED)))?)?;
        Ok(())
    }

    pub(crate) fn row(&self, key: &Key) -> Option<Vec<u8>> {
        self.rows().remove(key)
    }

    pub(crate) fn rows(&self) -> BTreeMap<Key, Vec<u8>> {
        let rows = self.store.contents(at(NOW)).into_iter();
        rows.map(|(key, record)| (key, record.encode())).collect()
    }

    pub(crate) fn enrolment(
        &mut self,
        secret: u8,
        cause: u8,
        candidate: Option<&[u8]>,
    ) -> Any<EnrolToken> {
        let by_code = cause == 2;
        if by_code {
            self.set(Key::Codes(self.account.clone()), &[1, 8, 0])?;
        }
        self.set(
            Key::Enrolment(self.account.clone(), digest(secret)),
            &[
                &[1, 4][..],
                self.browser.binding().digest().as_bytes(),
                &[cause],
                &5_u64.to_be_bytes(),
                &OPENED.to_be_bytes(),
                &[0, u8::from(candidate.is_some())],
                candidate.unwrap_or_default(),
                if by_code { &[0] } else { &[] },
            ]
            .concat(),
        )?;
        Ok(EnrolToken::parse(&self.token(secret))?)
    }

    pub(crate) fn session(&mut self) -> Any<SessionToken> {
        let (id, time) = ([4; 16], OPENED.to_be_bytes());
        let row = [&[1, 2][..], &id, &[0], &time, &time, &time];
        let row = [&row.concat()[..], &5_u64.to_be_bytes()].concat();
        self.set(Key::Session(self.account.clone(), digest(40)), &row)?;
        let listed = [&[1, 3, 1][..], &id, digest(40).as_bytes(), &time].concat();
        self.set(Key::Sessions(self.account.clone()), &listed)?;
        Ok(SessionToken::parse(&self.token(40))?)
    }

    pub(crate) fn login(&mut self, who: &str, password: &str, code: &str, now: u64) -> Tried {
        let form = PairForm::new(who, password, code)?;
        self.drive(self.core.login_pair(&form, &self.browser, None, at(now)))
    }

    pub(crate) fn step_up(&mut self, token: &SessionToken, who: &str, code: &str) -> Tried {
        let form = PairForm::new(who, PASSWORD, code)?;
        self.drive(self.core.step_up_pair(token, &form, at(NOW)))
    }

    fn load<T: 'static>(&mut self, load: &Load<T>) -> Any<Rows<Key, Record>> {
        if load.keys().is_empty() {
            return Err("a load of nothing".into());
        }
        self.loaded(load.keys(), load.now())
    }

    pub(crate) fn held<T: 'static>(&mut self, mut step: Step<T>) -> Any<Held<T>> {
        loop {
            step = match step {
                Step::Load(load) => {
                    let rows = self.load(&load)?;
                    load.resume(rows, &mut self.e)
                }
                Step::Hash(wait) => {
                    let reply = (self.hashed)(wait.request());
                    wait.resume(reply, &mut self.e)
                }
                Step::Commit(commit) => return Ok(Held(Box::new(commit))),
                _ => return Err("no commit".into()),
            };
        }
    }

    pub(crate) fn commit<T>(&mut self, held: Held<T>) -> Any<Step<T>> {
        let result = ok(self.store.apply(held.0.effect(), held.0.now()))?;
        Ok(held.0.resume(result))
    }

    pub(crate) fn cut<T: 'static>(&mut self, mut step: Step<T>, commits: usize) -> Any<Step<T>> {
        for _ in 0..commits {
            let held = self.held(step)?;
            step = self.commit(held)?;
        }
        Ok(step)
    }

    pub(crate) fn release<T: 'static>(&mut self, held: Held<T>) -> Any<(Outcome<T>, Asked)> {
        self.drive(Step::Commit(*held.0))
    }

    fn loaded(&mut self, keys: &[Key], now: UnixTime) -> Any<Rows<Key, Record>> {
        let mut rows = ok(self.store.load(keys, now))?;
        if let Some((key, version)) = &self.unread
            && matches!(rows.get(key), Some(Slot::Row(row)) if row.version() == *version)
        {
            rows.corrupt_at(key.clone(), *version);
        }
        Ok(rows)
    }

    pub(crate) fn garble(&mut self, key: Key) -> Check {
        let rows = ok(self.store.load(std::slice::from_ref(&key), at(OPENED)))?;
        let Some(Slot::Row(row)) = rows.get(&key) else {
            return Err("no row".into());
        };
        self.unread = Some((key, row.version()));
        Ok(())
    }

    pub(crate) fn drive<T: 'static>(&mut self, mut step: Step<T>) -> Any<(Outcome<T>, Asked)> {
        let mut asked = Asked::default();
        self.trips.clear();
        loop {
            step = match step {
                Step::Load(load) => {
                    self.trips.push(Trip::Load(load.keys().len()));
                    let rows = self.load(&load)?;
                    load.resume(rows, &mut self.e)
                }
                Step::Commit(commit) => {
                    let effect = commit.effect();
                    let written = effect.puts().count() + effect.deletes().count();
                    self.trips
                        .push(Trip::Commit(written, effect.guards().count()));
                    let result = ok(self.store.apply(commit.effect(), commit.now()))?;
                    commit.resume(result)
                }
                Step::Fetch(fetch) => {
                    asked.ranges.push(fetch.range().as_str().to_owned());
                    let reply = self
                        .breach
                        .as_deref()
                        .map_or(BreachReply::Unavailable, BreachReply::Range);
                    fetch.resume(reply, &mut self.e)
                }
                Step::Hash(wait) => {
                    self.trips.push(Trip::Hash);
                    let r = wait.request();
                    let reply = (self.hashed)(r);
                    asked.hashes.push((
                        r.password().expose().to_vec(),
                        *r.salt(),
                        r.pepper().get(),
                        [r.memory_kib(), r.passes(), r.lanes()],
                    ));
                    wait.resume(reply, &mut self.e)
                }
                Step::Done(outcome) => return Ok((outcome, asked)),
                _ => return Err("another step".into()),
            };
        }
    }

    pub(crate) fn start(
        &mut self,
        enrol: &EnrolToken,
        password: &str,
        now: u64,
    ) -> Any<(
        Outcome<Result<ident_accounts::TotpOffer, ident_accounts::Refusal>>,
        Asked,
    )> {
        let choice = PasswordChoice::new(password)?;
        let step = self
            .core
            .enrol_pair_start(enrol, choice, &self.browser, at(now));
        self.drive(step)
    }

    pub(crate) fn finish(
        &mut self,
        enrol: &EnrolToken,
        code: &str,
        now: u64,
    ) -> Any<Outcome<Result<ident_accounts::Enrolled, ident_accounts::Refusal>>> {
        let code = OtpCode::parse(code)?;
        let step = self
            .core
            .enrol_pair_finish(enrol, code, Older::Removed, &self.browser, at(now));
        let (outcome, asked) = self.drive(step)?;
        assert_eq!(asked, Asked::default());
        Ok(outcome)
    }
}

pub(crate) fn identity_row(standing: u8, epoch: u64) -> Vec<u8> {
    [
        &[1, 1][..],
        &field(b"ada"),
        &field(b"ada@example.org"),
        &field(b"Ada"),
        &[0, 0, standing, 0],
        &epoch.to_be_bytes(),
        &[0],
    ]
    .concat()
}
