use core::fmt;
use std::sync::Arc;

use ident_base::{
    BrowserBinding, Builder, Effect, Entropy, Row as Seen, Rows, Secret, SecretBytes, UnixTime,
};
use ident_expose::Expose as _;
use ident_factor::{
    Cost, Digits, Lanes, Memory, NewHash, OtpAlg, OtpCode, OtpKey, Passes, PepperId, Period,
    Recipe, Skew, Totp,
};
use sha1::{Digest as _, Sha1};
use zeroize::Zeroizing;

use crate::account::{held_or_absent, pair_of, step_key, step_of};
use crate::audit::AuditEvent;
use crate::config::{Core, KeyVersion, PepperVersion, Secrets, ServiceName};
use crate::enrol::{self, Cause, Completed, Grant, Older, Open, Opener, codes_of};
use crate::error::{Error, ErrorKind, Refusal};
use crate::names::{AccountId, Identifier, Username};
use crate::seal;
use crate::session::{Method, done, finished, read};
use crate::step::{BreachRange, BreachReply, Load, Next, Step};
use crate::store::{Candidate, Domain, EnrolmentRow, Key, PairRow, Record, Row, SealedIn};
use crate::token::{BrowserToken, EnrolToken};
use crate::{
    ARGON2_LANES, ARGON2_MEMORY_KIB, ARGON2_PASSES, ENROL_SECS, PASSWORD_MAX, PASSWORD_MIN,
};

mod deciding;
mod enrolling;
mod login;

pub use login::Resealed;
pub(crate) use login::{attempted, named_by, permitted, raised};

use enrolling::{Corpus, SUFFIX, Verdict, Write};

const FORMAT: u8 = 1;
const SALT: usize = 16;
const HEAD: usize = 17 + SALT;
const MAX_PASSWORD: usize = PASSWORD_MAX * 4;

const RANGE: usize = 5;
const BASE32_TEXT: usize = 32;
const STEP_SECS: u32 = 30;

const TAG: u8 = 1;
const PEPPER_MISSING: u8 = 2;
const UNAVAILABLE: u8 = 3;

pub struct PairForm(Arc<Form>);

struct Form {
    who: Identifier,
    password: SecretBytes,
    code: OtpCode,
}

#[derive(Debug)]
pub struct PasswordChoice(SecretBytes);

/// A TOTP key to enrol, shown once.
#[derive(Debug)]
pub struct TotpOffer {
    key: SecretBytes,
    service: ServiceName,
    username: Username,
}

/// One hash for the hasher: Argon2id version 19 with a 32-byte tag, the pepper as its secret.
pub struct HashRequest {
    password: SecretBytes,
    salt: [u8; SALT],
    pepper: PepperVersion,
    memory_kib: u32,
    passes: u32,
    lanes: u32,
}

#[non_exhaustive]
#[derive(Debug)]
pub enum HashReply {
    Tag(Secret<32>),
    PepperMissing,
    Unavailable,
}

const fn password_fits(password: &[u8]) -> Result<(), Error> {
    match password.len() {
        0 => Err(Error::new(ErrorKind::Malformed)),
        1..=MAX_PASSWORD => Ok(()),
        _ => Err(Error::new(ErrorKind::TooLarge)),
    }
}

const fn cost_fits(memory_kib: u32, passes: u32, lanes: u32) -> Result<(), Error> {
    let above = memory_kib > ARGON2_MEMORY_KIB || passes > ARGON2_PASSES || lanes > ARGON2_LANES;
    let floor = Cost::new(
        Memory::kib(memory_kib),
        Passes::new(passes),
        Lanes::new(lanes),
    );
    match floor {
        Ok(_) if !above => Ok(()),
        _ => Err(Error::new(ErrorKind::OutOfRange)),
    }
}

impl PairForm {
    pub fn new(who: &str, password: &str, code: &str) -> Result<Self, Error> {
        let who = Identifier::parse(who)?;
        password_fits(password.as_bytes())?;
        let code = OtpCode::parse(code).map_err(|e| match e.kind() {
            ident_factor::ErrorKind::TooLarge => Error::new(ErrorKind::TooLarge),
            _ => Error::new(ErrorKind::Malformed),
        })?;
        Ok(Self(Arc::new(Form {
            who,
            password: SecretBytes::new(password.as_bytes().to_vec()),
            code,
        })))
    }
}

impl fmt::Debug for PairForm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PairForm").finish_non_exhaustive()
    }
}

impl PasswordChoice {
    pub fn new(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_PASSWORD {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        match text.chars().count() {
            0..PASSWORD_MIN => Err(Error::new(ErrorKind::OutOfRange)),
            PASSWORD_MIN..=PASSWORD_MAX => Ok(Self(SecretBytes::new(text.as_bytes().to_vec()))),
            _ => Err(Error::new(ErrorKind::TooLarge)),
        }
    }

    fn split(&self) -> Option<(BreachRange, Zeroizing<[u8; SUFFIX]>)> {
        let mut digits = Zeroizing::new([0; RANGE + SUFFIX]);
        let digest = Zeroizing::new(<[u8; 20]>::from(Sha1::digest(self.0.expose())));
        for (pair, byte) in digits.as_chunks_mut().0.iter_mut().zip(digest.iter()) {
            *pair = [hex(byte >> 4), hex(byte & 0x0f)];
        }
        let (range, suffix) = digits.split_first_chunk::<RANGE>()?;
        let range = core::str::from_utf8(range).ok()?;
        Some((
            BreachRange::new(range),
            Zeroizing::new(suffix.try_into().ok()?),
        ))
    }
}

const fn hex(nibble: u8) -> u8 {
    match nibble {
        0..=9 => b'0'.saturating_add(nibble),
        _ => b'A'.saturating_add(nibble.saturating_sub(10)),
    }
}

impl TotpOffer {
    /// It holds the key in clear, for the person who enrols and nobody else.
    pub fn uri(&self) -> impl fmt::Display + '_ {
        Uri(self)
    }
}

struct Uri<'a>(&'a TotpOffer);

/// RFC 3986 section 2.1.
fn escaped(f: &mut fmt::Formatter<'_>, text: &str) -> fmt::Result {
    for &byte in text.as_bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            write!(f, "{}", char::from(byte))?;
        } else {
            write!(f, "%{byte:02X}")?;
        }
    }
    Ok(())
}

/// RFC 4648 section 6.
fn base32(key: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(BASE32_TEXT));
    for &[a, b, c, d, e] in key.as_chunks().0 {
        let bits = u64::from_be_bytes([0, 0, 0, a, b, c, d, e]);
        for shift in (0..40).step_by(5).rev() {
            text.push(match u8::try_from(bits >> shift & 0x1f) {
                Ok(value @ 0..=25) => char::from(b'A'.saturating_add(value)),
                Ok(value) => char::from(b'2'.saturating_add(value.saturating_sub(26))),
                Err(_) => '=',
            });
        }
    }
    text
}

impl fmt::Display for Uri<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let TotpOffer {
            key,
            service,
            username,
        } = self.0;
        f.write_str("otpauth://totp/")?;
        escaped(f, service.as_str())?;
        f.write_str(":")?;
        escaped(f, username.as_str())?;
        f.write_str("?secret=")?;
        f.write_str(&base32(key.expose()))?;
        f.write_str("&issuer=")?;
        escaped(f, service.as_str())?;
        write!(f, "&algorithm=SHA1&digits=6&period={STEP_SECS}")
    }
}

type Offered = Result<TotpOffer, Refusal>;

impl Core {
    pub fn enrol_pair_start(
        &self,
        enrol: &EnrolToken,
        choice: PasswordChoice,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Offered> {
        let ask = Arc::new(Ask {
            seen: enrol::Seen::of(enrol, self.config().sessions()),
            account: enrol.account().clone(),
            binding: browser.binding(),
            now,
            choice,
            service: self.config().service().clone(),
            secrets: Arc::clone(self.config().secrets()),
        });
        Step::Load(choosing(&ask, Vec::new()))
    }

    pub fn enrol_pair_finish(
        &self,
        enrol: &EnrolToken,
        code: OtpCode,
        older: Older,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Completed> {
        let proof = Arc::new(Proof {
            seen: enrol::Seen::of(enrol, self.config().sessions()),
            account: enrol.account().clone(),
            binding: browser.binding(),
            now,
            code,
            older,
            secrets: Arc::clone(self.config().secrets()),
        });
        Step::Load(proving(&proof, Vec::new()))
    }
}

struct Ask {
    seen: enrol::Seen,
    account: AccountId,
    binding: BrowserBinding,
    now: UnixTime,
    choice: PasswordChoice,
    service: ServiceName,
    secrets: Arc<Secrets>,
}

struct Kept {
    enrolment: Seen<Record>,
    row: EnrolmentRow,
    identity: Seen<Record>,
    username: Username,
    opener: Vec<(Key, Seen<Record>)>,
    codes: Option<Seen<Record>>,
}

fn choosing(ask: &Arc<Ask>, more: Vec<Key>) -> Load<Offered> {
    let mut keys = ask.seen.entry();
    keys.extend(more);
    let (now, ask) = (ask.now, Arc::clone(ask));
    Load::new(
        Domain::Account(ask.account.clone()),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, _| checking(rows, &ask),
    )
}

fn checking(rows: &Rows<Key, Record>, ask: &Arc<Ask>) -> Next<Offered> {
    let open = match enrol::open(rows, &ask.seen, &ask.binding, ask.now) {
        Ok(open) => open,
        Err(refusal) => return done(Err(refusal)),
    };
    if open.enrolment.1.cause == Cause::Device {
        return done(Err(Refusal::Forbidden));
    }
    let held = match enrol::opener(rows, &open, &ask.account, &ask.seen, ask.now) {
        Ok(Opener::Holds(held)) => held,
        Ok(Opener::Unread(keys)) => return Next::Load(choosing(ask, keys)),
        Err(refusal) => return done(Err(refusal)),
    };
    match enrol::link_holds(rows, &open, &ask.account, ask.now) {
        Ok(keys) if keys.is_empty() => {}
        Ok(keys) => return Next::Load(choosing(ask, keys)),
        Err(refusal) => return done(Err(refusal)),
    }
    let Some(codes) = held_or_absent(read(rows, &ask.seen.codes, codes_of)) else {
        return done(Err(Refusal::Busy));
    };
    let kept = Kept {
        codes: codes.map(|(row, _)| row.clone()),
        enrolment: open.enrolment.0.clone(),
        row: open.enrolment.1.clone(),
        identity: open.identity.0.clone(),
        username: open.identity.1.username.clone(),
        opener: held
            .into_iter()
            .map(|(key, row)| (key, row.clone()))
            .collect(),
    };
    let Some((range, suffix)) = ask.choice.split() else {
        return done(Err(Refusal::Busy));
    };
    let ask = Arc::clone(ask);
    Next::Fetch(
        range,
        Box::new(move |reply, e| {
            let corpus = match reply {
                BreachReply::Range(body) => enrolling::corpus(body, &suffix),
                BreachReply::Unavailable => Corpus::Unread,
            };
            match corpus {
                Corpus::Clear => hashing(ask, kept, e),
                Corpus::Breached => done(Err(Refusal::Breached)),
                Corpus::Unread => done(Err(Refusal::Unavailable)),
            }
        }),
    )
}

fn one_cost() -> Option<Cost> {
    Cost::new(
        Memory::kib(ARGON2_MEMORY_KIB),
        Passes::new(ARGON2_PASSES),
        Lanes::new(ARGON2_LANES),
    )
    .ok()
}

fn drawn(
    password: &SecretBytes,
    pepper: PepperVersion,
    mut e: &mut dyn Entropy,
) -> Option<(NewHash, HashRequest)> {
    let cost = one_cost()?;
    let id = PepperId::new(u8::try_from(pepper.get()).ok()?);
    let hash = NewHash::draw(cost, id, &mut e);
    let password = SecretBytes::new(password.expose().to_vec());
    let request = HashRequest::new(password, *hash.recipe().salt(), pepper).ok()?;
    Some((hash, request))
}

fn hashing(ask: Arc<Ask>, kept: Kept, e: &mut dyn Entropy) -> Next<Offered> {
    let Some((hash, request)) = drawn(&ask.choice.0, ask.secrets.hashing(), e) else {
        return done(Err(Refusal::Unavailable));
    };
    Next::Hash(
        request,
        Box::new(move |reply, e| match reply {
            HashReply::Tag(tag) => {
                offering(&ask, kept, hash, &tag, e).unwrap_or_else(|| done(Err(Refusal::Busy)))
            }
            HashReply::PepperMissing | HashReply::Unavailable => done(Err(Refusal::Unavailable)),
        }),
    )
}

fn offering(
    ask: &Ask,
    kept: Kept,
    hash: NewHash,
    tag: &Secret<32>,
    mut e: &mut dyn Entropy,
) -> Option<Next<Offered>> {
    let key = OtpKey::generate(OtpAlg::Sha1, &mut e);
    let (version, sealed) = seal::seal(
        &ask.secrets,
        &ask.account,
        SealedIn::Enrolment,
        &key,
        &mut e,
    )?;
    let candidate = Candidate {
        hash: hash.phc(tag).ok()?.as_str().to_owned(),
        seal_version: version.get(),
        sealed,
    };
    let expiry = UnixTime::new(kept.row.opened).saturating_add(ENROL_SECS);
    let row = Row::Enrolment(EnrolmentRow {
        candidate: Some(candidate),
        ..kept.row
    });
    let builder = Effect::builder(&mut e)
        .update(
            ask.seen.enrolment.clone(),
            &kept.enrolment,
            Record::from_row(row),
            Some(expiry),
        )
        .expect(ask.seen.identity.clone(), &kept.identity);
    let builder = match &kept.codes {
        Some(row) => builder.expect(ask.seen.codes.clone(), row),
        None => builder.expect_absent(ask.seen.codes.clone()),
    };
    let effect = kept
        .opener
        .into_iter()
        .fold(builder, |builder, (key, row)| builder.expect(key, &row))
        .build()
        .ok()?;
    let offer = TotpOffer {
        key: key.export(),
        service: ask.service.clone(),
        username: kept.username,
    };
    Some(Next::commit(
        Domain::Account(ask.account.clone()),
        effect,
        move || Step::Done(finished(Ok(offer))),
    ))
}

struct Proof {
    seen: enrol::Seen,
    account: AccountId,
    binding: BrowserBinding,
    now: UnixTime,
    code: OtpCode,
    older: Older,
    secrets: Arc<Secrets>,
}

fn proving(proof: &Arc<Proof>, more: Vec<Key>) -> Load<Completed> {
    let account = proof.account.clone();
    let mut keys = proof.seen.entry();
    keys.extend([
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account.clone()),
        Key::Pair(account.clone()),
        step_key(&account),
    ]);
    keys.extend(more);
    let (now, proof) = (proof.now, Arc::clone(proof));
    Load::new(
        Domain::Account(account),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, e| proved(&proof, rows, e),
    )
}

fn proved(proof: &Arc<Proof>, rows: &Rows<Key, Record>, e: &mut dyn Entropy) -> Next<Completed> {
    let open = match enrol::open(rows, &proof.seen, &proof.binding, proof.now) {
        Ok(open) => open,
        Err(refusal) => return done(Err(refusal)),
    };
    let grant = Grant {
        seen: &proof.seen,
        account: &proof.account,
        now: proof.now,
        method: Method::PasswordTotp,
        added: AuditEvent::PairSet,
        older: proof.older,
        beside: vec![Key::PasskeysOf(proof.account.clone())],
    };
    enrol::granted(
        &grant,
        &open,
        rows,
        |builder, e| activated(proof, &open, rows, builder, e),
        |keys| proving(proof, keys),
        e,
    )
}

fn matched(proof: &Proof, row: &EnrolmentRow, mut e: &mut dyn Entropy) -> Option<(Row, Row)> {
    let candidate = row.candidate.as_ref()?;
    let (secrets, account) = (&proof.secrets, &proof.account);
    let made = KeyVersion::new(candidate.seal_version);
    let key = seal::open(
        secrets,
        account,
        SealedIn::Enrolment,
        made,
        &candidate.sealed,
    )?;
    let (version, sealed) = seal::seal(secrets, account, SealedIn::Pair, &key, &mut e)?;
    let period = Period::new(STEP_SECS).ok()?;
    let step = Totp::new(key, OtpAlg::Sha1, Digits::Six, period, Skew::One)
        .confirm(&proof.code, proof.now, None, &mut e)
        .ok()?
        .puts()
        .map(|(_, record, _)| Row::Factor(record.clone()))
        .next()?;
    let pair = Row::Pair(PairRow {
        hash: candidate.hash.clone(),
        seal_version: version.get(),
        sealed,
        active: true,
        set: proof.now.secs(),
    });
    Some((pair, step))
}

fn activated(
    proof: &Proof,
    open: &Open<'_>,
    rows: &Rows<Key, Record>,
    builder: Builder<Key, Record>,
    e: &mut dyn Entropy,
) -> Result<Builder<Key, Record>, Refusal> {
    let (pair_key, step_key) = (Key::Pair(proof.account.clone()), step_key(&proof.account));
    let pair = held_or_absent(read(rows, &pair_key, pair_of)).ok_or(Refusal::Busy)?;
    let step = held_or_absent(read(rows, &step_key, step_of)).ok_or(Refusal::Busy)?;
    let matched = matched(proof, open.enrolment.1, e);
    let verdict = enrolling::decide(&enrolling::Facts {
        matched: matched.is_some(),
        pair: pair.is_some(),
        step: step.is_some(),
    });
    let (
        Verdict::Activate {
            pair: pair_write,
            step: step_write,
        },
        Some((new_pair, new_step)),
    ) = (verdict, matched)
    else {
        return Err(Refusal::Rejected);
    };
    let builder = put(
        builder,
        pair_key,
        pair_write,
        pair.map(|(row, _)| row),
        new_pair,
    )?;
    put(
        builder,
        step_key,
        step_write,
        step.map(|(row, _)| row),
        new_step,
    )
}

fn put(
    builder: Builder<Key, Record>,
    key: Key,
    write: Write,
    held: Option<&Seen<Record>>,
    row: Row,
) -> Result<Builder<Key, Record>, Refusal> {
    let record = Record::from_row(row);
    match (write, held) {
        (Write::Create, None) => Ok(builder.create(key, record, None)),
        (Write::Replace, Some(held)) => Ok(builder.update(key, held, record, None)),
        _ => Err(Refusal::Busy),
    }
}

fn number(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (number, rest) = bytes.split_first_chunk()?;
    Some((u32::from_be_bytes(*number), rest))
}

impl HashRequest {
    pub(crate) fn new(
        password: SecretBytes,
        salt: [u8; SALT],
        pepper: PepperVersion,
    ) -> Result<Self, Error> {
        password_fits(password.expose())?;
        Ok(Self {
            password,
            salt,
            pepper,
            memory_kib: ARGON2_MEMORY_KIB,
            passes: ARGON2_PASSES,
            lanes: ARGON2_LANES,
        })
    }

    pub(crate) fn fits(recipe: Option<&Recipe>) -> bool {
        recipe.is_some_and(|recipe| {
            let cost = recipe.cost();
            matches!(
                cost_fits(cost.memory_kib(), cost.passes(), cost.lanes()),
                Ok(())
            )
        })
    }

    pub(crate) fn again(
        password: &SecretBytes,
        recipe: &Recipe,
        pepper: PepperVersion,
    ) -> Option<Self> {
        let password = SecretBytes::new(password.expose().to_vec());
        let cost = recipe.cost();
        Some(Self {
            memory_kib: cost.memory_kib(),
            passes: cost.passes(),
            lanes: cost.lanes(),
            ..Self::new(password, *recipe.salt(), pepper).ok()?
        })
    }

    pub const fn password(&self) -> &SecretBytes {
        &self.password
    }

    pub const fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    pub const fn pepper(&self) -> PepperVersion {
        self.pepper
    }

    pub const fn memory_kib(&self) -> u32 {
        self.memory_kib
    }

    pub const fn passes(&self) -> u32 {
        self.passes
    }

    pub const fn lanes(&self) -> u32 {
        self.lanes
    }

    /// It holds the password in clear, so nothing may log or keep it.
    pub fn encode(&self) -> SecretBytes {
        let password = self.password.expose();
        let mut frame = Vec::with_capacity(HEAD.saturating_add(password.len()));
        frame.push(FORMAT);
        for number in [self.pepper.get(), self.memory_kib, self.passes, self.lanes] {
            frame.extend_from_slice(&number.to_be_bytes());
        }
        frame.extend_from_slice(&self.salt);
        frame.extend_from_slice(password);
        SecretBytes::new(frame)
    }

    pub fn decode(frame: SecretBytes) -> Result<Self, Error> {
        let bytes = frame.expose();
        if bytes.len() > HEAD + MAX_PASSWORD {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let request = Self::read(bytes).ok_or(Error::new(ErrorKind::Malformed))?;
        password_fits(request.password.expose())?;
        cost_fits(request.memory_kib, request.passes, request.lanes)?;
        Ok(request)
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let (&FORMAT, rest) = bytes.split_first()? else {
            return None;
        };
        let (pepper, rest) = number(rest)?;
        let (memory_kib, rest) = number(rest)?;
        let (passes, rest) = number(rest)?;
        let (lanes, rest) = number(rest)?;
        let (salt, password) = rest.split_first_chunk()?;
        Some(Self {
            password: SecretBytes::new(password.to_vec()),
            salt: *salt,
            pepper: PepperVersion::new(pepper),
            memory_kib,
            passes,
            lanes,
        })
    }
}

impl fmt::Debug for HashRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HashRequest")
            .field("pepper", &self.pepper)
            .finish_non_exhaustive()
    }
}

impl HashReply {
    pub fn encode(&self) -> SecretBytes {
        let (kind, tag): (u8, &[u8]) = match self {
            Self::Tag(tag) => (TAG, tag.expose()),
            Self::PepperMissing => (PEPPER_MISSING, &[]),
            Self::Unavailable => (UNAVAILABLE, &[]),
        };
        let mut frame = Vec::with_capacity(tag.len().saturating_add(2));
        frame.extend_from_slice(&[FORMAT, kind]);
        frame.extend_from_slice(tag);
        SecretBytes::new(frame)
    }

    pub fn decode(frame: SecretBytes) -> Self {
        match frame.expose() {
            [FORMAT, PEPPER_MISSING] => Self::PepperMissing,
            [FORMAT, TAG, tag @ ..] => tag
                .try_into()
                .map_or(Self::Unavailable, |tag| Self::Tag(Secret::new(tag))),
            _ => Self::Unavailable,
        }
    }
}

#[cfg(test)]
mod tests {
    use ident_base::{Secret, SecretBytes, Store as _};
    use ident_expose::Expose as _;
    use ident_testkit::seeded;

    use super::deciding::Tally;
    use super::{HashReply, HashRequest, PairForm};
    use crate::config::PepperVersion;
    use crate::error::{Error, ErrorKind, Refusal};
    use crate::names::Standing;
    use crate::passkey::tests::World;
    use crate::rig::{T0, ada, at, ok};
    use crate::seal;
    use crate::step::Step;
    use crate::store::{Key, PairRow, Row, SealedIn, username_key};
    use crate::{ARGON2_LANES, ARGON2_MEMORY_KIB, ARGON2_PASSES};

    fn sized(bytes: usize) -> Result<HashRequest, Error> {
        let password = SecretBytes::new(vec![b'x'; bytes]);
        HashRequest::new(password, [7; 16], PepperVersion::new(9))
    }

    #[test]
    fn a_hash_is_asked_at_the_one_cost_for_a_password_within_its_bound() -> Result<(), Error> {
        for (bytes, kind) in [(0, ErrorKind::Malformed), (513, ErrorKind::TooLarge)] {
            assert_eq!(sized(bytes).err(), Some(Error::new(kind)), "{bytes}");
        }
        for bytes in [1, 512] {
            let frame = sized(bytes)?.encode();
            assert_eq!(frame.expose().len(), 33 + bytes);
            let read = HashRequest::decode(frame)?;
            assert_eq!(read.password().expose(), vec![b'x'; bytes]);
            assert_eq!((read.salt(), read.pepper().get()), (&[7; 16], 9));
            assert_eq!(
                (read.memory_kib(), read.passes(), read.lanes()),
                (ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES)
            );
        }
        Ok(())
    }

    const STORED: &str = "$argon2id$v=19$m=65536,t=3,p=4,keyid=AQ$EREREREREREREREREREREQ$enp6enp6enp6enp6enp6enp6enp6enp6enp6enp6eno";
    const SALT: [u8; 16] = [0x11; 16];
    const DECOY: &[u8; 16] = b"ident-decoy-----";

    fn world(active: bool) -> Result<World, String> {
        world_of(STORED, active)
    }

    fn world_of(hash: &str, active: bool) -> Result<World, String> {
        let mut w = World::new()?;
        let account = w.account.clone();
        let secrets = w.core.config().secrets().clone();
        let key = ok(ident_factor::OtpKey::import(
            b"12345678901234567890".to_vec(),
        ))?;
        let sealed = seal::seal(&secrets, &account, SealedIn::Pair, &key, &mut seeded(3));
        let (version, sealed) = sealed.ok_or("no seal")?;
        w.set(
            username_key(&ada(Standing::Active, 3)?.username),
            Row::Username(Some(account.clone())),
        )?;
        w.set(
            Key::Pair(account),
            Row::Pair(PairRow {
                hash: hash.to_owned(),
                seal_version: version.get(),
                sealed,
                active,
                set: 7,
            }),
        )?;
        Ok(w)
    }

    fn hashed<T: 'static>(
        w: &mut World,
        mut step: Step<T>,
        tag: u8,
    ) -> Result<(Vec<[u8; 16]>, T), String> {
        let (mut salts, mut e) = (Vec::new(), seeded(8));
        loop {
            step = match step {
                Step::Load(load) => {
                    let rows = ok(w.store.load(load.keys(), load.now()))?;
                    load.resume(rows, &mut e)
                }
                Step::Commit(commit) => {
                    let result = ok(w.store.apply(commit.effect(), commit.now()))?;
                    commit.resume(result)
                }
                Step::Hash(wait) => {
                    let r = wait.request();
                    let cost = (r.memory_kib(), r.passes(), r.lanes());
                    assert_eq!(cost, (ARGON2_MEMORY_KIB, ARGON2_PASSES, ARGON2_LANES));
                    assert_eq!(r.password().expose(), b"correct horse");
                    salts.push(*r.salt());
                    wait.resume(HashReply::Tag(Secret::new([tag; 32])), &mut e)
                }
                Step::Done(outcome) => return Ok((salts, outcome.into_parts().0)),
                Step::Fetch(_) => return Err("a fetch".into()),
            };
        }
    }

    #[test]
    fn every_branch_hashes_once() -> Result<(), String> {
        const NOW: u64 = 1_111_111_109;
        let rejected = Some(Refusal::Rejected);
        for (what, who, code, active, tag, salt, refused) in [
            ("a right form", "ada", "081804", true, 0x7a, SALT, None),
            (
                "a wrong password",
                "ada",
                "081804",
                true,
                0x7b,
                SALT,
                rejected,
            ),
            ("a wrong code", "ada", "081805", true, 0x7a, SALT, rejected),
            (
                "no active pair",
                "ada",
                "081804",
                false,
                0x7a,
                *DECOY,
                rejected,
            ),
            (
                "an unknown name",
                "bob",
                "081804",
                true,
                0x7a,
                *DECOY,
                rejected,
            ),
        ] {
            for (stepping, closed) in [(false, false), (false, true), (true, false), (true, true)] {
                let form = ok(PairForm::new(who, "correct horse", code))?;
                let mut w = world(active)?;
                let login = w.logged(NOW - 2, NOW - 1)?;
                if closed {
                    let account = match (who, stepping) {
                        ("bob", false) => form.0.who.nobody(),
                        _ => w.account.clone(),
                    };
                    let row = Tally {
                        count: 9,
                        last: NOW,
                    };
                    let row = ok(ident_factor::Record::decode(&row.bytes()))?;
                    w.set(crate::session::attempts_key(&account), Row::Factor(row))?;
                }
                let step = match stepping {
                    false => w.core.login_pair(&form, &w.browser()?, None, at(NOW)),
                    true => w.core.step_up_pair(login.token(), &form, at(NOW)),
                };
                let (salts, answer) = hashed(&mut w, step, tag)?;
                assert_eq!(salts, [salt], "{what} {stepping} {closed}");
                let refused = if closed { rejected } else { refused };
                assert_eq!(answer.err(), refused, "{what} {stepping} {closed}");

                let mut w = world(active)?;
                let login = w.logged(T0 + 1, T0 + 2)?;
                let step = w.core.step_up_pair(login.token(), &form, at(NOW));
                let (salts, answer) = hashed(&mut w, step, tag)?;
                assert_eq!(salts, [salt], "a dead session: {what}");
                assert_eq!(answer.err(), Some(Refusal::Anonymous), "{what}");
            }
        }
        Ok(())
    }

    /// The code is of `DECOY_KEY`, by Python's `hmac`.
    #[test]
    fn a_tag_matches_nothing_when_there_is_no_pair_to_check() -> Result<(), String> {
        const NOW: u64 = 1_111_111_109;
        let unheld = STORED.replace("keyid=AQ", "keyid=CQ");
        for (what, who, hash, stepping) in [
            ("another's name", "bob", STORED, true),
            ("a pepper not held", "ada", unheld.as_str(), false),
            ("a pepper not held", "ada", unheld.as_str(), true),
        ] {
            let mut w = world_of(hash, true)?;
            let login = w.logged(NOW - 2, NOW - 1)?;
            let before = w.rows();
            let form = ok(PairForm::new(who, "correct horse", "178465"))?;
            let step = match stepping {
                false => w.core.login_pair(&form, &w.browser()?, None, at(NOW)),
                true => w.core.step_up_pair(login.token(), &form, at(NOW)),
            };
            let (salts, answer) = hashed(&mut w, step, 0xff)?;
            assert_eq!(salts, [*DECOY], "{what}");
            assert_eq!(answer.err(), Some(Refusal::Rejected), "{what}");
            let mut after = w.rows();
            let counted = after.remove(&crate::session::attempts_key(&w.account));
            assert!(counted.is_some(), "{what}");
            assert_eq!(after, before, "{what}");
        }
        Ok(())
    }
}
