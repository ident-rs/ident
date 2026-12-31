use alloc::boxed::Box;
use alloc::string::{String, ToString};
use core::fmt;

use argon2::password_hash::phc::{Output, ParamsString, PasswordHash, Salt, Value};
use argon2::{
    ARGON2ID_IDENT, Algorithm, Argon2, AssociatedData, KeyId, Params, ParamsBuilder, Version,
};
use ident_base::{Entropy, Secret, SecretBytes};
use ident_expose::Expose as _;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use crate::verdict::{Made, renewed};
use crate::{Error, ErrorKind, Pepper, PepperId};

const MAX_PASSWORD: usize = 4_096;
const MAX_MEMORY_KIB: u32 = 65_536;
const MAX_PASSES_AND_LANES: u32 = 64;
const MAX_PHC: usize = 256;
const MIN_PARSED_TAG: usize = 16;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 32;

const fn within(n: u32) -> bool {
    n >= 1 && n <= MAX_PASSES_AND_LANES
}

const fn ranged(memory_kib: u32, passes: u32, lanes: u32) -> bool {
    memory_kib <= MAX_MEMORY_KIB && within(passes) && within(lanes)
}

fn hashing(e: argon2::Error) -> Error {
    match e {
        argon2::Error::OutOfMemory => Error::new(ErrorKind::OutOfMemory),
        _ => Error::new(ErrorKind::Internal),
    }
}

pub(crate) fn argon2id<'k>(
    memory: Memory,
    passes: Passes,
    lanes: Lanes,
    tag: usize,
    secret: &'k [u8],
    keyid: &[u8],
    ad: &[u8],
) -> Result<Argon2<'k>, Error> {
    let range = |_| Error::new(ErrorKind::OutOfRange);
    let params = ParamsBuilder::new()
        .m_cost(memory.0)
        .t_cost(passes.0)
        .p_cost(lanes.0)
        .output_len(tag)
        .keyid(KeyId::new(keyid).map_err(range)?)
        .data(AssociatedData::new(ad).map_err(range)?)
        .build()
        .map_err(range)?;
    Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params).map_err(range)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Memory(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Passes(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Lanes(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Cost {
    memory: Memory,
    passes: Passes,
    lanes: Lanes,
}

impl Memory {
    pub const fn kib(kib: u32) -> Self {
        Self(kib)
    }
}

impl Passes {
    pub const fn new(passes: u32) -> Self {
        Self(passes)
    }
}

impl Lanes {
    pub const fn new(lanes: u32) -> Self {
        Self(lanes)
    }
}

impl Cost {
    /// A cost at or above a point of the OWASP Password Storage Cheat Sheet.
    pub const fn new(memory: Memory, passes: Passes, lanes: Lanes) -> Result<Self, Error> {
        if !ranged(memory.0, passes.0, lanes.0) {
            return Err(Error::new(ErrorKind::OutOfRange));
        }
        let (m, t) = (memory.0, passes.0);
        if (m >= 47_104 && t >= 1)
            || (m >= 19_456 && t >= 2)
            || (m >= 12_288 && t >= 3)
            || (m >= 9_216 && t >= 4)
            || (m >= 7_168 && t >= 5)
        {
            return Ok(Self {
                memory,
                passes,
                lanes,
            });
        }
        Err(Error::new(ErrorKind::WeakCost))
    }

    pub const fn memory_kib(self) -> u32 {
        self.memory.0
    }

    pub const fn passes(self) -> u32 {
        self.passes.0
    }

    pub const fn lanes(self) -> u32 {
        self.lanes.0
    }
}

/// Not bound to its subject.
#[derive(Clone)]
pub struct Phc {
    text: String,
    parsed: Box<Parsed>,
}

#[derive(Clone)]
struct Parsed {
    hash: PasswordHash,
    memory: Memory,
    passes: Passes,
    lanes: Lanes,
    salt: usize,
    tag: usize,
    keyid: Option<PepperId>,
}

impl Parsed {
    fn read(hash: PasswordHash) -> Option<(Self, Params)> {
        let params = Params::try_from(&hash).ok()?;
        let (salt, tag) = (hash.salt.as_ref()?.len(), hash.hash.as_ref()?.len());
        let keyid = match *params.keyid() {
            [] => None,
            [id] => Some(PepperId::new(id)),
            _ => return None,
        };
        let shape = Self {
            keyid,
            memory: Memory(params.m_cost()),
            passes: Passes(params.t_cost()),
            lanes: Lanes(params.p_cost()),
            salt,
            tag,
            hash,
        };
        Some((shape, params))
    }

    fn matches(&self, tag: &[u8]) -> bool {
        self.hash
            .hash
            .as_ref()
            .is_some_and(|stored| bool::from(stored.as_bytes().ct_eq(tag)))
    }

    fn behind(&self, cost: Cost, current: PepperId) -> Option<Cost> {
        let stored = Made {
            memory_kib: self.memory.0,
            passes: self.passes.0,
            lanes: self.lanes.0,
            salt: self.salt,
            tag: self.tag,
            pepper: self.keyid.map(PepperId::byte),
        };
        let wanted = Made {
            memory_kib: cost.memory.0,
            passes: cost.passes.0,
            lanes: cost.lanes.0,
            salt: SALT_LEN,
            tag: TAG_LEN,
            pepper: Some(current.byte()),
        };
        let (memory, passes, lanes) = renewed(stored, wanted)?;
        Some(Cost {
            memory: Memory(memory),
            passes: Passes(passes),
            lanes: Lanes(lanes),
        })
    }
}

impl Phc {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    pub fn pepper(&self) -> Option<PepperId> {
        self.parsed.keyid
    }

    /// `None` when [`password_tag`] cannot make it.
    pub fn recipe(&self) -> Option<Recipe> {
        let stored = &*self.parsed;
        let salt = stored.hash.salt.as_ref()?;
        (stored.tag == TAG_LEN).then_some(Recipe {
            salt: salt.as_ref().try_into().ok()?,
            cost: Cost::new(stored.memory, stored.passes, stored.lanes).ok()?,
            pepper: stored.keyid?,
        })
    }
}

impl fmt::Debug for Phc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Phc").finish_non_exhaustive()
    }
}

fn tag_into(
    password: &SecretBytes,
    salt: &[u8],
    (memory, passes, lanes): (Memory, Passes, Lanes),
    secret: &[u8],
    out: &mut [u8],
) -> Result<(), Error> {
    argon2id(memory, passes, lanes, out.len(), secret, &[], &[])?
        .hash_password_into(password.expose(), salt, out)
        .map_err(hashing)
}

/// It counts nothing: to verify, take a [`Permit`](crate::Permit) first. Give the tag to `login_settle` or [`NewHash::phc`] alone.
pub fn password_tag(
    password: &SecretBytes,
    salt: &[u8; 16],
    cost: Cost,
    pepper: &Pepper,
) -> Result<Secret<32>, Error> {
    match password.expose().len() {
        0 => return Err(Error::new(ErrorKind::PasswordLength)),
        1..=MAX_PASSWORD => {}
        _ => return Err(Error::new(ErrorKind::TooLarge)),
    }
    let mut tag = Zeroizing::new([0; TAG_LEN]);
    let at = (cost.memory, cost.passes, cost.lanes);
    tag_into(password, salt, at, pepper.key(), tag.as_mut_slice())?;
    Ok(Secret::new(*tag))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Recipe {
    salt: [u8; SALT_LEN],
    cost: Cost,
    pepper: PepperId,
}

impl Recipe {
    pub const fn salt(&self) -> &[u8; 16] {
        &self.salt
    }

    pub const fn cost(&self) -> Cost {
        self.cost
    }

    pub const fn pepper(&self) -> PepperId {
        self.pepper
    }
}

impl fmt::Debug for Recipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Recipe")
            .field("cost", &self.cost)
            .field("pepper", &self.pepper)
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct NewHash(Recipe);

impl NewHash {
    pub fn draw(cost: Cost, pepper: PepperId, e: &mut impl Entropy) -> Self {
        let mut salt = [0; SALT_LEN];
        e.fill(&mut salt);
        Self(Recipe { salt, cost, pepper })
    }

    pub const fn recipe(&self) -> &Recipe {
        &self.0
    }

    pub fn phc(self, tag: &Secret<32>) -> Result<Phc, Error> {
        let Recipe { salt, cost, pepper } = self.0;
        let internal = Error::new(ErrorKind::Internal);
        let argon = argon2id(
            cost.memory,
            cost.passes,
            cost.lanes,
            TAG_LEN,
            &[],
            &[pepper.byte()],
            &[],
        )?;
        let hash = PasswordHash {
            algorithm: ARGON2ID_IDENT,
            version: Some(Version::V0x13.into()),
            params: ParamsString::try_from(argon.params()).map_err(|_| internal)?,
            salt: Some(Salt::new(&salt).map_err(|_| internal)?),
            hash: Some(Output::new(tag.expose()).map_err(|_| internal)?),
        };
        let text = hash.to_string();
        let (parsed, _) = Parsed::read(hash).ok_or(internal)?;
        Ok(Phc {
            text,
            parsed: Box::new(parsed),
        })
    }
}

impl Phc {
    /// Reads a stored hash, also one below the floor of [`Cost::new`].
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_PHC {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let hash = PasswordHash::new(text).map_err(|_| Error::new(ErrorKind::Malformed))?;
        let (unsupported, malformed) = (
            Error::new(ErrorKind::Unsupported),
            Error::new(ErrorKind::Malformed),
        );
        if hash.algorithm != ARGON2ID_IDENT
            || hash.version != Some(Version::V0x13.into())
            || hash.params.get("data").is_some()
            || hash.params.get("keyid").is_some_and(|id| {
                id.b64_decode(&mut [0; Value::MAX_LENGTH])
                    .is_ok_and(|bytes| bytes.len() != 1)
            })
        {
            return Err(unsupported);
        }
        let (parsed, params) = Parsed::read(hash).ok_or(malformed)?;
        // `phc` itself bounds the salt to 8 to 48 bytes and the tag to 10 to 64
        let ranged = ranged(params.m_cost(), params.t_cost(), params.p_cost());
        let canonical = PasswordHash {
            params: ParamsString::try_from(&params).map_err(|_| malformed)?,
            ..parsed.hash.clone()
        };
        if !(ranged && parsed.tag >= MIN_PARSED_TAG && canonical.to_string() == text) {
            return Err(malformed);
        }
        Ok(Self {
            text: text.to_string(),
            parsed: Box::new(parsed),
        })
    }
}

#[non_exhaustive]
#[derive(Clone)]
pub enum Rehash {
    Current,
    /// Hash the password again at this cost, under the current pepper.
    Behind(Cost),
}

pub struct PasswordMatch {
    rehash: Rehash,
}

impl PasswordMatch {
    pub const fn rehash(&self) -> &Rehash {
        &self.rehash
    }
}

pub(crate) struct Checked {
    matched: bool,
    rehash: Rehash,
}

impl Checked {
    pub(crate) const fn matched(&self) -> bool {
        self.matched
    }

    pub(crate) fn into_match(self) -> Option<PasswordMatch> {
        self.matched.then_some(PasswordMatch {
            rehash: self.rehash,
        })
    }
}

pub(crate) fn compare(tag: &Secret<32>, stored: &Phc, cost: Cost, current: PepperId) -> Checked {
    let stored = &*stored.parsed;
    Checked {
        matched: stored.matches(tag.expose()),
        rehash: stored
            .behind(cost, current)
            .map_or(Rehash::Current, Rehash::Behind),
    }
}

#[cfg(test)]
mod hashing_errors {
    use argon2::Error as Hash;

    use super::hashing;
    use crate::ErrorKind;

    #[test]
    fn only_memory_is_named() {
        assert_eq!(hashing(Hash::OutOfMemory).kind, ErrorKind::OutOfMemory);
        assert_eq!(hashing(Hash::PwdTooLong).kind, ErrorKind::Internal);
    }
}

#[cfg(test)]
mod rfc9106 {
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use ident_testkit::unhex;
    use ident_testkit::vectors::{Outcome, run};
    use serde::Deserialize;

    use super::{Lanes, Memory, Passes, argon2id};

    #[derive(Deserialize)]
    struct Case {
        password: String,
        salt: String,
        secret: String,
        ad: String,
        t: u32,
        m: u32,
        p: u32,
        taglen: usize,
        expect: Out,
    }

    #[derive(Deserialize)]
    struct Out {
        out: String,
    }

    fn tag(c: &Case) -> Option<Vec<u8>> {
        let secret = unhex(&c.secret);
        let ctx = argon2id(
            Memory::kib(c.m),
            Passes::new(c.t),
            Lanes::new(c.p),
            c.taglen,
            &secret,
            &[],
            &unhex(&c.ad),
        )
        .ok()?;
        let mut out = vec![0; c.taglen];
        ctx.hash_password_into(&unhex(&c.password), &unhex(&c.salt), &mut out)
            .ok()?;
        Some(out)
    }

    #[test]
    fn section_5_3() {
        let tally = run(
            ident_testkit::vector!("rfc9106/argon2id.json"),
            1,
            |c: &Case| {
                assert_eq!(tag(c), Some(unhex(&c.expect.out)));
                Outcome::Checked
            },
        );
        assert_eq!(tally.checked(), tally.total());
    }
}

#[cfg(test)]
mod reference {
    use alloc::string::String;
    use alloc::vec;

    use ident_testkit::unhex;
    use ident_testkit::vectors::{Outcome, run};
    use serde::Deserialize;

    use super::{Lanes, Memory, Passes, argon2id};

    #[derive(Deserialize)]
    struct Case {
        password: String,
        salt: String,
        t: u32,
        m: u32,
        p: u32,
        expect: Out,
    }

    #[derive(Deserialize)]
    struct Out {
        tag: String,
    }

    #[test]
    fn each_reference_tag_is_recomputed() {
        let tally = run(
            ident_testkit::vector!("phc-winner-argon2/argon2id.json"),
            8,
            |c: &Case| {
                let mut out = vec![0; c.expect.tag.len() / 2];
                let (memory, passes, lanes) = (Memory::kib(c.m), Passes::new(c.t), Lanes::new(c.p));
                let made = argon2id(memory, passes, lanes, out.len(), &[], &[], &[])
                    .ok()
                    .and_then(|ctx| {
                        ctx.hash_password_into(c.password.as_bytes(), c.salt.as_bytes(), &mut out)
                            .ok()
                    });
                assert_eq!(made.map(|()| out), Some(unhex(&c.expect.tag)));
                Outcome::Checked
            },
        );
        assert_eq!(tally.checked(), tally.total());
    }
}
