use core::fmt;

use ident_base::UnixTime;
use ident_jose::JwkSet;

use crate::alg::{KeyPurpose, PublishedKey, TokenAlg};
use crate::error::{Error, ErrorKind};

pub const MAX_KEYS: usize = 24;

pub struct SigningKeys {
    keys: Vec<PublishedKey>,
    set: JwkSet,
}

impl SigningKeys {
    pub fn new(keys: Vec<PublishedKey>) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(Error::new(ErrorKind::Missing));
        }
        if keys.len() > MAX_KEYS {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let set = JwkSet::new(keys.iter().map(|key| key.jwk().clone()).collect())?;
        let keys = Self { keys, set };
        if !keys.holds(KeyPurpose::IdToken, TokenAlg::Rs256)
            || !keys.holds(KeyPurpose::AccessToken, TokenAlg::Rs256)
        {
            return Err(Error::new(ErrorKind::Missing));
        }
        Ok(keys)
    }

    pub(crate) fn holds(&self, purpose: KeyPurpose, alg: TokenAlg) -> bool {
        self.keys
            .iter()
            .any(|key| key.purpose() == purpose && key.alg() == alg)
    }

    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys.iter().map(|key| key.kid().as_str())
    }

    pub(crate) const fn set(&self) -> &JwkSet {
        &self.set
    }

    pub(crate) fn choose(
        &self,
        purpose: KeyPurpose,
        alg: TokenAlg,
        now: UnixTime,
    ) -> Option<&PublishedKey> {
        self.keys
            .iter()
            .filter(|key| key.purpose() == purpose && key.alg() == alg && key.signs_from() <= now)
            .fold(None, |best: Option<&PublishedKey>, key| match best {
                Some(held) if held.signs_from() >= key.signs_from() => Some(held),
                _ => Some(key),
            })
    }

    pub(crate) fn find(&self, kid: &ident_jose::Kid) -> Option<&PublishedKey> {
        self.keys.iter().find(|key| key.kid() == kid)
    }

    pub(crate) fn id_token_algs(&self) -> Vec<TokenAlg> {
        let mut algs = vec![TokenAlg::Rs256];
        for key in &self.keys {
            if key.purpose() == KeyPurpose::IdToken && !algs.contains(&key.alg()) {
                algs.push(key.alg());
            }
        }
        algs.sort_by_key(|alg| strength(*alg));
        algs
    }
}

const fn strength(alg: TokenAlg) -> u8 {
    match alg {
        TokenAlg::MlDsa65 => 0,
        TokenAlg::Es256 => 1,
        TokenAlg::Rs256 => 2,
    }
}

impl fmt::Debug for SigningKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigningKeys")
            .field("kids", &self.kids().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}
