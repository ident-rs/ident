use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ident_base::{Entropy, SecretBytes};
use ident_expose::Expose as _;

use crate::Error;

const LEAST: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PepperId(u8);

impl PepperId {
    pub const fn new(id: u8) -> Self {
        Self(id)
    }

    pub const fn byte(self) -> u8 {
        self.0
    }
}

/// Argon2's secret input K (RFC 9106 section 3.1).
/// Keep it apart from the store, and a retired one until no stored hash names it.
pub struct Pepper {
    id: PepperId,
    key: SecretBytes,
}

impl Pepper {
    /// A pepper of 32 to 64 bytes, which have to be random.
    pub fn new(id: PepperId, key: Vec<u8>) -> Result<Self, Error> {
        crate::bounded_key(key, LEAST).map(|key| Self { id, key })
    }

    pub fn generate(id: PepperId, e: &mut impl Entropy) -> Self {
        let mut key = vec![0; LEAST];
        e.fill(&mut key);
        Self {
            id,
            key: SecretBytes::new(key),
        }
    }

    pub const fn id(&self) -> PepperId {
        self.id
    }

    pub fn export(&self) -> SecretBytes {
        SecretBytes::new(self.key.expose().to_vec())
    }

    pub(crate) fn key(&self) -> &[u8] {
        self.key.expose()
    }
}

impl fmt::Debug for Pepper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pepper").finish_non_exhaustive()
    }
}
