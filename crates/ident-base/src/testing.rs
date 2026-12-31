//! `ident-testkit` links its own copy of this crate, so its types are not these.
use alloc::vec::Vec;

use crate::{Codec, Entropy, Error, ErrorKind, Scope, StoreKey};

pub(crate) struct Fill(pub(crate) u8);

impl Entropy for Fill {
    fn fill(&mut self, out: &mut [u8]) {
        self.0 += 1;
        out.fill(self.0);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct OneByte(pub(crate) u8);

impl StoreKey for OneByte {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl Codec for OneByte {
    fn encode(&self) -> Vec<u8> {
        alloc::vec![self.0]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [b] => Some(Self(*b)),
            _ => None,
        }
    }
}

pub(crate) fn kind<T>(r: Result<T, Error>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}
