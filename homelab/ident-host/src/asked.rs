use ident_oidc_provider::{KeyPurpose, TokenAlg};

use crate::client::Clients;
use crate::{Address, ClientsError};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Asked {
    pairs: Vec<(KeyPurpose, TokenAlg)>,
    whole: bool,
}

impl Asked {
    /// For a list that was not read: no pair gets its first key and none leaves early.
    pub const UNKNOWN: Self = Self {
        pairs: Vec::new(),
        whole: false,
    };

    pub fn read(list: Option<&str>, address: &Address) -> Result<Self, ClientsError> {
        list.map_or(Ok(Self::of(Vec::new())), |text| {
            Clients::read(text, address.issuer()).map(|clients| Self::of(clients.pairs().collect()))
        })
    }

    pub(crate) const fn some(pairs: Vec<(KeyPurpose, TokenAlg)>, whole: bool) -> Self {
        Self { pairs, whole }
    }

    pub(crate) const fn of(pairs: Vec<(KeyPurpose, TokenAlg)>) -> Self {
        Self { pairs, whole: true }
    }

    pub(crate) fn and(&self, stored: Self) -> Self {
        Self {
            whole: self.whole && stored.whole,
            pairs: [self.pairs.clone(), stored.pairs].concat(),
        }
    }

    pub(crate) fn makes(&self, pair: (KeyPurpose, TokenAlg)) -> bool {
        pair.1 != TokenAlg::MlDsa65 || self.pairs.contains(&pair)
    }

    pub(crate) fn keeps(&self, pair: (KeyPurpose, TokenAlg)) -> bool {
        !self.whole || self.makes(pair)
    }
}
