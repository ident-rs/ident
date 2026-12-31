use ident_oidc_provider::{KeyPurpose, TokenAlg};

use crate::{Asked, RingEntry};

const PAIRS: [(KeyPurpose, TokenAlg); 6] = [
    (KeyPurpose::IdToken, TokenAlg::MlDsa65),
    (KeyPurpose::IdToken, TokenAlg::Es256),
    (KeyPurpose::IdToken, TokenAlg::Rs256),
    (KeyPurpose::AccessToken, TokenAlg::MlDsa65),
    (KeyPurpose::AccessToken, TokenAlg::Es256),
    (KeyPurpose::AccessToken, TokenAlg::Rs256),
];

pub(crate) fn empty(entries: &[RingEntry], asked: &Asked) -> Vec<(KeyPurpose, TokenAlg)> {
    PAIRS
        .into_iter()
        .filter(|&(purpose, alg)| {
            asked.makes((purpose, alg))
                && !entries
                    .iter()
                    .any(|e| e.purpose() == purpose && e.alg() == alg)
        })
        .collect()
}
