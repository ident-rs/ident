use ident_base::Entropy;
use ident_jose::{AnySigner, ErrorKind, Kid, SigningAlg};

use crate::pick::{self, Named, Pick};
use crate::{Ring, RingEntry, SoftCustody};

struct RingSigner<'a> {
    custody: &'a SoftCustody,
    ring: &'a Ring,
}

const fn tag(alg: SigningAlg) -> u8 {
    match alg {
        SigningAlg::Es256 => 1,
        SigningAlg::Rs256 => 2,
        SigningAlg::MlDsa65 => 3,
        _ => 0,
    }
}

pub(crate) fn named<'a>(
    ring: &'a Ring,
    kid: Option<&Kid>,
    alg: SigningAlg,
) -> Result<&'a RingEntry, ident_jose::Error> {
    let entries = ring.entries();
    let mut keys = Vec::with_capacity(entries.len());
    for entry in entries {
        keys.push(Named {
            kid: entry.kid().as_str().as_bytes(),
            alg: tag(entry.alg().signing_alg()),
        });
    }
    let asked = kid.map(|kid| kid.as_str().as_bytes());
    match pick::pick(&keys, asked, tag(alg)) {
        Pick::Unnamed | Pick::Unknown => Err(ErrorKind::Signer.into()),
        Pick::Alg => Err(ErrorKind::AlgMismatch.into()),
        Pick::Entry(index) => entries.get(index).ok_or_else(|| ErrorKind::Signer.into()),
    }
}

impl SoftCustody {
    pub fn signer<'a>(&'a self, ring: &'a Ring) -> impl AnySigner + 'a {
        RingSigner {
            custody: self,
            ring,
        }
    }
}

impl AnySigner for RingSigner<'_> {
    fn sign(
        &self,
        alg: SigningAlg,
        kid: Option<&Kid>,
        input: &[u8],
        entropy: &mut dyn Entropy,
    ) -> Result<Vec<u8>, ident_jose::Error> {
        let entry = named(self.ring, kid, alg)?;
        self.custody
            .signature(entry, input, entropy)
            .map_err(|_| ErrorKind::Signer)
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use ident_jose::SigningAlg;

    use super::tag;

    #[test]
    fn an_algorithm_has_its_tag_and_any_other_has_none() {
        assert_eq!(tag(SigningAlg::Es256), 1);
        assert_eq!(tag(SigningAlg::Rs256), 2);
        assert_eq!(tag(SigningAlg::MlDsa65), 3);
        let none = [
            SigningAlg::Es384,
            SigningAlg::Es512,
            SigningAlg::EdDsa,
            SigningAlg::Hs256,
            SigningAlg::Hs384,
            SigningAlg::Hs512,
            SigningAlg::Ps256,
            SigningAlg::Ps384,
            SigningAlg::Ps512,
            SigningAlg::Rs384,
            SigningAlg::Rs512,
        ];
        for alg in none {
            assert_eq!(tag(alg), 0, "{alg:?}");
        }
    }
}
