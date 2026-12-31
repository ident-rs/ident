use alloc::boxed::Box;

use ident_base::{Entropy, SecretBytes};
use ident_expose::Expose as _;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65 as Params, Seed, VerifyingKey};

use crate::alg::sealed;
use crate::key::{Private, Public};
use crate::rng::Source;
use crate::{Alg, Error, ErrorKind, HedgedAlg, PublicAlg, SignAlg, SigningAlg};

/// Octets of a signature (FIPS 204 Table 2).
pub const MLDSA65_SIGNATURE_LEN: usize = 3_309;

/// Octets of a public key (FIPS 204 Table 2).
pub const MLDSA65_PUBLIC_KEY_LEN: usize = 1_952;

/// Octets of a seed (RFC 9964 4).
pub const MLDSA65_SEED_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct MlDsa65;

const CONTEXT: &[u8] = &[];

pub(crate) fn public(octets: &[u8]) -> Result<Public, Error> {
    let encoded =
        EncodedVerifyingKey::<Params>::try_from(octets).map_err(|_| ErrorKind::Malformed)?;
    Ok(Public::MlDsa65(VerifyingKey::decode(&encoded)))
}

pub(crate) fn private(seed: &SecretBytes) -> Result<Private, Error> {
    let seed = <&Seed>::try_from(seed.expose()).map_err(|_| ErrorKind::Malformed)?;
    Ok(Private::MlDsa65(Box::new(ExpandedSigningKey::from_seed(
        seed,
    ))))
}

pub(crate) fn expands_to(key: &Private, octets: &[u8]) -> bool {
    matches!(key, Private::MlDsa65(key) if key.verifying_key().encode().as_slice() == octets)
}

// FIPS 204 Algorithm 3
fn verify_in(key: &Public, context: &[u8], input: &[u8], signature: &[u8]) -> Result<(), Error> {
    let Public::MlDsa65(key) = key else {
        return Err(ErrorKind::AlgMismatch.into());
    };
    let signature =
        ml_dsa::Signature::<Params>::try_from(signature).map_err(|_| ErrorKind::BadSignature)?;
    if key.verify_with_context(input, context, &signature) {
        Ok(())
    } else {
        Err(ErrorKind::BadSignature.into())
    }
}

impl Alg for MlDsa65 {
    const ALG: SigningAlg = SigningAlg::MlDsa65;
    type Signature = [u8; MLDSA65_SIGNATURE_LEN];
}

impl PublicAlg for MlDsa65 {}

impl SignAlg for MlDsa65 {}

impl HedgedAlg for MlDsa65 {}

#[expect(
    private_interfaces,
    reason = "sealed: the trait is unnameable outside the crate"
)]
impl sealed::Alg for MlDsa65 {
    fn verify(key: &Public, input: &[u8], signature: &[u8]) -> Result<(), Error> {
        verify_in(key, CONTEXT, input, signature)
    }
}

#[expect(
    private_interfaces,
    reason = "sealed: the trait is unnameable outside the crate"
)]
impl sealed::Hedged for MlDsa65 {
    fn sign(
        key: &Private,
        input: &[u8],
        e: &mut dyn Entropy,
    ) -> Result<[u8; MLDSA65_SIGNATURE_LEN], Error> {
        let Private::MlDsa65(key) = key else {
            return Err(ErrorKind::AlgMismatch.into());
        };
        let signature = key
            .sign_randomized(input, CONTEXT, &mut Source(e))
            .map_err(|_| ErrorKind::Signer)?;
        Ok(signature.encode().into())
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use core::marker::PhantomData;

    use ident_base::{Entropy, SecretBytes};
    use ident_testkit::vectors::{Outcome, run};
    use ident_testkit::{unhex, vector};
    use serde::Deserialize;

    use super::{MLDSA65_SIGNATURE_LEN, MlDsa65, private, public, verify_in};
    use crate::key::{Private, Public, public_of};
    use crate::{
        AnySigner as _, AnySigningKey, Error, ErrorKind, Header, Jws, SigningAlg, SigningKey,
        Unsigned, VerifyKey,
    };

    fn kind<T>(outcome: Result<T, Error>) -> Option<ErrorKind> {
        outcome.err().map(|e| e.kind())
    }

    fn seeded(octets: &[u8]) -> Result<Private, Error> {
        private(&SecretBytes::new(octets.to_vec()))
    }

    fn verifier(material: Public) -> VerifyKey<MlDsa65> {
        VerifyKey {
            material,
            alg: PhantomData,
        }
    }

    struct Fixed {
        rnd: Vec<u8>,
        draws: Vec<usize>,
    }

    impl Entropy for Fixed {
        fn fill(&mut self, out: &mut [u8]) {
            self.draws.push(out.len());
            for (to, from) in out.iter_mut().zip(&self.rnd) {
                *to = *from;
            }
        }
    }

    fn signed(material: Private, input: &[u8], rnd: Vec<u8>) -> (Result<Vec<u8>, Error>, usize) {
        let key = AnySigningKey {
            alg: SigningAlg::MlDsa65,
            kid: None,
            material,
        };
        let mut e = Fixed {
            rnd,
            draws: Vec::new(),
        };
        let signature = key.sign(SigningAlg::MlDsa65, None, input, &mut e);
        (signature, e.draws.iter().sum())
    }

    fn signing_key(seed: u8) -> Result<SigningKey<MlDsa65>, Error> {
        seeded(&[seed; 32]).map(|material| SigningKey {
            material,
            alg: PhantomData,
        })
    }

    #[test]
    fn hedged_signatures_draw_32_octets_and_differ() {
        let mut e = Fixed {
            rnd: alloc::vec![1; 32],
            draws: Vec::new(),
        };
        let mut token = |fill: u8| {
            e.rnd = alloc::vec![fill; 32];
            let token = signing_key(9).and_then(|key| {
                Unsigned::<MlDsa65>::jws(Header::new(), b"payload")
                    .and_then(|u| u.sign_hedged(&key, &mut e))
            });
            token.map(|t| String::from(t.as_str())).unwrap_or_default()
        };
        let (one, again, other) = (token(1), token(1), token(2));
        assert_eq!(one, again);
        assert_ne!(one, other);
        assert_eq!(e.draws, [32, 32, 32]);
        let drawn = seeded(&[9; 32]).map(|key| signed(key, b"input", alloc::vec![1; 32]).1);
        assert_eq!(drawn.ok(), Some(32));
        for token in [one, other] {
            let read = seeded(&[9; 32]).map(|key| verifier(public_of(&key)));
            let payload = Jws::parse(&token).and_then(|j| read.and_then(|key| j.verify(&key)));
            assert_eq!(
                payload.map(|p| p.bytes().to_vec()).ok(),
                Some(b"payload".to_vec())
            );
        }
    }

    struct Dead;

    impl Entropy for Dead {
        fn fill(&mut self, out: &mut [u8]) {
            assert!(out.is_empty(), "the source failed");
        }
    }

    #[test]
    #[should_panic(expected = "the source failed")]
    fn a_failed_source_makes_no_signature() {
        let token = signing_key(9).and_then(|key| {
            Unsigned::<MlDsa65>::jws(Header::new(), b"payload")
                .and_then(|u| u.sign_hedged(&key, &mut Dead))
        });
        assert_eq!(token.map(|t| t.as_str().len()).ok(), None);
    }

    #[test]
    fn signatures_verify_only_under_their_key() {
        let made = seeded(&[1; 32]).map(|key| {
            let public = public_of(&key);
            let signature = signed(key, b"input", alloc::vec![7; 32]).0;
            (verifier(public), signature.unwrap_or_default())
        });
        assert_eq!(made.as_ref().err().map(|e| e.kind()), None);
        let Ok((key, signature)) = made else { return };
        assert_eq!(signature.len(), MLDSA65_SIGNATURE_LEN);
        let refused = |input: &[u8], signature: &[u8]| kind(key.verify_signature(input, signature));
        assert_eq!(refused(b"input", &signature), None);
        assert_eq!(refused(b"other", &signature), Some(ErrorKind::BadSignature));
        for at in (0..signature.len()).step_by(97) {
            let mut changed = signature.clone();
            if let Some(byte) = changed.get_mut(at) {
                *byte ^= 1;
            }
            assert_eq!(
                refused(b"input", &changed),
                Some(ErrorKind::BadSignature),
                "{at}"
            );
        }
        let mut long = signature.clone();
        long.push(0);
        let short = signature.get(1..).unwrap_or_default();
        for changed in [long.as_slice(), short, &[]] {
            assert_eq!(refused(b"input", changed), Some(ErrorKind::BadSignature));
        }
        let other = seeded(&[2; 32]).map(|key| verifier(public_of(&key)));
        assert_eq!(
            kind(other.and_then(|key| key.verify_signature(b"input", &signature))),
            Some(ErrorKind::BadSignature)
        );
        let oct = || SecretBytes::new(alloc::vec![1; 32]);
        assert_eq!(
            kind(verifier(Public::Oct(oct())).verify_signature(b"input", &signature)),
            Some(ErrorKind::AlgMismatch)
        );
        assert_eq!(
            kind(signed(Private::Oct(oct()), b"input", Vec::new()).0),
            Some(ErrorKind::AlgMismatch)
        );
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SigVer {
        id: String,
        test_passed: bool,
        pk: String,
        message: String,
        context: String,
        signature: String,
    }

    #[test]
    fn an_acvp_signature_verifies_only_under_its_context() {
        let mut valid = 0;
        let vector = vector!("acvp/ML-DSA-sigVer-FIPS204.json");
        let tally = run::<SigVer>(vector, 15, |case| {
            let (message, signature) = (unhex(&case.message), unhex(&case.signature));
            let key = public(&unhex(&case.pk));
            let under = key
                .as_ref()
                .map(|key| kind(verify_in(key, &unhex(&case.context), &message, &signature)));
            let refused = Some(ErrorKind::BadSignature);
            let expected = if case.test_passed { None } else { refused };
            assert_eq!(under.ok(), Some(expected), "{}", case.id);
            let without = key.map(|key| kind(verifier(key).verify_signature(&message, &signature)));
            assert_eq!(without.ok(), Some(refused), "{}", case.id);
            valid += usize::from(case.test_passed);
            Outcome::Checked
        });
        assert_eq!((tally.total(), valid), (15, 3));
    }

    #[test]
    fn debug_shows_no_key() {
        let key = signing_key(0x41);
        assert_eq!(
            key.map(|k| format!("{k:?}")).ok().as_deref(),
            Some("SigningKey { alg: MlDsa65 }")
        );
    }
}
