use rsa::{Pkcs1v15Sign, Pss};
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::alg::sealed;
use crate::key::Public;
use crate::{Alg, Error, ErrorKind, PublicAlg, SigningAlg};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rs256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rs384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rs512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ps256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ps384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Ps512;

macro_rules! rsa {
    ($marker:ident, $hash:ty, $scheme:expr) => {
        impl Alg for $marker {
            const ALG: SigningAlg = SigningAlg::$marker;
            type Signature = alloc::vec::Vec<u8>;
        }

        impl PublicAlg for $marker {}

        #[expect(
            private_interfaces,
            reason = "sealed: the trait is unnameable outside the crate"
        )]
        impl sealed::Alg for $marker {
            fn verify(key: &Public, input: &[u8], signature: &[u8]) -> Result<(), Error> {
                let Public::Rsa(key) = key else {
                    return Err(ErrorKind::AlgMismatch.into());
                };
                key.verify($scheme, &<$hash>::digest(input), signature)
                    .map_err(|_| ErrorKind::BadSignature.into())
            }
        }
    };
}

rsa!(Rs256, Sha256, Pkcs1v15Sign::new::<Sha256>());
rsa!(Rs384, Sha384, Pkcs1v15Sign::new::<Sha384>());
rsa!(Rs512, Sha512, Pkcs1v15Sign::new::<Sha512>());
rsa!(Ps256, Sha256, Pss::<Sha256>::new());
rsa!(Ps384, Sha384, Pss::<Sha384>::new());
rsa!(Ps512, Sha512, Pss::<Sha512>::new());

#[cfg(test)]
mod tests {
    use super::{Ps256, Ps384, Ps512, Rs256, Rs384, Rs512};
    use crate::alg::sealed::Alg as _;
    use crate::key::Public;
    use crate::{Alg, ErrorKind};

    #[test]
    fn only_an_rsa_key_serves() {
        let key = p256::SecretKey::from_slice(&[1; 32])
            .ok()
            .map(|k| Public::P256(k.public_key()));
        let kinds = key.map(|k| {
            [
                Rs256::verify(&k, b"", b""),
                Rs384::verify(&k, b"", b""),
                Rs512::verify(&k, b"", b""),
                Ps256::verify(&k, b"", b""),
                Ps384::verify(&k, b"", b""),
                Ps512::verify(&k, b"", b""),
            ]
            .map(|r| r.err().map(|e| e.kind()))
        });
        assert_eq!(kinds, Some([Some(ErrorKind::AlgMismatch); 6]));
        assert_eq!(
            [
                Rs256::ALG.name(),
                Rs384::ALG.name(),
                Rs512::ALG.name(),
                Ps256::ALG.name(),
                Ps384::ALG.name(),
                Ps512::ALG.name()
            ],
            ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512"]
        );
    }
}
