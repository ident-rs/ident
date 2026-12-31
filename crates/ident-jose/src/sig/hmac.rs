use hmac::{Hmac, KeyInit, Mac, digest::block_api::EagerHash};
use ident_expose::Expose as _;

use crate::alg::sealed;
use crate::key::{Private, Public};
use crate::{Alg, Error, ErrorKind, LocalAlg, SignAlg, SigningAlg};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hs256;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hs384;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Hs512;

fn mac<D: EagerHash>(key: &[u8], input: &[u8]) -> Result<Hmac<D>, Error> {
    let mut mac = Hmac::<D>::new_from_slice(key).map_err(|_| ErrorKind::WeakKey)?;
    mac.update(input);
    Ok(mac)
}

macro_rules! hs {
    ($marker:ident, $hash:ty, $alg:ident, $len:literal) => {
        impl Alg for $marker {
            const ALG: SigningAlg = SigningAlg::$alg;
            type Signature = [u8; $len];
        }

        impl SignAlg for $marker {}

        impl LocalAlg for $marker {}

        #[expect(
            private_interfaces,
            reason = "sealed: the trait is unnameable outside the crate"
        )]
        impl sealed::Alg for $marker {
            fn verify(key: &Public, input: &[u8], signature: &[u8]) -> Result<(), Error> {
                let Public::Oct(key) = key else {
                    return Err(ErrorKind::AlgMismatch.into());
                };
                mac::<$hash>(key.expose(), input)?
                    .verify_slice(signature)
                    .map_err(|_| ErrorKind::BadSignature.into())
            }
        }

        #[expect(
            private_interfaces,
            reason = "sealed: the trait is unnameable outside the crate"
        )]
        impl sealed::Local for $marker {
            fn sign(key: &Private, input: &[u8]) -> Result<[u8; $len], Error> {
                let Private::Oct(key) = key else {
                    return Err(ErrorKind::AlgMismatch.into());
                };
                Ok(mac::<$hash>(key.expose(), input)?
                    .finalize()
                    .into_bytes()
                    .into())
            }
        }
    };
}

hs!(Hs256, sha2::Sha256, Hs256, 32);
hs!(Hs384, sha2::Sha384, Hs384, 48);
hs!(Hs512, sha2::Sha512, Hs512, 64);

#[cfg(test)]
mod tests {

    use super::Hs256;
    use crate::ErrorKind;
    use crate::alg::sealed::{Alg as _, Local};
    use crate::key::{Private, Public};

    #[test]
    fn only_an_oct_key_serves() {
        let secret = p256::SecretKey::from_slice(&[1; 32]).ok();
        let public = secret.as_ref().map(|k| Public::P256(k.public_key()));
        let private = secret.map(Private::P256);
        let verified = public.and_then(|k| Hs256::verify(&k, b"", &[0; 32]).err());
        assert_eq!(verified.map(|e| e.kind()), Some(ErrorKind::AlgMismatch));
        let signed = private.and_then(|k| Hs256::sign(&k, b"").err());
        assert_eq!(signed.map(|e| e.kind()), Some(ErrorKind::AlgMismatch));
    }
}
