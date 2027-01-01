#[cfg(feature = "ml-dsa")]
use alloc::boxed::Box;

use ident_base::SecretBytes;

use ident_expose::Expose as _;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Fam {
    Oct,
    P256,
    P384,
    P521,
    Ed25519,
    Rsa,
    Akp,
}

pub(crate) enum Public {
    Oct(SecretBytes),
    P256(p256::PublicKey),
    P384(p384::PublicKey),
    #[cfg(feature = "es512")]
    P521(p521::PublicKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rsa(rsa::PublicKey),
    #[cfg(feature = "ml-dsa")]
    MlDsa65(ml_dsa::VerifyingKey<ml_dsa::MlDsa65>),
}

pub(crate) enum Private {
    Oct(SecretBytes),
    P256(p256::SecretKey),
    P384(p384::SecretKey),
    #[cfg(feature = "es512")]
    P521(p521::SecretKey),
    Ed25519(ed25519_dalek::SigningKey),
    Rsa(rsa::PrivateKey),
    #[cfg(feature = "ml-dsa")]
    MlDsa65(Box<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>),
}

fn copy(key: &SecretBytes) -> SecretBytes {
    SecretBytes::new(key.expose().to_vec())
}

pub(crate) fn dup(key: &Public) -> Public {
    match key {
        Public::Oct(k) => Public::Oct(copy(k)),
        Public::P256(k) => Public::P256(*k),
        Public::P384(k) => Public::P384(*k),
        #[cfg(feature = "es512")]
        Public::P521(k) => Public::P521(*k),
        Public::Ed25519(k) => Public::Ed25519(*k),
        Public::Rsa(k) => Public::Rsa(k.clone()),
        #[cfg(feature = "ml-dsa")]
        Public::MlDsa65(k) => Public::MlDsa65(k.clone()),
    }
}

pub(crate) fn dup_private(key: &Private) -> Private {
    match key {
        Private::Oct(k) => Private::Oct(copy(k)),
        Private::P256(k) => Private::P256(k.clone()),
        Private::P384(k) => Private::P384(k.clone()),
        #[cfg(feature = "es512")]
        Private::P521(k) => Private::P521(k.clone()),
        Private::Ed25519(k) => Private::Ed25519(k.clone()),
        Private::Rsa(k) => Private::Rsa(k.clone()),
        #[cfg(feature = "ml-dsa")]
        Private::MlDsa65(k) => Private::MlDsa65(k.clone()),
    }
}

pub(crate) fn public_of(key: &Private) -> Public {
    match key {
        Private::Oct(k) => Public::Oct(copy(k)),
        Private::P256(k) => Public::P256(k.public_key()),
        Private::P384(k) => Public::P384(k.public_key()),
        #[cfg(feature = "es512")]
        Private::P521(k) => Public::P521(k.public_key()),
        Private::Ed25519(k) => Public::Ed25519(k.verifying_key()),
        Private::Rsa(k) => Public::Rsa(k.to_public_key()),
        #[cfg(feature = "ml-dsa")]
        Private::MlDsa65(k) => Public::MlDsa65(k.verifying_key()),
    }
}

pub(crate) fn public_info(key: &Public) -> (Fam, usize) {
    match key {
        Public::Oct(k) => (Fam::Oct, k.expose().len()),
        Public::P256(_) => (Fam::P256, 0),
        Public::P384(_) => (Fam::P384, 0),
        #[cfg(feature = "es512")]
        Public::P521(_) => (Fam::P521, 0),
        Public::Ed25519(_) => (Fam::Ed25519, 0),
        Public::Rsa(_) => (Fam::Rsa, 0),
        #[cfg(feature = "ml-dsa")]
        Public::MlDsa65(_) => (Fam::Akp, 0),
    }
}

pub(crate) fn private_info(key: &Private) -> (Fam, usize) {
    match key {
        Private::Oct(k) => (Fam::Oct, k.expose().len()),
        Private::P256(_) => (Fam::P256, 0),
        Private::P384(_) => (Fam::P384, 0),
        #[cfg(feature = "es512")]
        Private::P521(_) => (Fam::P521, 0),
        Private::Ed25519(_) => (Fam::Ed25519, 0),
        Private::Rsa(_) => (Fam::Rsa, 0),
        #[cfg(feature = "ml-dsa")]
        Private::MlDsa65(_) => (Fam::Akp, 0),
    }
}

#[cfg(test)]
mod tests {
    use core::mem::needs_drop;

    use super::Private;

    const fn wipes<T>(_: fn(T) -> Private) -> bool {
        needs_drop::<T>()
    }

    // needs_drop is always true of a key on the heap, so RSA is not here
    #[test]
    fn a_private_key_of_a_fixed_size_is_wiped_on_drop() {
        assert!(wipes(Private::P256));
        assert!(wipes(Private::P384));
        #[cfg(feature = "es512")]
        assert!(wipes(Private::P521));
        assert!(wipes(Private::Ed25519));
        #[cfg(feature = "ml-dsa")]
        assert!(needs_drop::<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>>());
    }
}
