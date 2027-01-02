use std::sync::Arc;

use pkcs8::DecodePrivateKey as _;
use rsa::pkcs1::{DecodeRsaPrivateKey as _, DecodeRsaPublicKey as _};
use rsa::signature::{RandomizedSigner as _, SignatureEncoding as _, Signer as _, Verifier as _};
use rustls::crypto::{KeyProvider, WebPkiSupportedAlgorithms};
use rustls::sign::{Signer, SigningKey};
use rustls::{Error, SignatureAlgorithm, SignatureScheme};
use rustls_pki_types::{
    AlgorithmIdentifier, InvalidSignature, PrivateKeyDer, SignatureVerificationAlgorithm, alg_id,
};

use crate::OsCryptoRng;

pub(crate) static KEY_PROVIDER: RustCryptoKeyProvider = RustCryptoKeyProvider;

pub(crate) static SUPPORTED_SIG_ALGS: WebPkiSupportedAlgorithms = WebPkiSupportedAlgorithms {
    all: &[
        &ECDSA_P256_SHA256,
        &ECDSA_P384_SHA384,
        &ECDSA_P256_SHA384,
        &ECDSA_P384_SHA256,
        &ED25519_VERIFY,
        &RSA_PSS_SHA256,
        &RSA_PSS_SHA384,
        &RSA_PSS_SHA512,
        &RSA_PKCS1_SHA256,
        &RSA_PKCS1_SHA384,
        &RSA_PKCS1_SHA512,
    ],
    mapping: &[
        (
            SignatureScheme::ECDSA_NISTP256_SHA256,
            &[&ECDSA_P256_SHA256],
        ),
        (
            SignatureScheme::ECDSA_NISTP384_SHA384,
            &[&ECDSA_P384_SHA384],
        ),
        (SignatureScheme::ED25519, &[&ED25519_VERIFY]),
        (SignatureScheme::RSA_PSS_SHA256, &[&RSA_PSS_SHA256]),
        (SignatureScheme::RSA_PSS_SHA384, &[&RSA_PSS_SHA384]),
        (SignatureScheme::RSA_PSS_SHA512, &[&RSA_PSS_SHA512]),
        (SignatureScheme::RSA_PKCS1_SHA256, &[&RSA_PKCS1_SHA256]),
        (SignatureScheme::RSA_PKCS1_SHA384, &[&RSA_PKCS1_SHA384]),
        (SignatureScheme::RSA_PKCS1_SHA512, &[&RSA_PKCS1_SHA512]),
    ],
};

#[derive(Debug)]
pub(crate) struct RustCryptoKeyProvider;

impl KeyProvider for RustCryptoKeyProvider {
    fn load_private_key(
        &self,
        key_der: PrivateKeyDer<'static>,
    ) -> Result<Arc<dyn SigningKey>, Error> {
        match key_der {
            PrivateKeyDer::Pkcs8(der) => load_pkcs8_key(der.secret_pkcs8_der()),
            PrivateKeyDer::Sec1(der) => load_sec1_key(der.secret_sec1_der()),
            PrivateKeyDer::Pkcs1(der) => {
                let rsa_key = rsa::PrivateKey::from_pkcs1_der(der.secret_pkcs1_der())
                    .map_err(|_| Error::General("invalid PKCS#1 RSA private key".to_owned()))?;
                Ok(Arc::new(RsaSigningKey { key: rsa_key }))
            }
            _ => Err(Error::General("unsupported private key format".to_owned())),
        }
    }
}

fn load_pkcs8_key(der: &[u8]) -> Result<Arc<dyn SigningKey>, Error> {
    if let Ok(key) = p256::ecdsa::SigningKey::from_pkcs8_der(der) {
        return Ok(Arc::new(P256SigningKey { key }));
    }
    if let Ok(key) = p384::ecdsa::SigningKey::from_pkcs8_der(der) {
        return Ok(Arc::new(P384SigningKey { key }));
    }
    if let Ok(key) = ed25519_dalek::SigningKey::from_pkcs8_der(der) {
        return Ok(Arc::new(Ed25519SigningKey { key }));
    }
    if let Ok(key) = rsa::PrivateKey::from_pkcs8_der(der) {
        return Ok(Arc::new(RsaSigningKey { key }));
    }
    Err(Error::General(
        "unsupported or invalid PKCS#8 private key".to_owned(),
    ))
}

fn load_sec1_key(der: &[u8]) -> Result<Arc<dyn SigningKey>, Error> {
    if let Ok(secret) = p256::SecretKey::from_sec1_der(der) {
        let key = p256::ecdsa::SigningKey::from(&secret);
        return Ok(Arc::new(P256SigningKey { key }));
    }
    if let Ok(secret) = p384::SecretKey::from_sec1_der(der) {
        let key = p384::ecdsa::SigningKey::from(&secret);
        return Ok(Arc::new(P384SigningKey { key }));
    }
    Err(Error::General(
        "unsupported SEC1 EC curve (expected P-256 or P-384)".to_owned(),
    ))
}

#[derive(Debug)]
struct P256SigningKey {
    key: p256::ecdsa::SigningKey,
}

impl SigningKey for P256SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP256_SHA256)
            .then(|| {
                let signer: Box<dyn Signer> = Box::new(P256Signer {
                    key: self.key.clone(),
                });
                signer
            })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct P256Signer {
    key: p256::ecdsa::SigningKey,
}

impl Signer for P256Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig: p256::ecdsa::DerSignature = self.key.sign(message);
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP256_SHA256
    }
}

#[derive(Debug)]
struct P384SigningKey {
    key: p384::ecdsa::SigningKey,
}

impl SigningKey for P384SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered
            .contains(&SignatureScheme::ECDSA_NISTP384_SHA384)
            .then(|| {
                let signer: Box<dyn Signer> = Box::new(P384Signer {
                    key: self.key.clone(),
                });
                signer
            })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ECDSA
    }
}

#[derive(Debug)]
struct P384Signer {
    key: p384::ecdsa::SigningKey,
}

impl Signer for P384Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig: p384::ecdsa::DerSignature = self.key.sign(message);
        Ok(sig.as_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_NISTP384_SHA384
    }
}

#[derive(Debug)]
struct Ed25519SigningKey {
    key: ed25519_dalek::SigningKey,
}

impl SigningKey for Ed25519SigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        offered.contains(&SignatureScheme::ED25519).then(|| {
            let signer: Box<dyn Signer> = Box::new(Ed25519Signer {
                key: self.key.clone(),
            });
            signer
        })
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::ED25519
    }
}

#[derive(Debug)]
struct Ed25519Signer {
    key: ed25519_dalek::SigningKey,
}

impl Signer for Ed25519Signer {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let sig = self.key.sign(message);
        Ok(sig.to_bytes().to_vec())
    }

    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

#[derive(Debug)]
struct RsaSigningKey {
    key: rsa::PrivateKey,
}

impl SigningKey for RsaSigningKey {
    fn choose_scheme(&self, offered: &[SignatureScheme]) -> Option<Box<dyn Signer>> {
        for scheme in [
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA512,
            SignatureScheme::RSA_PKCS1_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA512,
        ] {
            if offered.contains(&scheme) {
                return Some(Box::new(RsaSigner {
                    key: self.key.clone(),
                    scheme,
                }));
            }
        }
        None
    }

    fn algorithm(&self) -> SignatureAlgorithm {
        SignatureAlgorithm::RSA
    }
}

#[derive(Debug)]
struct RsaSigner {
    key: rsa::PrivateKey,
    scheme: SignatureScheme,
}

impl Signer for RsaSigner {
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, Error> {
        let mut rng = OsCryptoRng::seeded().map_err(|_| Error::FailedToGetRandomBytes)?;
        let bytes = match self.scheme {
            SignatureScheme::RSA_PSS_SHA256 => {
                rsa::pss::SigningKey::<sha2::Sha256>::new(self.key.clone())
                    .sign_with_rng(&mut rng, message)
                    .to_vec()
            }
            SignatureScheme::RSA_PSS_SHA384 => {
                rsa::pss::SigningKey::<sha2::Sha384>::new(self.key.clone())
                    .sign_with_rng(&mut rng, message)
                    .to_vec()
            }
            SignatureScheme::RSA_PSS_SHA512 => {
                rsa::pss::SigningKey::<sha2::Sha512>::new(self.key.clone())
                    .sign_with_rng(&mut rng, message)
                    .to_vec()
            }
            SignatureScheme::RSA_PKCS1_SHA256 => {
                rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new(self.key.clone())
                    .sign(message)
                    .to_vec()
            }
            SignatureScheme::RSA_PKCS1_SHA384 => {
                rsa::pkcs1v15::SigningKey::<sha2::Sha384>::new(self.key.clone())
                    .sign(message)
                    .to_vec()
            }
            SignatureScheme::RSA_PKCS1_SHA512 => {
                rsa::pkcs1v15::SigningKey::<sha2::Sha512>::new(self.key.clone())
                    .sign(message)
                    .to_vec()
            }
            _ => {
                return Err(Error::General(
                    "unsupported RSA signature scheme".to_owned(),
                ));
            }
        };
        Ok(bytes)
    }

    fn scheme(&self) -> SignatureScheme {
        self.scheme
    }
}

#[derive(Debug)]
struct EcdsaVerify {
    pub_key_alg: AlgorithmIdentifier,
    sig_alg: AlgorithmIdentifier,
}

static ECDSA_P256_SHA256: EcdsaVerify = EcdsaVerify {
    pub_key_alg: alg_id::ECDSA_P256,
    sig_alg: alg_id::ECDSA_SHA256,
};
static ECDSA_P256_SHA384: EcdsaVerify = EcdsaVerify {
    pub_key_alg: alg_id::ECDSA_P256,
    sig_alg: alg_id::ECDSA_SHA384,
};
static ECDSA_P384_SHA256: EcdsaVerify = EcdsaVerify {
    pub_key_alg: alg_id::ECDSA_P384,
    sig_alg: alg_id::ECDSA_SHA256,
};
static ECDSA_P384_SHA384: EcdsaVerify = EcdsaVerify {
    pub_key_alg: alg_id::ECDSA_P384,
    sig_alg: alg_id::ECDSA_SHA384,
};

impl SignatureVerificationAlgorithm for EcdsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        use sha2::Digest as _;
        if self.pub_key_alg == alg_id::ECDSA_P256 {
            let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|_| InvalidSignature)?;
            let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
            if self.sig_alg == alg_id::ECDSA_SHA256 {
                let digest = sha2::Sha256::digest(message);
                p256::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&key, &digest, &sig)
                    .map_err(|_| InvalidSignature)
            } else {
                let digest = sha2::Sha384::digest(message);
                p256::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&key, &digest, &sig)
                    .map_err(|_| InvalidSignature)
            }
        } else {
            let key = p384::ecdsa::VerifyingKey::from_sec1_bytes(public_key)
                .map_err(|_| InvalidSignature)?;
            let sig = p384::ecdsa::Signature::from_der(signature).map_err(|_| InvalidSignature)?;
            if self.sig_alg == alg_id::ECDSA_SHA384 {
                let digest = sha2::Sha384::digest(message);
                p384::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&key, &digest, &sig)
                    .map_err(|_| InvalidSignature)
            } else {
                let digest = sha2::Sha256::digest(message);
                p384::ecdsa::signature::hazmat::PrehashVerifier::verify_prehash(&key, &digest, &sig)
                    .map_err(|_| InvalidSignature)
            }
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.pub_key_alg
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.sig_alg
    }
}

#[derive(Debug)]
struct Ed25519Verify;
static ED25519_VERIFY: Ed25519Verify = Ed25519Verify;

impl SignatureVerificationAlgorithm for Ed25519Verify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key_bytes: [u8; 32] = public_key.try_into().map_err(|_| InvalidSignature)?;
        let key =
            ed25519_dalek::VerifyingKey::from_bytes(&key_bytes).map_err(|_| InvalidSignature)?;
        let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| InvalidSignature)?;
        key.verify_strict(message, &sig)
            .map_err(|_| InvalidSignature)
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::ED25519
    }
}

#[derive(Clone, Copy, Debug)]
enum RsaAlg {
    PssSha256,
    PssSha384,
    PssSha512,
    Pkcs1Sha256,
    Pkcs1Sha384,
    Pkcs1Sha512,
}

#[derive(Debug)]
struct RsaVerify {
    alg: RsaAlg,
    sig_alg: AlgorithmIdentifier,
}

static RSA_PSS_SHA256: RsaVerify = RsaVerify {
    alg: RsaAlg::PssSha256,
    sig_alg: alg_id::RSA_PSS_SHA256,
};
static RSA_PSS_SHA384: RsaVerify = RsaVerify {
    alg: RsaAlg::PssSha384,
    sig_alg: alg_id::RSA_PSS_SHA384,
};
static RSA_PSS_SHA512: RsaVerify = RsaVerify {
    alg: RsaAlg::PssSha512,
    sig_alg: alg_id::RSA_PSS_SHA512,
};
static RSA_PKCS1_SHA256: RsaVerify = RsaVerify {
    alg: RsaAlg::Pkcs1Sha256,
    sig_alg: alg_id::RSA_PKCS1_SHA256,
};
static RSA_PKCS1_SHA384: RsaVerify = RsaVerify {
    alg: RsaAlg::Pkcs1Sha384,
    sig_alg: alg_id::RSA_PKCS1_SHA384,
};
static RSA_PKCS1_SHA512: RsaVerify = RsaVerify {
    alg: RsaAlg::Pkcs1Sha512,
    sig_alg: alg_id::RSA_PKCS1_SHA512,
};

impl SignatureVerificationAlgorithm for RsaVerify {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), InvalidSignature> {
        let key = rsa::PublicKey::from_pkcs1_der(public_key).map_err(|_| InvalidSignature)?;
        match self.alg {
            RsaAlg::PssSha256 => {
                let sig = rsa::pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pss::VerifyingKey::<sha2::Sha256>::new(key)
                    .verify(message, &sig)
                    .map_err(|_| InvalidSignature)
            }
            RsaAlg::PssSha384 => {
                let sig = rsa::pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pss::VerifyingKey::<sha2::Sha384>::new(key)
                    .verify(message, &sig)
                    .map_err(|_| InvalidSignature)
            }
            RsaAlg::PssSha512 => {
                let sig = rsa::pss::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pss::VerifyingKey::<sha2::Sha512>::new(key)
                    .verify(message, &sig)
                    .map_err(|_| InvalidSignature)
            }
            RsaAlg::Pkcs1Sha256 => {
                let sig =
                    rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key)
                    .verify(message, &sig)
                    .map_err(|_| InvalidSignature)
            }
            RsaAlg::Pkcs1Sha384 => {
                let sig =
                    rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(key)
                    .verify(message, &sig)
                    .map_err(|_| InvalidSignature)
            }
            RsaAlg::Pkcs1Sha512 => {
                let sig =
                    rsa::pkcs1v15::Signature::try_from(signature).map_err(|_| InvalidSignature)?;
                rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(key)
                    .verify(message, &sig)
                    .map_err(|_| InvalidSignature)
            }
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        alg_id::RSA_ENCRYPTION
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.sig_alg
    }
}
