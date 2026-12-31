use core::convert::Infallible;
use core::fmt;

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use hkdf::Hkdf;
use ident_accounts::KeyVersion;
use ident_base::{Entropy, Secret, b64url_encode};
use ident_expose::Expose as _;
use ident_jose::{Jwk, Kid};
use ident_oidc_provider::{KeyPurpose, TokenAlg};
use ml_dsa::{MlDsa65, Seed, SigningKey as MlDsaKey};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};
use rand_core::{TryCryptoRng, TryRng};
use rsa::Pkcs1v15Sign;
use rsa::traits::PublicKeyParts as _;
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::RingEntry;
use crate::kek;
use crate::secrets::{SecretKind, SecretsError, WRAP_INFO};

const WRAP_AAD_LABEL: &[u8] = b"ident/v1/key";

#[derive(Clone, PartialEq, Eq)]
pub struct WrappedKey {
    kek: KeyVersion,
    nonce: [u8; 12],
    sealed: Vec<u8>,
}

impl WrappedKey {
    /// Of these parts, unchecked.
    pub const fn new(kek: KeyVersion, nonce: [u8; 12], sealed: Vec<u8>) -> Self {
        Self { kek, nonce, sealed }
    }

    pub const fn kek(&self) -> KeyVersion {
        self.kek
    }

    pub const fn nonce(&self) -> &[u8; 12] {
        &self.nonce
    }

    pub fn sealed(&self) -> &[u8] {
        &self.sealed
    }
}

impl fmt::Debug for WrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappedKey")
            .field("kek", &self.kek)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug)]
pub struct Generated {
    jwk: Jwk,
    wrapped: WrappedKey,
}

impl Generated {
    pub const fn new(jwk: Jwk, wrapped: WrappedKey) -> Self {
        Self { jwk, wrapped }
    }

    pub const fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    pub const fn wrapped(&self) -> &WrappedKey {
        &self.wrapped
    }

    pub(crate) fn into_parts(self) -> (Jwk, WrappedKey) {
        (self.jwk, self.wrapped)
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CustodyError {
    Unsupported,
    Unwrap,
    KekMissing,
    Runtime,
}

pub struct SoftCustody {
    versions: Vec<u32>,
    keys: Vec<Secret<32>>,
    current: u32,
}

pub trait KeyCustody {
    fn generate(
        &self,
        purpose: KeyPurpose,
        alg: TokenAlg,
        entropy: &mut dyn Entropy,
    ) -> impl Future<Output = Result<Generated, CustodyError>>;
    /// The raw JWS signature of `input`.
    fn sign(
        &self,
        entry: &RingEntry,
        input: &[u8],
        entropy: &mut dyn Entropy,
    ) -> impl Future<Output = Result<Vec<u8>, CustodyError>>;
    fn rewrap(
        &self,
        entry: &RingEntry,
        entropy: &mut dyn Entropy,
    ) -> impl Future<Output = Result<WrappedKey, CustodyError>>;
}

impl SoftCustody {
    /// The highest version wraps.
    pub fn new(keks: Vec<(KeyVersion, Secret<32>)>) -> Result<Self, SecretsError> {
        let mut versions = Vec::with_capacity(keks.len());
        for (version, _) in &keks {
            versions.push(version.get());
        }
        let current = SecretKind::Kek.current(&versions)?;
        let mut keys = Vec::with_capacity(keks.len());
        for (_, held) in &keks {
            keys.push(derived(held, WRAP_INFO).ok_or(SecretsError::Malformed)?);
        }
        Ok(Self {
            versions,
            keys,
            current,
        })
    }

    fn key_for(&self, version: u32) -> Option<&Secret<32>> {
        let index = kek::opens(&self.versions, version)?;
        self.keys.get(index)
    }

    fn open(
        &self,
        wrapped: &WrappedKey,
        purpose: KeyPurpose,
        alg: TokenAlg,
        kid: &Kid,
    ) -> Result<Zeroizing<Vec<u8>>, CustodyError> {
        let names = match wrap_aad(wrapped.kek(), purpose, alg, kid) {
            Err(CustodyError::Unsupported) => return Err(CustodyError::Unsupported),
            names => names,
        };
        let key = self
            .key_for(wrapped.kek().get())
            .ok_or(CustodyError::KekMissing)?;
        let names = names?;
        let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| CustodyError::Unwrap)?;
        let nonce = *wrapped.nonce();
        let plain = cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: wrapped.sealed(),
                    aad: &names,
                },
            )
            .map_err(|_| CustodyError::Unwrap)?;
        Ok(Zeroizing::new(plain))
    }

    fn wrap(
        &self,
        version: u32,
        nonce: [u8; 12],
        purpose: KeyPurpose,
        alg: TokenAlg,
        kid: &Kid,
        document: &[u8],
    ) -> Result<WrappedKey, CustodyError> {
        let names = wrap_aad(KeyVersion::new(version), purpose, alg, kid)?;
        let key = self.key_for(version).ok_or(CustodyError::Runtime)?;
        let cipher = Aes256Gcm::new_from_slice(key.expose()).map_err(|_| CustodyError::Runtime)?;
        let sealed = cipher
            .encrypt(
                &nonce.into(),
                Payload {
                    msg: document,
                    aad: &names,
                },
            )
            .map_err(|_| CustodyError::Runtime)?;
        Ok(WrappedKey::new(KeyVersion::new(version), nonce, sealed))
    }

    pub(crate) fn signature(
        &self,
        entry: &RingEntry,
        input: &[u8],
        entropy: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        let document = self.open(entry.wrapped(), entry.purpose(), entry.alg(), entry.kid())?;
        match entry.alg() {
            TokenAlg::Es256 => {
                let key = SigningKey::from_pkcs8_der(document.as_slice())
                    .map_err(|_| CustodyError::Unwrap)?;
                let signature: Signature = key.sign(input);
                Ok(signature.to_bytes().to_vec())
            }
            TokenAlg::Rs256 => {
                let key = rsa::PrivateKey::from_pkcs8_der(document.as_slice())
                    .map_err(|_| CustodyError::Unwrap)?;
                key.sign_with_rng(
                    &mut Source(entropy),
                    Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(input),
                )
                .map_err(|_| CustodyError::Runtime)
            }
            TokenAlg::MlDsa65 => {
                let seed = document
                    .strip_prefix(MLDSA_PKCS8)
                    .and_then(|seed| <&Seed>::try_from(seed).ok())
                    .ok_or(CustodyError::Unwrap)?;
                let signature = MlDsaKey::<MlDsa65>::from_seed(seed)
                    .expanded_key()
                    .sign_randomized(input, &[], &mut Source(entropy))
                    .map_err(|_| CustodyError::Runtime)?;
                Ok(signature.encode().to_vec())
            }
            _ => Err(CustodyError::Unsupported),
        }
    }
}

const fn purpose_tag(purpose: KeyPurpose) -> Option<u8> {
    match purpose {
        KeyPurpose::IdToken => Some(1),
        KeyPurpose::AccessToken => Some(2),
        _ => None,
    }
}

const fn alg_tag(alg: TokenAlg) -> Option<u8> {
    match alg {
        TokenAlg::Es256 => Some(1),
        TokenAlg::Rs256 => Some(2),
        TokenAlg::MlDsa65 => Some(3),
        _ => None,
    }
}

fn tags(purpose: KeyPurpose, alg: TokenAlg) -> Result<(u8, u8), CustodyError> {
    match (purpose_tag(purpose), alg_tag(alg)) {
        (Some(purpose), Some(alg)) => Ok((purpose, alg)),
        _ => Err(CustodyError::Unsupported),
    }
}

pub fn wrap_aad(
    version: KeyVersion,
    purpose: KeyPurpose,
    alg: TokenAlg,
    kid: &Kid,
) -> Result<Vec<u8>, CustodyError> {
    let (purpose, alg) = tags(purpose, alg)?;
    let kid = kid.as_str().as_bytes();
    let length = u8::try_from(kid.len()).map_err(|_| CustodyError::Runtime)?;
    let mut out = Vec::from(WRAP_AAD_LABEL);
    out.extend_from_slice(&version.get().to_be_bytes());
    out.extend_from_slice(&[purpose, alg, length]);
    out.extend_from_slice(kid);
    Ok(out)
}

pub(crate) fn derived(held: &Secret<32>, info: &[u8]) -> Option<Secret<32>> {
    let mut derived = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(None, held.expose())
        .expand(info, derived.as_mut_slice())
        .ok()?;
    Some(Secret::new(*derived))
}

fn public_jwk(key: &SigningKey) -> Result<Jwk, CustodyError> {
    let point = key.verifying_key().to_sec1_point(false);
    let x = b64url_encode(point.x().ok_or(CustodyError::Runtime)?);
    let y = b64url_encode(point.y().ok_or(CustodyError::Runtime)?);
    let bare = Jwk::decode(
        format!(r#"{{"kty":"EC","crv":"P-256","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#)
            .as_bytes(),
    )
    .map_err(|_| CustodyError::Runtime)?;
    let kid = Kid::from_thumbprint(&bare.thumbprint());
    let kid = kid.as_str();
    Jwk::decode(
        format!(
            r#"{{"kty":"EC","crv":"P-256","kid":"{kid}","use":"sig","alg":"ES256","x":"{x}","y":"{y}"}}"#
        )
        .as_bytes(),
    )
    .map_err(|_| CustodyError::Runtime)
}

const RSA_BITS: usize = 3072;

pub(crate) struct Source<'a>(pub(crate) &'a mut dyn Entropy);

impl TryRng for Source<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.0.fill(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.0.fill(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill(dst);
        Ok(())
    }
}

impl TryCryptoRng for Source<'_> {}

fn rsa_jwk(key: &rsa::PrivateKey) -> Result<Jwk, CustodyError> {
    let n = b64url_encode(&key.n().as_ref().to_be_bytes_trimmed_vartime());
    let e = b64url_encode(&key.e().to_be_bytes_trimmed_vartime());
    let bare = Jwk::decode(
        format!(r#"{{"kty":"RSA","use":"sig","alg":"RS256","n":"{n}","e":"{e}"}}"#).as_bytes(),
    )
    .map_err(|_| CustodyError::Runtime)?;
    let kid = Kid::from_thumbprint(&bare.thumbprint());
    let kid = kid.as_str();
    Jwk::decode(
        format!(r#"{{"kty":"RSA","kid":"{kid}","use":"sig","alg":"RS256","n":"{n}","e":"{e}"}}"#)
            .as_bytes(),
    )
    .map_err(|_| CustodyError::Runtime)
}

/// The PKCS #8 document of an ML-DSA-65 key up to its seed (RFC 9881 6).
const MLDSA_PKCS8: &[u8] = &[
    0x30, 0x34, 0x02, 0x01, 0x00, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04,
    0x03, 0x12, 0x04, 0x22, 0x80, 0x20,
];

fn mldsa_jwk(key: &MlDsaKey<MlDsa65>) -> Result<Jwk, CustodyError> {
    let public = b64url_encode(key.expanded_key().verifying_key().encode().as_slice());
    let bare = Jwk::decode(
        format!(r#"{{"kty":"AKP","use":"sig","alg":"ML-DSA-65","pub":"{public}"}}"#).as_bytes(),
    )
    .map_err(|_| CustodyError::Runtime)?;
    let kid = Kid::from_thumbprint(&bare.thumbprint());
    let kid = kid.as_str();
    Jwk::decode(
        format!(r#"{{"kty":"AKP","kid":"{kid}","use":"sig","alg":"ML-DSA-65","pub":"{public}"}}"#)
            .as_bytes(),
    )
    .map_err(|_| CustodyError::Runtime)
}

impl KeyCustody for SoftCustody {
    async fn generate(
        &self,
        purpose: KeyPurpose,
        alg: TokenAlg,
        entropy: &mut dyn Entropy,
    ) -> Result<Generated, CustodyError> {
        tags(purpose, alg)?;
        let (jwk, document) = match alg {
            TokenAlg::Es256 => {
                let mut scalar = Zeroizing::new([0_u8; 32]);
                entropy.fill(scalar.as_mut_slice());
                let key =
                    SigningKey::from_slice(scalar.as_slice()).map_err(|_| CustodyError::Runtime)?;
                let document = key.to_pkcs8_der().map_err(|_| CustodyError::Runtime)?;
                (public_jwk(&key)?, document.to_bytes())
            }
            TokenAlg::Rs256 => {
                let key = rsa::PrivateKey::new(&mut Source(&mut *entropy), RSA_BITS)
                    .map_err(|_| CustodyError::Runtime)?;
                let document = key.to_pkcs8_der().map_err(|_| CustodyError::Runtime)?;
                (rsa_jwk(&key)?, document.to_bytes())
            }
            TokenAlg::MlDsa65 => {
                let mut seed = Zeroizing::new(Seed::default());
                entropy.fill(seed.as_mut_slice());
                let mut document = Zeroizing::new(Vec::with_capacity(
                    MLDSA_PKCS8.len().saturating_add(seed.len()),
                ));
                document.extend_from_slice(MLDSA_PKCS8);
                document.extend_from_slice(seed.as_slice());
                (mldsa_jwk(&MlDsaKey::from_seed(&seed))?, document)
            }
            _ => return Err(CustodyError::Unsupported),
        };
        let mut nonce = [0_u8; 12];
        entropy.fill(&mut nonce);
        let kid = jwk.kid().ok_or(CustodyError::Runtime)?;
        let wrapped = self.wrap(self.current, nonce, purpose, alg, kid, document.as_slice())?;
        Ok(Generated::new(jwk, wrapped))
    }

    async fn sign(
        &self,
        entry: &RingEntry,
        input: &[u8],
        entropy: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        self.signature(entry, input, entropy)
    }

    async fn rewrap(
        &self,
        entry: &RingEntry,
        entropy: &mut dyn Entropy,
    ) -> Result<WrappedKey, CustodyError> {
        let document = self.open(entry.wrapped(), entry.purpose(), entry.alg(), entry.kid())?;
        let mut nonce = [0_u8; 12];
        entropy.fill(&mut nonce);
        self.wrap(
            self.current,
            nonce,
            entry.purpose(),
            entry.alg(),
            entry.kid(),
            document.as_slice(),
        )
    }
}

#[cfg(test)]
mod tests {
    use ident_accounts::KeyVersion;
    use ident_base::Entropy;
    use ident_jose::Kid;
    use ident_oidc_provider::{KeyPurpose, TokenAlg};
    use rand_core::TryRng as _;

    use super::{CustodyError, Source, wrap_aad};

    struct Steps(u8);

    impl Entropy for Steps {
        fn fill(&mut self, out: &mut [u8]) {
            for byte in out {
                self.0 += 1;
                *byte = self.0;
            }
        }
    }

    fn names(version: u32, purpose: KeyPurpose, alg: TokenAlg, kid: &str) -> Option<Vec<u8>> {
        let kid = Kid::new(kid).ok()?;
        wrap_aad(KeyVersion::new(version), purpose, alg, &kid).ok()
    }

    #[test]
    fn the_associated_data_names_the_version_the_tags_and_the_kid() {
        let (id, access) = (KeyPurpose::IdToken, KeyPurpose::AccessToken);
        assert_eq!(
            names(0x0102_0304, id, TokenAlg::Rs256, "ab"),
            Some(b"ident/v1/key\x01\x02\x03\x04\x01\x02\x02ab".to_vec())
        );
        assert_eq!(
            names(1, access, TokenAlg::Es256, "k"),
            Some(b"ident/v1/key\x00\x00\x00\x01\x02\x01\x01k".to_vec())
        );
        assert_eq!(
            names(1, id, TokenAlg::MlDsa65, "k"),
            Some(b"ident/v1/key\x00\x00\x00\x01\x01\x03\x01k".to_vec())
        );
        let mut longest = b"ident/v1/key\x00\x00\x00\x02\x01\x01\xff".to_vec();
        longest.extend_from_slice(&[0x41; 255]);
        assert_eq!(
            names(2, id, TokenAlg::Es256, &"A".repeat(255)),
            Some(longest)
        );
        let version = KeyVersion::new(2);
        let refused = |alg, kid: &str| {
            let kid = Kid::new(kid).map_err(|_| CustodyError::Unwrap)?;
            wrap_aad(version, id, alg, &kid)
        };
        assert_eq!(
            refused(TokenAlg::Es256, &"A".repeat(256)),
            Err(CustodyError::Runtime)
        );
    }

    #[test]
    fn the_source_reads_the_given_entropy_alone() {
        let mut steps = Steps(0);
        let mut source = Source(&mut steps);
        assert_eq!(
            source.try_next_u32().ok(),
            Some(u32::from_le_bytes([1, 2, 3, 4]))
        );
        assert_eq!(
            source.try_next_u64().ok(),
            Some(u64::from_le_bytes([5, 6, 7, 8, 9, 10, 11, 12]))
        );
        let mut three = [0_u8; 3];
        assert_eq!(source.try_fill_bytes(&mut three), Ok(()));
        assert_eq!(three, [13, 14, 15]);
    }
}
