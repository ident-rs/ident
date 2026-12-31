use alloc::vec::Vec;
use core::fmt;

use ident_base::Entropy;

use crate::{Alg, Compact, Error, Kid, SigningAlg, Unsigned};

#[must_use]
pub struct AnyUnsigned {
    pub(crate) alg: SigningAlg,
    pub(crate) kid: Option<Kid>,
    pub(crate) input: Vec<u8>,
}

impl<A: Alg> From<Unsigned<A>> for AnyUnsigned {
    fn from(unsigned: Unsigned<A>) -> Self {
        Self {
            alg: A::ALG,
            kid: unsigned.header.kid,
            input: unsigned.input,
        }
    }
}

impl AnyUnsigned {
    pub const fn alg(&self) -> SigningAlg {
        self.alg
    }

    pub const fn kid(&self) -> Option<&Kid> {
        self.kid.as_ref()
    }

    pub fn signing_input(&self) -> &[u8] {
        &self.input
    }

    /// Adds a signature, of which only the length is checked.
    pub fn finish(self, signature: &[u8]) -> Result<Compact, Error> {
        crate::sign::finish(self.alg, self.input, signature)
    }

    pub fn sign(self, signer: &impl AnySigner, e: &mut impl Entropy) -> Result<Compact, Error> {
        let signature = signer.sign(self.alg, self.kid.as_ref(), &self.input, e)?;
        self.finish(&signature)
    }
}

impl fmt::Debug for AnyUnsigned {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyUnsigned")
            .field("alg", &self.alg)
            .field("kid", &self.kid)
            .finish()
    }
}

pub trait AnySigner {
    /// Signs `input` in the JWS encoding of `alg`.
    fn sign(
        &self,
        alg: SigningAlg,
        kid: Option<&Kid>,
        input: &[u8],
        e: &mut dyn Entropy,
    ) -> Result<Vec<u8>, Error>;
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec::Vec;

    use ident_base::{SecretBytes, b64url_encode};

    use super::{AnySigner, AnyUnsigned};
    use crate::key::{Private, public_of};
    use crate::{
        AnySigningKey, AnyVerifyKey, Error, ErrorKind, Es256, Header, Jws, Kid, SecretJwk,
        SigningAlg, Unsigned,
    };

    const ES256: &str = r#"{"kty":"EC","crv":"P-256","alg":"ES256","kid":"k1","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}"#;

    fn kid(text: &str) -> Option<Kid> {
        Kid::new(text).ok()
    }

    fn outcome(r: Result<Vec<u8>, Error>) -> Result<usize, ErrorKind> {
        r.map(|s| s.len()).map_err(|e| e.kind())
    }

    fn material(alg: SigningAlg) -> Option<Private> {
        Some(match alg {
            SigningAlg::Hs256 | SigningAlg::Hs384 | SigningAlg::Hs512 => {
                Private::Oct(SecretBytes::new(alloc::vec![0x42; 64]))
            }
            SigningAlg::Es256 => Private::P256(p256::SecretKey::from_slice(&[1; 32]).ok()?),
            SigningAlg::Es384 => Private::P384(p384::SecretKey::from_slice(&[1; 48]).ok()?),
            #[cfg(feature = "es512")]
            SigningAlg::Es512 => Private::P521(p521::SecretKey::from_slice(&[1; 66]).ok()?),
            SigningAlg::EdDsa => Private::Ed25519(ed25519_dalek::SigningKey::from_bytes(&[3; 32])),
            _ => return None,
        })
    }

    fn unsigned(alg: SigningAlg, kid: Option<Kid>, payload: &[u8]) -> AnyUnsigned {
        let header = format!(r#"{{"alg":"{}"}}"#, alg.name());
        let input = format!(
            "{}.{}",
            b64url_encode(header.as_bytes()),
            b64url_encode(payload)
        );
        AnyUnsigned {
            alg,
            kid,
            input: input.into_bytes(),
        }
    }

    fn kid_rules() {
        let mut e = ident_testkit::seeded(8);
        let secret = SecretJwk::decode(ES256.as_bytes()).ok();
        let key = secret
            .as_ref()
            .and_then(|s| AnySigningKey::from_jwk(s).ok());
        let key = key.as_ref();
        let (own, other) = (kid("k1"), kid("k2"));
        let mut sign =
            |alg, kid: Option<&Kid>| key.map(|k| outcome(k.sign(alg, kid, b"input", &mut e)));
        assert_eq!(sign(SigningAlg::Es256, own.as_ref()), Some(Ok(64)));
        assert_eq!(sign(SigningAlg::Es256, None), Some(Ok(64)));
        assert_eq!(
            sign(SigningAlg::Es256, other.as_ref()),
            Some(Err(ErrorKind::Signer))
        );
        assert_eq!(
            sign(SigningAlg::Rs256, own.as_ref()),
            Some(Err(ErrorKind::AlgMismatch))
        );
        assert_eq!(
            sign(SigningAlg::MlDsa65, None),
            Some(Err(ErrorKind::AlgMismatch))
        );
        let mut issued = |kid: Option<Kid>| {
            let unsigned = Unsigned::<Es256>::jws(
                kid.map_or_else(Header::new, |k| Header::new().with_kid(k)),
                b"payload",
            );
            key.zip(unsigned.ok()).map(|(k, u)| {
                AnyUnsigned::from(u)
                    .sign(k, &mut e)
                    .map(|t| t.as_str().len())
                    .map_err(|e| e.kind())
            })
        };
        assert_eq!(
            issued(other).map(|r| r.err()),
            Some(Some(ErrorKind::Signer))
        );
        assert_eq!(issued(own).map(|r| r.err()), Some(None));
    }

    #[test]
    fn signs_every_bound_alg() {
        kid_rules();
        let mut e = ident_testkit::seeded(7);
        let algs = [
            (SigningAlg::Hs256, 32),
            (SigningAlg::Hs384, 48),
            (SigningAlg::Hs512, 64),
            (SigningAlg::Es256, 64),
            (SigningAlg::Es384, 96),
            #[cfg(feature = "es512")]
            (SigningAlg::Es512, 132),
            (SigningAlg::EdDsa, 64),
        ];
        for (alg, len) in algs {
            let key = material(alg).map(|material| AnySigningKey {
                alg,
                kid: None,
                material,
            });
            let key = key.as_ref();
            let signed = key.map(|k| outcome(k.sign(alg, None, b"input", &mut e)));
            assert_eq!(signed, Some(Ok(len)), "{}", alg.name());
            let verifier = key.map(|k| AnyVerifyKey {
                alg,
                material: public_of(&k.material),
            });
            let token = key.and_then(|k| unsigned(alg, None, b"payload").sign(k, &mut e).ok());
            let hmac = matches!(
                alg,
                SigningAlg::Hs256 | SigningAlg::Hs384 | SigningAlg::Hs512
            );
            assert!(token.is_some(), "{}", alg.name());
            let payload = token
                .zip(verifier.as_ref())
                .and_then(|(t, v)| Jws::parse(t.as_str()).and_then(|j| j.verify_any(v)).ok());
            assert_eq!(
                payload.map(|p| p.bytes().to_vec()),
                (!hmac).then(|| b"payload".to_vec()),
                "{}",
                alg.name()
            );
            let wrong = if alg == SigningAlg::Es256 {
                SigningAlg::Es384
            } else {
                SigningAlg::Es256
            };
            assert_eq!(
                key.map(|k| outcome(k.sign(wrong, None, b"input", &mut e))),
                Some(Err(ErrorKind::AlgMismatch)),
                "{}",
                alg.name()
            );
        }
    }

    #[test]
    fn any_signer_is_object_safe() {
        let secret = SecretJwk::decode(ES256.as_bytes()).ok();
        let key = secret
            .as_ref()
            .and_then(|s| AnySigningKey::from_jwk(s).ok());
        let held: Option<&dyn AnySigner> = key.as_ref().map(|k| -> &dyn AnySigner { k });
        let mut e = ident_testkit::seeded(9);
        let signed = held.map(|s| outcome(s.sign(SigningAlg::Es256, None, b"input", &mut e)));
        assert_eq!(signed, Some(Ok(64)));
    }

    #[test]
    fn finish_bounds_the_token() {
        let sized = |bytes: usize| {
            unsigned(SigningAlg::Es256, None, &alloc::vec![b'a'; bytes])
                .finish(&alloc::vec![1; 64])
                .map(|t| t.as_str().len())
                .map_err(|e| e.kind())
        };
        assert_eq!(sized(12_207), Ok(crate::MAX_COMPACT_LEN));
        assert_eq!(sized(12_208), Err(ErrorKind::TooLarge));
    }

    #[cfg(feature = "ml-dsa")]
    fn finish_ml_dsa_65(len: usize) -> Result<usize, ErrorKind> {
        unsigned(SigningAlg::MlDsa65, None, b"p")
            .finish(&alloc::vec![1; len])
            .map(|t| t.as_str().len())
            .map_err(|e| e.kind())
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn an_ml_dsa_65_signature_of_another_length_is_refused() {
        for len in [0, 3_308, 3_310] {
            assert_eq!(finish_ml_dsa_65(len), Err(ErrorKind::Malformed), "{len}");
        }
        let header = b64url_encode(br#"{"alg":"ML-DSA-65"}"#);
        assert_eq!(finish_ml_dsa_65(3_309), Ok(header.len() + 4 + 4_412));
    }

    #[cfg(feature = "ml-dsa")]
    #[test]
    fn signs_ml_dsa_65() {
        let alg = SigningAlg::MlDsa65;
        let seed = SecretBytes::new(alloc::vec![5; 32]);
        let key = crate::sig::mldsa::private(&seed)
            .ok()
            .map(|material| AnySigningKey {
                alg,
                kid: kid("k1"),
                material,
            });
        let (key, mut e) = (key.as_ref(), ident_testkit::seeded(11));
        let mut sign = |alg, kid: Option<Kid>| {
            key.map(|k| outcome(k.sign(alg, kid.as_ref(), b"input", &mut e)))
        };
        assert_eq!(sign(alg, kid("k1")), Some(Ok(3_309)));
        assert_eq!(sign(alg, None), Some(Ok(3_309)));
        assert_eq!(sign(alg, kid("k2")), Some(Err(ErrorKind::Signer)));
        assert_eq!(
            sign(SigningAlg::Es256, None),
            Some(Err(ErrorKind::AlgMismatch))
        );
        let verifier = key.map(|k| AnyVerifyKey {
            alg,
            material: public_of(&k.material),
        });
        let token = key.and_then(|k| unsigned(alg, kid("k1"), b"payload").sign(k, &mut e).ok());
        let read = |text: &str| {
            let jws = Jws::parse(text);
            let payload = verifier.as_ref().map(|v| jws.and_then(|j| j.verify_any(v)));
            payload.map(|p| p.map(|p| p.bytes().to_vec()).map_err(|e| e.kind()))
        };
        let text = token.as_ref().map(|t| t.as_str()).unwrap_or_default();
        assert_eq!(read(text), Some(Ok(b"payload".to_vec())));
        let payload = b64url_encode(b"payload");
        let other = text.replace(&payload, &b64url_encode(b"payloae"));
        assert_ne!(other, text);
        assert_eq!(read(&other), Some(Err(ErrorKind::BadSignature)));
    }

    #[test]
    fn debug_shows_no_payload_or_signature() {
        let marked = unsigned(SigningAlg::Es256, kid("k1"), b"SECRETPAYLOAD");
        let shown = format!("{marked:?}");
        assert_eq!(shown, r#"AnyUnsigned { alg: Es256, kid: Some(Kid("k1")) }"#);
        let encoded = b64url_encode(b"SECRETPAYLOAD");
        assert!(
            marked
                .input
                .windows(encoded.len())
                .any(|w| w == encoded.as_bytes())
        );
        assert!(!shown.contains("SECRETPAYLOAD") && !shown.contains(&encoded));
    }
}
