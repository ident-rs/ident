use alloc::vec::Vec;
use core::fmt;

use ident_base::Entropy;

use crate::alg::sealed;
use crate::jwk::decode::{Meta, SIGN, VERIFY};
use crate::key::{Private, Public, dup, dup_private, private_info, public_info};
use crate::{AnySigner, Error, ErrorKind, Jwk, Kid, LocalAlg, SecretJwk, Signer, SigningAlg};

pub struct AnyVerifyKey {
    pub(crate) alg: SigningAlg,
    pub(crate) material: Public,
}

pub struct AnySigningKey {
    pub(crate) alg: SigningAlg,
    pub(crate) kid: Option<Kid>,
    pub(crate) material: Private,
}

fn named(meta: &Meta, op: u8) -> Result<SigningAlg, Error> {
    if meta.alg.is_none() {
        return Err(ErrorKind::KeyAlgMissing.into());
    }
    if meta.usage.0 & op == 0 {
        return Err(ErrorKind::KeyUse.into());
    }
    meta.sig_alg().ok_or_else(|| ErrorKind::AlgMismatch.into())
}

impl AnyVerifyKey {
    pub fn from_jwk(jwk: &Jwk) -> Result<Self, Error> {
        let alg = named(&jwk.meta, VERIFY)?;
        Self::from_jwk_for(jwk, alg)
    }

    pub fn from_jwk_for(jwk: &Jwk, alg: SigningAlg) -> Result<Self, Error> {
        jwk.meta
            .check_sig(public_info(&jwk.material), alg, VERIFY)?;
        Ok(Self {
            alg,
            material: dup(&jwk.material),
        })
    }

    pub const fn alg(&self) -> SigningAlg {
        self.alg
    }
}

impl AnySigningKey {
    pub fn from_jwk(jwk: &SecretJwk) -> Result<Self, Error> {
        let alg = named(&jwk.meta, SIGN)?;
        if sig_blinded(alg) && !cfg!(feature = "rsa-sign") {
            return Err(ErrorKind::UnsupportedAlg.into());
        }
        jwk.meta.check_sig(private_info(&jwk.material), alg, SIGN)?;
        Ok(Self {
            alg,
            kid: jwk.meta.kid.clone(),
            material: dup_private(&jwk.material),
        })
    }

    pub const fn alg(&self) -> SigningAlg {
        self.alg
    }
}

const fn sig_blinded(alg: SigningAlg) -> bool {
    matches!(
        alg,
        SigningAlg::Rs256
            | SigningAlg::Rs384
            | SigningAlg::Rs512
            | SigningAlg::Ps256
            | SigningAlg::Ps384
            | SigningAlg::Ps512
    )
}

impl<A: LocalAlg> Signer<A> for AnySigningKey {
    fn sign(&self, input: &[u8]) -> Result<A::Signature, Error> {
        if A::ALG != self.alg {
            return Err(ErrorKind::AlgMismatch.into());
        }
        <A as sealed::Local>::sign(&self.material, input)
    }
}

fn local<A: LocalAlg>(key: &Private, input: &[u8]) -> Result<Vec<u8>, Error> {
    <A as sealed::Local>::sign(key, input).map(|signature| signature.as_ref().to_vec())
}

#[cfg(feature = "rsa-sign")]
fn blinded<A: crate::BlindedAlg>(
    key: &Private,
    input: &[u8],
    e: &mut dyn Entropy,
) -> Result<Vec<u8>, Error> {
    <A as sealed::Blinded>::sign(key, input, e).map(|signature| signature.as_ref().to_vec())
}

#[cfg(feature = "ml-dsa")]
fn hedged<A: crate::HedgedAlg>(
    key: &Private,
    input: &[u8],
    e: &mut dyn Entropy,
) -> Result<Vec<u8>, Error> {
    <A as sealed::Hedged>::sign(key, input, e).map(|signature| signature.as_ref().to_vec())
}

impl AnySigner for AnySigningKey {
    fn sign(
        &self,
        alg: SigningAlg,
        kid: Option<&Kid>,
        input: &[u8],
        e: &mut dyn Entropy,
    ) -> Result<Vec<u8>, Error> {
        if alg != self.alg {
            return Err(ErrorKind::AlgMismatch.into());
        }
        if kid.is_some_and(|kid| self.kid.as_ref() != Some(kid)) {
            return Err(ErrorKind::Signer.into());
        }
        #[cfg(not(any(feature = "ml-dsa", feature = "rsa-sign")))]
        let _ = e;
        let key = &self.material;
        match alg {
            SigningAlg::Hs256 => local::<crate::Hs256>(key, input),
            SigningAlg::Hs384 => local::<crate::Hs384>(key, input),
            SigningAlg::Hs512 => local::<crate::Hs512>(key, input),
            SigningAlg::Es256 => local::<crate::Es256>(key, input),
            SigningAlg::Es384 => local::<crate::Es384>(key, input),
            #[cfg(feature = "es512")]
            SigningAlg::Es512 => local::<crate::Es512>(key, input),
            SigningAlg::EdDsa => local::<crate::EdDsa>(key, input),
            #[cfg(feature = "rsa-sign")]
            SigningAlg::Rs256 => blinded::<crate::Rs256>(key, input, e),
            #[cfg(feature = "rsa-sign")]
            SigningAlg::Rs384 => blinded::<crate::Rs384>(key, input, e),
            #[cfg(feature = "rsa-sign")]
            SigningAlg::Rs512 => blinded::<crate::Rs512>(key, input, e),
            #[cfg(feature = "rsa-sign")]
            SigningAlg::Ps256 => blinded::<crate::Ps256>(key, input, e),
            #[cfg(feature = "rsa-sign")]
            SigningAlg::Ps384 => blinded::<crate::Ps384>(key, input, e),
            #[cfg(feature = "rsa-sign")]
            SigningAlg::Ps512 => blinded::<crate::Ps512>(key, input, e),
            #[cfg(feature = "ml-dsa")]
            SigningAlg::MlDsa65 => hedged::<crate::MlDsa65>(key, input, e),
            #[cfg(not(all(feature = "es512", feature = "ml-dsa", feature = "rsa-sign")))]
            _ => Err(ErrorKind::UnsupportedAlg.into()),
        }
    }
}

impl fmt::Debug for AnyVerifyKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnyVerifyKey")
            .field("alg", &self.alg)
            .finish()
    }
}

impl fmt::Debug for AnySigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AnySigningKey")
            .field("alg", &self.alg)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::{AnySigningKey, AnyVerifyKey, sig_blinded};
    use crate::alg::SIGNING;
    use crate::{ErrorKind, Hs256, Hs384, Jwk, SecretJwk, Signer, SigningAlg};

    const OCT: &str =
        r#"{"kty":"oct","alg":"HS256","k":"hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg"}"#;

    #[test]
    fn a_signing_key_signs_only_its_alg() {
        let key = SecretJwk::decode(OCT.as_bytes()).and_then(|k| AnySigningKey::from_jwk(&k));
        let key = key.ok();
        assert_eq!(
            key.as_ref().map(AnySigningKey::alg),
            Some(SigningAlg::Hs256)
        );
        let signed = key
            .as_ref()
            .map(|k| Signer::<Hs256>::sign(k, b"input").map(|s| s.len()));
        assert_eq!(signed.and_then(Result::ok), Some(32));
        let other = key
            .as_ref()
            .map(|k| Signer::<Hs384>::sign(k, b"input").err().map(|e| e.kind()));
        assert_eq!(other, Some(Some(ErrorKind::AlgMismatch)));
        let other = key
            .as_ref()
            .map(|k| Signer::<Hs256>::sign(k, b"").map(|s| s[..4] == [0; 4]));
        assert_eq!(other.and_then(Result::ok), Some(false));
        assert_eq!(format!("{key:?}"), "Some(AnySigningKey { alg: Hs256 })");
    }

    const fn expect_blinded(alg: SigningAlg) -> bool {
        match alg {
            SigningAlg::Rs256
            | SigningAlg::Rs384
            | SigningAlg::Rs512
            | SigningAlg::Ps256
            | SigningAlg::Ps384
            | SigningAlg::Ps512 => true,
            SigningAlg::Hs256
            | SigningAlg::Hs384
            | SigningAlg::Hs512
            | SigningAlg::Es256
            | SigningAlg::Es384
            | SigningAlg::Es512
            | SigningAlg::EdDsa
            | SigningAlg::MlDsa65 => false,
        }
    }

    #[test]
    fn rs_and_ps_are_the_blinded_algs() {
        for alg in SIGNING {
            assert_eq!(sig_blinded(alg), expect_blinded(alg), "{alg:?}");
        }
        assert_eq!(SIGNING.len(), 14);
        assert_eq!(SIGNING.into_iter().filter(|a| sig_blinded(*a)).count(), 6);
    }

    #[test]
    fn blinded_algs_refused_without_rsa_sign() {
        let expected = if cfg!(feature = "rsa-sign") {
            ErrorKind::AlgMismatch
        } else {
            ErrorKind::UnsupportedAlg
        };
        let blinded = SIGNING.into_iter().filter(|a| expect_blinded(*a));
        assert_eq!(blinded.clone().count(), 6);
        for alg in blinded {
            let text = OCT.replace("HS256", alg.name());
            let kind = SecretJwk::decode(text.as_bytes())
                .and_then(|k| AnySigningKey::from_jwk(&k))
                .err()
                .map(|e| e.kind());
            assert_eq!(kind, Some(expected), "{alg:?}");
        }
    }

    #[test]
    fn a_signing_key_needs_an_alg_its_jwk_can_take() {
        let secret = |member: &str| {
            let text = OCT.replace(r#""alg":"HS256","#, member);
            SecretJwk::decode(text.as_bytes()).and_then(|k| AnySigningKey::from_jwk(&k))
        };
        let kind = |r: Result<AnySigningKey, crate::Error>| r.err().map(|e| e.kind());
        assert_eq!(kind(secret("")), Some(ErrorKind::KeyAlgMissing));
        assert_eq!(
            kind(secret(r#""alg":"A128KW","#)),
            Some(ErrorKind::AlgMismatch)
        );
        assert_eq!(
            kind(secret(r#""alg":"RS256","#)),
            Some(if cfg!(feature = "rsa-sign") {
                ErrorKind::AlgMismatch
            } else {
                ErrorKind::UnsupportedAlg
            })
        );
        assert_eq!(
            kind(secret(r#""alg":"ES256","#)),
            Some(ErrorKind::AlgMismatch)
        );
        assert_eq!(
            kind(secret(r#""alg":"HS256","use":"enc","#)),
            Some(ErrorKind::KeyUse)
        );
        assert_eq!(
            kind(secret(r#""alg":"HS256","key_ops":["verify"],"#)),
            Some(ErrorKind::KeyUse)
        );
        assert_eq!(kind(secret(r#""alg":"HS256","#)), None);
    }

    const EC: &str = r#"{"kty":"EC","crv":"P-256","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"#;

    #[test]
    fn a_verify_key_needs_an_alg_its_jwk_can_take() {
        let key = |tail: &str| Jwk::decode(format!(r#"{EC}"{tail}}}"#).as_bytes());
        let from = |tail: &str| key(tail).and_then(|k| AnyVerifyKey::from_jwk(&k));
        let kind = |r: Result<AnyVerifyKey, crate::Error>| r.err().map(|e| e.kind());
        assert_eq!(kind(from("")), Some(ErrorKind::KeyAlgMissing));
        assert_eq!(kind(from(r#","alg":"ES256""#)), None);
        assert_eq!(
            kind(from(r#","alg":"ES384""#)),
            Some(ErrorKind::AlgMismatch)
        );
        assert_eq!(
            kind(from(r#","alg":"ECDH-ES""#)),
            Some(ErrorKind::AlgMismatch)
        );
        assert_eq!(
            kind(from(r#","alg":"ES256","use":"enc""#)),
            Some(ErrorKind::KeyUse)
        );
        let bound = |tail: &str, alg| key(tail).and_then(|k| AnyVerifyKey::from_jwk_for(&k, alg));
        assert_eq!(
            bound("", SigningAlg::Es256).ok().map(|k| k.alg()),
            Some(SigningAlg::Es256)
        );
        assert_eq!(
            bound(r#","alg":"ES256""#, SigningAlg::Es384)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::AlgMismatch)
        );
        assert_eq!(
            bound("", SigningAlg::Hs256).err().map(|e| e.kind()),
            Some(ErrorKind::AlgMismatch)
        );
        let shown = from(r#","alg":"ES256""#).ok();
        assert_eq!(format!("{shown:?}"), "Some(AnyVerifyKey { alg: Es256 })");
    }
}
