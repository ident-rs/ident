use std::cell::RefCell;
use std::collections::VecDeque;

use ident_accounts::KeyVersion;
use ident_base::Entropy;
use ident_host::{
    CustodyError, Generated, KeyCustody, MAX_RING, RingEntry, SecretsError, WrappedKey, wrap_aad,
};
use ident_jose::{Jwk, Kid, SigningAlg};
use ident_oidc_provider::{KeyPurpose, TokenAlg};
use js_sys::{Array, Object, Reflect, Uint8Array};
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;
use web_sys::CryptoKey;

use crate::webcrypto::{self, bytes, handle, object, subtle};
use crate::wrap::{self, Held};
use crate::{js, os_entropy};

pub struct WebCryptoCustody {
    current: (KeyVersion, CryptoKey),
    retiring: Option<(KeyVersion, CryptoKey)>,
    kept: RefCell<VecDeque<(RingEntry, CryptoKey)>>,
}

impl WebCryptoCustody {
    pub fn new(
        current: (KeyVersion, CryptoKey),
        retiring: Option<(KeyVersion, CryptoKey)>,
    ) -> Result<Self, SecretsError> {
        let lower = retiring.as_ref().map(|(version, _)| version.get());
        let held = [Some(&current), retiring.as_ref()];
        if !wrap::ordered(current.0.get(), lower)
            || !held.into_iter().flatten().all(|(_, key)| sound(key))
        {
            return Err(SecretsError::Malformed);
        }
        Ok(Self {
            current,
            retiring,
            kept: RefCell::new(VecDeque::new()),
        })
    }

    #[cfg(feature = "workerd-gate")]
    pub(crate) fn kept(&self) -> Vec<CryptoKey> {
        self.kept
            .borrow()
            .iter()
            .map(|(_, handle)| handle.clone())
            .collect()
    }

    fn warm(&self, entry: &RingEntry) -> Option<CryptoKey> {
        self.kept
            .borrow()
            .iter()
            .find(|(held, _)| held == entry)
            .map(|(_, handle)| handle.clone())
    }

    fn keep(&self, entry: &RingEntry, handle: &CryptoKey) {
        let mut kept = self.kept.borrow_mut();
        if kept.iter().any(|(held, _)| held == entry) {
            return;
        }
        if kept.len() >= MAX_RING {
            kept.pop_front();
        }
        kept.push_back((entry.clone(), handle.clone()));
    }

    fn holder(&self, version: KeyVersion) -> Option<&CryptoKey> {
        let lower = self.retiring.as_ref().map(|(version, _)| version.get());
        match wrap::opens(self.current.0.get(), lower, version.get())? {
            Held::Current => Some(&self.current.1),
            Held::Retiring => self.retiring.as_ref().map(|(_, key)| key),
        }
    }

    async fn seal(
        &self,
        private: &CryptoKey,
        purpose: KeyPurpose,
        alg: TokenAlg,
        kid: &Kid,
    ) -> Result<WrappedKey, CustodyError> {
        let (version, key) = &self.current;
        let names = wrap_aad(*version, purpose, alg, kid)?;
        let mut nonce = [0_u8; 12];
        os_entropy().fill(&mut nonce);
        let sealed = wrap_key(private, key, &nonce, &names)
            .await
            .map_err(|e| refused(&e))?;
        Ok(WrappedKey::new(*version, nonce, sealed))
    }

    async fn open(&self, entry: &RingEntry, extractable: bool) -> Result<CryptoKey, CustodyError> {
        let algorithm = algorithm(entry.alg())?;
        let wrapped = entry.wrapped();
        let names = match wrap_aad(wrapped.kek(), entry.purpose(), entry.alg(), entry.kid()) {
            Err(CustodyError::Unsupported) => return Err(CustodyError::Unsupported),
            names => names,
        };
        let key = self.holder(wrapped.kek()).ok_or(CustodyError::KekMissing)?;
        let names = names?;
        unwrap_key(wrapped, key, &names, algorithm, extractable)
            .await
            .map_err(|e| unopened(&e))
    }
}

impl KeyCustody for WebCryptoCustody {
    async fn generate(
        &self,
        purpose: KeyPurpose,
        alg: TokenAlg,
        _entropy: &mut dyn Entropy,
    ) -> Result<Generated, CustodyError> {
        let algorithm = algorithm(alg)?;
        let (private, public) = make(algorithm).await.map_err(|e| refused(&e))?;
        let jwk = published(algorithm, &public)?;
        let kid = jwk.kid().ok_or(CustodyError::Runtime)?;
        let wrapped = self.seal(&private, purpose, alg, kid).await?;
        Ok(Generated::new(jwk, wrapped))
    }

    async fn sign(
        &self,
        entry: &RingEntry,
        input: &[u8],
        _entropy: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        let algorithm = algorithm(entry.alg())?;
        let handle = if let Some(handle) = self.warm(entry) {
            handle
        } else {
            let handle = self.open(entry, false).await?;
            self.keep(entry, &handle);
            handle
        };
        webcrypto::sign(algorithm, &handle, input)
            .await
            .map_err(|e| refused(&e))
    }

    async fn rewrap(
        &self,
        entry: &RingEntry,
        _entropy: &mut dyn Entropy,
    ) -> Result<WrappedKey, CustodyError> {
        let private = self.open(entry, true).await?;
        self.seal(&private, entry.purpose(), entry.alg(), entry.kid())
            .await
    }
}

const fn algorithm(alg: TokenAlg) -> Result<SigningAlg, CustodyError> {
    match alg {
        TokenAlg::Es256 | TokenAlg::Rs256 | TokenAlg::MlDsa65 => Ok(alg.signing_alg()),
        _ => Err(CustodyError::Unsupported),
    }
}

fn sound(key: &CryptoKey) -> bool {
    let Ok(algorithm) = key.algorithm() else {
        return false;
    };
    let member = |name: &str| Reflect::get(&algorithm, &name.into()).ok();
    let usages = key.usages();
    !key.extractable()
        && member("name").and_then(|v| v.as_string()).as_deref() == Some("AES-GCM")
        && member("length").and_then(|v| v.as_f64()) == Some(256.0)
        && usages.includes(&"wrapKey".into(), 0)
        && usages.includes(&"unwrapKey".into(), 0)
}

fn refused(e: &js::Error) -> CustodyError {
    match e.name() {
        "NotSupportedError" => CustodyError::Unsupported,
        _ => CustodyError::Runtime,
    }
}

fn unopened(e: &js::Error) -> CustodyError {
    match e.name() {
        "OperationError" | "DataError" => CustodyError::Unwrap,
        _ => CustodyError::Runtime,
    }
}

fn gcm(nonce: &[u8; 12], names: &[u8]) -> js::Result<Object> {
    object(&[
        ("name", "AES-GCM".into()),
        ("iv", Uint8Array::from(&nonce[..]).into()),
        ("additionalData", Uint8Array::from(names).into()),
        ("tagLength", 128.into()),
    ])
}

/// The private half is extractable, since `wrapKey` refuses any other.
async fn make(algorithm: SigningAlg) -> js::Result<(CryptoKey, JsValue)> {
    let subtle = subtle()?;
    let usages = Array::of2(&"sign".into(), &"verify".into());
    let promise =
        subtle.generate_key_with_object(&webcrypto::algorithm(algorithm)?, true, &usages)?;
    let pair = JsFuture::from(promise).await?;
    let private = handle(Reflect::get(&pair, &"privateKey".into())?)?;
    let public = handle(Reflect::get(&pair, &"publicKey".into())?)?;
    let exported = JsFuture::from(subtle.export_key("jwk", &public)?).await?;
    Ok((private, exported))
}

async fn wrap_key(
    private: &CryptoKey,
    key: &CryptoKey,
    nonce: &[u8; 12],
    names: &[u8],
) -> js::Result<Vec<u8>> {
    let promise = subtle()?.wrap_key_with_object("pkcs8", private, key, &gcm(nonce, names)?)?;
    bytes(&JsFuture::from(promise).await?)
}

async fn unwrap_key(
    wrapped: &WrappedKey,
    key: &CryptoKey,
    names: &[u8],
    algorithm: SigningAlg,
    extractable: bool,
) -> js::Result<CryptoKey> {
    let promise = subtle()?.unwrap_key_with_js_u8_array_and_object_and_object(
        "pkcs8",
        &Uint8Array::from(wrapped.sealed()),
        key,
        &gcm(wrapped.nonce(), names)?,
        &webcrypto::algorithm(algorithm)?,
        extractable,
        &Array::of1(&"sign".into()),
    )?;
    handle(JsFuture::from(promise).await?)
}

fn published(algorithm: SigningAlg, exported: &JsValue) -> Result<Jwk, CustodyError> {
    let member = |name: &str| {
        Reflect::get(exported, &name.into())
            .ok()
            .and_then(|v| v.as_string())
            .ok_or(CustodyError::Runtime)
    };
    let members = match algorithm {
        SigningAlg::Es256 => format!(
            r#""kty":"EC","crv":"P-256","use":"sig","alg":"ES256","x":"{}","y":"{}""#,
            member("x")?,
            member("y")?
        ),
        SigningAlg::Rs256 => format!(
            r#""kty":"RSA","use":"sig","alg":"RS256","n":"{}","e":"{}""#,
            member("n")?,
            member("e")?
        ),
        SigningAlg::MlDsa65 => format!(
            r#""kty":"AKP","use":"sig","alg":"ML-DSA-65","pub":"{}""#,
            member("pub")?
        ),
        _ => return Err(CustodyError::Unsupported),
    };
    let decode = |json: String| Jwk::decode(json.as_bytes()).map_err(|_| CustodyError::Runtime);
    let bare = decode(format!("{{{members}}}"))?;
    let kid = Kid::from_thumbprint(&bare.thumbprint());
    decode(format!(r#"{{"kid":"{}",{members}}}"#, kid.as_str()))
}
