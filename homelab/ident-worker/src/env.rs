use ident_accounts::KeyVersion;
use ident_base::{Digest, Secret};
use ident_host::{
    BACKUP_INFO, DEPLOY_KEY, KEK_PREFIX, OPERATOR_INFO, PEPPERS, QUEUE_INFO, RESTORE_KEY,
    RESTORE_NOTE_KEY, RestoreKeys, SEAL_INFO, SETUP_DIGEST, SecretKind, SecretSource, SecretsError,
    WRAP_INFO, parse_name,
};
use js_sys::{Array, JsString, Object, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::CryptoKey;

use crate::config::peppers;
use crate::operator::QUESTION_KEY;
use crate::webcrypto::{handle, object, subtle};
use crate::{WebCryptoCustody, js};

const TEXT_LEN: u32 = 43;
const KEY_LEN: u32 = 32;

#[derive(Clone)]
pub struct EnvSecrets(JsValue);

impl EnvSecrets {
    pub const fn new(env: JsValue) -> Self {
        Self(env)
    }

    pub async fn custody(&self) -> Result<WebCryptoCustody, SecretsError> {
        let versions = self.versions(SecretKind::Kek)?;
        let current = SecretKind::Kek.current(&versions)?;
        let mut retiring = None;
        for version in versions {
            if version != current {
                retiring = Some(self.wrapping(version).await?);
            }
        }
        WebCryptoCustody::new(self.wrapping(current).await?, retiring)
    }

    async fn wrapping(&self, version: u32) -> Result<(KeyVersion, CryptoKey), SecretsError> {
        let kek = self.kek(version).await?.ok_or(SecretsError::Missing)?;
        let key = wrapping_key(&kek)
            .await
            .map_err(|_| SecretsError::Runtime)?;
        Ok((KeyVersion::new(version), key))
    }

    async fn kek(&self, version: u32) -> Result<Option<CryptoKey>, SecretsError> {
        let Some(raw) = self.decoded(&format!("{KEK_PREFIX}{version}"))? else {
            return Ok(None);
        };
        let key = hkdf_key(&raw).await.map_err(|_| SecretsError::Runtime)?;
        Ok(Some(key))
    }

    /// What this answers for a key-encryption key stays in the runtime and is never copied into wasm memory.
    fn decoded(&self, name: &str) -> Result<Option<Uint8Array>, SecretsError> {
        let value = Reflect::get(&self.0, &name.into()).map_err(|_| SecretsError::Missing)?;
        if value.is_undefined() {
            return Ok(None);
        }
        let text = value
            .dyn_into::<JsString>()
            .map_err(|_| SecretsError::Malformed)?;
        if text.length() != TEXT_LEN {
            return Err(SecretsError::Malformed);
        }
        let raw = canonical(&text).map_err(|_| SecretsError::Malformed)?;
        if raw.length() == KEY_LEN {
            Ok(Some(raw))
        } else {
            Err(SecretsError::Malformed)
        }
    }

    async fn derive(&self, version: u32, info: &[u8]) -> Result<Option<Secret<32>>, SecretsError> {
        let Some(kek) = self.kek(version).await? else {
            return Ok(None);
        };
        let key = derived(&kek, info)
            .await
            .map_err(|_| SecretsError::Runtime)?;
        Ok(Some(key))
    }

    #[cfg(any(feature = "hasher", feature = "workerd-gate"))]
    pub(crate) fn pepper(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        let held = self.copied(&format!("{}{version}", SecretKind::Pepper.prefix()))?;
        Ok(held.map(Secret::new))
    }

    fn peppers(&self) -> Result<Vec<u32>, SecretsError> {
        let value = Reflect::get(&self.0, &PEPPERS.into()).map_err(|_| SecretsError::Missing)?;
        if value.is_undefined() {
            return Ok(Vec::new());
        }
        let text = value.as_string().ok_or(SecretsError::Malformed)?;
        peppers(&text).ok_or(SecretsError::Malformed)
    }

    pub(crate) fn restore_keys(&self) -> Result<RestoreKeys, SecretsError> {
        let note = self
            .copied(RESTORE_NOTE_KEY)?
            .ok_or(SecretsError::Missing)?;
        Ok(RestoreKeys {
            pieces: self.copied(RESTORE_KEY)?.map(Secret::new),
            note: Secret::new(note),
        })
    }

    fn copied(&self, name: &str) -> Result<Option<[u8; 32]>, SecretsError> {
        Ok(self.decoded(name)?.map(|raw| copy(&raw)))
    }
}

impl SecretSource for EnvSecrets {
    fn versions(&self, kind: SecretKind) -> Result<Vec<u32>, SecretsError> {
        if kind == SecretKind::Pepper {
            return self.peppers();
        }
        let names = Reflect::own_keys(&self.0).map_err(|_| SecretsError::Missing)?;
        let mut versions = Vec::new();
        for name in names.iter().filter_map(|name| name.as_string()) {
            if name.starts_with(kind.prefix()) {
                let (_, version) = parse_name(&name).ok_or(SecretsError::Malformed)?;
                versions.push(version);
            }
        }
        versions.sort_unstable();
        Ok(versions)
    }

    async fn seal(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.derive(version, SEAL_INFO).await
    }

    async fn queue(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.derive(version, QUEUE_INFO).await
    }

    async fn backup(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.derive(version, BACKUP_INFO).await
    }

    async fn operator(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        if version == DEPLOY_KEY {
            return Ok(self.copied(QUESTION_KEY)?.map(Secret::new));
        }
        self.derive(version, OPERATOR_INFO).await
    }

    fn setup_digest(&self) -> Result<Option<Digest>, SecretsError> {
        Ok(self.copied(SETUP_DIGEST)?.map(Digest::from_bytes))
    }
}

/// `strict` asks for the padding, so a text that carries its own is refused.
fn canonical(text: &JsString) -> js::Result<Uint8Array> {
    let how = object(&[
        ("alphabet", "base64url".into()),
        ("lastChunkHandling", "strict".into()),
    ])?;
    Ok(js::from_base64(&text.concat(&"=".into()), &how)?)
}

fn copy(raw: &Uint8Array) -> [u8; 32] {
    let mut out = [0; 32];
    raw.copy_to(&mut out);
    out
}

fn hkdf(info: &[u8]) -> js::Result<Object> {
    object(&[
        ("name", "HKDF".into()),
        ("hash", "SHA-256".into()),
        ("salt", Uint8Array::new_with_length(0).into()),
        ("info", Uint8Array::from(info).into()),
    ])
}

async fn hkdf_key(raw: &Uint8Array) -> js::Result<CryptoKey> {
    let usages = Array::of2(&"deriveBits".into(), &"deriveKey".into());
    let promise = subtle()?.import_key_with_str("raw", raw, "HKDF", false, &usages)?;
    handle(JsFuture::from(promise).await?)
}

async fn wrapping_key(kek: &CryptoKey) -> js::Result<CryptoKey> {
    let aes = object(&[("name", "AES-GCM".into()), ("length", 256.into())])?;
    let usages = Array::of2(&"wrapKey".into(), &"unwrapKey".into());
    let promise = subtle()?.derive_key_with_object_and_object(
        &hkdf(WRAP_INFO)?,
        kek,
        &aes,
        false,
        &usages,
    )?;
    handle(JsFuture::from(promise).await?)
}

async fn derived(kek: &CryptoKey, info: &[u8]) -> js::Result<Secret<32>> {
    let promise = subtle()?.derive_bits_with_object(&hkdf(info)?, kek, 256)?;
    let raw = Uint8Array::new(&JsFuture::from(promise).await?);
    if raw.length() == KEY_LEN {
        Ok(Secret::new(copy(&raw)))
    } else {
        Err(js::Error::new("deriveBits did not answer 256 bits"))
    }
}
