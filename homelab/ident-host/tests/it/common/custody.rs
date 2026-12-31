//! Wraps keys without the crate, so that a test compares its bytes with a value from outside.
use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use hmac::{Hmac, Mac as _};
use ident_accounts::KeyVersion;
use ident_base::{Entropy as _, Secret};
use ident_host::{Generated, RingEntry, SecretsError, SoftCustody, WrappedKey};
use ident_jose::Jwk;
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};
use ident_testkit::seeded;
use sha2::Sha256;

use super::{at, ok};

pub(crate) const LABEL: &[u8] = b"ident/v1/key";

pub(crate) fn kek(seed: u64) -> [u8; 32] {
    let mut out = [0_u8; 32];
    seeded(seed).fill(&mut out);
    out
}

pub(crate) fn custody(keks: &[(u32, u64)]) -> Result<SoftCustody, SecretsError> {
    SoftCustody::new(
        keks.iter()
            .map(|(version, seed)| (KeyVersion::new(*version), Secret::new(kek(*seed))))
            .collect(),
    )
}

pub(crate) fn held(keks: &[(u32, u64)]) -> Result<SoftCustody, String> {
    ok(custody(keks))
}

fn hmac(key: &[u8], data: &[u8]) -> Result<[u8; 32], String> {
    let mut mac = ok(<Hmac<Sha256> as hmac::KeyInit>::new_from_slice(key))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().into())
}

pub(crate) fn derive(kek: &[u8; 32], info: &[u8]) -> Result<[u8; 32], String> {
    let prk = hmac(&[0_u8; 32], kek)?;
    let mut block = info.to_vec();
    block.push(1);
    hmac(&prk, &block)
}

fn wrap_key(kek: &[u8; 32]) -> Result<[u8; 32], String> {
    derive(kek, b"ident/v1/wrap")
}

pub(crate) fn names_under(
    label: &[u8],
    version: u32,
    purpose: u8,
    alg: u8,
    kid: &str,
) -> Result<Vec<u8>, String> {
    let length = u8::try_from(kid.len()).map_err(|e| format!("{e:?}"))?;
    let mut out = label.to_vec();
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&[purpose, alg, length]);
    out.extend_from_slice(kid.as_bytes());
    Ok(out)
}

pub(crate) fn names(version: u32, purpose: u8, alg: u8, kid: &str) -> Result<Vec<u8>, String> {
    names_under(LABEL, version, purpose, alg, kid)
}

pub(crate) fn open_under(
    key: &[u8; 32],
    names: &[u8],
    wrapped: &WrappedKey,
) -> Result<Vec<u8>, String> {
    let cipher = ok(Aes256Gcm::new_from_slice(key))?;
    let nonce = *wrapped.nonce();
    ok(cipher.decrypt(
        &nonce.into(),
        Payload {
            msg: wrapped.sealed(),
            aad: names,
        },
    ))
}

pub(crate) fn open(kek: &[u8; 32], names: &[u8], wrapped: &WrappedKey) -> Result<Vec<u8>, String> {
    open_under(&wrap_key(kek)?, names, wrapped)
}

pub(crate) fn seal(
    kek: &[u8; 32],
    names: &[u8],
    nonce: [u8; 12],
    document: &[u8],
) -> Result<Vec<u8>, String> {
    let cipher = ok(Aes256Gcm::new_from_slice(&wrap_key(kek)?))?;
    ok(cipher.encrypt(
        &nonce.into(),
        Payload {
            msg: document,
            aad: names,
        },
    ))
}

pub(crate) fn entry_with(
    generated: &Generated,
    purpose: KeyPurpose,
    alg: TokenAlg,
) -> Result<RingEntry, String> {
    ok(RingEntry::new(
        generated.clone(),
        purpose,
        alg,
        KeyLead::Standard,
        at(1_000_000),
    ))
}

pub(crate) fn entry(generated: &Generated, purpose: KeyPurpose) -> Result<RingEntry, String> {
    entry_with(generated, purpose, TokenAlg::Es256)
}

pub(crate) fn entry_of(
    generated: &Generated,
    wrapped: WrappedKey,
    purpose: KeyPurpose,
) -> Result<RingEntry, String> {
    entry(&Generated::new(generated.jwk().clone(), wrapped), purpose)
}

pub(crate) fn verifies(jwk: &Jwk, input: &[u8], signature: &[u8]) -> Result<bool, String> {
    let key = ok(jwk.verify_key::<ident_jose::Es256>())?;
    Ok(match key.verify_signature(input, signature) {
        Ok(()) => true,
        Err(_) => false,
    })
}

pub(crate) fn kid_of(generated: &Generated) -> Result<String, String> {
    Ok(generated
        .jwk()
        .kid()
        .ok_or("the generated key has no kid")?
        .as_str()
        .to_owned())
}
