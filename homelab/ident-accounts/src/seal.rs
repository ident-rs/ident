use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use ident_base::Entropy;
use ident_expose::Expose as _;
use ident_factor::OtpKey;

use crate::config::{KeyVersion, Secrets};
use crate::names::AccountId;
use crate::store::SealedIn;

const NONCE: usize = 12;

/// Each part has a fixed length, so no two bindings share their bytes.
fn bound(account: &AccountId, kind: SealedIn, version: KeyVersion) -> Vec<u8> {
    let mut data = account.as_bytes().to_vec();
    data.push(kind.tag());
    data.extend(version.get().to_be_bytes());
    data
}

pub(crate) fn seal(
    secrets: &Secrets,
    account: &AccountId,
    kind: SealedIn,
    key: &OtpKey,
    e: &mut impl Entropy,
) -> Option<(KeyVersion, Vec<u8>)> {
    let (version, sealing) = secrets.sealing();
    let cipher = Aes256Gcm::new_from_slice(sealing.expose()).ok()?;
    let mut nonce = [0; NONCE];
    e.fill(&mut nonce);
    let key = key.export();
    let payload = Payload {
        msg: key.expose(),
        aad: &bound(account, kind, version),
    };
    let sealed = cipher.encrypt(&nonce.into(), payload).ok()?;
    Some((version, [&nonce[..], &sealed].concat()))
}

pub(crate) fn open(
    secrets: &Secrets,
    account: &AccountId,
    kind: SealedIn,
    version: KeyVersion,
    sealed: &[u8],
) -> Option<OtpKey> {
    let cipher = Aes256Gcm::new_from_slice(secrets.sealed_under(version)?.expose()).ok()?;
    let (nonce, sealed) = sealed.split_first_chunk::<NONCE>()?;
    let payload = Payload {
        msg: sealed,
        aad: &bound(account, kind, version),
    };
    OtpKey::import(cipher.decrypt(&(*nonce).into(), payload).ok()?).ok()
}
