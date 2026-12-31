use ident_accounts::KeyVersion;
use ident_base::{Row, Slot, Store};
use ident_host::{Generated, Object, ProviderKey, Ring, RingEntry, RingKey, WrappedKey};
use ident_jose::{Jwk, Kid};
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};
use ident_testkit::vectors::Vector;
use ident_testkit::{seeded, vector};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

use super::{Check, Mem, Object0, Rig, T0, at, ok};

pub(crate) fn jwk_text(seed: u8, kid: Option<&str>, usage: &str) -> Result<String, String> {
    let key = ok(SigningKey::from_slice(&[seed; 32]))?;
    let point = key.verifying_key().to_sec1_point(false);
    let x = ident_base::b64url_encode(point.x().ok_or("no x")?);
    let y = ident_base::b64url_encode(point.y().ok_or("no y")?);
    let kid_member = match kid {
        Some(text) => format!(r#""kid":"{text}","#),
        None => String::new(),
    };
    Ok(format!(
        r#"{{"kty":"EC","crv":"P-256",{kid_member}"use":"{usage}","alg":"ES256","x":"{x}","y":"{y}"}}"#
    ))
}

pub(crate) fn thumbprint_kid(seed: u8) -> Result<String, String> {
    let bare = ok(Jwk::decode(jwk_text(seed, None, "sig")?.as_bytes()))?;
    Ok(Kid::from_thumbprint(&bare.thumbprint()).as_str().to_owned())
}

pub(crate) fn jwk(seed: u8) -> Result<Jwk, String> {
    let kid = thumbprint_kid(seed)?;
    ok(Jwk::decode(jwk_text(seed, Some(&kid), "sig")?.as_bytes()))
}

pub(crate) fn signed(seed: u8, payload: &str) -> Result<String, String> {
    let header = format!(r#"{{"alg":"ES256","kid":"{}"}}"#, thumbprint_kid(seed)?);
    let input = [header.as_str(), payload]
        .map(|part| ident_base::b64url_encode(part.as_bytes()))
        .join(".");
    let signature: Signature = ok(SigningKey::from_slice(&[seed; 32]))?.sign(input.as_bytes());
    let signature = ident_base::b64url_encode(&signature.to_bytes());
    Ok(format!("{input}.{signature}"))
}

pub(crate) fn rsa_jwk(n: &str) -> Result<Jwk, String> {
    let bare = format!(r#"{{"kty":"RSA","use":"sig","alg":"RS256","n":"{n}","e":"AQAB"}}"#);
    let kid = Kid::from_thumbprint(&ok(Jwk::decode(bare.as_bytes()))?.thumbprint());
    let text = format!(
        r#"{{"kty":"RSA","kid":"{}","use":"sig","alg":"RS256","n":"{n}","e":"AQAB"}}"#,
        kid.as_str()
    );
    ok(Jwk::decode(text.as_bytes()))
}

pub(crate) fn wrapped(version: u32) -> WrappedKey {
    WrappedKey::new(KeyVersion::new(version), [0xA5; 12], vec![0xC3; 48])
}

pub(crate) fn es(seed: u8) -> Result<RingEntry, String> {
    ok(RingEntry::new(
        Generated::new(jwk(seed)?, wrapped(1)),
        KeyPurpose::IdToken,
        TokenAlg::Es256,
        KeyLead::Standard,
        at(1_000),
    ))
}

pub(crate) fn rs(vector: Vector, id: &str, purpose: KeyPurpose) -> Result<RingEntry, String> {
    ok(RingEntry::new(
        Generated::new(rsa_jwk(&vector.string(id, "jwk.n"))?, wrapped(1)),
        purpose,
        TokenAlg::Rs256,
        KeyLead::Standard,
        at(1_000),
    ))
}

pub(crate) fn head_key() -> ProviderKey {
    ProviderKey::Ring(RingKey::Head)
}

pub(crate) fn row_of(store: &mut Object0, key: &ProviderKey) -> Result<Row<Vec<u8>>, String> {
    let rows = ok(store.load(core::slice::from_ref(key), at(T0)))?;
    match rows.get(key) {
        Some(Slot::Row(row)) => Ok(row.clone()),
        _ => Err(format!("no row under {key:?}")),
    }
}

pub(crate) fn loads(count: usize) -> Vec<(Object, &'static str)> {
    vec![(Object::Provider, "load"); count]
}

pub(crate) fn access() -> Result<RingEntry, String> {
    rs(
        vector!("rfc7638/thumbprint.json"),
        "s31-rsa",
        KeyPurpose::AccessToken,
    )
}

pub(crate) fn id_token() -> Result<RingEntry, String> {
    rs(
        vector!("rfc7515/jws.json"),
        "a2-rs256-valid",
        KeyPurpose::IdToken,
    )
}

pub(crate) fn full() -> Result<Vec<RingEntry>, String> {
    Ok(vec![es(1)?, access()?, id_token()?])
}

pub(crate) fn seeded_ring(mem: &Mem, entries: &[RingEntry]) -> Check {
    let effect = ok(Ring::start(entries.to_vec(), &mut seeded(9)))?;
    ok(ok(mem.store.borrow_mut().apply(&effect, at(T0)))?)?;
    Ok(())
}

pub(crate) fn with_ring(entries: &[RingEntry]) -> Result<Rig, String> {
    let rig = Rig::new()?;
    seeded_ring(&rig.mem, entries)?;
    Ok(rig)
}
