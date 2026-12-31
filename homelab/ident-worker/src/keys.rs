use ident_accounts::KeyVersion;
use ident_base::{Entropy, Secret, UnixTime, b64url_decode, b64url_encode};
use ident_host::{Generated, KEK_PREFIX, KeyCustody, RingEntry, SoftCustody, WrappedKey};
use ident_jose::Jwk;
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};
use js_sys::{Object, Reflect};
use serde::Serialize;
use wasm_bindgen::{JsCast as _, JsValue};
use web_sys::Response;

use crate::js::{self, Result, rust};
use crate::{EnvSecrets, WebCryptoCustody, os_entropy};

const INPUT: &[u8] = b"ident-keys-rig signing input";

#[derive(Serialize)]
struct Made {
    purpose: String,
    jwk: Jwk,
    nonce: String,
    sealed: String,
    sig: String,
    renamed: Vec<String>,
}

#[derive(Serialize)]
struct Turned {
    jwk: Jwk,
    rows: Vec<String>,
    sigs: Vec<String>,
    lost: String,
}

#[derive(Serialize)]
struct Crossed {
    jwk: Jwk,
    sigs: Vec<String>,
}

#[derive(Serialize)]
struct Report {
    keys: Vec<Made>,
    extractable: Vec<bool>,
    turned: Turned,
    crossed: Vec<Crossed>,
}

fn entry(jwk: &Jwk, wrapped: &WrappedKey, purpose: KeyPurpose, alg: TokenAlg) -> Result<RingEntry> {
    let generated = Generated::new(jwk.clone(), wrapped.clone());
    let published = UnixTime::new(1_000);
    RingEntry::new(generated, purpose, alg, KeyLead::Standard, published).map_err(rust)
}

async fn make(
    custody: &WebCryptoCustody,
    purpose: KeyPurpose,
    alg: TokenAlg,
    entropy: &mut dyn Entropy,
) -> Result<Made> {
    let made = custody
        .generate(purpose, alg, entropy)
        .await
        .map_err(rust)?;
    let other = custody
        .generate(purpose, alg, entropy)
        .await
        .map_err(rust)?;
    let (jwk, wrapped) = (made.jwk(), made.wrapped());
    let turned = match purpose {
        KeyPurpose::IdToken => KeyPurpose::AccessToken,
        _ => KeyPurpose::IdToken,
    };
    let mut renamed = Vec::new();
    for entry in [
        entry(jwk, wrapped, turned, alg)?,
        entry(other.jwk(), wrapped, purpose, alg)?,
    ] {
        let answer = custody.sign(&entry, INPUT, entropy).await;
        renamed.push(answer.map_or_else(|e| format!("{e:?}"), |_| "signed".to_owned()));
    }
    let held = entry(jwk, wrapped, purpose, alg)?;
    let sig = custody.sign(&held, INPUT, entropy).await.map_err(rust)?;
    Ok(Made {
        purpose: format!("{purpose:?}"),
        jwk: jwk.clone(),
        nonce: b64url_encode(wrapped.nonce()),
        sealed: b64url_encode(wrapped.sealed()),
        sig: b64url_encode(&sig),
        renamed,
    })
}

async fn without(env: &JsValue, gone: &str) -> Result<WebCryptoCustody> {
    let held = Object::assign(&Object::new(), env.unchecked_ref());
    Reflect::delete_property(&held, &gone.into())?;
    let secrets = EnvSecrets::new(held.into());
    secrets.custody().await.map_err(rust)
}

async fn turn(env: &JsValue, entropy: &mut dyn Entropy) -> Result<Turned> {
    let (purpose, alg) = (KeyPurpose::IdToken, TokenAlg::Es256);
    let before = without(env, "IDENT_KEK_2").await?;
    let both = EnvSecrets::new(env.clone()).custody().await.map_err(rust)?;
    let after = without(env, "IDENT_KEK_1").await?;
    let old = before.generate(purpose, alg, entropy).await.map_err(rust)?;
    let new = both.generate(purpose, alg, entropy).await.map_err(rust)?;
    let held = entry(old.jwk(), old.wrapped(), purpose, alg)?;
    let sig = both.sign(&held, INPUT, entropy).await.map_err(rust)?;
    let lost = after.sign(&held, INPUT, entropy).await;
    let again = both.rewrap(&held, entropy).await.map_err(rust)?;
    let moved = entry(old.jwk(), &again, purpose, alg)?;
    let kept = after.sign(&moved, INPUT, entropy).await.map_err(rust)?;
    let made = entry(new.jwk(), new.wrapped(), purpose, alg)?;
    let rows = [&held, &made, &moved]
        .map(|entry| entry.encode().map(|row| b64url_encode(&row)).map_err(rust));
    Ok(Turned {
        jwk: old.jwk().clone(),
        rows: rows.into_iter().collect::<Result<_>>()?,
        sigs: vec![b64url_encode(&sig), b64url_encode(&kept)],
        lost: lost.map_or_else(|e| format!("{e:?}"), |_| "signed".to_owned()),
    })
}

fn soft(env: &JsValue) -> Result<SoftCustody> {
    let mut keks = Vec::new();
    for version in [1, 2] {
        let text = Reflect::get(env, &format!("{KEK_PREFIX}{version}").into())?;
        let bytes = b64url_decode(&text.as_string().unwrap_or_default()).map_err(rust)?;
        let kek = <[u8; 32]>::try_from(bytes).map_err(rust)?;
        keks.push((KeyVersion::new(version), Secret::new(kek)));
    }
    SoftCustody::new(keks).map_err(rust)
}

async fn cross(
    maker: &impl KeyCustody,
    other: &impl KeyCustody,
    (purpose, alg): (KeyPurpose, TokenAlg),
    entropy: &mut dyn Entropy,
) -> Result<Crossed> {
    let made = maker.generate(purpose, alg, entropy).await.map_err(rust)?;
    let held = entry(made.jwk(), made.wrapped(), purpose, alg)?;
    let theirs = other.sign(&held, INPUT, entropy).await.map_err(rust)?;
    let again = other.rewrap(&held, entropy).await.map_err(rust)?;
    let moved = entry(made.jwk(), &again, purpose, alg)?;
    let own = maker.sign(&moved, INPUT, entropy).await.map_err(rust)?;
    let again = maker.rewrap(&held, entropy).await.map_err(rust)?;
    let moved = entry(made.jwk(), &again, purpose, alg)?;
    let last = other.sign(&moved, INPUT, entropy).await.map_err(rust)?;
    Ok(Crossed {
        jwk: made.jwk().clone(),
        sigs: [theirs, own, last].map(|sig| b64url_encode(&sig)).into(),
    })
}

/// The native shell's search for the primes of an RS256 key takes seconds in a debug build; this seed finds them soon.
async fn across(env: &JsValue, entropy: &mut dyn Entropy) -> Result<Vec<Crossed>> {
    let worker = EnvSecrets::new(env.clone()).custody().await.map_err(rust)?;
    let native = soft(env)?;
    let es256 = (KeyPurpose::IdToken, TokenAlg::Es256);
    let rs256 = (KeyPurpose::AccessToken, TokenAlg::Rs256);
    let mldsa = (KeyPurpose::IdToken, TokenAlg::MlDsa65);
    Ok(vec![
        cross(&worker, &native, es256, entropy).await?,
        cross(&worker, &native, rs256, entropy).await?,
        cross(&worker, &native, mldsa, entropy).await?,
        cross(&native, &worker, es256, entropy).await?,
        cross(&native, &worker, mldsa, entropy).await?,
        cross(&native, &worker, rs256, &mut ident_testkit::seeded(1)).await?,
    ])
}

pub(crate) async fn route(env: &JsValue) -> Result<Response> {
    let custody = without(env, "IDENT_KEK_2").await?;
    let mut entropy = os_entropy();
    let keys = vec![
        make(&custody, KeyPurpose::IdToken, TokenAlg::Es256, &mut entropy).await?,
        make(
            &custody,
            KeyPurpose::AccessToken,
            TokenAlg::Rs256,
            &mut entropy,
        )
        .await?,
        make(
            &custody,
            KeyPurpose::IdToken,
            TokenAlg::MlDsa65,
            &mut entropy,
        )
        .await?,
    ];
    let extractable = custody.kept().iter().map(|key| key.extractable()).collect();
    let turned = turn(env, &mut entropy).await?;
    let report = Report {
        keys,
        extractable,
        turned,
        crossed: across(env, &mut entropy).await?,
    };
    let body = serde_json::to_vec(&report).map_err(rust)?;
    js::respond(200, &body, &[("content-type", "application/json")])
}
