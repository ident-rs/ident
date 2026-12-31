use ident_jose::SigningAlg;
use js_sys::{ArrayBuffer, Object, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Crypto, CryptoKey, SubtleCrypto};

use crate::js::{Error, Result};

pub(crate) async fn sign(alg: SigningAlg, key: &CryptoKey, input: &[u8]) -> Result<Vec<u8>> {
    let promise = subtle()?.sign_with_object_and_u8_array(&algorithm(alg)?, key, input)?;
    bytes(&JsFuture::from(promise).await?)
}

pub(crate) fn algorithm(alg: SigningAlg) -> Result<Object> {
    match alg {
        SigningAlg::Es256 => object(&[
            ("name", "ECDSA".into()),
            ("namedCurve", "P-256".into()),
            ("hash", "SHA-256".into()),
        ]),
        SigningAlg::Rs256 => object(&[
            ("name", "RSASSA-PKCS1-v1_5".into()),
            ("modulusLength", 3072.into()),
            ("publicExponent", Uint8Array::from(&[1u8, 0, 1][..]).into()),
            ("hash", "SHA-256".into()),
        ]),
        SigningAlg::MlDsa65 => object(&[("name", "ML-DSA-65".into())]),
        _ => Err(Error::named("NotSupportedError", alg.name())),
    }
}

pub(crate) fn subtle() -> Result<SubtleCrypto> {
    let crypto = Reflect::get(&js_sys::global(), &"crypto".into())?;
    if crypto.is_undefined() {
        return Err(Error::new("the global scope has no crypto"));
    }
    Ok(crypto.unchecked_into::<Crypto>().subtle())
}

pub(crate) fn handle(value: JsValue) -> Result<CryptoKey> {
    value
        .dyn_into::<CryptoKey>()
        .map_err(|_| Error::new("expected a CryptoKey"))
}

pub(crate) fn object(fields: &[(&str, JsValue)]) -> Result<Object> {
    let o = Object::new();
    for (k, v) in fields {
        Reflect::set(&o, &(*k).into(), v)?;
    }
    Ok(o)
}

pub(crate) fn bytes(value: &JsValue) -> Result<Vec<u8>> {
    let buffer = value
        .dyn_ref::<ArrayBuffer>()
        .ok_or_else(|| Error::new("expected an ArrayBuffer"))?;
    Ok(Uint8Array::new(buffer).to_vec())
}
