use std::collections::BTreeMap;

use http::{Request, Response};
use ident_base::{SecretBytes, UnixTime, b64url_encode};
use ident_jose::{AnySigner, AnySigningKey, Jwk, SecretJwk, SigningAlg};
use ident_oidc_provider::{
    Client, ClientId, ClientKeys, Key, MachineRegistration, Record, ResourceGrant, ResourceId,
    Scopes,
};
use ident_testkit::seeded;
use serde::Serialize;

use crate::common::Result;
use crate::common::rig::{ISSUER, NOW};
use crate::token_rig::{Fixture, digest_of, request};

pub(crate) const MACHINE: &str = "machine";
pub(crate) const TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
pub(crate) const ALGS: [&str; 3] = ["ES256", "EdDSA", "ML-DSA-65"];

pub(crate) type Members = BTreeMap<String, String>;

pub(crate) fn raw(value: impl Serialize) -> String {
    serde_json::to_string(&value).unwrap_or_else(|e| e.to_string())
}

pub(crate) const ABSENT: String = String::new();

pub(crate) fn set(members: &mut Members, name: &str, to: String) {
    if to == ABSENT {
        members.remove(name);
    } else {
        members.insert(name.to_owned(), to);
    }
}

fn object(members: &Members) -> String {
    let members = members
        .iter()
        .map(|(name, value)| format!("{}:{value}", raw(name)));
    format!("{{{}}}", members.collect::<Vec<_>>().join(","))
}

pub(crate) fn interop(alg: &str) -> Result<Members> {
    let text = include_str!("../../../../../vectors/node-interop/keys.json");
    let mut keys: BTreeMap<String, BTreeMap<String, String>> = serde_json::from_str(text)?;
    let key = keys.remove(alg).ok_or("no such key")?;
    Ok(key
        .into_iter()
        .map(|(name, value)| (name, raw(value)))
        .collect())
}

/// The keys of RFC 7518 C, RFC 8032 7.1 and RFC 9964 A.
fn private(alg: &str) -> Result<Members> {
    let mut jwk = if alg == "ML-DSA-65" {
        let key = crate::common::rfc9964()?.into_iter();
        key.map(|(name, value)| (name, raw(value))).collect()
    } else {
        interop(alg)?
    };
    set(&mut jwk, "kid", raw(alg));
    Ok(jwk)
}

pub(crate) fn public_half(mut jwk: Members) -> Result<Jwk> {
    for name in crate::common::PRIVATE {
        jwk.remove(name);
    }
    Ok(Jwk::decode(object(&jwk).as_bytes())?)
}

pub(crate) fn public(alg: &str, changes: &[(&str, String)]) -> Result<Jwk> {
    let mut jwk = private(alg)?;
    for (name, to) in changes {
        set(&mut jwk, name, to.clone());
    }
    public_half(jwk)
}

fn members(list: &[(&str, String)]) -> Members {
    let owned = list
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.clone()));
    owned.collect()
}

pub(crate) fn header(alg: &str) -> Members {
    members(&[
        ("alg", raw(alg)),
        ("kid", raw(alg)),
        ("typ", raw("client-authentication+jwt")),
    ])
}

pub(crate) fn claims(jti: &str) -> Members {
    members(&[
        ("iss", raw(MACHINE)),
        ("sub", raw(MACHINE)),
        ("aud", raw(ISSUER)),
        ("exp", raw(NOW.secs() + 60)),
        ("jti", raw(jti)),
    ])
}

pub(crate) fn signed(alg: &str, header: &Members, payload: &Members) -> Result<String> {
    let input = format!("{}.{}", part(header), part(payload));
    let secret = SecretJwk::decode(object(&private(alg)?).as_bytes())?;
    let key = AnySigningKey::from_jwk(&secret)?;
    let signature = key.sign(
        SigningAlg::parse(alg)?,
        secret.kid(),
        input.as_bytes(),
        &mut seeded(3),
    )?;
    Ok(format!("{input}.{}", b64url_encode(&signature)))
}

pub(crate) fn assertion(jti: &str, changes: &[(&str, String)]) -> Result<String> {
    let mut payload = claims(jti);
    for (name, to) in changes {
        set(&mut payload, name, to.clone());
    }
    signed("ES256", &header("ES256"), &payload)
}

pub(crate) fn part(members: &Members) -> String {
    b64url_encode(object(members).as_bytes())
}

pub(crate) fn presenting(assertion: &str, more: &[(&str, &str)]) -> Result<Request<Vec<u8>>> {
    let mut params = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", "none"),
        ("client_assertion_type", TYPE),
        ("client_assertion", assertion),
    ];
    params.extend_from_slice(more);
    request(None, &params)
}

pub(crate) fn spent_key(client: &str, jti: &str) -> Key {
    let mut named = digest_of(client).as_bytes().to_vec();
    named.extend_from_slice(jti.as_bytes());
    Key::Assertion(SecretBytes::new(named).digest())
}

pub(crate) fn registration(id: &str) -> Result<MachineRegistration> {
    let keys = ALGS.map(|alg| public(alg, &[])).into_iter();
    Ok(MachineRegistration::new(
        ClientId::parse(id)?,
        ClientKeys::new(keys.collect::<Result<_>>()?)?,
        vec![ResourceGrant::new(
            ResourceId::parse("https://api.example/v1")?,
            Scopes::parse("read")?,
        )],
    )?)
}

pub(crate) fn fixture() -> Result<Fixture> {
    let mut f = Fixture::new()?;
    for id in [MACHINE, "other"] {
        f.rig.add(Client::machine(registration(id)?))?;
    }
    Ok(f)
}

pub(crate) fn present(
    f: &mut Fixture,
    assertion: &str,
    now: UnixTime,
) -> Result<Response<Vec<u8>>> {
    f.exchange(&presenting(assertion, &[])?, now)
}

pub(crate) fn spent(f: &Fixture, now: UnixTime) -> Vec<(Key, Vec<u8>)> {
    f.rows(now)
        .into_iter()
        .filter(|(key, _)| matches!(key, Key::Assertion(_)))
        .map(|(key, record): (Key, Record)| (key, record.encode()))
        .collect()
}
