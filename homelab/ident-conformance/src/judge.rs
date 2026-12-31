use ident_base::UnixTime;
use ident_jose::{
    AnyVerifyKey, Audience, Error, ErrorKind, Issuer, JwkEntry, JwkSet, Jwt, Leeway, Policy,
    SigningAlg, TokenKind, Typ,
};
use serde::Deserialize;

struct IdToken;

impl TokenKind for IdToken {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

#[derive(Deserialize)]
struct Claims {
    sub: String,
    nonce: Option<String>,
}

pub(crate) struct Expected<'a> {
    pub(crate) issuer: &'a str,
    pub(crate) client: &'a str,
    pub(crate) alg: SigningAlg,
    pub(crate) nonce: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    UnknownKey,
    Token(ErrorKind),
    Nonce,
}

impl From<Error> for Refusal {
    fn from(error: Error) -> Self {
        Self::Token(error.kind())
    }
}

/// OpenID Connect Core 3.1.3.7.
pub(crate) fn subject(
    token: &str,
    jwks: &JwkSet,
    want: &Expected<'_>,
    now: UnixTime,
) -> Result<String, Refusal> {
    let jwt = Jwt::parse(token)?;
    let key = match jwt.kid().and_then(|kid| jwks.find(kid)) {
        Some(JwkEntry::Public(key)) => AnyVerifyKey::from_jwk_for(key, want.alg)?,
        _ => return Err(Refusal::UnknownKey),
    };
    let policy = Policy::<IdToken>::new(
        Issuer::new(want.issuer)?,
        Audience::new(want.client)?,
        Leeway::new(0)?,
    )?;
    let claims = jwt.verify_any(&key)?.claims(&policy, now)?;
    if claims.nonce.as_deref() == Some(want.nonce) {
        Ok(claims.sub)
    } else {
        Err(Refusal::Nonce)
    }
}

pub(crate) fn parameter<'a>(url: &'a str, name: &str) -> Option<&'a str> {
    let (_, pairs) = url.split_once(['?', '#'])?;
    pairs
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(key, value)| (key == name).then_some(value))
}

/// OpenID Connect Core 3.1.2.7.
pub(crate) fn returned<'a>(url: &'a str, callback: &str, state: &str) -> Option<&'a str> {
    let (to, _) = url.split_once('?')?;
    if to != callback || parameter(url, "state")? != state {
        return None;
    }
    parameter(url, "code")
}
