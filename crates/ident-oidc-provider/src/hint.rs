use ident_base::UnixTime;
use ident_jose::{Expiry, Issuer, Jwt, Leeway, Policy, ReadBack, TokenKind, Typ};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::alg::KeyPurpose;
use crate::error::{Error, ErrorKind};
use crate::issuer::IssuerUrl;
use crate::keys::SigningKeys;
use crate::names::{ClientId, Subject};

const HINT_LEEWAY: u64 = 30;

struct Hint;

#[derive(Deserialize)]
struct Sub {
    sub: String,
}

impl TokenKind for Hint {
    const TYP: Typ = Typ::Generic;
    type Claims = Sub;
}

impl ReadBack for Hint {}

struct Login;

#[derive(Deserialize)]
struct LoginClaims {
    sub: String,
    aud: String,
    sid: Option<String>,
}

impl TokenKind for Login {
    const TYP: Typ = Typ::Generic;
    type Claims = LoginClaims;
}

impl ReadBack for Login {}

pub(crate) struct Issued {
    pub(crate) client: ClientId,
    pub(crate) sub: Subject,
    pub(crate) sid: Option<String>,
}

/// OpenID Connect Core 3.1.2.2.
pub(crate) fn subject(
    keys: &SigningKeys,
    issuer: &IssuerUrl,
    token: &str,
    now: UnixTime,
) -> Result<Subject, Error> {
    Subject::parse(&read::<Hint>(keys, issuer, token, now)?.sub)
}

pub(crate) fn issued(
    keys: &SigningKeys,
    issuer: &IssuerUrl,
    token: &str,
    now: UnixTime,
) -> Result<Issued, Error> {
    let claims = read::<Login>(keys, issuer, token, now)?;
    Ok(Issued {
        client: ClientId::parse(&claims.aud)?,
        sub: Subject::parse(&claims.sub)?,
        sid: claims.sid,
    })
}

fn read<K>(
    keys: &SigningKeys,
    issuer: &IssuerUrl,
    token: &str,
    now: UnixTime,
) -> Result<K::Claims, Error>
where
    K: ReadBack,
    K::Claims: DeserializeOwned,
{
    let jwt = Jwt::parse(token)?;
    let kid = jwt.kid().cloned().ok_or(Error::new(ErrorKind::Missing))?;
    let key = keys
        .find(&kid)
        .filter(|key| key.purpose() == KeyPurpose::IdToken)
        .ok_or(Error::new(ErrorKind::Missing))?;
    let policy = Policy::<K>::read_back(
        Issuer::new(issuer.as_str())?,
        Leeway::new(HINT_LEEWAY)?,
        Expiry::Unchecked,
    )?;
    Ok(jwt.verify_any(&key.verify_key()?)?.claims(&policy, now)?)
}
