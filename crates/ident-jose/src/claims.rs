use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use ident_base::{UnixTime, b64url_encode};
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Number;
use sha2::{Digest as _, Sha256, Sha384, Sha512};

use crate::json::scan;
use crate::typ::same_media_type;
use crate::{Error, ErrorKind, MAX_LEEWAY, MAX_NAME_LEN, SigningAlg, Typ};

pub trait TokenKind {
    const TYP: Typ;
    type Claims: serde::de::DeserializeOwned;
}

/// A kind read back by its own issuer, which then checks the `aud` itself.
pub trait ReadBack: TokenKind {}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expiry {
    Required,
    Unchecked,
}

pub struct Policy<K: TokenKind> {
    pub(crate) issuer: Issuer,
    pub(crate) audience: Option<Audience>,
    pub(crate) leeway: Leeway,
    pub(crate) expiry: Expiry,
    pub(crate) kind: PhantomData<fn() -> K>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Issuer(pub(crate) String);

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Audience(pub(crate) String);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Leeway(pub(crate) u64);

fn name(text: &str) -> Result<String, Error> {
    if text.is_empty() {
        Err(ErrorKind::Malformed.into())
    } else if text.len() > MAX_NAME_LEN {
        Err(ErrorKind::TooLarge.into())
    } else {
        Ok(text.into())
    }
}

impl Issuer {
    pub fn new(text: &str) -> Result<Self, Error> {
        name(text).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Audience {
    pub fn new(text: &str) -> Result<Self, Error> {
        name(text).map(Self)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

macro_rules! text_serde {
    ($type:ty) => {
        impl Serialize for $type {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $type {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                Self::new(&String::deserialize(d)?).map_err(serde::de::Error::custom)
            }
        }
    };
}

text_serde!(Issuer);
text_serde!(Audience);

impl Leeway {
    pub const fn new(seconds: u64) -> Result<Self, Error> {
        if seconds > MAX_LEEWAY {
            return Err(Error {
                kind: ErrorKind::TooLarge,
            });
        }
        Ok(Self(seconds))
    }

    pub const fn seconds(self) -> u64 {
        self.0
    }
}

impl<K: TokenKind> Policy<K> {
    pub fn new(issuer: Issuer, audience: Audience, leeway: Leeway) -> Result<Self, Error> {
        Ok(Self {
            issuer,
            audience: Some(audience),
            leeway,
            expiry: Expiry::Required,
            kind: PhantomData,
        })
    }
}

impl<K: ReadBack> Policy<K> {
    pub fn read_back(issuer: Issuer, leeway: Leeway, expiry: Expiry) -> Result<Self, Error> {
        Ok(Self {
            issuer,
            audience: None,
            leeway,
            expiry,
            kind: PhantomData,
        })
    }
}

impl<K: TokenKind> Clone for Policy<K> {
    fn clone(&self) -> Self {
        Self {
            issuer: self.issuer.clone(),
            audience: self.audience.clone(),
            leeway: self.leeway,
            expiry: self.expiry,
            kind: PhantomData,
        }
    }
}

impl<K: TokenKind> PartialEq for Policy<K> {
    fn eq(&self, other: &Self) -> bool {
        (&self.issuer, &self.audience, self.leeway, self.expiry)
            == (&other.issuer, &other.audience, other.leeway, other.expiry)
    }
}

impl<K: TokenKind> Eq for Policy<K> {}

impl<K: TokenKind> fmt::Debug for Policy<K> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("leeway", &self.leeway)
            .field("expiry", &self.expiry)
            .finish()
    }
}

impl SigningAlg {
    /// The `at_hash` and `c_hash` of OpenID Connect Core 3.1.3.6 and 3.3.2.11.
    pub fn half_hash(self, octets: &[u8]) -> Option<String> {
        let hash: Vec<u8> = match self {
            Self::Hs256 | Self::Rs256 | Self::Ps256 | Self::Es256 => {
                Sha256::digest(octets).to_vec()
            }
            Self::Hs384 | Self::Rs384 | Self::Ps384 | Self::Es384 => {
                Sha384::digest(octets).to_vec()
            }
            Self::Hs512 | Self::Rs512 | Self::Ps512 | Self::Es512 | Self::EdDsa => {
                Sha512::digest(octets).to_vec()
            }
            Self::MlDsa65 => return None,
        };
        Some(b64url_encode(
            hash.get(..hash.len() / 2).unwrap_or_default(),
        ))
    }
}

enum Claim<T> {
    Absent,
    Good(T),
    Wrong,
}

const fn absent<T>() -> Claim<T> {
    Claim::Absent
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Claim<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Typed<T> {
            Good(T),
            Wrong(IgnoredAny),
        }
        Ok(match Typed::<T>::deserialize(d)? {
            Typed::Good(value) => Self::Good(value),
            Typed::Wrong(_) => Self::Wrong,
        })
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audiences {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize)]
struct Registered {
    #[serde(default = "absent")]
    iss: Claim<String>,
    #[serde(default = "absent")]
    aud: Claim<Audiences>,
    #[serde(default = "absent")]
    exp: Claim<Number>,
    #[serde(default = "absent")]
    nbf: Claim<Number>,
    #[serde(default = "absent")]
    iat: Claim<Number>,
}

fn seconds(number: &Number, up: bool) -> Option<i64> {
    if let Some(whole) = number.as_i64() {
        return Some(whole);
    }
    if number.is_u64() {
        return None;
    }
    let bits = number.as_f64()?.to_bits();
    let negative = bits >> 63 == 1;
    let exponent = u32::try_from((bits >> 52) & 0x7ff).ok()?;
    let mantissa = (bits & ((1 << 52) - 1)) + (1 << 52);
    let (whole, part) = match exponent {
        ..1023 => (0, bits << 1 != 0),
        _ => match exponent - 1023 {
            shift @ 52..63 => (mantissa << (shift - 52), false),
            shift @ ..52 => {
                let dropped = 52 - shift;
                (mantissa >> dropped, mantissa & ((1 << dropped) - 1) != 0)
            }
            _ => return None,
        },
    };
    let whole = i64::try_from(whole).ok()?;
    match (part, up, negative) {
        (true, true, false) => whole.checked_add(1),
        (true, false, true) => Some(-whole).and_then(|n| n.checked_sub(1)),
        (_, _, true) => Some(-whole),
        _ => Some(whole),
    }
}

pub(crate) fn check<K: TokenKind>(
    policy: &Policy<K>,
    now: UnixTime,
    typ: Option<&str>,
    cty: Option<&str>,
    payload: &[u8],
) -> Result<K::Claims, Error> {
    scan(payload)?;
    if payload.iter().find(|byte| !b" \t\n\r".contains(byte)) != Some(&b'{') {
        return Err(ErrorKind::Malformed.into());
    }
    let claims: Registered = serde_json::from_slice(payload).map_err(|_| ErrorKind::Malformed)?;
    if !K::TYP.accepts(typ) {
        return Err(ErrorKind::Type.into());
    }
    if cty.is_some_and(|cty| same_media_type(cty, "jwt")) {
        return Err(ErrorKind::Malformed.into());
    }
    match &claims.iss {
        Claim::Absent => return Err(ErrorKind::MissingClaim.into()),
        Claim::Wrong => return Err(ErrorKind::ClaimType.into()),
        Claim::Good(iss) if *iss != policy.issuer.0 => return Err(ErrorKind::Issuer.into()),
        Claim::Good(_) => {}
    }
    match (&claims.aud, &policy.audience) {
        (Claim::Absent, _) => return Err(ErrorKind::MissingClaim.into()),
        (Claim::Wrong, _) => return Err(ErrorKind::ClaimType.into()),
        (Claim::Good(aud), Some(want)) => {
            let found = match aud {
                Audiences::One(one) => *one == want.0,
                Audiences::Many(many) => many.contains(&want.0),
            };
            if !found {
                return Err(ErrorKind::Audience.into());
            }
        }
        (Claim::Good(_), None) => {}
    }
    let (now, leeway) = (i128::from(now.secs()), i128::from(policy.leeway.0));
    match (&claims.exp, policy.expiry) {
        (Claim::Absent, Expiry::Required) => return Err(ErrorKind::MissingClaim.into()),
        (Claim::Wrong, _) => return Err(ErrorKind::ClaimType.into()),
        (Claim::Good(exp), Expiry::Required) => {
            let exp = seconds(exp, false).ok_or(ErrorKind::ClaimType)?;
            if i128::from(exp) <= now - leeway {
                return Err(ErrorKind::Expired.into());
            }
        }
        (Claim::Good(exp), _) => {
            seconds(exp, false).ok_or(ErrorKind::ClaimType)?;
        }
        (Claim::Absent, _) => {}
    }
    for claim in [&claims.nbf, &claims.iat] {
        match claim {
            Claim::Wrong => return Err(ErrorKind::ClaimType.into()),
            Claim::Good(time) => {
                let time = seconds(time, true).ok_or(ErrorKind::ClaimType)?;
                if i128::from(time) > now + leeway {
                    return Err(ErrorKind::NotYetValid.into());
                }
            }
            Claim::Absent => {}
        }
    }
    serde_json::from_slice(payload).map_err(|_| ErrorKind::ClaimType.into())
}

#[cfg(test)]
mod tests;
