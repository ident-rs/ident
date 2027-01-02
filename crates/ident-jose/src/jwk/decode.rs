use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;
use core::marker::PhantomData;

use ident_base::{SecretBytes, b64url_decode};
use ident_expose::Expose as _;
use rsa::BoxedUint;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::alg::{SIGNING, registry_name};
use crate::json::{named, object, scan};
#[cfg(feature = "ml-dsa")]
use crate::jwk::akp;
use crate::key::{Fam, Private, Public, dup, private_info, public_info, public_of};
use crate::{
    Alg, Error, ErrorKind, MAX_NAME_LEN, MAX_RSA_BITS, MAX_RSA_EXPONENT, MIN_RSA_BITS, PublicAlg,
    SigningAlg, VerifyKey,
};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Kid(pub(crate) String);

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kty {
    Ec,
    Rsa,
    Okp,
    Oct,
    Akp,
}

#[derive(Clone)]
pub(crate) struct Meta {
    pub(crate) kid: Option<Kid>,
    pub(crate) alg: Option<&'static str>,
    pub(crate) usage: Usage,
    pub(crate) use_name: Option<&'static str>,
    pub(crate) ops: Vec<&'static str>,
}

#[derive(Clone, Copy)]
pub(crate) struct Usage(pub(crate) u8);

pub(crate) const SIGN: u8 = 1;
pub(crate) const VERIFY: u8 = 2;
const ENC: u8 = 4;

pub struct Jwk {
    pub(crate) meta: Meta,
    pub(crate) material: Public,
}

pub struct SecretJwk {
    pub(crate) meta: Meta,
    pub(crate) material: Private,
}

pub(crate) enum Key {
    Public(Public),
    Private(Private),
}

fn malformed() -> Error {
    ErrorKind::Malformed.into()
}

#[derive(Deserialize)]
struct Raw<'a> {
    #[serde(borrow)]
    kty: Cow<'a, str>,
    #[serde(default, deserialize_with = "named")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "named")]
    alg: Option<String>,
    #[serde(default, deserialize_with = "named")]
    #[serde(rename = "use")]
    usage: Option<String>,
    #[serde(default, deserialize_with = "named")]
    key_ops: Option<Vec<String>>,
    #[serde(default, deserialize_with = "named")]
    #[serde(borrow)]
    crv: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "named")]
    #[serde(borrow)]
    x: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "named")]
    #[serde(borrow)]
    y: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "named")]
    #[serde(borrow)]
    n: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "named")]
    #[serde(borrow)]
    e: Option<Cow<'a, str>>,
    #[serde(default, deserialize_with = "named")]
    d: Option<&'a str>,
    #[serde(default, deserialize_with = "named")]
    p: Option<&'a str>,
    #[serde(default, deserialize_with = "named")]
    q: Option<&'a str>,
    #[serde(default, deserialize_with = "named")]
    dp: Option<&'a str>,
    #[serde(default, deserialize_with = "named")]
    dq: Option<&'a str>,
    #[serde(default, deserialize_with = "named")]
    qi: Option<&'a str>,
    #[serde(default, deserialize_with = "named")]
    oth: Option<Vec<IgnoredAny>>,
    #[serde(default, deserialize_with = "named")]
    k: Option<&'a str>,
    #[cfg(feature = "ml-dsa")]
    #[serde(default, deserialize_with = "named")]
    #[serde(borrow, rename = "pub")]
    akp_public: Option<Cow<'a, str>>,
    #[cfg(feature = "ml-dsa")]
    #[serde(default, deserialize_with = "named")]
    #[serde(rename = "priv")]
    akp_seed: Option<&'a str>,
}

impl Raw<'_> {
    fn private(&self) -> bool {
        #[cfg(feature = "ml-dsa")]
        if self.akp_seed.is_some() {
            return true;
        }
        [self.d, self.p, self.q, self.dp, self.dq, self.qi]
            .iter()
            .any(Option::is_some)
    }
}

fn bytes(text: Option<&str>) -> Result<SecretBytes, Error> {
    let text = text.ok_or_else(malformed)?;
    b64url_decode(text)
        .map(SecretBytes::new)
        .map_err(|_| malformed())
}

fn field(text: Option<&str>, len: usize) -> Result<SecretBytes, Error> {
    let bytes = bytes(text)?;
    if bytes.expose().len() == len {
        Ok(bytes)
    } else {
        Err(malformed())
    }
}

// RFC 7518 2: Base64urlUInt
fn uint(text: Option<&str>) -> Result<SecretBytes, Error> {
    let bytes = bytes(text)?;
    match bytes.expose().first() {
        Some(0) | None => Err(malformed()),
        Some(_) => Ok(bytes),
    }
}

fn big(bytes: &SecretBytes) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(bytes.expose())
}

macro_rules! curve {
    ($c:ident, $len:expr, $r:expr, $v:ident) => {{
        let (x, y) = (field($r.x.as_deref(), $len)?, field($r.y.as_deref(), $len)?);
        let point = [&[4][..], x.expose(), y.expose()].concat();
        let public = $c::PublicKey::from_sec1_bytes(&point).map_err(|_| malformed())?;
        match $r.d {
            None => Key::Public(Public::$v(public)),
            Some(d) => {
                let d = field(Some(d), $len)?;
                let secret = $c::SecretKey::from_slice(d.expose()).map_err(|_| malformed())?;
                if secret.public_key() != public {
                    return Err(malformed());
                }
                Key::Private(Private::$v(secret))
            }
        }
    }};
}

fn ec(r: &Raw<'_>) -> Result<Key, Error> {
    Ok(match r.crv.as_deref().ok_or_else(malformed)? {
        "P-256" => curve!(p256, 32, r, P256),
        "P-384" => curve!(p384, 48, r, P384),
        #[cfg(feature = "es512")]
        "P-521" => curve!(p521, 66, r, P521),
        _ => return Err(ErrorKind::UnsupportedAlg.into()),
    })
}

fn okp(r: &Raw<'_>) -> Result<Key, Error> {
    if r.crv.as_deref().ok_or_else(malformed)? != "Ed25519" {
        return Err(ErrorKind::UnsupportedAlg.into());
    }
    let x = field(r.x.as_deref(), 32)?;
    let public = ed25519_dalek::VerifyingKey::try_from(x.expose()).map_err(|_| malformed())?;
    Ok(match r.d {
        None => Key::Public(Public::Ed25519(public)),
        Some(d) => {
            let d = field(Some(d), 32)?;
            // borrowed, since nothing would wipe a copy
            let d = <&[u8; 32]>::try_from(d.expose()).map_err(|_| malformed())?;
            let secret = ed25519_dalek::SigningKey::from_bytes(d);
            if secret.verifying_key() != public {
                return Err(malformed());
            }
            Key::Private(Private::Ed25519(secret))
        }
    })
}

fn rsa(r: &Raw<'_>) -> Result<Key, Error> {
    let (n, e) = (uint(r.n.as_deref())?, uint(r.e.as_deref())?);
    if n.expose().len() > MAX_RSA_BITS / 8 {
        return Err(ErrorKind::TooLarge.into());
    }
    let bits = usize::try_from(big(&n).bit_width_vartime()).unwrap_or(usize::MAX);
    if bits < MIN_RSA_BITS {
        return Err(ErrorKind::WeakKey.into());
    }
    let exponent = (e.expose().len() <= 8).then(|| {
        e.expose()
            .iter()
            .fold(0_u64, |sum, byte| sum * 256 + u64::from(*byte))
    });
    if exponent.is_none_or(|e| e > MAX_RSA_EXPONENT) {
        return Err(ErrorKind::TooLarge.into());
    }
    let private = [r.d, r.p, r.q, r.dp, r.dq, r.qi]
        .iter()
        .any(Option::is_some);
    if r.oth.is_some() {
        return Err(ErrorKind::UnsupportedAlg.into());
    }
    if !private {
        return rsa::PublicKey::new_with_size_limits(big(&n), big(&e), MIN_RSA_BITS..=MAX_RSA_BITS)
            .map(|key| Key::Public(Public::Rsa(key)))
            .map_err(|_| malformed());
    }
    let (d, p, q) = (uint(r.d)?, uint(r.p)?, uint(r.q)?);
    if [d.expose(), p.expose(), q.expose()]
        .iter()
        .any(|part| part.len() > MAX_RSA_BITS / 8)
    {
        return Err(ErrorKind::TooLarge.into());
    }
    let n_len = n.expose().len();
    if d.expose().len() > n_len || p.expose().len() > n_len || q.expose().len() > n_len {
        return Err(malformed());
    }
    rsa::PrivateKey::from_components(big(&n), big(&e), big(&d), vec![big(&p), big(&q)])
        .map(|key| Key::Private(Private::Rsa(key)))
        .map_err(|_| malformed())
}

const OPS: [(&str, u8); 8] = [
    ("sign", SIGN),
    ("verify", VERIFY),
    ("encrypt", ENC),
    ("wrapKey", ENC),
    ("decrypt", ENC),
    ("unwrapKey", ENC),
    ("deriveKey", ENC),
    ("deriveBits", ENC),
];

fn usage(r: &Raw<'_>) -> Result<(Usage, Option<&'static str>, Vec<&'static str>), Error> {
    let (use_name, by_use) = match r.usage.as_deref() {
        None => (None, None),
        Some("sig") => (Some("sig"), Some(SIGN + VERIFY)),
        Some("enc") => (Some("enc"), Some(ENC)),
        Some(_) => return Err(ErrorKind::KeyUse.into()),
    };
    let mut names = Vec::new();
    let mut ops = 0;
    for op in r.key_ops.iter().flatten() {
        let (name, bit) = OPS
            .iter()
            .find(|(name, _)| *name == op)
            .ok_or(ErrorKind::KeyUse)?;
        // RFC 7517 4.3
        if names.contains(name) {
            return Err(ErrorKind::KeyUse.into());
        }
        names.push(*name);
        ops |= bit;
    }
    let bits = match (by_use, ops) {
        (None, 0) => u8::MAX,
        (Some(by_use), 0) => by_use,
        (None, ops) => ops,
        (Some(by_use), ops) if ops & !by_use == 0 => ops,
        (Some(_), _) => return Err(ErrorKind::KeyUse.into()),
    };
    Ok((Usage(bits), use_name, names))
}

fn meta(r: &Raw<'_>) -> Result<Meta, Error> {
    let alg = match r.alg.as_deref() {
        None => None,
        Some(a) => Some(registry_name(a).ok_or(ErrorKind::UnsupportedAlg)?),
    };
    let (usage, use_name, ops) = usage(r)?;
    Ok(Meta {
        kid: r.kid.as_deref().map(Kid::new).transpose()?,
        alg,
        usage,
        use_name,
        ops,
    })
}

pub(crate) fn parse(json: &[u8]) -> Result<(Meta, Key), Error> {
    parse_filtered(json, false)?.ok_or_else(malformed)
}

pub(crate) fn parse_filtered(json: &[u8], public_only: bool) -> Result<Option<(Meta, Key)>, Error> {
    scan(json)?;
    let r: Raw<'_> = object(json).map_err(|_| malformed())?;
    if public_only && (r.private() || r.kty == "oct") {
        return Ok(None);
    }
    let key = match &*r.kty {
        "EC" => ec(&r)?,
        "RSA" => rsa(&r)?,
        "OKP" => okp(&r)?,
        "oct" => {
            let k = bytes(r.k)?;
            if k.expose().is_empty() {
                return Err(malformed());
            }
            Key::Private(Private::Oct(k))
        }
        #[cfg(feature = "ml-dsa")]
        "AKP" => match akp::key(r.alg.as_deref(), r.akp_public.as_deref(), r.akp_seed)? {
            (_, Some(private)) => Key::Private(private),
            (public, None) => Key::Public(public),
        },
        _ => return Err(ErrorKind::UnsupportedAlg.into()),
    };
    Ok(Some((meta(&r)?, key)))
}

fn kty_of(fam: Fam) -> Kty {
    match fam {
        Fam::Oct => Kty::Oct,
        Fam::P256 | Fam::P384 | Fam::P521 => Kty::Ec,
        Fam::Ed25519 => Kty::Okp,
        Fam::Rsa => Kty::Rsa,
        Fam::Akp => Kty::Akp,
    }
}

// RFC 7518 3, RFC 8037 3.1, RFC 9964 5
const fn sig_fam(alg: SigningAlg) -> Option<Fam> {
    Some(match alg {
        SigningAlg::Hs256 | SigningAlg::Hs384 | SigningAlg::Hs512 => Fam::Oct,
        SigningAlg::Rs256
        | SigningAlg::Rs384
        | SigningAlg::Rs512
        | SigningAlg::Ps256
        | SigningAlg::Ps384
        | SigningAlg::Ps512 => Fam::Rsa,
        SigningAlg::Es256 => Fam::P256,
        SigningAlg::Es384 => Fam::P384,
        SigningAlg::Es512 => Fam::P521,
        SigningAlg::EdDsa => Fam::Ed25519,
        #[cfg(feature = "ml-dsa")]
        SigningAlg::MlDsa65 => Fam::Akp,
        #[cfg(not(feature = "ml-dsa"))]
        SigningAlg::MlDsa65 => return None,
    })
}

impl Meta {
    fn check(&self, takes: bool, name: &str, ops: u8) -> Result<(), Error> {
        if !takes || self.alg.is_some_and(|alg| alg != name) {
            Err(ErrorKind::AlgMismatch.into())
        } else if self.usage.0 & ops == 0 {
            Err(ErrorKind::KeyUse.into())
        } else {
            Ok(())
        }
    }

    pub(crate) fn check_sig(
        &self,
        (fam, len): (Fam, usize),
        alg: SigningAlg,
        ops: u8,
    ) -> Result<(), Error> {
        let Some(takes) = sig_fam(alg) else {
            return Err(ErrorKind::UnsupportedAlg.into());
        };
        self.check(fam == takes, alg.name(), ops)?;
        let floor = match alg {
            SigningAlg::Hs256 => 32,
            SigningAlg::Hs384 => 48,
            SigningAlg::Hs512 => 64,
            _ => 0,
        };
        if len < floor {
            return Err(ErrorKind::WeakKey.into());
        }
        Ok(())
    }

    pub(crate) fn sig_alg(&self) -> Option<SigningAlg> {
        SIGNING.into_iter().find(|alg| Some(alg.name()) == self.alg)
    }
}

impl Kid {
    pub fn new(text: &str) -> Result<Self, Error> {
        if text.is_empty() {
            Err(malformed())
        } else if text.len() > MAX_NAME_LEN {
            Err(ErrorKind::TooLarge.into())
        } else {
            Ok(Self(text.into()))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Serialize for Kid {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Kid {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(&String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl Jwk {
    pub fn decode(json: &[u8]) -> Result<Self, Error> {
        match parse_filtered(json, true)? {
            Some((meta, Key::Public(material))) => Ok(Self { meta, material }),
            Some((_, Key::Private(_))) | None => Err(malformed()),
        }
    }

    pub const fn kid(&self) -> Option<&Kid> {
        self.meta.kid.as_ref()
    }

    pub fn kty(&self) -> Kty {
        kty_of(public_info(&self.material).0)
    }

    pub fn sig_alg(&self) -> Option<SigningAlg> {
        self.meta.sig_alg()
    }

    pub fn verify_key<A: PublicAlg>(&self) -> Result<VerifyKey<A>, Error> {
        self.meta
            .check_sig(public_info(&self.material), A::ALG, VERIFY)?;
        Ok(VerifyKey {
            material: dup(&self.material),
            alg: PhantomData,
        })
    }
}

impl Clone for Jwk {
    fn clone(&self) -> Self {
        Self {
            meta: self.meta.clone(),
            material: dup(&self.material),
        }
    }
}

impl fmt::Debug for Jwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jwk")
            .field("kty", &self.kty())
            .field("kid", &self.meta.kid)
            .field("alg", &self.meta.alg)
            .finish()
    }
}

impl SecretJwk {
    pub fn decode(json: &[u8]) -> Result<Self, Error> {
        match parse(json)? {
            (meta, Key::Private(material)) => Ok(Self { meta, material }),
            (_, Key::Public(_)) => Err(malformed()),
        }
    }

    pub const fn from_oct(key: SecretBytes) -> Self {
        Self {
            meta: Meta {
                kid: None,
                alg: None,
                usage: Usage(u8::MAX),
                use_name: None,
                ops: Vec::new(),
            },
            material: Private::Oct(key),
        }
    }

    pub const fn kid(&self) -> Option<&Kid> {
        self.meta.kid.as_ref()
    }

    pub fn kty(&self) -> Kty {
        kty_of(private_info(&self.material).0)
    }

    pub fn public(&self) -> Option<Jwk> {
        let (use_name, bits) = match (self.meta.use_name, self.meta.usage.0) {
            (Some("sig"), _) => (Some("sig"), SIGN + VERIFY),
            (Some(name), _) => (Some(name), ENC),
            (None, ENC) => (Some("enc"), ENC),
            (None, _) => (None, u8::MAX),
        };
        match self.material {
            Private::Oct(_) => None,
            _ => Some(Jwk {
                meta: Meta {
                    usage: Usage(bits),
                    use_name,
                    ops: Vec::new(),
                    ..self.meta.clone()
                },
                material: public_of(&self.material),
            }),
        }
    }

    pub fn verify_key<A: Alg>(&self) -> Result<VerifyKey<A>, Error> {
        self.meta
            .check_sig(private_info(&self.material), A::ALG, VERIFY)?;
        Ok(VerifyKey {
            material: public_of(&self.material),
            alg: PhantomData,
        })
    }
}

impl fmt::Debug for SecretJwk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretJwk")
            .field("kty", &self.kty())
            .field("kid", &self.meta.kid)
            .field("alg", &self.meta.alg)
            .finish()
    }
}

#[cfg(test)]
mod tests;
