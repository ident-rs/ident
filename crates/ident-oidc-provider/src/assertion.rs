use std::collections::BTreeMap;
use std::sync::Arc;

use ident_base::{
    Builder, Effect, Entropy, Row, Rows, SecretBytes, Slot, UnixTime, b64url_decode, b64url_encode,
};
use ident_jose::{
    AnyVerifyKey, Audience, Issuer, Jwk, Jwt, Kid, Leeway, Policy, SigningAlg, TokenKind, Typ,
};
use serde::Deserialize;
use serde_json::Number;

use crate::authorize::commit;
use crate::client::{client_digest, client_key, registered};
use crate::error::{Error, ErrorCode, ErrorKind};
use crate::names::ClientId;
use crate::record::{Auth, ClientRecord, Key, Record};
use crate::step::{Load, Outcome};
use crate::token::{Ctx, deny};

pub const MAX_CLIENT_KEYS: usize = 4;

pub const MAX_ASSERTION_SECS: u64 = 60;

pub const MAX_ASSERTION_SKEW_SECS: u64 = 30;

pub const MAX_JTI: usize = 128;

/// RFC 7523 2.2.
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

const COORDINATE: usize = 32;

pub(crate) const ALGS: [SigningAlg; 3] =
    [SigningAlg::MlDsa65, SigningAlg::Es256, SigningAlg::EdDsa];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeyAlg {
    Es256,
    MlDsa65,
    EdDsa,
}

impl KeyAlg {
    const fn of(alg: SigningAlg) -> Option<Self> {
        match alg {
            SigningAlg::Es256 => Some(Self::Es256),
            SigningAlg::MlDsa65 => Some(Self::MlDsa65),
            SigningAlg::EdDsa => Some(Self::EdDsa),
            _ => None,
        }
    }

    const fn tag(self) -> u8 {
        match self {
            Self::Es256 => 1,
            Self::MlDsa65 => 3,
            Self::EdDsa => 4,
        }
    }

    const fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(Self::Es256),
            3 => Some(Self::MlDsa65),
            4 => Some(Self::EdDsa),
            _ => None,
        }
    }

    const fn members(self) -> &'static [&'static str] {
        match self {
            Self::Es256 => &["x", "y"],
            Self::MlDsa65 => &["pub"],
            Self::EdDsa => &["x"],
        }
    }
}

#[derive(Deserialize)]
struct Public {
    x: Option<String>,
    y: Option<String>,
    #[serde(rename = "pub")]
    octets: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ClientKey {
    kid: Kid,
    alg: KeyAlg,
    public: Vec<u8>,
}

impl ClientKey {
    fn from_jwk(jwk: &Jwk) -> Result<Self, Error> {
        let kid = jwk.kid().ok_or(Error::new(ErrorKind::Missing))?.clone();
        Self::read(jwk, kid).ok_or(Error::new(ErrorKind::Malformed))
    }

    fn read(jwk: &Jwk, kid: Kid) -> Option<Self> {
        let alg = KeyAlg::of(AnyVerifyKey::from_jwk(jwk).ok()?.alg())?;
        let Public { x, y, octets } =
            serde_json::from_slice(&serde_json::to_vec(jwk).ok()?).ok()?;
        let mut public = Vec::new();
        for text in [x, y, octets].into_iter().flatten() {
            public.extend(b64url_decode(&text).ok()?);
        }
        Some(Self { kid, alg, public })
    }

    pub(crate) fn stored(tag: u8, kid: &str, public: &[u8]) -> Result<Self, Error> {
        let key = Self {
            kid: Kid::new(kid)?,
            alg: KeyAlg::from_tag(tag).ok_or(Error::new(ErrorKind::Malformed))?,
            public: public.to_vec(),
        };
        key.verify_key()?;
        Ok(key)
    }

    pub(crate) const fn tag(&self) -> u8 {
        self.alg.tag()
    }

    pub(crate) fn kid(&self) -> &str {
        self.kid.as_str()
    }

    pub(crate) fn public(&self) -> &[u8] {
        &self.public
    }

    fn verify_key(&self) -> Result<AnyVerifyKey, Error> {
        let bytes = self.public.as_slice();
        let (kind, public) = match self.alg {
            KeyAlg::Es256 => {
                let (x, y) = bytes
                    .split_at_checked(COORDINATE)
                    .ok_or(Error::new(ErrorKind::Malformed))?;
                (("EC", Some("P-256"), SigningAlg::Es256), vec![x, y])
            }
            KeyAlg::MlDsa65 => (("AKP", None, SigningAlg::MlDsa65), vec![bytes]),
            KeyAlg::EdDsa => (("OKP", Some("Ed25519"), SigningAlg::EdDsa), vec![bytes]),
        };
        let (kty, crv, alg) = kind;
        let mut members = BTreeMap::from([("kty", kty.to_owned()), ("alg", alg.name().to_owned())]);
        members.extend(crv.map(|crv| ("crv", crv.to_owned())));
        let public = public.into_iter().map(b64url_encode);
        members.extend(self.alg.members().iter().copied().zip(public));
        let text = serde_json::to_vec(&members).map_err(|_| Error::new(ErrorKind::Malformed))?;
        Ok(AnyVerifyKey::from_jwk(&Jwk::decode(&text)?)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientKeys(Vec<ClientKey>);

impl ClientKeys {
    pub fn new(keys: Vec<Jwk>) -> Result<Self, Error> {
        if keys.len() > MAX_CLIENT_KEYS {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        Self::of(
            keys.iter()
                .map(ClientKey::from_jwk)
                .collect::<Result<_, _>>()?,
        )
    }

    pub(crate) fn of(keys: Vec<ClientKey>) -> Result<Self, Error> {
        if keys.is_empty() {
            return Err(Error::new(ErrorKind::Missing));
        }
        if keys.len() > MAX_CLIENT_KEYS {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let twice = keys.iter().enumerate().any(|(i, a)| {
            let mut later = keys.iter().skip(i + 1);
            later.any(|b| a.kid == b.kid || (a.alg, &a.public) == (b.alg, &b.public))
        });
        if twice {
            return Err(Error::new(ErrorKind::Duplicate));
        }
        Ok(Self(keys))
    }

    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(ClientKey::kid)
    }

    pub(crate) fn keys(&self) -> &[ClientKey] {
        &self.0
    }

    fn find(&self, kid: &Kid) -> Option<&ClientKey> {
        self.0.iter().find(|key| key.kid == *kid)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssertionRecord {
    pub(crate) expires: UnixTime,
}

struct ClientAssertion;

#[derive(Deserialize)]
struct Claims {
    sub: String,
    #[serde(rename = "aud")]
    _aud: OneAudience,
    exp: Number,
}

/// RFC 10070 4.
#[derive(Deserialize)]
#[serde(untagged)]
#[expect(
    dead_code,
    reason = "the policy compares the value; the shape is what this reads"
)]
enum OneAudience {
    Text(String),
    Array([String; 1]),
}

impl TokenKind for ClientAssertion {
    const TYP: Typ = Typ::CLIENT_AUTHENTICATION;
    type Claims = Claims;
}

#[derive(Deserialize)]
struct Unverified {
    sub: String,
    jti: String,
}

/// Without `Debug`: until it is spent it authenticates its client.
pub(crate) struct Assertion {
    text: String,
    jti: String,
}

impl Assertion {
    pub(crate) fn parse(kind: Option<&str>, text: Option<&str>) -> Option<(ClientId, Self)> {
        let text = text.filter(|_| kind == Some(ASSERTION_TYPE))?;
        let payload = b64url_decode(text.split('.').nth(1)?).ok()?;
        let Unverified { sub, jti } = serde_json::from_slice(&payload).ok()?;
        let visible =
            (1..=MAX_JTI).contains(&jti.len()) && jti.bytes().all(|b| b.is_ascii_graphic());
        let client = ClientId::parse(&sub).ok().filter(|_| visible)?;
        let text = text.to_owned();
        Some((client, Self { text, jti }))
    }

    fn key(&self, client: &ClientId) -> Key {
        let mut named = client_digest(client).as_bytes().to_vec();
        named.extend_from_slice(self.jti.as_bytes());
        Key::Assertion(SecretBytes::new(named).digest())
    }

    pub(crate) fn keys(&self, client: &ClientId) -> [Key; 2] {
        [client_key(client), self.key(client)]
    }

    /// RFC 7523 3.
    fn verified(
        &self,
        client: &ClientId,
        keys: &ClientKeys,
        issuer: &str,
        now: UnixTime,
    ) -> Option<UnixTime> {
        let jwt = Jwt::parse(&self.text).ok()?;
        let key = keys.find(jwt.kid()?)?.verify_key().ok()?;
        let policy = Policy::<ClientAssertion>::new(
            Issuer::new(client.as_str()).ok()?,
            Audience::new(issuer).ok()?,
            Leeway::new(MAX_ASSERTION_SKEW_SECS).ok()?,
        );
        let verified = jwt.verify_any(&key).ok()?;
        let Claims { sub, exp, .. } = verified.claims(&policy.ok()?, now).ok()?;
        let exp = whole_seconds(&exp)?;
        let bounded = exp <= now.saturating_add(MAX_ASSERTION_SECS);
        (sub == client.as_str() && bounded).then(|| exp.saturating_add(MAX_ASSERTION_SKEW_SECS))
    }
}

/// RFC 7519 2.
fn whole_seconds(time: &Number) -> Option<UnixTime> {
    let fraction = || time.as_f64()?.ceil().to_string().parse().ok();
    time.as_u64().or_else(fraction).map(UnixTime::new)
}

pub(crate) struct Proven<'a> {
    row: (Key, &'a Row<Record>),
    pub(crate) client: &'a ClientRecord,
    spent: (Key, Record),
}

impl Proven<'_> {
    pub(crate) fn spend(self, e: &mut impl Entropy) -> Builder<Key, Record> {
        let (key, spent) = self.spent;
        let expiry = spent.expiry();
        Effect::builder(e)
            .expect(self.row.0, self.row.1)
            .create(key, spent, expiry)
    }
}

pub(crate) fn proven<'a>(
    ctx: &Ctx,
    id: &ClientId,
    assertion: &Assertion,
    rows: &'a Rows<Key, Record>,
) -> Result<Proven<'a>, ErrorCode> {
    let [owner, key] = assertion.keys(id);
    let (row, client) = registered(rows, &owner)?.ok_or(ErrorCode::InvalidClient)?;
    let Auth::Machine(keys) = &client.auth else {
        return Err(ErrorCode::InvalidClient);
    };
    let expires = assertion
        .verified(id, keys, &ctx.issuer, ctx.now)
        .ok_or(ErrorCode::InvalidClient)?;
    match rows.get(&key) {
        Some(Slot::Absent) => {}
        Some(Slot::Row(row)) if matches!(row.record(), Record::Assertion(_)) => {
            return Err(ErrorCode::InvalidClient);
        }
        _ => return Err(ErrorCode::ServerError),
    }
    Ok(Proven {
        row: (owner, row),
        client,
        spent: (key, Record::Assertion(AssertionRecord { expires })),
    })
}

pub(crate) fn first(ctx: &Ctx, client: &ClientId, assertion: &Arc<Assertion>) -> Load {
    let keys = assertion.keys(client).to_vec();
    let (ctx, client, assertion) = (ctx.clone(), client.clone(), Arc::clone(assertion));
    Load::new(keys, move |rows, mut e| {
        proven(&ctx, &client, &assertion, rows).map_or_else(deny, |proven| {
            commit(
                proven.spend(&mut e),
                Outcome::Respond(ErrorCode::UnauthorizedClient.response()),
            )
        })
    })
}
