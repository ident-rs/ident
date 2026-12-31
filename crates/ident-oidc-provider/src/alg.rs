use ident_base::UnixTime;
use ident_jose::{AnyVerifyKey, Jwk, Kid, SigningAlg};
use serde::Deserialize;

use crate::error::{Error, ErrorKind};

pub const STANDARD_LEAD_SECS: u64 = 604_800;

pub const EMERGENCY_LEAD_SECS: u64 = 1_200;

pub const JWKS_MAX_AGE_SECS: u64 = 300;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TokenAlg {
    /// RFC 7518 3.4.
    Es256,
    /// RFC 7518 3.3.
    Rs256,
    /// RFC 9964, with the empty context.
    MlDsa65,
}

impl TokenAlg {
    pub const fn name(self) -> &'static str {
        self.signing_alg().name()
    }

    pub const fn signing_alg(self) -> SigningAlg {
        match self {
            Self::Es256 => SigningAlg::Es256,
            Self::Rs256 => SigningAlg::Rs256,
            Self::MlDsa65 => SigningAlg::MlDsa65,
        }
    }

    const ALL: [Self; 3] = [Self::Es256, Self::Rs256, Self::MlDsa65];

    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Es256 => 1,
            Self::Rs256 => 2,
            Self::MlDsa65 => 3,
        }
    }

    pub(crate) fn from_tag(tag: u8) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|alg| alg.tag() == tag)
            .ok_or(Error::new(ErrorKind::Malformed))
    }

    fn of(alg: SigningAlg) -> Option<Self> {
        Self::ALL.into_iter().find(|ours| ours.signing_alg() == alg)
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyPurpose {
    IdToken,
    AccessToken,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyLead {
    Standard,
    /// For a first key, and for one in place of a compromised key.
    Emergency,
}

impl KeyLead {
    const fn secs(self) -> u64 {
        match self {
            Self::Standard => STANDARD_LEAD_SECS,
            Self::Emergency => EMERGENCY_LEAD_SECS,
        }
    }
}

#[derive(Deserialize)]
struct Members {
    #[serde(rename = "use")]
    usage: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PublishedKey {
    jwk: Jwk,
    kid: Kid,
    alg: TokenAlg,
    purpose: KeyPurpose,
    signs_from: UnixTime,
}

impl PublishedKey {
    pub fn new(
        jwk: Jwk,
        purpose: KeyPurpose,
        lead: KeyLead,
        published: UnixTime,
    ) -> Result<Self, Error> {
        let kid = jwk.kid().cloned().ok_or(Error::new(ErrorKind::Missing))?;
        if kid != Kid::from_thumbprint(&jwk.thumbprint()) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let members = serde_json::to_vec(&jwk)
            .and_then(|json| serde_json::from_slice::<Members>(&json))
            .map_err(|_| Error::new(ErrorKind::Malformed))?;
        if members.usage.as_deref() != Some("sig") {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let alg = jwk
            .sig_alg()
            .and_then(TokenAlg::of)
            .ok_or(Error::new(ErrorKind::Malformed))?;
        AnyVerifyKey::from_jwk_for(&jwk, alg.signing_alg())?;
        Ok(Self {
            jwk,
            kid,
            alg,
            purpose,
            signs_from: published.saturating_add(lead.secs()),
        })
    }

    pub const fn kid(&self) -> &Kid {
        &self.kid
    }

    pub const fn alg(&self) -> TokenAlg {
        self.alg
    }

    pub const fn purpose(&self) -> KeyPurpose {
        self.purpose
    }

    pub const fn signs_from(&self) -> UnixTime {
        self.signs_from
    }

    pub(crate) const fn jwk(&self) -> &Jwk {
        &self.jwk
    }

    pub(crate) fn verify_key(&self) -> Result<AnyVerifyKey, Error> {
        Ok(AnyVerifyKey::from_jwk_for(
            &self.jwk,
            self.alg.signing_alg(),
        )?)
    }
}

impl PartialEq for PublishedKey {
    fn eq(&self, other: &Self) -> bool {
        self.kid == other.kid
            && self.alg == other.alg
            && self.purpose == other.purpose
            && self.signs_from == other.signs_from
    }
}

impl Eq for PublishedKey {}
