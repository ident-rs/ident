use ident_oidc_provider::IssuerUrl;
use ident_webauthn_rp::{Origin, RpId};

use crate::own::Disagreement;
use crate::{ProblemType, own};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnOrigin(Origin);

impl OwnOrigin {
    /// Takes only what a browser writes.
    pub fn parse(origin: &str) -> Result<Self, ProblemType> {
        match Origin::parse(origin) {
            Ok(read) if origin.starts_with("http") => Ok(Self(read)),
            _ => Err(ProblemType::Server),
        }
    }

    pub fn of(issuer: &IssuerUrl) -> Result<Self, ProblemType> {
        let text = issuer.as_str();
        let end = text.len().saturating_sub(own::path(text.as_bytes()).len());
        text.get(..end)
            .map_or(Err(ProblemType::Server), Self::parse)
    }

    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }

    pub fn judge(&self, header: Option<&[u8]>) -> OriginVerdict {
        own::judge(self.as_str().as_bytes(), header)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    issuer: IssuerUrl,
    own: OwnOrigin,
    rp: RpId,
}

impl Address {
    /// No list of public suffixes is known here.
    pub fn new(issuer: IssuerUrl, own: OwnOrigin, rp: RpId) -> Result<Self, Disagreement> {
        let found = own::disagreement(
            issuer.as_str().as_bytes(),
            own.as_str().as_bytes(),
            rp.as_str().as_bytes(),
        );
        match found {
            None => Ok(Self { issuer, own, rp }),
            Some(part) => Err(part),
        }
    }

    /// A demo at `http://localhost`, whose issuer is not compared.
    pub fn on_this_machine(issuer: IssuerUrl, own: OwnOrigin) -> Result<Self, Disagreement> {
        if !own::on_this_machine(own.as_str().as_bytes()) {
            return Err(Disagreement::OwnOrigin);
        }
        let rp = RpId::parse("localhost").map_err(|_| Disagreement::RpId)?;
        Ok(Self { issuer, own, rp })
    }

    pub(crate) const fn issuer(&self) -> &IssuerUrl {
        &self.issuer
    }

    pub const fn own(&self) -> &OwnOrigin {
        &self.own
    }

    pub(crate) fn relying_party(&self) -> (RpId, Origin) {
        (self.rp.clone(), self.own.0.clone())
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OriginVerdict {
    Same,
    Foreign,
    Absent,
}

#[cfg(test)]
mod tests {
    use ident_oidc_provider::IssuerUrl;

    use super::{Address, OwnOrigin};

    #[test]
    fn the_passkeys_of_this_machine_are_for_localhost() -> Result<(), String> {
        let issuer = IssuerUrl::parse("https://id.example").map_err(|e| format!("{e:?}"))?;
        for at in ["http://localhost", "http://localhost:8080"] {
            let own = OwnOrigin::parse(at).map_err(|e| format!("{e:?}"))?;
            let made =
                Address::on_this_machine(issuer.clone(), own).map_err(|e| format!("{e:?}"))?;
            let (rp, origin) = made.relying_party();
            assert_eq!(
                [made.issuer().as_str(), rp.as_str(), origin.as_str()],
                ["https://id.example", "localhost", at]
            );
        }
        Ok(())
    }
}
