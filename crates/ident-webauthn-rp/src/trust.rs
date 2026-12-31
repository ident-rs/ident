use alloc::vec::Vec;

use ident_base::Digest;

use crate::attestation::certificate;
use crate::error::Error;
use crate::record::Aaguid;

/// An attestation statement format (L3 8).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Format {
    /// `none` (8.7).
    None,
    /// `packed` (8.2).
    Packed,
    /// `tpm` (8.3).
    Tpm,
    /// `android-key` (8.4).
    AndroidKey,
    /// `apple` (8.8).
    Apple,
    /// `fido-u2f` (8.6).
    FidoU2f,
}

/// An attestation type (L3 6.5.3).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestationType {
    None,
    SelfAttestation,
    Basic,
    AttCa,
    AnonCa,
    /// Basic or attestation CA.
    Uncertain,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Trust {
    /// In `tpm`, `android-key` and `fido-u2f`, user verification stays the client's word.
    Anchored,
    /// There is no chain, it met no anchor, or a `tpm` statement rests on SHA-1.
    Unanchored,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attestation {
    pub(crate) format: Format,
    pub(crate) kind: AttestationType,
    pub(crate) trust: Trust,
    pub(crate) chain: Vec<Digest>,
    pub(crate) anchor: Option<Digest>,
}

impl Attestation {
    pub fn format(&self) -> Format {
        self.format
    }

    pub fn kind(&self) -> AttestationType {
        self.kind
    }

    pub fn trust(&self) -> Trust {
        self.trust
    }

    /// Each [`certificate_digest`], leaf first.
    pub fn chain(&self) -> &[Digest] {
        &self.chain
    }

    /// The [`certificate_digest`] of the anchor met.
    pub fn anchor(&self) -> Option<&Digest> {
        self.anchor.as_ref()
    }
}

impl TrustQuery<'_> {
    pub fn format(&self) -> Format {
        self.format
    }

    /// Zero for `fido-u2f`, which signs none.
    pub fn aaguid(&self) -> Aaguid {
        self.aaguid
    }

    /// Each [`certificate_digest`], leaf first.
    pub fn chain(&self) -> &[Digest] {
        self.chain
    }
}

/// What a host trusts (L3 7.1 step 23).
pub trait TrustSource {
    /// Asked of a statement with certificates.
    fn decide(&self, query: &TrustQuery<'_>) -> TrustDecision<'_>;
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug)]
pub enum TrustDecision<'a> {
    /// The roots of this format and model: under one that serves others too, they can pass as it (L3 8.2.1).
    Anchors(&'a [TrustAnchor]),
    /// Refused under every `TrustPolicy`.
    Denied,
    Unknown,
}

#[derive(Clone, Copy, Debug)]
pub struct TrustQuery<'a> {
    pub(crate) format: Format,
    pub(crate) aaguid: Aaguid,
    pub(crate) chain: &'a [Digest],
}

#[derive(Clone, Debug)]
pub struct TrustAnchor {
    #[cfg_attr(
        not(feature = "x509"),
        expect(dead_code, reason = "read by the walk of a format with certificates")
    )]
    pub(crate) der: Vec<u8>,
    pub(crate) digest: Digest,
}

/// For a deny list: not the usual fingerprint, which a sender can change.
pub fn certificate_digest(der: &[u8]) -> Result<Digest, Error> {
    certificate(der)
}

impl TrustAnchor {
    pub fn from_der(der: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            digest: certificate(der)?,
            der: der.to_vec(),
        })
    }

    /// Its [`certificate_digest`].
    pub fn digest(&self) -> Digest {
        self.digest
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use ident_base::Digest;

    use super::{Attestation, AttestationType, Format, Trust, TrustQuery};
    use crate::record::Aaguid;

    #[test]
    fn accessors_read_their_fields() {
        let (a, b) = (Digest::from_bytes([1; 32]), Digest::from_bytes([2; 32]));
        let attestation = Attestation {
            format: Format::Tpm,
            kind: AttestationType::AttCa,
            trust: Trust::Anchored,
            chain: vec![a, b],
            anchor: Some(b),
        };
        assert_eq!(
            (
                attestation.format(),
                attestation.kind(),
                attestation.trust()
            ),
            (Format::Tpm, AttestationType::AttCa, Trust::Anchored)
        );
        assert_eq!(
            (attestation.chain(), attestation.anchor()),
            (&[a, b][..], Some(&b))
        );
        let chain = [a];
        let query = TrustQuery {
            format: Format::Apple,
            aaguid: Aaguid::from_bytes([3; 16]),
            chain: &chain,
        };
        assert_eq!(
            (query.format(), query.aaguid(), query.chain()),
            (Format::Apple, Aaguid::from_bytes([3; 16]), &[a][..])
        );
    }
}
