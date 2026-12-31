//! RFC 5280 6.1, over an `x5c` in the order given.
use alloc::vec::Vec;

use const_oid::ObjectIdentifier;
use der::asn1::UintRef;
use der::{Decode, Reader, SliceReader, Tag};
use ident_base::UnixTime;
use p256::ecdsa::signature::hazmat::PrehashVerifier;
use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey};
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};

use crate::cose::{CoseAlgorithm, CoseKey};
use crate::error::{Error, ErrorKind};
use crate::response::sha256;
use crate::{MAX_CERTIFICATE, MAX_RSA_BITS, MAX_X5C, MIN_RSA_BITS};

const fn oid(text: &str) -> ObjectIdentifier {
    ObjectIdentifier::new_unwrap(text)
}

const EC_PUBLIC_KEY: ObjectIdentifier = oid("1.2.840.10045.2.1");
const P256: ObjectIdentifier = oid("1.2.840.10045.3.1.7");
const P384: ObjectIdentifier = oid("1.3.132.0.34");
const ED25519: ObjectIdentifier = oid("1.3.101.112");
const RSA_ENCRYPTION: ObjectIdentifier = oid("1.2.840.113549.1.1.1");
const ECDSA_SHA256: ObjectIdentifier = oid("1.2.840.10045.4.3.2");
const ECDSA_SHA384: ObjectIdentifier = oid("1.2.840.10045.4.3.3");
const RSA_SHA256: ObjectIdentifier = oid("1.2.840.113549.1.1.11");
const RSA_SHA384: ObjectIdentifier = oid("1.2.840.113549.1.1.12");
const RSA_SHA512: ObjectIdentifier = oid("1.2.840.113549.1.1.13");

const READ_ON_ISSUERS: [ObjectIdentifier; 4] = [
    oid("2.5.29.19"),
    oid("2.5.29.15"),
    oid("2.5.29.37"),
    oid("2.5.29.17"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Walk {
    Anchored(usize),
    Unanchored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum LeafDates {
    Checked,
    Ignored,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signed {
    Good,
    Bad,
    Unsupported,
}

pub(crate) struct Certificate<'a> {
    der: &'a [u8],
    tbs: &'a [u8],
    issuer: &'a [u8],
    subject: &'a [u8],
    pub(super) parsed: x509_cert::Certificate,
}

enum Scheme {
    Ecdsa,
    Pkcs1(Pkcs1v15Sign),
    Unsupported,
}

struct Signature<'a> {
    scheme: Scheme,
    digest: Vec<u8>,
    bytes: &'a [u8],
}

impl<'a> Certificate<'a> {
    // RFC 5280 4.1.1.2
    pub(crate) fn parse(der: &'a [u8]) -> Result<Self, Error> {
        if der.len() > MAX_CERTIFICATE {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        Self::read(der).map_err(|_| Error::new(ErrorKind::Malformed))
    }

    fn read(der: &'a [u8]) -> der::Result<Self> {
        let parsed = x509_cert::Certificate::from_der(der)?;
        let (tbs, outer) = SliceReader::new(der)?.sequence(|r| {
            let tbs = r.tlv_bytes()?;
            let algorithm = r.tlv_bytes()?;
            r.drain(r.remaining_len())?;
            der::Result::Ok((tbs, algorithm))
        })?;
        let (inner, issuer, subject) = SliceReader::new(tbs)?.sequence(|r| {
            if matches!(Tag::peek(r)?, Tag::ContextSpecific { .. }) {
                r.tlv_bytes()?;
            }
            let _serial = r.tlv_bytes()?;
            let algorithm = r.tlv_bytes()?;
            let issuer = r.tlv_bytes()?;
            let _validity = r.tlv_bytes()?;
            let subject = r.tlv_bytes()?;
            r.drain(r.remaining_len())?;
            der::Result::Ok((algorithm, issuer, subject))
        })?;
        if inner != outer {
            return Err(Tag::Sequence.value_error().into());
        }
        Ok(Self {
            der,
            tbs,
            issuer,
            subject,
            parsed,
        })
    }

    pub(crate) fn digest(&self) -> ident_base::Digest {
        sha256(self.tbs)
    }

    fn valid_at(&self, now: UnixTime) -> bool {
        let validity = self.parsed.tbs_certificate().validity();
        let from = validity.not_before.to_unix_duration().as_secs();
        let until = validity.not_after.to_unix_duration().as_secs();
        (from..=until).contains(&now.secs())
    }

    fn may_issue(&self, below: usize) -> bool {
        let tbs = self.parsed.tbs_certificate();
        let Ok(Some((_, constraints))) = tbs.get_extension::<BasicConstraints>() else {
            return false;
        };
        let signs = match tbs.get_extension::<KeyUsage>() {
            Ok(None) => true,
            Ok(Some((_, usage))) => usage.key_cert_sign(),
            Err(_) => false,
        };
        constraints.ca
            && signs
            && constraints
                .path_len_constraint
                .is_none_or(|most| below <= usize::from(most))
            && tbs
                .extensions()
                .into_iter()
                .flatten()
                .all(|e| !e.critical || READ_ON_ISSUERS.contains(&e.extn_id))
    }

    fn signature(&self) -> Option<Signature<'_>> {
        fn hashed<D: Digest>(scheme: Scheme, tbs: &[u8]) -> (Scheme, Vec<u8>) {
            (scheme, D::digest(tbs).to_vec())
        }
        fn pkcs1<D: Digest + const_oid::AssociatedOid>(tbs: &[u8]) -> (Scheme, Vec<u8>) {
            hashed::<D>(Scheme::Pkcs1(Pkcs1v15Sign::new::<D>()), tbs)
        }
        let bytes = self.parsed.signature().as_bytes()?;
        let (scheme, digest) = match self.parsed.signature_algorithm().oid {
            ECDSA_SHA256 => hashed::<Sha256>(Scheme::Ecdsa, self.tbs),
            ECDSA_SHA384 => hashed::<Sha384>(Scheme::Ecdsa, self.tbs),
            RSA_SHA256 => pkcs1::<Sha256>(self.tbs),
            RSA_SHA384 => pkcs1::<Sha384>(self.tbs),
            RSA_SHA512 => pkcs1::<Sha512>(self.tbs),
            _ => (Scheme::Unsupported, Vec::new()),
        };
        Some(Signature {
            scheme,
            digest,
            bytes,
        })
    }

    fn key(&self, alg: CoseAlgorithm) -> Option<CoseKey> {
        let info = self.parsed.tbs_certificate().subject_public_key_info();
        let key = info.subject_public_key.as_bytes()?;
        let on = |curve: ObjectIdentifier| {
            info.algorithm.oid == EC_PUBLIC_KEY
                && info
                    .algorithm
                    .parameters
                    .as_ref()
                    .is_some_and(|p| p.decode_as() == Ok(curve))
        };
        match alg {
            CoseAlgorithm::Es256 if on(P256) => point(key).map(|(x, y)| CoseKey::Es256 { x, y }),
            CoseAlgorithm::Es384 if on(P384) => point(key).map(|(x, y)| CoseKey::Es384 { x, y }),
            CoseAlgorithm::EdDsa if info.algorithm.oid == ED25519 => {
                key.try_into().ok().map(CoseKey::EdDsa)
            }
            CoseAlgorithm::Rs256 if info.algorithm.oid == RSA_ENCRYPTION => {
                let (n, e) = rsa_key(key)?;
                Some(CoseKey::Rs256 {
                    n: n.as_bytes().to_vec(),
                    e: e.as_bytes().to_vec(),
                })
            }
            _ => None,
        }
    }

    pub(super) fn certifies(&self, key: &CoseKey) -> bool {
        self.key(key.algorithm()).as_ref() == Some(key)
    }

    pub(super) fn signed(&self, alg: CoseAlgorithm, message: &[u8], signature: &[u8]) -> bool {
        self.key(alg)
            .and_then(|key| key.verify(message, signature).ok())
            .is_some()
    }

    #[cfg(feature = "tpm")]
    pub(super) fn signed_with_sha1(&self, message: &[u8], signature: &[u8]) -> bool {
        use sha1::Sha1;
        let info = self.parsed.tbs_certificate().subject_public_key_info();
        let key = info.subject_public_key.as_bytes();
        let signed = key.filter(|_| info.algorithm.oid == RSA_ENCRYPTION);
        let signed = signed.and_then(|key| {
            let padding = Pkcs1v15Sign::new::<Sha1>();
            pkcs1(key, padding, &Sha1::digest(message), signature)
        });
        signed == Some(Signed::Good)
    }
}

impl Signature<'_> {
    fn made_by(&self, issuer: &Certificate<'_>) -> Signed {
        let key = issuer.parsed.tbs_certificate().subject_public_key_info();
        let Some(point) = key.subject_public_key.as_bytes() else {
            return Signed::Bad;
        };
        let good = match &self.scheme {
            Scheme::Ecdsa if key.algorithm.oid == EC_PUBLIC_KEY => {
                ecdsa(key, point, &self.digest, self.bytes)
            }
            Scheme::Pkcs1(padding) if key.algorithm.oid == RSA_ENCRYPTION => {
                pkcs1(point, padding.clone(), &self.digest, self.bytes)
            }
            Scheme::Ecdsa | Scheme::Pkcs1(_) => None,
            Scheme::Unsupported => Some(Signed::Unsupported),
        };
        good.unwrap_or(Signed::Bad)
    }
}

fn point<const N: usize>(sec1: &[u8]) -> Option<([u8; N], [u8; N])> {
    let (x, y) = sec1.strip_prefix(&[4])?.split_at_checked(N)?;
    Some((x.try_into().ok()?, y.try_into().ok()?))
}

fn rsa_key(der: &[u8]) -> Option<(UintRef<'_>, UintRef<'_>)> {
    SliceReader::new(der)
        .and_then(|mut r| {
            r.sequence(|r| Ok::<_, der::Error>((UintRef::decode(r)?, UintRef::decode(r)?)))
        })
        .ok()
}

fn ecdsa(
    key: &spki::SubjectPublicKeyInfoOwned,
    point: &[u8],
    digest: &[u8],
    signature: &[u8],
) -> Option<Signed> {
    let curve = key.algorithm.parameters.as_ref()?.decode_as().ok()?;
    match curve {
        P256 => p256::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .and_then(|k| k.verify_prehash(digest, &p256::ecdsa::Signature::from_der(signature)?)),
        P384 => p384::ecdsa::VerifyingKey::from_sec1_bytes(point)
            .and_then(|k| k.verify_prehash(digest, &p384::ecdsa::Signature::from_der(signature)?)),
        _ => return Some(Signed::Unsupported),
    }
    .ok()
    .map(|()| Signed::Good)
}

fn pkcs1(key: &[u8], padding: Pkcs1v15Sign, digest: &[u8], signature: &[u8]) -> Option<Signed> {
    let (n, e) = rsa_key(key)?;
    let n = BoxedUint::from_be_slice_vartime(n.as_bytes());
    let bits = usize::try_from(n.bit_width_vartime()).ok()?;
    if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
        return Some(Signed::Unsupported);
    }
    PublicKey::new_with_size_limits(
        n,
        BoxedUint::from_be_slice_vartime(e.as_bytes()),
        MIN_RSA_BITS..=MAX_RSA_BITS,
    )
    .and_then(|k| k.verify(padding, digest, signature))
    .ok()
    .map(|()| Signed::Good)
}

pub(crate) fn walk(
    x5c: &[Vec<u8>],
    anchors: &[&[u8]],
    now: UnixTime,
    dates: LeafDates,
) -> Result<Walk, Error> {
    if x5c.len() > MAX_X5C {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let invalid = Error::new(ErrorKind::AttestationInvalid);
    let read = |der| {
        Certificate::parse(der).map_err(|e| match e.kind() {
            ErrorKind::TooLarge => e,
            _ => invalid,
        })
    };
    let chain = x5c
        .iter()
        .map(|der| read(der))
        .collect::<Result<Vec<_>, _>>()?;
    let (Some(last), Some(below)) = (chain.last(), chain.len().checked_sub(1)) else {
        return Err(invalid);
    };
    let sound = chain.iter().enumerate().all(|(at, cert)| {
        (cert.valid_at(now) || (at == 0 && dates == LeafDates::Ignored))
            && at.checked_sub(1).is_none_or(|below| cert.may_issue(below))
    });
    if !sound {
        return Err(invalid);
    }
    let mut supported = true;
    for (cert, issuer) in chain.iter().zip(chain.iter().skip(1)) {
        if cert.issuer != issuer.subject {
            return Err(invalid);
        }
        let signed = cert
            .signature()
            .map_or(Signed::Bad, |signature| signature.made_by(issuer));
        if signed == Signed::Bad {
            return Err(invalid);
        }
        supported &= signed == Signed::Good;
    }
    if !supported {
        return Ok(Walk::Unanchored);
    }
    let signature = last.signature();
    let mut refused = false;
    for (index, der) in anchors.iter().enumerate() {
        if *der == last.der {
            return Ok(Walk::Anchored(index));
        }
        let anchor = read(der)?;
        let signed = |s: &Signature<'_>| s.made_by(&anchor) == Signed::Good;
        if anchor.subject != last.issuer || !signature.as_ref().is_some_and(signed) {
            continue;
        }
        if anchor.valid_at(now) && anchor.may_issue(below) {
            return Ok(Walk::Anchored(index));
        }
        refused = true;
    }
    if refused {
        Err(invalid)
    } else {
        Ok(Walk::Unanchored)
    }
}

#[cfg(test)]
#[path = "row_chain.rs"]
mod tests;
