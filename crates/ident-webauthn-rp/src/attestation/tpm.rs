//! L3 8.3, and the TCG's TPM 2.0 Library, Part 2.
use alloc::vec::Vec;

use const_oid::ObjectIdentifier;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha384, Sha512};
use x509_cert::Version;
use x509_cert::ext::pkix::name::{DirectoryString, GeneralName};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, SubjectAltName};

use super::chain::Certificate;
use super::statement::{algorithm, certified, members, of_model};
use super::{Statement, Verified};
use crate::cbor::Value;
use crate::cose::{CoseAlgorithm, CoseKey};
use crate::error::{Error, ErrorKind};
use crate::trust::{AttestationType, Format};

const AIK: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.23.133.8.3");
const MADE_BY: [ObjectIdentifier; 3] = [
    ObjectIdentifier::new_unwrap("2.23.133.2.1"),
    ObjectIdentifier::new_unwrap("2.23.133.2.2"),
    ObjectIdentifier::new_unwrap("2.23.133.2.3"),
];

const RS1: Value<'_> = Value::Negative(65_534);

const TPM_GENERATED_VALUE: u32 = 0xff54_4347;
const TPM_ST_ATTEST_CERTIFY: u16 = 0x8017;
const TPM_ALG_RSA: u16 = 0x0001;
const TPM_ALG_SHA1: u16 = 0x0004;
const TPM_ALG_SHA256: u16 = 0x000b;
const TPM_ALG_SHA384: u16 = 0x000c;
const TPM_ALG_SHA512: u16 = 0x000d;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_RSASSA: u16 = 0x0014;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P256: u16 = 0x0003;
const TPM_ECC_NIST_P384: u16 = 0x0004;

pub(super) fn verify(statement: &Statement<'_>) -> Result<Verified, Error> {
    let invalid = Error::new(ErrorKind::AttestationInvalid);
    let attested = statement.auth_data.attested.as_ref().ok_or(invalid)?;
    let names = ["ver", "alg", "x5c", "sig", "certInfo", "pubArea"];
    let Some(
        [
            Value::Text("2.0"),
            alg,
            x5c,
            Value::Bytes(sig),
            Value::Bytes(cert_info),
            Value::Bytes(pub_area),
        ],
    ) = members(statement.att_stmt, names)
    else {
        return Err(invalid);
    };
    let (alg, hash) = match algorithm(alg) {
        Some(alg @ (CoseAlgorithm::Es256 | CoseAlgorithm::Rs256)) => (Some(alg), TPM_ALG_SHA256),
        Some(alg @ CoseAlgorithm::Es384) => (Some(alg), TPM_ALG_SHA384),
        None if *alg == RS1 => (None, TPM_ALG_SHA1),
        _ => return Err(invalid),
    };
    let public = Public::read(pub_area).ok_or(invalid)?;
    let name = digest(public.name_alg, pub_area).ok_or(invalid)?;
    let name = [&public.name_alg.to_be_bytes()[..], &name].concat();
    let extra = digest(hash, &statement.signed()).ok_or(invalid)?;
    if public.key != attested.public_key || certified_name(cert_info, &extra) != Some(&name) {
        return Err(invalid);
    }
    let verified = certified(Format::Tpm, AttestationType::AttCa, x5c, |aik, _| {
        let signed = match alg {
            Some(alg) => aik.signed(alg, cert_info, sig),
            None => aik.signed_with_sha1(cert_info, sig),
        };
        signed && fits(aik) && of_model(aik, attested.aaguid)
    })?;
    Ok(Verified {
        sha1: [hash, public.name_alg].contains(&TPM_ALG_SHA1),
        ..verified
    })
}

// L3 8.3.1
fn fits(aik: &Certificate<'_>) -> bool {
    let tbs = aik.parsed.tbs_certificate();
    let Ok(Some((_, SubjectAltName(names)))) = tbs.get_extension() else {
        return false;
    };
    let stated = |oid| {
        let mut values = names
            .iter()
            .filter_map(|name| match name {
                GeneralName::DirectoryName(name) => Some(name.iter()),
                _ => None,
            })
            .flatten()
            .filter(|attribute| attribute.oid == oid);
        match (values.next(), values.next()) {
            (Some(one), None) => {
                DirectoryString::try_from(&one.value).is_ok_and(|text| !text.value().is_empty())
            }
            _ => false,
        }
    };
    tbs.version() == Version::V3
        && tbs.subject().iter().next().is_none()
        && MADE_BY.into_iter().all(stated)
        && matches!(tbs.get_extension::<ExtendedKeyUsage>(), Ok(Some((_, usage))) if usage.0.contains(&AIK))
        && matches!(tbs.get_extension::<BasicConstraints>(), Ok(Some((_, c))) if !c.ca)
}

fn digest(hash: u16, bytes: &[u8]) -> Option<Vec<u8>> {
    match hash {
        TPM_ALG_SHA1 => Some(Sha1::digest(bytes).to_vec()),
        TPM_ALG_SHA256 => Some(Sha256::digest(bytes).to_vec()),
        TPM_ALG_SHA384 => Some(Sha384::digest(bytes).to_vec()),
        TPM_ALG_SHA512 => Some(Sha512::digest(bytes).to_vec()),
        _ => None,
    }
}

fn certified_name<'a>(cert_info: &'a [u8], extra_data: &[u8]) -> Option<&'a [u8]> {
    let mut r = Fields(cert_info);
    let made = r.u32()? == TPM_GENERATED_VALUE && r.u16()? == TPM_ST_ATTEST_CERTIFY;
    let _qualified_signer = r.sized()?;
    let answers = r.sized()? == extra_data;
    r.take(17 + 8)?;
    let name = r.sized()?;
    let _qualified_name = r.sized()?;
    (made && answers && r.0.is_empty()).then_some(name)
}

struct Public {
    name_alg: u16,
    key: CoseKey,
}

impl Public {
    fn read(pub_area: &[u8]) -> Option<Self> {
        let mut r = Fields(pub_area);
        let kind = r.u16()?;
        let name_alg = r.u16()?;
        let _attributes = r.u32()?;
        let _policy = r.sized()?;
        if r.u16()? != TPM_ALG_NULL {
            return None;
        }
        let key = match kind {
            TPM_ALG_RSA => r.rsa()?,
            TPM_ALG_ECC => r.ecc()?,
            _ => return None,
        };
        r.0.is_empty().then_some(Self { name_alg, key })
    }
}

struct Fields<'a>(&'a [u8]);

impl<'a> Fields<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }

    fn sized(&mut self) -> Option<&'a [u8]> {
        let n = self.u16()?;
        self.take(usize::from(n))
    }

    fn scheme(&mut self, scheme: u16) -> Option<()> {
        match self.u16()? {
            TPM_ALG_NULL => Some(()),
            other if other == scheme => self.u16().map(|_| ()),
            _ => None,
        }
    }

    fn rsa(&mut self) -> Option<CoseKey> {
        self.scheme(TPM_ALG_RSASSA)?;
        let bits = self.u16()?;
        let e = match self.u32()? {
            0 => 65_537,
            e => e,
        };
        let n = self.sized()?;
        let e = e.to_be_bytes().into_iter().skip_while(|b| *b == 0);
        (n.len() * 8 == usize::from(bits)).then(|| CoseKey::Rs256 {
            n: n.to_vec(),
            e: e.collect(),
        })
    }

    fn ecc(&mut self) -> Option<CoseKey> {
        self.scheme(TPM_ALG_ECDSA)?;
        let curve = self.u16()?;
        if self.u16()? != TPM_ALG_NULL {
            return None;
        }
        let (x, y) = (self.sized()?, self.sized()?);
        match curve {
            TPM_ECC_NIST_P256 => Some(CoseKey::Es256 {
                x: coordinate(x)?,
                y: coordinate(y)?,
            }),
            TPM_ECC_NIST_P384 => Some(CoseKey::Es384 {
                x: coordinate(x)?,
                y: coordinate(y)?,
            }),
            _ => None,
        }
    }
}

fn coordinate<const N: usize>(octets: &[u8]) -> Option<[u8; N]> {
    let mut whole = [0; N];
    let at = N.checked_sub(octets.len())?;
    whole.get_mut(at..)?.copy_from_slice(octets);
    Some(whole)
}
