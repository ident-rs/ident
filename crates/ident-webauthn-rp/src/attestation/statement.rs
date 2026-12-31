use alloc::vec::Vec;

use const_oid::ObjectIdentifier;

use super::Verified;
use super::chain::Certificate;
use crate::cbor::Value;
use crate::cose::CoseAlgorithm;
use crate::error::{Error, ErrorKind};
use crate::record::Aaguid;
use crate::trust::{AttestationType, Format};
use crate::{MAX_CERTIFICATE, MAX_X5C};

pub(super) const AAGUID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.4");

pub(super) fn members<'v, 'a, const N: usize>(
    att_stmt: &'v Value<'a>,
    names: [&str; N],
) -> Option<[&'v Value<'a>; N]> {
    let Value::Map(entries) = att_stmt else {
        return None;
    };
    let values: Vec<_> = names
        .iter()
        .filter_map(|name| entries.iter().find(|(key, _)| *key == Value::Text(name)))
        .map(|(_, value)| value)
        .collect();
    values.try_into().ok().filter(|_| entries.len() == N)
}

pub(super) fn algorithm(alg: &Value<'_>) -> Option<CoseAlgorithm> {
    match alg {
        Value::Negative(n) => CoseAlgorithm::from_number(-1 - i128::from(*n)),
        _ => None,
    }
}

pub(super) fn certified(
    format: Format,
    kind: AttestationType,
    x5c: &Value<'_>,
    fits: impl FnOnce(&Certificate<'_>, &[Certificate<'_>]) -> bool,
) -> Result<Verified, Error> {
    let invalid = Error::new(ErrorKind::AttestationInvalid);
    let ders = certificates(x5c)?;
    let read = ders.iter().map(|der| Certificate::parse(der));
    let read = read.collect::<Result<Vec<_>, _>>().map_err(|_| invalid)?;
    let (leaf, above) = read.split_first().ok_or(invalid)?;
    if !fits(leaf, above) {
        return Err(invalid);
    }
    Ok(Verified {
        format,
        kind,
        x5c: ders.iter().map(|der| der.to_vec()).collect(),
        chain: read.iter().map(Certificate::digest).collect(),
        sha1: false,
    })
}

fn certificates<'a>(x5c: &Value<'a>) -> Result<Vec<&'a [u8]>, Error> {
    let Value::Array(entries) = x5c else {
        return Err(Error::new(ErrorKind::AttestationInvalid));
    };
    if entries.len() > MAX_X5C {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    entries
        .iter()
        .map(|entry| match entry {
            Value::Bytes(der) if der.len() > MAX_CERTIFICATE => {
                Err(Error::new(ErrorKind::TooLarge))
            }
            Value::Bytes(der) => Ok(*der),
            _ => Err(Error::new(ErrorKind::AttestationInvalid)),
        })
        .collect()
}

pub(super) fn extension<'c>(
    cert: &'c Certificate<'_>,
    oid: ObjectIdentifier,
) -> impl Iterator<Item = (bool, &'c [u8])> {
    let all = cert.parsed.tbs_certificate().extensions();
    all.into_iter()
        .flatten()
        .filter(move |e| e.extn_id == oid)
        .map(|e| (e.critical, e.extn_value.as_bytes()))
}

pub(super) fn of_model(leaf: &Certificate<'_>, aaguid: Aaguid) -> bool {
    let model = [&[0x04, 16], aaguid.as_bytes().as_slice()].concat();
    extension(leaf, AAGUID).all(|(_, value)| value == model)
}
