//! L3 8.8.
use const_oid::ObjectIdentifier;

use super::statement::{certified, extension, members};
use super::{Statement, Verified};
use crate::error::{Error, ErrorKind};
use crate::response::sha256;
use crate::trust::{AttestationType, Format};

const NONCE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113635.100.8.2");

pub(super) fn verify(statement: &Statement<'_>) -> Result<Verified, Error> {
    let invalid = Error::new(ErrorKind::AttestationInvalid);
    let attested = statement.auth_data.attested.as_ref().ok_or(invalid)?;
    let [x5c] = members(statement.att_stmt, ["x5c"]).ok_or(invalid)?;
    let nonce = sha256(&statement.signed());
    let value = [&[0x30, 0x24, 0xa1, 0x22, 0x04, 0x20], &nonce.as_bytes()[..]].concat();
    certified(Format::Apple, AttestationType::AnonCa, x5c, |leaf, _| {
        leaf.certifies(&attested.public_key)
            && extension(leaf, NONCE)
                .map(|(_, held)| held)
                .eq([value.as_slice()])
    })
}
