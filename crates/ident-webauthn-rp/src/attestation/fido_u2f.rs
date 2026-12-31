//! L3 8.6.
use super::statement::{certified, members};
use super::{Statement, Verified};
use crate::cbor::Value;
use crate::cose::{CoseAlgorithm, CoseKey};
use crate::error::{Error, ErrorKind};
use crate::trust::{AttestationType, Format};

pub(super) fn verify(statement: &Statement<'_>) -> Result<Verified, Error> {
    let invalid = Error::new(ErrorKind::AttestationInvalid);
    let data = statement.auth_data;
    let attested = data.attested.as_ref().ok_or(invalid)?;
    let Some([Value::Bytes(sig), x5c]) = members(statement.att_stmt, ["sig", "x5c"]) else {
        return Err(invalid);
    };
    let CoseKey::Es256 { x, y } = &attested.public_key else {
        return Err(invalid);
    };
    // FIDO U2F Raw Message Formats 4.3
    let signed = [
        &[0][..],
        &data.rp_id_hash,
        &statement.client_data_hash,
        attested.id.as_bytes(),
        &[4],
        x,
        y,
    ]
    .concat();
    certified(
        Format::FidoU2f,
        AttestationType::Uncertain,
        x5c,
        |leaf, above| above.is_empty() && leaf.signed(CoseAlgorithm::Es256, &signed, sig),
    )
}
