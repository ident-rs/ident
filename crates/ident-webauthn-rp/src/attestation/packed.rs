//! L3 8.2.
use alloc::vec::Vec;

use const_oid::ObjectIdentifier;
use x509_cert::Version;
use x509_cert::ext::pkix::BasicConstraints;
use x509_cert::ext::pkix::name::DirectoryString;

use super::chain::Certificate;
use super::statement::{AAGUID, algorithm, certified, extension, members, of_model};
use super::{Statement, Verified};
use crate::cbor::Value;
use crate::error::{Error, ErrorKind};
use crate::record::Aaguid;
use crate::trust::{AttestationType, Format};

const COUNTRY: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.6");
const ORGANIZATION: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.10");
const UNIT: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.11");
const COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");

const SERIAL: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.2");
const FIRMWARE: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.45724.1.1.5");

pub(super) fn verify(statement: &Statement<'_>) -> Result<Verified, Error> {
    let invalid = Error::new(ErrorKind::AttestationInvalid);
    let stmt = statement.att_stmt;
    let (alg, sig, x5c) = match members(stmt, ["alg", "sig"]) {
        Some([alg, sig]) => (alg, sig, None),
        None => {
            let [alg, sig, x5c] = members(stmt, ["alg", "sig", "x5c"]).ok_or(invalid)?;
            (alg, sig, Some(x5c))
        }
    };
    let (Some(alg), Value::Bytes(sig)) = (algorithm(alg), sig) else {
        return Err(invalid);
    };
    let attested = statement.auth_data.attested.as_ref().ok_or(invalid)?;
    let signed = statement.signed();
    if let Some(x5c) = x5c {
        return certified(
            Format::Packed,
            AttestationType::Uncertain,
            x5c,
            |leaf, _| fits(leaf, attested.aaguid) && leaf.signed(alg, &signed, sig),
        );
    }
    let key = &attested.public_key;
    if key.algorithm() != alg {
        return Err(invalid);
    }
    key.verify(&signed, sig).map_err(|_| invalid)?;
    Ok(Verified {
        format: Format::Packed,
        kind: AttestationType::SelfAttestation,
        x5c: Vec::new(),
        chain: Vec::new(),
        sha1: false,
    })
}

// L3 8.2.1 and 8.2.2
fn fits(leaf: &Certificate<'_>, aaguid: Aaguid) -> bool {
    let tbs = leaf.parsed.tbs_certificate();
    let subject = |oid| {
        let mut values = tbs.subject().iter().filter(|a| a.oid == oid);
        match (values.next(), values.next()) {
            (Some(value), None) => DirectoryString::try_from(&value.value).ok(),
            _ => None,
        }
    };
    let named = |oid| subject(oid).is_some_and(|text| !text.value().is_empty());
    let plain = |oid| extension(leaf, oid).all(|(critical, _)| !critical);
    tbs.version() == Version::V3
        && named(COUNTRY)
        && named(ORGANIZATION)
        && named(COMMON_NAME)
        && subject(UNIT).is_some_and(|text| text.value() == "Authenticator Attestation")
        && matches!(tbs.get_extension::<BasicConstraints>(), Ok(Some((_, c))) if !c.ca)
        && of_model(leaf, aaguid)
        && plain(AAGUID)
        && plain(SERIAL)
        && plain(FIRMWARE)
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{Signature, SigningKey};

    use super::{Statement, verify};
    use crate::authdata::AuthData;
    use crate::cbor::Value;
    use crate::error::{Error, ErrorKind};
    use crate::policy::KeyEnforcement;
    use crate::testing::{auth_data, key};
    use crate::trust::{AttestationType, Format};
    use crate::{MAX_CERTIFICATE, MAX_X5C};

    const HASH: [u8; 32] = [9; 32];
    type Answer = Result<(Format, AttestationType, usize), ErrorKind>;
    const SELF: Answer = Ok((Format::Packed, AttestationType::SelfAttestation, 0));
    const INVALID: Answer = Err(ErrorKind::AttestationInvalid);

    fn signed(secret: &SigningKey, parts: &[&[u8]]) -> Vec<u8> {
        let signature: Signature = secret.sign(&parts.concat());
        signature.to_der().as_bytes().to_vec()
    }

    fn check(bytes: &[u8], stmt: &Value<'_>) -> Result<Answer, Error> {
        let statement = Statement {
            att_stmt: stmt,
            auth_data: &AuthData::parse(bytes)?,
            auth_data_bytes: bytes,
            client_data_hash: HASH,
            android_key: KeyEnforcement::TrustedEnvironment,
        };
        Ok(verify(&statement)
            .map(|v| (v.format, v.kind, v.x5c.len()))
            .map_err(|e| e.kind()))
    }

    fn stmt<'a>(alg: Value<'a>, sig: Value<'a>) -> Vec<(Value<'a>, Value<'a>)> {
        vec![(Value::Text("alg"), alg), (Value::Text("sig"), sig)]
    }

    #[test]
    fn a_self_statement_is_the_credential_keys_alg_and_signature() -> Result<(), Error> {
        let (secret, cose, _) = key()?;
        let bytes = auth_data(&[0; 32], 0x41, 0, b"c", &cose);
        let sig = signed(&secret, &[&bytes, &HASH]);
        let good = stmt(Value::Negative(6), Value::Bytes(&sig));
        assert_eq!(check(&bytes, &Value::Map(good.clone()))?, SELF);
        for wrong in [
            stmt(Value::Negative(34), Value::Bytes(&sig)),
            stmt(Value::Negative(35), Value::Bytes(&sig)),
            stmt(Value::Unsigned(6), Value::Bytes(&sig)),
            stmt(Value::Text("ES256"), Value::Bytes(&sig)),
            stmt(Value::Negative(6), Value::Text("sig")),
            good.get(..1).unwrap_or(&[]).to_vec(),
            good.get(1..).unwrap_or(&[]).to_vec(),
            Vec::new(),
        ] {
            assert_eq!(
                check(&bytes, &Value::Map(wrong.clone()))?,
                INVALID,
                "{wrong:?}"
            );
        }
        assert_eq!(check(&bytes, &Value::Null)?, INVALID);
        let mut more = good.clone();
        more.push((Value::Text("ecdaaKeyId"), Value::Bytes(&[])));
        assert_eq!(check(&bytes, &Value::Map(more))?, INVALID);
        Ok(())
    }

    #[test]
    fn a_self_signature_covers_the_authenticator_data_then_the_hash() -> Result<(), Error> {
        let (secret, cose, _) = key()?;
        let bytes = auth_data(&[0; 32], 0x41, 0, b"c", &cose);
        let other = SigningKey::from_slice(&[6; 32]).map_err(crate::testing::bad)?;
        for sig in [
            signed(&secret, &[&bytes]),
            signed(&secret, &[&HASH]),
            signed(&secret, &[&HASH, &bytes]),
            signed(&other, &[&bytes, &HASH]),
        ] {
            let stmt = stmt(Value::Negative(6), Value::Bytes(&sig));
            assert_eq!(check(&bytes, &Value::Map(stmt))?, INVALID);
        }
        Ok(())
    }

    #[test]
    fn an_x5c_is_bounded_before_a_certificate_is_read() -> Result<(), Error> {
        let (secret, cose, _) = key()?;
        let bytes = auth_data(&[0; 32], 0x41, 0, b"c", &cose);
        let sig = signed(&secret, &[&bytes, &HASH]);
        let (longest, longer) = ([0x30; MAX_CERTIFICATE], [0x30; MAX_CERTIFICATE + 1]);
        let too_large = Err(ErrorKind::TooLarge);
        for (x5c, want) in [
            (Value::Array(vec![Value::Bytes(&longest); MAX_X5C]), INVALID),
            (
                Value::Array(vec![Value::Bytes(&longest); MAX_X5C + 1]),
                too_large,
            ),
            (
                Value::Array(vec![Value::Bytes(&longest), Value::Bytes(&longer)]),
                too_large,
            ),
            (Value::Array(vec![Value::Text("certificate")]), INVALID),
            (Value::Bytes(&longest), INVALID),
        ] {
            let mut full = stmt(Value::Negative(6), Value::Bytes(&sig));
            full.push((Value::Text("x5c"), x5c));
            assert_eq!(check(&bytes, &Value::Map(full))?, want);
        }
        Ok(())
    }
}
