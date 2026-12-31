#![cfg_attr(
    not(all(
        feature = "packed",
        feature = "android-key",
        feature = "apple",
        feature = "fido-u2f",
        feature = "tpm"
    )),
    allow(dead_code, reason = "some of it is read by one format alone")
)]
#[cfg(feature = "android-key")]
mod android_key;

#[cfg(feature = "apple")]
mod apple;

#[cfg(feature = "x509")]
mod chain;

#[cfg(feature = "fido-u2f")]
mod fido_u2f;

#[cfg(feature = "packed")]
mod packed;

#[cfg(feature = "x509")]
mod statement;

#[cfg(feature = "tpm")]
mod tpm;

use alloc::vec::Vec;

use ident_base::{Digest, UnixTime};

use crate::authdata::AuthData;
use crate::cbor::Value;
use crate::error::{Error, ErrorKind};
use crate::policy::KeyEnforcement;
use crate::trust::{AttestationType, Format, TrustAnchor};

pub(crate) struct Statement<'a> {
    pub(crate) att_stmt: &'a Value<'a>,
    pub(crate) auth_data: &'a AuthData,
    pub(crate) auth_data_bytes: &'a [u8],
    pub(crate) client_data_hash: [u8; 32],
    pub(crate) android_key: KeyEnforcement,
}

impl Statement<'_> {
    fn signed(&self) -> Vec<u8> {
        [self.auth_data_bytes, &self.client_data_hash].concat()
    }
}

pub(crate) struct Verified {
    pub(crate) format: Format,
    pub(crate) kind: AttestationType,
    pub(crate) x5c: Vec<Vec<u8>>,
    pub(crate) chain: Vec<Digest>,
    pub(crate) sha1: bool,
}

const FORMATS: [(&str, bool); 6] = [
    ("none", cfg!(feature = "none")),
    ("packed", cfg!(feature = "packed")),
    ("tpm", cfg!(feature = "tpm")),
    ("android-key", cfg!(feature = "android-key")),
    ("apple", cfg!(feature = "apple")),
    ("fido-u2f", cfg!(feature = "fido-u2f")),
];

pub(crate) fn verify(fmt: &str, statement: &Statement<'_>) -> Result<Verified, Error> {
    among(&FORMATS, fmt, statement)
}

pub(crate) fn certificate(der: &[u8]) -> Result<Digest, Error> {
    #[cfg(feature = "x509")]
    return chain::Certificate::parse(der).map(|c| c.digest());
    #[cfg(not(feature = "x509"))]
    {
        let _ = der;
        Err(Error::new(ErrorKind::FormatDisabled))
    }
}

pub(crate) fn anchor(
    checked: &Verified,
    anchors: &[TrustAnchor],
    now: UnixTime,
) -> Result<Option<Digest>, Error> {
    #[cfg(feature = "x509")]
    {
        let dates = match checked.format {
            Format::AndroidKey => chain::LeafDates::Ignored,
            _ => chain::LeafDates::Checked,
        };
        let ders: Vec<&[u8]> = anchors.iter().map(|a| a.der.as_slice()).collect();
        Ok(match chain::walk(&checked.x5c, &ders, now, dates)? {
            chain::Walk::Anchored(_) if checked.sha1 => None,
            chain::Walk::Anchored(at) => anchors.get(at).map(TrustAnchor::digest),
            chain::Walk::Unanchored => None,
        })
    }
    #[cfg(not(feature = "x509"))]
    {
        let _ = (checked, anchors, now);
        Err(Error::new(ErrorKind::FormatDisabled))
    }
}

fn among(
    formats: &[(&str, bool)],
    fmt: &str,
    statement: &Statement<'_>,
) -> Result<Verified, Error> {
    match formats.iter().find(|(name, _)| *name == fmt) {
        None => Err(Error::new(ErrorKind::UnknownFormat)),
        Some((_, false)) => Err(Error::new(ErrorKind::FormatDisabled)),
        Some(("none", true)) => match statement.att_stmt {
            Value::Map(entries) if entries.is_empty() => Ok(Verified {
                format: Format::None,
                kind: AttestationType::None,
                x5c: Vec::new(),
                chain: Vec::new(),
                sha1: false,
            }),
            _ => Err(Error::new(ErrorKind::AttestationInvalid)),
        },
        #[cfg(feature = "packed")]
        Some(("packed", true)) => packed::verify(statement),
        #[cfg(feature = "tpm")]
        Some(("tpm", true)) => tpm::verify(statement),
        #[cfg(feature = "android-key")]
        Some(("android-key", true)) => android_key::verify(statement),
        #[cfg(feature = "apple")]
        Some(("apple", true)) => apple::verify(statement),
        #[cfg(feature = "fido-u2f")]
        Some(("fido-u2f", true)) => fido_u2f::verify(statement),
        Some((_, true)) => Err(Error::new(ErrorKind::AttestationInvalid)),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::{Statement, among};
    use crate::authdata::AuthData;
    use crate::cbor::Value;
    use crate::error::{Error, ErrorKind};
    use crate::policy::KeyEnforcement;
    use crate::testing::{auth_data, key};
    use crate::trust::AttestationType;

    fn check(fmt: &str, stmt: &Value<'_>) -> Result<Result<AttestationType, ErrorKind>, Error> {
        check_in(&[("none", true)], fmt, stmt)
    }

    fn check_in(
        formats: &[(&str, bool)],
        fmt: &str,
        stmt: &Value<'_>,
    ) -> Result<Result<AttestationType, ErrorKind>, Error> {
        let (_, cose, _) = key()?;
        let bytes = auth_data(&[0; 32], 0x41, 0, b"c", &cose);
        let parsed = AuthData::parse(&bytes)?;
        let statement = Statement {
            att_stmt: stmt,
            auth_data: &parsed,
            auth_data_bytes: &bytes,
            client_data_hash: [0; 32],
            android_key: KeyEnforcement::TrustedEnvironment,
        };
        Ok(among(formats, fmt, &statement)
            .map(|v| v.kind)
            .map_err(|e| e.kind()))
    }

    #[test]
    fn none_takes_the_empty_statement_and_formats_match_byte_for_byte() -> Result<(), Error> {
        let empty = Value::Map(vec![]);
        assert_eq!(check("none", &empty)?, Ok(AttestationType::None));
        assert_eq!(
            check("none", &Value::Map(vec![(Value::Unsigned(1), Value::Null)]))?,
            Err(ErrorKind::AttestationInvalid)
        );
        assert_eq!(
            check("none", &Value::Array(vec![]))?,
            Err(ErrorKind::AttestationInvalid)
        );
        for other in ["None", "NONE", "", "none ", "unknown"] {
            assert_eq!(
                check(other, &empty)?,
                Err(ErrorKind::UnknownFormat),
                "{other}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_format_whose_feature_is_off_is_disabled_not_unknown() -> Result<(), Error> {
        let empty = Value::Map(vec![]);
        let formats = [("none", false), ("packed", true)];
        assert_eq!(
            check_in(&formats, "none", &empty)?,
            Err(ErrorKind::FormatDisabled)
        );
        assert_eq!(
            check_in(&formats, "compound", &empty)?,
            Err(ErrorKind::UnknownFormat)
        );
        Ok(())
    }

    #[test]
    fn a_listed_format_with_no_procedure_is_refused() -> Result<(), Error> {
        let empty = Value::Map(vec![]);
        assert_eq!(
            check_in(&[("compound", true)], "compound", &empty)?,
            Err(ErrorKind::AttestationInvalid)
        );
        Ok(())
    }
}
