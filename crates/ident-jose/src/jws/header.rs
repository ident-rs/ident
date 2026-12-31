use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::vec::Vec;

use ident_base::b64url_decode;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::crit::refuse_crit;
use crate::json::{named, scan};
use crate::{Error, ErrorKind, Kid};

#[derive(Clone)]
pub(crate) struct Parsed {
    pub(crate) alg: Option<String>,
    pub(crate) kid: Option<Kid>,
    pub(crate) typ: Option<String>,
    pub(crate) cty: Option<String>,
}

#[derive(Default, Deserialize)]
struct Fields {
    #[serde(default, deserialize_with = "named")]
    alg: Option<String>,
    #[serde(default, deserialize_with = "named")]
    kid: Option<String>,
    #[serde(default, deserialize_with = "named")]
    typ: Option<String>,
    #[serde(default, deserialize_with = "named")]
    cty: Option<String>,
    #[serde(default, deserialize_with = "named")]
    crit: Option<Vec<String>>,
    #[serde(default, deserialize_with = "named")]
    b64: Option<IgnoredAny>,
}

fn read(json: &[u8]) -> Result<(Fields, BTreeSet<String>), Error> {
    scan(json)?;
    let fields = serde_json::from_slice(json).map_err(|_| ErrorKind::Malformed)?;
    let names: BTreeMap<String, IgnoredAny> =
        serde_json::from_slice(json).map_err(|_| ErrorKind::Malformed)?;
    Ok((fields, names.into_keys().collect()))
}

impl Parsed {
    pub(crate) fn supported(&self) -> Result<(), Error> {
        #[cfg(not(feature = "es512"))]
        if self.alg.as_deref() == Some("ES512") {
            return Err(ErrorKind::UnsupportedAlg.into());
        }
        #[cfg(not(feature = "ml-dsa"))]
        if self.alg.as_deref() == Some("ML-DSA-65") {
            return Err(ErrorKind::UnsupportedAlg.into());
        }
        Ok(())
    }

    pub(crate) fn parse(protected: &str, unprotected: Option<&str>) -> Result<Self, Error> {
        let (first, held) = match protected {
            "" => Default::default(),
            text => read(&b64url_decode(text).map_err(|_| ErrorKind::Malformed)?)?,
        };
        let (second, other) = unprotected
            .map(|text| read(text.as_bytes()))
            .transpose()?
            .unwrap_or_default();
        if held.intersection(&other).next().is_some() {
            return Err(ErrorKind::DuplicateMember.into());
        }
        if first.b64.is_some() || second.b64.is_some() {
            return Err(ErrorKind::Malformed.into());
        }
        refuse_crit(first.crit.as_deref(), &held, second.crit.is_some())?;
        let kid = first.kid.or(second.kid);
        let alg = first.alg.or(second.alg).ok_or(ErrorKind::Malformed)?;
        Ok(Self {
            alg: Some(alg),
            kid: kid.and_then(|kid| Kid::new(&kid).ok()),
            typ: first.typ,
            cty: first.cty,
        })
    }
}
