use alloc::collections::BTreeSet;
use alloc::string::String;

use crate::{Error, ErrorKind};

// RFC 7515 4.1, RFC 7516 4.1, RFC 7518 4, RFC 7797
const REGISTERED: [&str; 22] = [
    "alg", "jku", "jwk", "kid", "x5u", "x5c", "x5t", "x5t#S256", "typ", "cty", "crit", "b64",
    "enc", "zip", "epk", "apu", "apv", "iv", "tag", "p2s", "p2c", "ppt",
];

// RFC 7515 4.1.11
pub(crate) fn refuse_crit(
    protected: Option<&[String]>,
    protected_names: &BTreeSet<String>,
    unprotected: bool,
) -> Result<(), Error> {
    if unprotected {
        return Err(ErrorKind::Malformed.into());
    }
    let Some(crit) = protected else {
        return Ok(());
    };
    let usable = !crit.is_empty()
        && crit
            .iter()
            .all(|name| !REGISTERED.contains(&name.as_str()) && protected_names.contains(name));
    Err(if usable {
        ErrorKind::CriticalHeader
    } else {
        ErrorKind::Malformed
    }
    .into())
}
