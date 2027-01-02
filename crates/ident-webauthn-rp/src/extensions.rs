//! WebAuthn Level 3 extensions (L3 10).
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use ident_base::{Secret, SecretBytes};

use crate::cbor::{Order, Value, decode};
use crate::error::{Error, ErrorKind};
use crate::policy::UnsolicitedExtensions;
use crate::record::CredentialId;
use crate::{MAX_APP_ID, MAX_PRF_SALT};

/// A FIDO AppID (L3 10.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppId(pub(crate) String);

impl AppId {
    pub fn parse(text: &str) -> Result<Self, Error> {
        if text.len() > MAX_APP_ID {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let malformed = Error::new(ErrorKind::Malformed);
        let rest = text.strip_prefix("https://").ok_or(malformed)?;
        if rest.is_empty() || rest.contains('#') || rest.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(malformed);
        }
        let end = rest.find(['/', '?']).unwrap_or(rest.len());
        let authority = rest.get(..end).ok_or(malformed)?;
        if authority.is_empty() || authority.contains('@') {
            return Err(malformed);
        }
        let (host, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        let label = |l: &str| {
            (1..=63).contains(&l.len())
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        };
        let numeric_tld = host
            .rsplit('.')
            .next()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
        if !host.split('.').all(label) || numeric_tld {
            return Err(malformed);
        }
        if let Some(port) = port {
            let digits = !port.is_empty()
                && !port.starts_with('0')
                && port.bytes().all(|b| b.is_ascii_digit());
            if !digits || port.parse::<u16>().ok().is_none() {
                return Err(malformed);
            }
        }
        Ok(Self(text.to_string()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// PRF salts (L3 10.1.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrfEval {
    pub(crate) first: Vec<u8>,
    pub(crate) second: Option<Vec<u8>>,
}

impl PrfEval {
    pub fn new(first: &[u8]) -> Result<Self, Error> {
        if first.len() > MAX_PRF_SALT {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        Ok(Self {
            first: first.to_vec(),
            second: None,
        })
    }

    pub fn with_second(mut self, second: &[u8]) -> Result<Self, Error> {
        if second.len() > MAX_PRF_SALT {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        self.second = Some(second.to_vec());
        Ok(self)
    }

    pub fn first(&self) -> &[u8] {
        &self.first
    }

    pub fn second(&self) -> Option<&[u8]> {
        self.second.as_deref()
    }

    pub(crate) fn check_bounds(&self) -> Result<(), Error> {
        if self.first.len() > MAX_PRF_SALT
            || self.second.as_ref().is_some_and(|s| s.len() > MAX_PRF_SALT)
        {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        Ok(())
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PrfRequest {
    Enable,
    Eval(PrfEval),
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LargeBlobOp {
    Read,
    Write(Vec<u8>),
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LargeBlobRequest {
    Required,
    Preferred,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Discoverability {
    NotRequested,
    Unreported,
    Discoverable,
    NonDiscoverable,
}

#[non_exhaustive]
#[derive(Debug)]
pub enum PrfResult {
    NotRequested,
    Unreported,
    NotEnabled,
    Enabled,
    Evaluated(PrfOutputs),
}

#[derive(Debug)]
pub struct PrfOutputs {
    pub(crate) first: Secret<32>,
    pub(crate) second: Option<Secret<32>>,
}

impl PrfOutputs {
    pub fn first(&self) -> &Secret<32> {
        &self.first
    }

    pub fn second(&self) -> Option<&Secret<32>> {
        self.second.as_ref()
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LargeBlobSupport {
    NotRequested,
    Unreported,
    Supported,
    Unsupported,
}

#[non_exhaustive]
#[derive(Debug)]
pub enum LargeBlobOutcome {
    NotRequested,
    Unreported,
    Read(SecretBytes),
    Written,
    NotDone,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppIdUsed {
    Used,
    NotUsed,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct RegistrationExtensions {
    pub(crate) cred_props: bool,
    pub(crate) prf: Option<PrfRequest>,
    pub(crate) large_blob: Option<LargeBlobRequest>,
    pub(crate) app_id_exclude: Option<AppId>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct AuthenticationExtensions {
    pub(crate) app_id: Option<AppId>,
    pub(crate) prf: Option<PrfEval>,
    pub(crate) prf_by_credential: Vec<(CredentialId, PrfEval)>,
    pub(crate) large_blob: Option<LargeBlobOp>,
}

#[derive(Default)]
pub(crate) struct ClientOutputs {
    pub(crate) app_id: Option<bool>,
    pub(crate) app_id_exclude: Option<bool>,
    pub(crate) cred_props_seen: bool,
    pub(crate) cred_props_rk: Option<bool>,
    pub(crate) prf_seen: bool,
    pub(crate) prf_enabled: Option<bool>,
    pub(crate) prf_first: Option<[u8; 32]>,
    pub(crate) prf_second: Option<[u8; 32]>,
    pub(crate) large_blob_seen: bool,
    pub(crate) large_blob_supported: Option<bool>,
    pub(crate) large_blob_blob: Option<Vec<u8>>,
    pub(crate) large_blob_written: Option<bool>,
    pub(crate) unsolicited: Vec<String>,
}

impl fmt::Debug for ClientOutputs {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientOutputs").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub(crate) struct RegistrationOutputs {
    pub(crate) discoverability: Discoverability,
    pub(crate) prf: PrfResult,
    pub(crate) large_blob: LargeBlobSupport,
}

#[derive(Debug)]
pub(crate) struct AuthenticationOutputs {
    pub(crate) app_id: AppIdUsed,
    pub(crate) prf: PrfResult,
    pub(crate) large_blob: LargeBlobOutcome,
}

fn check_auth_extensions(
    raw: Option<&[u8]>,
    allow_prf: bool,
    allow_large_blob: bool,
    unsolicited: UnsolicitedExtensions,
) -> Result<(), ErrorKind> {
    let Some(bytes) = raw else {
        return Ok(());
    };
    if unsolicited != UnsolicitedExtensions::Reject {
        return Ok(());
    }
    if !allow_prf && !allow_large_blob {
        return Err(ErrorKind::Extension);
    }
    let Value::Map(entries) = decode(bytes, Order::Canonical).map_err(|_| ErrorKind::Malformed)?
    else {
        return Err(ErrorKind::Malformed);
    };
    for (key, _) in entries {
        let Value::Text(name) = key else {
            return Err(ErrorKind::Extension);
        };
        let allowed = match name {
            "hmac-secret" | "hmac-secret-mc" => allow_prf,
            "largeBlobKey" => allow_large_blob,
            _ => false,
        };
        if !allowed {
            return Err(ErrorKind::Extension);
        }
    }
    Ok(())
}

pub(crate) fn verify_registration(
    requested: &RegistrationExtensions,
    client: &ClientOutputs,
    auth_extensions: Option<&[u8]>,
    unsolicited: UnsolicitedExtensions,
) -> Result<RegistrationOutputs, ErrorKind> {
    check_auth_extensions(
        auth_extensions,
        requested.prf.is_some(),
        requested.large_blob.is_some(),
        unsolicited,
    )?;
    if unsolicited == UnsolicitedExtensions::Reject {
        let unasked = !client.unsolicited.is_empty()
            || client.app_id.is_some()
            || (client.app_id_exclude.is_some() && requested.app_id_exclude.is_none())
            || (client.cred_props_seen && !requested.cred_props)
            || (client.prf_seen && requested.prf.is_none())
            || (client.large_blob_seen && requested.large_blob.is_none());
        if unasked {
            return Err(ErrorKind::Extension);
        }
    }

    let discoverability = if !requested.cred_props {
        Discoverability::NotRequested
    } else {
        match client.cred_props_rk {
            Some(true) => Discoverability::Discoverable,
            Some(false) => Discoverability::NonDiscoverable,
            None => Discoverability::Unreported,
        }
    };

    let prf = match &requested.prf {
        None => PrfResult::NotRequested,
        Some(req) => {
            if client.prf_second.is_some() && client.prf_first.is_none() {
                return Err(ErrorKind::Extension);
            }
            if client.prf_enabled == Some(false) && client.prf_first.is_some() {
                return Err(ErrorKind::Extension);
            }
            match req {
                PrfRequest::Enable => {
                    if client.prf_first.is_some() || client.prf_second.is_some() {
                        return Err(ErrorKind::Extension);
                    }
                    match client.prf_enabled {
                        Some(true) => PrfResult::Enabled,
                        Some(false) => PrfResult::NotEnabled,
                        None => PrfResult::Unreported,
                    }
                }
                PrfRequest::Eval(eval) => {
                    if client.prf_second.is_some() && eval.second.is_none() {
                        return Err(ErrorKind::Extension);
                    }
                    if let Some(first) = client.prf_first {
                        PrfResult::Evaluated(PrfOutputs {
                            first: Secret::new(first),
                            second: client.prf_second.map(Secret::new),
                        })
                    } else {
                        match client.prf_enabled {
                            Some(true) => PrfResult::Enabled,
                            Some(false) => PrfResult::NotEnabled,
                            None => PrfResult::Unreported,
                        }
                    }
                }
            }
        }
    };

    let large_blob = match requested.large_blob {
        None => LargeBlobSupport::NotRequested,
        Some(req) => {
            if client.large_blob_blob.is_some() || client.large_blob_written.is_some() {
                return Err(ErrorKind::Extension);
            }
            match client.large_blob_supported {
                Some(true) => LargeBlobSupport::Supported,
                Some(false) => {
                    if req == LargeBlobRequest::Required {
                        return Err(ErrorKind::Extension);
                    }
                    LargeBlobSupport::Unsupported
                }
                None => LargeBlobSupport::Unreported,
            }
        }
    };

    Ok(RegistrationOutputs {
        discoverability,
        prf,
        large_blob,
    })
}

pub(crate) fn verify_authentication(
    requested: &AuthenticationExtensions,
    credential_id: &CredentialId,
    client: &ClientOutputs,
    auth_extensions: Option<&[u8]>,
    unsolicited: UnsolicitedExtensions,
) -> Result<AuthenticationOutputs, ErrorKind> {
    let effective_prf = requested
        .prf_by_credential
        .iter()
        .find(|(id, _)| id == credential_id)
        .map(|(_, eval)| eval)
        .or(requested.prf.as_ref());

    check_auth_extensions(
        auth_extensions,
        effective_prf.is_some(),
        requested.large_blob.is_some(),
        unsolicited,
    )?;

    if requested.app_id.is_none() && client.app_id == Some(true) {
        return Err(ErrorKind::Extension);
    }

    if unsolicited == UnsolicitedExtensions::Reject {
        let unasked = !client.unsolicited.is_empty()
            || client.cred_props_seen
            || client.app_id_exclude.is_some()
            || (client.app_id.is_some() && requested.app_id.is_none())
            || (client.prf_seen && effective_prf.is_none())
            || (client.large_blob_seen && requested.large_blob.is_none());
        if unasked {
            return Err(ErrorKind::Extension);
        }
    }

    let app_id = if requested.app_id.is_some() && client.app_id == Some(true) {
        AppIdUsed::Used
    } else {
        AppIdUsed::NotUsed
    };

    let prf = match effective_prf {
        None => PrfResult::NotRequested,
        Some(eval) => {
            if client.prf_second.is_some() && client.prf_first.is_none() {
                return Err(ErrorKind::Extension);
            }
            if client.prf_second.is_some() && eval.second.is_none() {
                return Err(ErrorKind::Extension);
            }
            if client.prf_enabled.is_some() {
                return Err(ErrorKind::Extension);
            }
            if let Some(first) = client.prf_first {
                PrfResult::Evaluated(PrfOutputs {
                    first: Secret::new(first),
                    second: client.prf_second.map(Secret::new),
                })
            } else {
                PrfResult::Unreported
            }
        }
    };

    let large_blob = match &requested.large_blob {
        None => LargeBlobOutcome::NotRequested,
        Some(op) => {
            if client.large_blob_supported.is_some() {
                return Err(ErrorKind::Extension);
            }
            match op {
                LargeBlobOp::Read => {
                    if client.large_blob_written.is_some() {
                        return Err(ErrorKind::Extension);
                    }
                    if let Some(blob) = &client.large_blob_blob {
                        LargeBlobOutcome::Read(SecretBytes::new(blob.clone()))
                    } else if client.large_blob_seen {
                        LargeBlobOutcome::NotDone
                    } else {
                        LargeBlobOutcome::Unreported
                    }
                }
                LargeBlobOp::Write(_) => {
                    if client.large_blob_blob.is_some() {
                        return Err(ErrorKind::Extension);
                    }
                    match client.large_blob_written {
                        Some(true) => LargeBlobOutcome::Written,
                        Some(false) => LargeBlobOutcome::NotDone,
                        None => LargeBlobOutcome::Unreported,
                    }
                }
            }
        }
    };

    Ok(AuthenticationOutputs {
        app_id,
        prf,
        large_blob,
    })
}

#[cfg(test)]
mod tests {
    use super::{AppId, PrfEval};
    use crate::error::ErrorKind;
    use crate::{MAX_APP_ID, MAX_PRF_SALT};

    fn kind<T>(r: Result<T, crate::error::Error>) -> Option<ErrorKind> {
        r.err().map(|e| e.kind())
    }

    #[test]
    fn app_id_keeps_case_and_refuses_fragments_or_other_schemes() {
        for good in [
            "https://example.org",
            "https://example.org/app-id.json",
            "https://example.org:8443/a/b?q=1",
            "https://EXAMPLE.org/App",
        ] {
            assert_eq!(AppId::parse(good).as_ref().map(AppId::as_str), Ok(good));
        }
        for bad in [
            "",
            "https://",
            "https:///path",
            "https://user@example.org/app",
            "https://example.org:0/app",
            "https://example.org:08443/app",
            "https://example.org:65536/app",
            "https://example.org/app#",
            "https://example.org/app#frag",
            "https://example.org/app with space",
            "http://example.org/app",
            "ftp://example.org/app",
            "example.org/app",
            "https://127.0.0.1/app",
            "android:apk-key-hash:AZaz09-_AZaz09-_AZaz09-_AZaz09-_AZaz09-_AZA",
        ] {
            assert_eq!(kind(AppId::parse(bad)), Some(ErrorKind::Malformed), "{bad}");
        }
        let prefix = "https://example.org/";
        let at_bound = alloc::format!("{prefix}{}", "a".repeat(MAX_APP_ID - prefix.len()));
        assert_eq!(
            AppId::parse(&at_bound).map(|a| a.as_str().len()),
            Ok(MAX_APP_ID)
        );
        let one_past = alloc::format!("{at_bound}a");
        assert_eq!(kind(AppId::parse(&one_past)), Some(ErrorKind::TooLarge));
    }

    #[test]
    fn prf_salts_are_bounded() -> Result<(), crate::error::Error> {
        let eval = PrfEval::new(&[1; MAX_PRF_SALT])?.with_second(&[2; MAX_PRF_SALT])?;
        assert_eq!(eval.first().len(), MAX_PRF_SALT);
        assert_eq!(eval.second().map(<[u8]>::len), Some(MAX_PRF_SALT));
        assert_eq!(
            kind(PrfEval::new(&[1; MAX_PRF_SALT + 1])),
            Some(ErrorKind::TooLarge)
        );
        assert_eq!(
            kind(PrfEval::new(&[1])?.with_second(&[2; MAX_PRF_SALT + 1])),
            Some(ErrorKind::TooLarge)
        );
        Ok(())
    }
}
