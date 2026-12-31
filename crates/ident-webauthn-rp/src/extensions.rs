//! Not built: no public function takes or returns these types yet.
use alloc::string::String;
use alloc::vec::Vec;

use ident_base::{Secret, SecretBytes};

use crate::record::CredentialId;

/// A FIDO AppID (L3 10.1.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppId(pub(crate) String);

/// PRF salts (L3 10.1.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrfEval {
    pub(crate) first: Vec<u8>,
    pub(crate) second: Option<Vec<u8>>,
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
#[expect(dead_code, reason = "read by the accessors of the extensions")]
pub struct PrfOutputs {
    pub(crate) first: Secret<32>,
    pub(crate) second: Option<Secret<32>>,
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

#[derive(Debug, Default)]
#[expect(dead_code, reason = "read by the extension processing")]
pub(crate) struct ClientOutputs {
    pub(crate) app_id: Option<bool>,
    pub(crate) cred_props_rk: Option<bool>,
    pub(crate) prf_enabled: Option<bool>,
    pub(crate) prf_first: Option<SecretBytes>,
    pub(crate) prf_second: Option<SecretBytes>,
    pub(crate) large_blob_supported: Option<bool>,
    pub(crate) large_blob_blob: Option<SecretBytes>,
    pub(crate) large_blob_written: Option<bool>,
    pub(crate) unsolicited: Vec<String>,
}

#[derive(Debug)]
#[expect(dead_code, reason = "read by the accessors of the extensions")]
pub(crate) struct RegistrationOutputs {
    pub(crate) discoverability: Discoverability,
    pub(crate) prf: PrfResult,
    pub(crate) large_blob: LargeBlobSupport,
}

#[derive(Debug)]
#[expect(dead_code, reason = "read by the accessors of the extensions")]
pub(crate) struct AuthenticationOutputs {
    pub(crate) app_id: AppIdUsed,
    pub(crate) prf: PrfResult,
    pub(crate) large_blob: LargeBlobOutcome,
}
