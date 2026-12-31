//! The ceremonies of a WebAuthn Level 3 relying party.
#![cfg_attr(not(test), no_std)]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(test)]
extern crate self as ident_webauthn_rp;

mod attestation;

mod authdata;

mod cbor;

mod client_data;

mod cose;

mod error;

mod extensions;

mod json;

mod options;

mod policy;

mod record;

mod response;

mod trust;

mod verify;

#[cfg(test)]
mod testing;

#[cfg(test)]
mod tests;

pub use cose::CoseAlgorithm;

pub use error::{Error, ErrorKind, SpecStep};

pub use extensions::{
    AppId, AppIdUsed, Discoverability, LargeBlobOp, LargeBlobOutcome, LargeBlobRequest,
    LargeBlobSupport, PrfEval, PrfOutputs, PrfRequest, PrfResult,
};

pub use json::{RelatedOrigins, Signal, SignalOptions};

pub use options::{
    Allow, Attachment, AuthenticationOptions, Conveyance, CreationOptions, CredentialDescriptor,
    DisplayName, Hint, Mediation, RegistrationOptions, RequestOptions, Requirement, ResidentKey,
    Timeout, Transport, UserEntity, UserHandle, UserName,
};

pub use policy::{
    CounterPolicy, CrossOrigin, KeyEnforcement, Origin, RelyingParty, RelyingPartyBuilder, RpId,
    TrustPolicy, UnsolicitedExtensions,
};

pub use record::{
    Aaguid, AuthenticationCeremony, Credential, CredentialId, Key, Record, RegistrationCeremony,
};

pub use response::{AuthenticationResponse, Lookup, RegistrationResponse};

pub use trust::{
    Attestation, AttestationType, Format, Trust, TrustAnchor, TrustDecision, TrustQuery,
    TrustSource, certificate_digest,
};

pub use verify::{
    Assertion, AssertionVerification, Backup, BackupState, Counter, Registered, UserVerification,
};

/// A verdict held until its effect commits.
pub type Pending<T> = ident_base::Pending<T, Key, Record>;

pub type Effect = ident_base::Effect<Key, Record>;

pub type Verdict<T> = Pending<Result<T, Error>>;

/// In bytes (L3 7.1 step 25).
pub const MAX_CREDENTIAL_ID: usize = 1023;

/// In bytes (L3 5.4.3).
pub const MAX_USER_HANDLE: usize = 64;

pub const MAX_RP_ID: usize = 253;

pub const MAX_NAME: usize = 256;

pub const MAX_CLIENT_DATA_JSON: usize = 16_384;

pub const MAX_CLIENT_DATA_DEPTH: usize = 8;

pub const MAX_ATTESTATION_OBJECT: usize = 65_536;

pub const MAX_AUTHENTICATOR_DATA: usize = 16_384;

pub const MAX_SIGNATURE: usize = 1_024;

/// In bytes (RFC 9964 Table 1).
pub const MAX_MLDSA_SIGNATURE: usize = 4_627;

pub const MAX_CBOR_DEPTH: usize = 16;

pub const MAX_CBOR_ITEMS: usize = 1_024;

pub const MAX_X5C: usize = 8;

pub const MAX_CERTIFICATE: usize = 8_192;

pub const MAX_LISTED_CREDENTIALS: usize = 64;

/// Top origins included.
pub const MAX_ORIGINS: usize = 32;

pub const MAX_APP_ID: usize = 2_048;

pub const MAX_PRF_SALT: usize = 256;

pub const MIN_RSA_BITS: usize = 2_048;

pub const MAX_RSA_BITS: usize = 4_096;

pub const MAX_LARGE_BLOB: usize = 65_536;

pub const MAX_RECORD: usize = 8_192;

/// Of a ceremony (L3 15.1).
pub const MAX_TIMEOUT_SECS: u32 = 600;
