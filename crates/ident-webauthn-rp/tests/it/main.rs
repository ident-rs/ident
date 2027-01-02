#[cfg(feature = "x509")]
#[path = "../support/attested.rs"]
mod attested;
#[path = "../support/browser.rs"]
mod browser;
#[path = "../support/ceremony.rs"]
mod ceremony;
#[cfg(feature = "serde")]
#[path = "../support/finish.rs"]
mod finish;
mod golden;
#[path = "../support/hex.rs"]
mod hex;
#[cfg(feature = "serde")]
mod json;
#[cfg(feature = "serde")]
mod json_options;
#[path = "../support/assertion.rs"]
mod oracle_assertion;
#[path = "../support/attestation_object.rs"]
mod oracle_attestation_object;
#[cfg(feature = "serde")]
#[path = "../support/creation_json.rs"]
mod oracle_creation_json;
#[path = "../support/limits.rs"]
mod oracle_limits;
#[path = "../support/none.rs"]
mod oracle_none;
#[cfg(feature = "serde")]
#[path = "../support/options_json.rs"]
mod oracle_options_json;
#[path = "../support/origins.rs"]
mod oracle_origins;
#[path = "../support/registration.rs"]
mod oracle_registration;
#[cfg(feature = "serde")]
#[path = "../support/response_json.rs"]
mod oracle_response_json;
#[cfg(feature = "serde")]
#[path = "../support/signal_json.rs"]
mod oracle_signal_json;
#[path = "../support/refusal.rs"]
mod refusal;
#[path = "../support/rig.rs"]
mod rig;
mod row_assertion_none_es256;
mod row_derived;
mod row_extensions;
mod row_fido_conformance;
#[cfg(feature = "ml-dsa")]
mod row_mldsa;
mod row_race;
#[cfg(all(
    feature = "android-key",
    feature = "apple",
    feature = "fido-u2f",
    feature = "packed",
    feature = "tpm"
))]
mod row_recorded;
mod row_roundtrip;
#[cfg(feature = "x509")]
mod row_w3c_attestation_root;
#[cfg(any(
    feature = "android-key",
    feature = "apple",
    feature = "fido-u2f",
    feature = "tpm"
))]
mod row_w3c_formats;
mod row_w3c_none;
#[cfg(feature = "packed")]
mod row_w3c_packed;
#[path = "../support/w3c.rs"]
mod w3c;
