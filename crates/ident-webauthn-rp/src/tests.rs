mod canonical;
#[allow(dead_code, reason = "each test program uses some of the readers")]
#[path = "../tests/support/hex.rs"]
pub(crate) mod hex;
mod oracle_cbor;
mod oracle_client_data;
mod oracle_cose;
mod prop_cbor;
#[path = "../tests/support/refusal.rs"]
mod refusal;
mod row_cbor;
mod row_client_data;
mod row_cose;
mod row_derived;
#[cfg(feature = "ml-dsa")]
mod row_mldsa;
