#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod b64url;
mod effect;
mod entropy;
mod error;
mod secret;
mod serve;
mod store;
#[cfg(test)]
mod testing;
mod time;
mod wire;

pub use b64url::{MAX_B64URL_TEXT, b64url_decode, b64url_encode};
pub use effect::{
    Builder, Conflict, Effect, EffectId, Failure, Guard, MAX_EFFECT_SIZE, Pending, Receipt,
};
pub use entropy::Entropy;
#[cfg(feature = "rand_core")]
pub use entropy::RandCore;
pub use error::{Error, ErrorKind};
pub use secret::{BrowserBinding, Digest, Secret, SecretBytes};
pub use serve::{ServeError, serve_apply, serve_list, serve_load, serve_purge};
pub use store::{
    List, Purge, REAPPLY, REDECIDE, Retry, Row, Rows, Scope, Slot, Store, StoreKey, Version,
};
pub use time::UnixTime;
pub use wire::{
    After, Codec, Listed, Load, MAX_FRAME_BYTES, MAX_KEY_BYTES, MAX_LOAD_KEYS, MAX_PAGE_BYTES,
    MAX_RECORD_BYTES, Outcome, PURGE_FRAME, PURGED_FRAME, Page, WIRE_VERSION, outcome_answer,
    page_answer, purged_answer, rows_answer,
};
