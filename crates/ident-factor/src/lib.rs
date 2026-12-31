//! Only `otp`, `password`, `pepper` and `recovery` read secret bytes.
#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

mod login;
mod otp;
mod password;
mod pepper;
mod recovery;
mod store;
mod throttle;
mod verdict;

use alloc::vec::Vec;
use core::fmt;

use ident_base::SecretBytes;

pub use login::{Held, LoginMatch, login_settle};
pub use otp::{Digits, OtpAlg, OtpCode, OtpKey, OtpMatch, Period, Skew, Totp, TotpStep};
pub use password::{
    Cost, Lanes, Memory, NewHash, Passes, PasswordMatch, Phc, Recipe, Rehash, password_tag,
};
pub use pepper::{Pepper, PepperId};
pub use recovery::{
    RecoveryCode, RecoveryCount, RecoveryHash, RecoveryMatch, recovery_generate, recovery_verify,
};
pub use store::{Effect, Key, Pending, Record, Rejected};
pub use throttle::{Attempts, Backoff, Cap, Closed, FreeAttempts, Permit, Throttle, Wait};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Malformed,
    TooLarge,
    Unsupported,
    WeakCost,
    WeakKey,
    PasswordLength,
    OutOfRange,
    OutOfMemory,
    /// Entropy repeated.
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    pub(crate) const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            ErrorKind::Malformed => "input is not in its stated form",
            ErrorKind::TooLarge => "input exceeds its bound",
            ErrorKind::Unsupported => "unsupported password hash",
            ErrorKind::WeakCost => "password hash cost below the floor",
            ErrorKind::WeakKey => "OTP key too short",
            ErrorKind::PasswordLength => "password length outside its bounds",
            ErrorKind::OutOfRange => "parameter out of range",
            ErrorKind::OutOfMemory => "password hash memory unavailable",
            ErrorKind::Internal => "effect exceeds its bound",
        })
    }
}

impl core::error::Error for Error {}

// wrapped before it is judged, so that a refused key is wiped too
pub(crate) fn bounded_key(key: Vec<u8>, least: usize) -> Result<SecretBytes, Error> {
    let len = key.len();
    let key = SecretBytes::new(key);
    match len {
        _ if len < least => Err(Error::new(ErrorKind::WeakKey)),
        0..=64 => Ok(key),
        _ => Err(Error::new(ErrorKind::TooLarge)),
    }
}
