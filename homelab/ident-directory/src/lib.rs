//! Minimal LDAPv3 and RADIUS sidecar helper for ident.
//!
//! Enforces ident's multi-factor invariant: every bind or RADIUS request must
//! carry a password + TOTP pair or a scoped, validly signed application token.
//! Bare passwords are never accepted.

#![forbid(unsafe_code)]

pub mod auth;
pub mod ber;
pub mod ldap;
mod md5;
pub mod radius;
pub mod server;

use core::fmt;

/// Error kind returned by protocol codecs and authentication handlers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Malformed,
    TooLarge,
    Unsupported,
    DepthExceeded,
    InvalidCredentials,
    Throttled,
    Io,
}

/// Error returned by `ident-directory`. Contains no secret bytes or raw input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            ErrorKind::Malformed => "malformed directory message",
            ErrorKind::TooLarge => "directory message exceeds its bound",
            ErrorKind::Unsupported => "unsupported directory feature",
            ErrorKind::DepthExceeded => "directory message nesting exceeds its bound",
            ErrorKind::InvalidCredentials => "invalid credentials",
            ErrorKind::Throttled => "authentication throttled",
            ErrorKind::Io => "directory I/O error",
        })
    }
}

impl std::error::Error for Error {}
