//! Minimal LDAPv3/LDAPS and RADIUS/EAP-TLS sidecar helper for ident.
//!
//! Supports IEEE 802.1X EAP-TLS (RFC 5216 and RFC 9190) with dynamic VLAN
//! assignment (RFC 3580), MS-MPPE key derivation (RFC 2548), optional MAC Auth
//! Bypass allowlists, native LDAPS, remote roster syncing with an atomic disk
//! cache, and legacy LDAP/RADIUS PAP binds requiring password + TOTP or a
//! scoped application token.

#![forbid(unsafe_code)]

pub mod auth;
pub mod ber;
pub mod cli;
pub mod eap_tls;
pub mod ldap;
mod md5;
pub mod radius;
pub mod server;
pub mod sync;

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
