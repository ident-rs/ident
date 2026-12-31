#![no_std]

extern crate alloc;

mod inprocess;

use core::fmt;

use ident_factor::ErrorKind;

pub use inprocess::{
    Kept, Minimum, NewPassword, Password, Peppers, Presented, login_verify, password_hash,
    password_rehash,
};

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

impl From<ident_factor::Error> for Error {
    fn from(e: ident_factor::Error) -> Self {
        Self::new(e.kind())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            ErrorKind::TooLarge => "password exceeds its bound",
            ErrorKind::PasswordLength => "password length outside its bounds",
            ErrorKind::OutOfRange => "two peppers share an id",
            ErrorKind::Unsupported => "unsupported password hash",
            ErrorKind::OutOfMemory => "password hash memory unavailable",
            _ => "password login failed",
        })
    }
}

impl core::error::Error for Error {}
