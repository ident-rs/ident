use core::fmt;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Malformed,
    TooLarge,
    OutOfRange,
    Corrupt,
    /// No input leads here.
    Internal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error(ErrorKind);

impl Error {
    pub(crate) const fn new(kind: ErrorKind) -> Self {
        Self(kind)
    }

    pub const fn kind(&self) -> ErrorKind {
        self.0
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self.0 {
            ErrorKind::Malformed => "malformed",
            ErrorKind::TooLarge => "too large",
            ErrorKind::OutOfRange => "out of range",
            ErrorKind::Corrupt => "corrupt",
            ErrorKind::Internal => "internal",
        };
        f.write_str(name)
    }
}

impl core::error::Error for Error {}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Refusal {
    Anonymous,
    StepUp,
    /// A fresh login with a passkey is asked for, and this is none.
    NoPasskey,
    Forbidden,
    /// The credentials did not log in; a host says no more than that.
    Rejected,
    /// The link, setup token or enrolment is no good; a host says no more than that.
    Gone,
    LastMethod,
    LastAdmin,
    Taken,
    Breached,
    /// The list of breached passwords could not be read.
    Unchecked,
    /// The hasher did not answer.
    Unavailable,
    Missing,
    Full,
    /// The target is no longer as the admin saw it.
    Changed,
    /// The store kept changing; ask again.
    Busy,
}
