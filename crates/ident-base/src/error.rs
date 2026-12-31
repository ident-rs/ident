use core::fmt;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Malformed,
    Overlap,
    TooLarge,
    Empty,
    ScopeChanged,
    SpansDomains,
    WrongReceipt,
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

impl From<ErrorKind> for Error {
    fn from(kind: ErrorKind) -> Self {
        Self::new(kind)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            ErrorKind::Malformed => "malformed input",
            ErrorKind::Overlap => "key named twice in one effect or frame",
            ErrorKind::TooLarge => "input or effect exceeds its bound",
            ErrorKind::Empty => "effect or frame names no key",
            ErrorKind::ScopeChanged => "lift changes a key's scope",
            ErrorKind::SpansDomains => "effect spans transaction domains",
            ErrorKind::WrongReceipt => "receipt is for another effect",
        })
    }
}

impl core::error::Error for Error {}
