use crate::{Error, ErrorKind};

/// The `typ` of a kind of token (RFC 8725 3.11).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Typ {
    Explicit(&'static str),
    /// This media type; `JWT` or none is read too.
    Transitional(&'static str),
    /// `JWT` or none: only issuer, audience and claims tell the kind apart.
    Generic,
}

const PREFIX: &[u8] = b"application/";

impl Typ {
    /// RFC 9068 4.
    pub const ACCESS_TOKEN: Self = Self::Explicit("at+jwt");

    /// RFC 10070 4.
    pub const CLIENT_AUTHENTICATION: Self = Self::Transitional("client-authentication+jwt");

    pub(crate) fn issued(self) -> Result<&'static str, Error> {
        match self {
            Self::Explicit(typ) | Self::Transitional(typ) if names_a_kind(typ) => Ok(typ),
            Self::Explicit(_) | Self::Transitional(_) => Err(ErrorKind::Type.into()),
            Self::Generic => Ok("JWT"),
        }
    }

    pub(crate) fn accepts(self, typ: Option<&str>) -> bool {
        match (self, typ) {
            (Self::Explicit(_), None) => false,
            (Self::Explicit(want), Some(typ)) => same_media_type(typ, want),
            (Self::Transitional(want), Some(typ)) => {
                same_media_type(typ, want) || same_media_type(typ, "jwt")
            }
            (Self::Generic, Some(typ)) => same_media_type(typ, "jwt"),
            (Self::Transitional(_) | Self::Generic, None) => true,
        }
    }
}

fn names_a_kind(typ: &str) -> bool {
    !typ.is_empty()
        && !typ.chars().any(char::is_uppercase)
        && short(typ).len() == typ.len()
        && typ != "jwt"
}

// RFC 7515 4.1.9
pub(crate) fn same_media_type(a: &str, b: &str) -> bool {
    short(a).eq_ignore_ascii_case(short(b))
}

fn short(typ: &str) -> &[u8] {
    match typ.as_bytes().split_at_checked(PREFIX.len()) {
        Some((head, rest)) if head.eq_ignore_ascii_case(PREFIX) => rest,
        _ => typ.as_bytes(),
    }
}
