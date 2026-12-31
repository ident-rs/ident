use ident_base::Digest;

use crate::error::ErrorCode;

/// RFC 7636 4.2 to 4.4.1.
pub(crate) fn challenge(
    method: Option<&str>,
    challenge: Option<&str>,
) -> Result<Option<Digest>, ErrorCode> {
    match (method, challenge) {
        (None, None) => Ok(None),
        (Some("S256"), Some(text)) => Digest::from_b64url(text)
            .map(Some)
            .map_err(|_| ErrorCode::InvalidRequest),
        _ => Err(ErrorCode::InvalidRequest),
    }
}
