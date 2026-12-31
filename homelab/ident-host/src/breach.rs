use ident_accounts::BreachReply;

use crate::OutboundError;

pub const MAX_RANGE_BYTES: usize = 262_144;

pub(crate) fn reply(answer: &Result<Vec<u8>, OutboundError>) -> BreachReply<'_> {
    match answer {
        Ok(body) if body.len() <= MAX_RANGE_BYTES => BreachReply::Range(body),
        _ => BreachReply::Unavailable,
    }
}
