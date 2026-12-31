use ident_base::{Entropy, RandCore};
use rand_core::UnwrapErr;

#[expect(
    clippy::disallowed_types,
    reason = "the Worker shell is where OS randomness is read"
)]
type Os = getrandom::SysRng;

pub(crate) type Source = RandCore<UnwrapErr<Os>>;

pub(crate) fn source() -> Source {
    RandCore::new(UnwrapErr(getrandom::SysRng))
}

/// A refused draw aborts the isolate.
pub fn os_entropy() -> impl Entropy {
    source()
}
