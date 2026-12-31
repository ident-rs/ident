use getrandom::rand_core::UnwrapErr;
use ident_base::RandCore;

#[expect(
    clippy::disallowed_types,
    reason = "this binary is a shell: it is where OS randomness enters"
)]
pub(crate) type Source = RandCore<UnwrapErr<getrandom::SysRng>>;

pub(crate) fn source() -> Source {
    RandCore::new(UnwrapErr(getrandom::SysRng))
}
