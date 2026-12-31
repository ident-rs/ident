use ident_base::{Effect, Row, Store, UnixTime};
use ident_factor::{
    Attempts, Backoff, Cap, FreeAttempts, Key, Pepper, PepperId, Permit, Record, Throttle, Wait,
};
use ident_password_inprocess::Peppers;
use ident_testkit::MemStore;

pub(crate) type Mem = MemStore<Key, Record>;

pub(crate) fn applied(
    store: &mut Mem,
    effect: &Effect<Key, Record>,
    now: UnixTime,
) -> Option<ident_base::Receipt> {
    store.apply(effect, now).ok()?.ok()
}

pub(crate) fn permit(attempts: Option<Row<&Attempts>>, now: UnixTime) -> Option<Permit> {
    let policy = Backoff::new(
        FreeAttempts::new(10).ok()?,
        Wait::new(1).ok()?,
        Cap::new(3_600).ok()?,
    );
    Throttle::new(policy).check(attempts, now).ok()
}

pub(crate) const PEPPER_KEY: [u8; 32] = [0x42; 32];

pub(crate) const RETIRED_KEY: [u8; 32] = [0x24; 32];

pub(crate) fn pepper(id: u8, key: &[u8]) -> Result<Pepper, ident_factor::Error> {
    Pepper::new(PepperId::new(id), key.to_vec())
}

pub(crate) fn peppers() -> Result<Peppers, Box<dyn std::error::Error>> {
    Ok(Peppers::new(
        pepper(1, &PEPPER_KEY)?,
        vec![pepper(2, &RETIRED_KEY)?],
    )?)
}
