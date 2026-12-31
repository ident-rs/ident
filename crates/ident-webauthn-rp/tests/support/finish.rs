use ident_base::UnixTime;
use ident_store_memory::MemStore;
use ident_webauthn_rp::{
    Registered, RegistrationOptions, RegistrationResponse, Requirement, ResidentKey, Timeout,
};

use crate::ceremony::{Finish, finish_registration, start_registration};
use crate::rig::{Fixed, NOW, Unknown, binding, rp};

pub(crate) fn finish(
    response: &RegistrationResponse,
    challenge: &[u8],
) -> Result<Registered, String> {
    let mut ent = Fixed(challenge.to_vec(), ident_testkit::seeded(1));
    let mut store = MemStore::default();
    let options = RegistrationOptions::new(
        Requirement::Required,
        ResidentKey::Required,
        Timeout::from_secs(60).map_err(|e| e.to_string())?,
    );
    let (rp, browser, now) = (rp()?, binding(), UnixTime::new(NOW));
    start_registration(&mut store, &rp, &options, &browser, now, &mut ent)?;
    let started = response.locate();
    let with = Finish {
        browser: &browser,
        trust: &Unknown,
        now,
    };
    finish_registration(&mut store, &rp, &started, response, &with, &mut ent)?
        .map_err(|e| e.to_string())
}
