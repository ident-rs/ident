use crate::common;
use crate::token_rig;

use common::rig::{CLIENT, NOW};
use common::{Held, Result};
use ident_oidc_provider::{Key, Record};
use ident_testkit::{Decide, race};
use token_rig::{Fixture, committing, redemption};

#[test]
fn code_at_most_once() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let req = redemption(CLIENT, &f.secret, &code)?;
    let (a, b) = (
        committing(&f.rig.provider, &req, NOW),
        committing(&f.rig.provider, &req, NOW),
    );
    let pair: [Decide<'_, Key, Record, Held>; 2] = [a.as_ref(), b.as_ref()];
    assert_eq!(
        race(&f.rig.store, &pair, NOW),
        2,
        "in each of the two orders the second exchange loses the code"
    );
    let single: [Decide<'_, Key, Record, Held>; 1] = [a.as_ref()];
    assert_eq!(race(&f.rig.store, &single, NOW), 0);
    Ok(())
}
