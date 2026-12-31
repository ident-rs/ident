use crate::common;
use crate::device_rig;
use crate::token_rig;

use common::rig::NOW;
use common::{Held, Result};
use device_rig::{DeviceRig, T};
use http::Request;
use ident_base::{Store, UnixTime};
use ident_oidc_provider::{Key, Record, Step};
use ident_testkit::{Decide, race, seeded};
use token_rig::{committing, error_of};

#[test]
fn two_polls_of_an_approved_code_leave_one_answer() -> Result {
    let mut rig = DeviceRig::new()?;
    for scope in ["openid", "offline_access openid"] {
        leaves_one(&mut rig, scope)?;
    }
    Ok(())
}

fn leaves_one(rig: &mut DeviceRig, scope: &str) -> Result {
    let code = rig.approved(scope)?;
    let request = rig.request(&code)?;
    let op = committing(&rig.f.rig.provider, &request, NOW);
    let pair: [Decide<'_, Key, Record, Held>; 2] = [op.as_ref(), op.as_ref()];
    assert_eq!(race(&rig.f.rig.store, &pair, NOW), 2);
    let single: [Decide<'_, Key, Record, Held>; 1] = [op.as_ref()];
    assert_eq!(race(&rig.f.rig.store, &single, NOW), 0);
    Ok(())
}

fn raced(rig: &mut DeviceRig, request: &Request<Vec<u8>>, now: UnixTime) -> Result<(Step, Step)> {
    let (first, second) = (
        rig.f.commit_of(request, now, &mut seeded(1))?,
        rig.f.commit_of(request, now, &mut seeded(2))?,
    );
    let store = &mut rig.f.rig.store;
    let won = store.apply(first.effect(), now);
    let lost = store.apply(second.effect(), now);
    let (won, lost) = (
        won.map_err(|e| format!("{e:?}"))?,
        lost.map_err(|e| format!("{e:?}"))?,
    );
    assert!(matches!((&won, &lost), (Ok(_), Err(_))));
    Ok((first.resume(won), second.resume(lost)))
}

#[test]
fn the_loser_of_two_redemptions_is_never_answered_with_tokens() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.approved("openid")?;
    let request = rig.request(&code)?;
    let (first, second) = raced(&mut rig, &request, NOW)?;
    let host = common::Host::new()?;
    let answer = rig.f.finish(first, &host, NOW)?;
    assert_eq!(answer.status(), 200);
    let answer = rig.f.finish(second, &host, NOW)?;
    let refused = (400, "{\"error\":\"invalid_grant\"}".to_owned());
    assert_eq!(error_of(&answer), refused);
    Ok(())
}

#[test]
fn the_loser_of_two_polls_of_a_pending_code_is_told_to_slow_down() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.start("openid")?;
    let (request, now) = (rig.request(&code)?, UnixTime::new(T + 5));
    let (first, second) = raced(&mut rig, &request, now)?;
    let host = common::Host::new()?;
    for (step, code) in [(first, "authorization_pending"), (second, "slow_down")] {
        let answer = rig.f.finish(step, &host, now)?;
        let want = (400, format!("{{\"error\":\"{code}\"}}"));
        assert_eq!(error_of(&answer), want);
    }
    Ok(())
}
