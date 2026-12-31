use crate::assertion_rig;
use crate::common;
use crate::token_rig;

use assertion_rig::{MACHINE, assertion, fixture, present, presenting, spent, spent_key};
use common::rig::NOW;
use common::{Held, Result};
use ident_base::Store;
use ident_oidc_provider::{Key, Record, Step};
use ident_testkit::{Decide, race};
use token_rig::{commit_on, committing, error_of};

#[test]
fn an_assertion_is_spent_once() -> Result {
    let f = fixture()?;
    let request = presenting(&assertion("j-1", &[])?, &[])?;
    let other = presenting(&assertion("j-2", &[])?, &[])?;
    let (a, b, c) = (
        committing(&f.rig.provider, &request, NOW),
        committing(&f.rig.provider, &request, NOW),
        committing(&f.rig.provider, &other, NOW),
    );
    let twice: [Decide<'_, Key, Record, Held>; 2] = [a.as_ref(), b.as_ref()];
    assert_eq!(
        race(&f.rig.store, &twice, NOW),
        2,
        "in each of the two orders the second use fails"
    );
    let apart: [Decide<'_, Key, Record, Held>; 2] = [a.as_ref(), c.as_ref()];
    assert_eq!(race(&f.rig.store, &apart, NOW), 0);
    Ok(())
}

#[test]
fn the_use_that_loses_is_decided_again_and_refused() -> Result {
    let mut f = fixture()?;
    let text = assertion("j-1", &[])?;
    let request = presenting(&text, &[])?;
    let lost = {
        let rig = &mut f.rig;
        commit_on(
            &rig.provider,
            &mut rig.store,
            &request,
            NOW,
            &mut rig.entropy,
        )?
    };
    let won = present(&mut f, &text, NOW)?;
    assert_eq!(
        error_of(&won),
        (400, r#"{"error":"unauthorized_client"}"#.to_owned())
    );
    let applied = f.rig.store.apply(lost.effect(), NOW);
    let step = lost.resume(applied.map_err(|e| format!("{e:?}"))?);
    assert!(matches!(step, Step::Load(_)), "a conflict loads again");
    let answer = common::rig::response(f.rig.run(step, NOW)?)?;
    assert_eq!(
        error_of(&answer),
        (401, r#"{"error":"invalid_client"}"#.to_owned())
    );
    let keys: Vec<Key> = spent(&f, NOW).into_iter().map(|(key, _)| key).collect();
    assert_eq!(keys, [spent_key(MACHINE, "j-1")]);
    Ok(())
}
