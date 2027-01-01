use crate::common;
use crate::refresh_rig;
use crate::token_rig;

use common::rig::active;
use common::{Held, Host, Result};
use ident_base::{Failure, Store};
use ident_oidc_provider::{Key, Outcome, Record, drive};
use ident_testkit::{Decide, race, seeded};
use refresh_rig::{DEADLINE, LATER, RC, Refreshing, refresh_key, rotation};
use token_rig::{commit_on, committing, error_of, secret_digest};

#[test]
fn refresh_race() -> Result {
    let mut r = Refreshing::public()?;
    let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
    let request = rotation(RC, &r.secret.clone(), &token, None)?;
    let (a, b) = (
        committing(&r.f.rig.provider, &request, LATER),
        committing(&r.f.rig.provider, &request, LATER),
    );
    let pair: [Decide<'_, Key, Record, Held>; 2] = [a.as_ref(), b.as_ref()];
    assert_eq!(
        race(&r.f.rig.store, &pair, LATER),
        2,
        "in each of the two orders the second rotation loses the presented row"
    );
    let single: [Decide<'_, Key, Record, Held>; 1] = [a.as_ref()];
    assert_eq!(race(&r.f.rig.store, &single, LATER), 0);
    Ok(())
}

#[test]
fn the_second_rotation_is_a_replay_that_ends_the_family_the_first_continued() -> Result {
    for order in [[1u64, 2], [2, 1]] {
        let mut r = Refreshing::public()?;
        let issued = r.issue()?;
        let access = Key::Access(secret_digest(&issued.access_token));
        let token = issued.refresh_token.ok_or("no refresh_token")?;
        let request = rotation(RC, &r.secret.clone(), &token, None)?;
        let mut snapshot_a = r.f.rig.store.clone();
        let mut snapshot_b = r.f.rig.store.clone();
        let first = commit_on(
            &r.f.rig.provider,
            &mut snapshot_a,
            &request,
            LATER,
            &mut seeded(order[0]),
        )?;
        let second = commit_on(
            &r.f.rig.provider,
            &mut snapshot_b,
            &request,
            LATER,
            &mut seeded(order[1]),
        )?;
        r.f.rig
            .store
            .apply(first.effect(), LATER)
            .map_err(|e| format!("{e:?}"))?
            .map_err(|c| format!("{c:?}"))?;
        let applied =
            r.f.rig
                .store
                .apply(second.effect(), LATER)
                .map_err(|e| format!("{e:?}"))?;
        let Err(conflict) = &applied else {
            return Err("the second effect applied over a rotated token".into());
        };
        assert_eq!(
            conflict.failures(),
            [
                (refresh_key(&token), Failure::Changed),
                (access, Failure::Missing)
            ],
            "it conflicts on the presented row and its access row: {order:?}"
        );
        let step = second.resume(applied);
        let state = active()?;
        let outcome = drive(
            step,
            &mut r.f.rig.store,
            &Host::new()?,
            &mut |_| Some(state.clone()),
            LATER,
            &mut r.f.rig.entropy,
        )
        .map_err(|e| format!("{e:?}"))?;
        let Outcome::Respond(response) = outcome else {
            return Err("not a response".into());
        };
        assert_eq!(
            error_of(&response),
            (400, r#"{"error":"invalid_grant"}"#.to_owned()),
            "{order:?}"
        );
        let rows = r.f.rows(LATER);
        let refresh: Vec<_> = rows
            .iter()
            .filter(|(k, _)| matches!(k, Key::Refresh(_)))
            .collect();
        assert_eq!(refresh.len(), 2, "one successor was committed: {order:?}");
        for (key, record) in &refresh {
            let Record::Tombstone(t) = record else {
                return Err(format!("{key:?} is live").into());
            };
            assert_eq!(*t.client(), token_rig::digest_of(RC));
            assert_eq!(t.expires(), DEADLINE);
        }
        assert_eq!(
            rows.keys().filter(|k| matches!(k, Key::Access(_))).count(),
            0,
            "no access row is left: {order:?}"
        );
    }
    Ok(())
}
