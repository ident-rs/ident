use crate::common;
use crate::refresh_rig;
use crate::token_rig;

use common::rig::{CB, GENERATION, NOW, active, profile_of, registration};
use common::{Held, Result};
use ident_base::{Failure, Store, UnixTime};
use ident_oidc_provider::{
    Client, ConsentPolicy, Generation, Key, MAX_ROTATIONS, Pkce, Record, Refresh, SubjectState,
};
use ident_testkit::{Decide, race, seeded};
use refresh_rig::{
    DEADLINE, LATER, RC, Refreshing, claims, refresh_bytes, refresh_key, rotation, text_of,
    tombstone_bytes,
};
use token_rig::{
    AUTH_TIME, Tokens, bearer, commit_on, committing, digest_of, error_of, gone, guards, refused,
    remove, secret_digest, tokens,
};

fn issued(r: &mut Refreshing) -> Result<String> {
    Ok(r.issue()?.refresh_token.ok_or("no refresh_token")?)
}

fn kept(r: &mut Refreshing, token: &str, now: UnixTime) -> Result<Tokens> {
    let answer = tokens(&r.rotate(token, None, now)?)?;
    assert_eq!(answer.refresh_token.as_deref(), Some(token));
    Ok(answer)
}

fn told(r: &mut Refreshing, access: &str, now: UnixTime) -> Result<u16> {
    let step = r.f.rig.provider.userinfo(&bearer(access)?, now);
    let answer = r.f.finish(step, &common::Host::new()?, now)?;
    Ok(answer.status().as_u16())
}

fn ended() -> Result<SubjectState> {
    let generation = Generation::new(GENERATION.get() + 1);
    let profile = profile_of("a@example.org", true)?;
    Ok(SubjectState::new(generation, true, profile))
}

#[test]
fn a_token_is_used_again_and_again_and_its_row_stays_to_the_familys_deadline() -> Result {
    let mut r = Refreshing::new()?;
    let token = issued(&mut r)?;
    let row = r.bytes(&refresh_key(&token), LATER);
    assert!(row.is_some());
    let first = kept(&mut r, &token, LATER)?;
    let second = kept(&mut r, &token, LATER)?;
    assert_ne!(first.access_token, second.access_token);
    for access in [&first.access_token, &second.access_token] {
        assert_eq!(told(&mut r, access, LATER)?, 200);
    }
    let last = UnixTime::new(DEADLINE - 1);
    let id = claims(&kept(&mut r, &token, last)?.id_token)?;
    assert_eq!((id.auth_time, id.iat), (AUTH_TIME, last.secs()));
    assert_eq!((id.sid.as_str(), id.nonce), ("sid-1", None));
    assert_eq!(r.bytes(&refresh_key(&token), last), row);
    let rows = r.f.rows(last);
    let refresh = rows.keys().filter(|key| matches!(key, Key::Refresh(_)));
    assert_eq!(refresh.count(), 1, "a refresh leaves no other refresh row");
    let end = UnixTime::new(DEADLINE);
    assert_eq!(error_of(&r.rotate(&token, None, end)?), gone());
    Ok(())
}

#[test]
fn a_token_that_was_rotated_to_the_bound_goes_on_once_its_client_has_a_secret() -> Result {
    let mut r = Refreshing::new()?;
    let token = text_of(0x77);
    let access = secret_digest(&text_of(0x78));
    let row = refresh_bytes(
        &["offline_access", "openid"],
        DEADLINE,
        &access,
        MAX_ROTATIONS,
    );
    r.put(refresh_key(&token), Record::decode(&row)?)?;
    kept(&mut r, &token, LATER)?;
    Ok(())
}

#[test]
fn two_uses_at_once_are_both_answered_and_neither_writes_the_token() -> Result {
    let mut r = Refreshing::new()?;
    let token = issued(&mut r)?;
    let request = rotation(RC, &r.secret, &token, None)?;
    let (a, b) = (
        committing(&r.f.rig.provider, &request, LATER),
        committing(&r.f.rig.provider, &request, LATER),
    );
    let pair: [Decide<'_, Key, Record, Held>; 2] = [a.as_ref(), b.as_ref()];
    assert_eq!(race(&r.f.rig.store, &pair, LATER), 0);
    drop((a, b));

    let mut store = r.f.rig.store.clone();
    let commit = commit_on(
        &r.f.rig.provider,
        &mut store,
        &request,
        LATER,
        &mut seeded(1),
    )?;
    let got = guards(&commit);
    assert_eq!(got.len(), 3, "client, token and access token: {got:?}");
    assert!(got.contains(&(Key::Client(digest_of(RC)), "unchanged")));
    assert!(got.contains(&(refresh_key(&token), "unchanged")));
    let puts: Vec<_> = commit.effect().puts().map(|(key, ..)| *key).collect();
    assert!(matches!(puts[..], [Key::Access(_)]), "{puts:?}");
    Ok(())
}

#[test]
fn the_token_is_worth_nothing_without_the_secret() -> Result {
    let mut r = Refreshing::new()?;
    let token = issued(&mut r)?;
    let other = r.f.refreshing_client("other")?;
    let before = r.f.rows(LATER);
    let invalid = refused(401, "invalid_client");
    for (client, secret, want) in [
        (RC, "not-the-secret", &invalid),
        (RC, "", &invalid),
        ("other", &other, &gone()),
    ] {
        let answer = r.rotate_as(client, secret, &token, None, LATER)?;
        assert_eq!(error_of(&answer), *want, "{client} {secret}");
        assert_eq!(r.f.rows(LATER), before);
    }
    kept(&mut r, &token, LATER)?;
    Ok(())
}

#[test]
fn an_end_of_all_sessions_ends_the_token_also_for_a_refresh_under_way() -> Result {
    let mut r = Refreshing::new()?;
    let token = issued(&mut r)?;
    let request = rotation(RC, &r.secret, &token, None)?;
    let mut store = r.f.rig.store.clone();
    let late = commit_on(
        &r.f.rig.provider,
        &mut store,
        &request,
        LATER,
        &mut seeded(2),
    )?;

    let (answer, asked) = r.asking(&request, Some(ended()?), LATER)?;
    assert_eq!(error_of(&answer), gone());
    assert_eq!(asked, ["alice"]);
    let end = tombstone_bytes(RC, &secret_digest(&token), DEADLINE);
    assert_eq!(r.bytes(&refresh_key(&token), LATER), Some(end));

    let applied = r.f.rig.store.apply(late.effect(), LATER);
    let conflict = applied.map_err(|e| format!("{e:?}"))?.err();
    let conflict = conflict.ok_or("a refresh was answered for an ended token")?;
    assert_eq!(
        conflict.failures(),
        [(refresh_key(&token), Failure::Changed)]
    );
    let (answer, _) = r.asking(&request, Some(active()?), LATER)?;
    assert_eq!(error_of(&answer), gone(), "a new login is needed");
    Ok(())
}

#[test]
fn a_replayed_code_ends_the_token_and_leaves_what_a_refresh_gave_to_its_own_end() -> Result {
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid offline_access")?;
    let secret = r.secret.clone();
    let first = tokens(&r.f.redeem_as(RC, &secret, &code, NOW)?)?;
    let token = first.refresh_token.ok_or("no refresh_token")?;
    let second = kept(&mut r, &token, LATER)?;
    let again = r.f.redeem_as(RC, &secret, &code, LATER)?;
    assert_eq!(error_of(&again), gone());
    assert_eq!(error_of(&r.rotate(&token, None, LATER)?), gone());
    assert_eq!(told(&mut r, &first.access_token, LATER)?, 401);
    assert_eq!(told(&mut r, &second.access_token, LATER)?, 200);
    let lapsed = UnixTime::new(LATER.secs() + 3_600);
    assert_eq!(told(&mut r, &second.access_token, lapsed)?, 401);
    Ok(())
}

fn becomes(r: &mut Refreshing, secret: &str) -> Result {
    remove(&mut r.f, Key::Client(digest_of(RC)))?;
    let own = registration(RC, &[CB], Refresh::Allowed)?;
    secret.clone_into(&mut r.secret);
    r.f.rig.add(if secret.is_empty() {
        Client::public(own)
    } else {
        let policy = ConsentPolicy::Preauthorized;
        Client::confidential_from_digest(own, Pkce::Required, policy, digest_of(secret))
    })
}

#[test]
fn a_client_that_gains_a_secret_keeps_its_token_and_one_that_loses_it_rotates_again() -> Result {
    let mut r = Refreshing::public()?;
    let old = issued(&mut r)?;
    let rotated = tokens(&r.rotate(&old, None, LATER)?)?;
    let token = rotated.refresh_token.ok_or("no refresh_token")?;
    assert_ne!(token, old);

    becomes(&mut r, "a-secret")?;
    kept(&mut r, &token, LATER)?;
    kept(&mut r, &token, LATER)?;

    becomes(&mut r, "")?;
    let rotated = tokens(&r.rotate(&token, None, LATER)?)?;
    let next = rotated.refresh_token.ok_or("no refresh_token")?;
    assert_ne!(next, token);

    becomes(&mut r, "a-secret")?;
    assert_eq!(error_of(&r.rotate(&old, None, LATER)?), gone());
    assert_eq!(error_of(&r.rotate(&next, None, LATER)?), gone());
    Ok(())
}

#[test]
fn a_client_that_was_removed_gets_nothing_for_its_token() -> Result {
    let mut r = Refreshing::new()?;
    let token = issued(&mut r)?;
    remove(&mut r.f, Key::Client(digest_of(RC)))?;
    let answer = r.rotate(&token, None, LATER)?;
    assert_eq!(error_of(&answer), refused(401, "invalid_client"));
    Ok(())
}
