use crate::common;
use crate::refresh_rig;
use crate::token_rig;

use std::collections::BTreeMap;

use common::Result;
use common::rig::{CB, NOW, active, registration, response};
use http::{Request, Response};
use ident_oidc_provider::{Client, ConsentPolicy, Key, Pkce, Record, Refresh, Step, SubjectState};
use refresh_rig::{RC, Refreshing, refresh_key, rotation};
use token_rig::{
    Walk, access_bytes, digest_of, error_of, redemption, remove, secret_digest, spent_bytes, tokens,
};

const UNAUTHORIZED: &str = r#"{"error":"unauthorized_client"}"#;
const INVALID_GRANT: &str = r#"{"error":"invalid_grant"}"#;

fn change(r: &mut Refreshing, refresh: Refresh) -> Result {
    remove(&mut r.f, Key::Client(digest_of(RC)))?;
    if r.secret.is_empty() {
        let own = registration(RC, &[CB], refresh)?;
        return r.f.rig.add(Client::public(own));
    }
    let client = Client::confidential_from_digest(
        registration(RC, &[CB], refresh)?,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        digest_of(&r.secret),
    );
    r.f.rig.add(client)
}

fn changed_at(
    r: &mut Refreshing,
    request: &Request<Vec<u8>>,
    state: Option<&SubjectState>,
    (at, refresh): (usize, Refresh),
) -> Result<(Response<Vec<u8>>, usize)> {
    let mut step = r.f.rig.provider.token(request, NOW);
    let mut walk = Walk::new(NOW)?;
    walk.answer = state.cloned();
    loop {
        if matches!(step, Step::Load(_)) && walk.loads.len() == at {
            change(r, refresh)?;
        }
        step = match step {
            Step::Done(outcome) => return Ok((response(outcome)?, walk.loads.len())),
            step => walk.take(step, &mut r.f.rig.store, &mut r.f.rig.entropy)?,
        };
    }
}

fn exchange(r: &Refreshing, code: &str) -> Result<Request<Vec<u8>>> {
    redemption(RC, &r.secret, code)
}

fn grants(r: &Refreshing) -> BTreeMap<Key, Vec<u8>> {
    let rows = r.f.rows(NOW).into_iter();
    rows.filter(|(key, _)| !matches!(key, Key::Client(_)))
        .map(|(key, record)| (key, Record::encode(&record)))
        .collect()
}

fn issued(r: &mut Refreshing) -> Result<String> {
    Ok(r.issue()?.refresh_token.ok_or("no refresh_token")?)
}

fn rotated(r: &mut Refreshing, token: &str) -> Result<String> {
    let answer = tokens(&r.rotate(token, None, NOW)?)?;
    assert_eq!(answer.scope, "email offline_access openid");
    Ok(answer.refresh_token.ok_or("no refresh_token")?)
}

#[test]
fn a_client_denied_before_or_during_the_exchange_is_answered_as_for_a_code_without_offline_access()
-> Result {
    for at in [0, 1] {
        let mut r = Refreshing::new()?;
        let code = r.code_for("openid email offline_access")?;
        let request = exchange(&r, &code)?;
        let state = active()?;
        let (response, loads) = changed_at(&mut r, &request, Some(&state), (at, Refresh::Denied))?;
        assert_eq!(loads, 2);
        let answer = tokens(&response)?;
        assert_eq!(answer.refresh_token, None, "denied at load {at}");
        assert_eq!(answer.scope, "email openid", "denied at load {at}");
        let access = secret_digest(&answer.access_token);
        let expires = NOW.secs() + 3_600;
        assert_eq!(
            grants(&r),
            BTreeMap::from([
                (
                    Key::Access(access),
                    access_bytes(RC, "alice", &["email", "openid"], expires)
                ),
                (
                    Key::Code(secret_digest(&code)),
                    spent_bytes(RC, &access, expires)
                ),
            ]),
            "denied at load {at}"
        );
    }
    Ok(())
}

#[test]
fn a_client_allowed_again_during_the_exchange_is_given_a_refresh_token_that_rotates() -> Result {
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid email offline_access")?;
    let request = exchange(&r, &code)?;
    change(&mut r, Refresh::Denied)?;
    let state = active()?;
    let (response, _) = changed_at(&mut r, &request, Some(&state), (1, Refresh::Allowed))?;
    let answer = tokens(&response)?;
    assert_eq!(answer.scope, "email offline_access openid");
    rotated(&mut r, &answer.refresh_token.ok_or("no refresh_token")?)?;
    Ok(())
}

#[test]
fn a_client_denied_before_or_during_a_rotation_is_unauthorized_client_and_its_family_lives()
-> Result {
    let state = active()?;
    for (at, state) in [(0, Some(&state)), (1, Some(&state)), (1, None)] {
        let mut r = Refreshing::new()?;
        let token = issued(&mut r)?;
        let before = grants(&r);
        let request = rotation(RC, &r.secret, &token, None)?;
        let (response, loads) = changed_at(&mut r, &request, state, (at, Refresh::Denied))?;
        assert_eq!(loads, at + 1);
        assert_eq!(error_of(&response), (400, UNAUTHORIZED.to_owned()));
        assert_eq!(grants(&r), before, "denied at load {at}");
        change(&mut r, Refresh::Allowed)?;
        let next = rotated(&mut r, &token)?;
        rotated(&mut r, &next)?;
    }
    Ok(())
}

#[test]
fn a_replay_by_a_client_that_is_denied_ends_no_family_and_one_by_a_client_allowed_again_does()
-> Result {
    let state = active()?;
    for (at, want) in [(0, 1), (2, 3)] {
        let mut r = Refreshing::public()?;
        let first = issued(&mut r)?;
        let second = rotated(&mut r, &first)?;
        let before = grants(&r);
        let request = rotation(RC, &r.secret, &first, None)?;
        let (response, loads) = changed_at(&mut r, &request, Some(&state), (at, Refresh::Denied))?;
        assert_eq!(loads, want);
        assert_eq!(error_of(&response), (400, UNAUTHORIZED.to_owned()));
        assert_eq!(grants(&r), before, "denied at load {at}");
        change(&mut r, Refresh::Allowed)?;
        let third = rotated(&mut r, &second)?;
        for token in [&first, &third] {
            let refused = r.rotate(token, None, NOW)?;
            assert_eq!(error_of(&refused), (400, INVALID_GRANT.to_owned()));
        }
    }
    Ok(())
}

#[test]
fn a_code_replayed_by_a_client_that_is_denied_still_ends_the_family() -> Result {
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid offline_access")?;
    let secret = r.secret.clone();
    let answer = tokens(&r.f.redeem_as(RC, &secret, &code, NOW)?)?;
    let token = answer.refresh_token.ok_or("no refresh_token")?;
    change(&mut r, Refresh::Denied)?;
    let replayed = r.f.redeem_as(RC, &secret, &code, NOW)?;
    assert_eq!(error_of(&replayed), (400, INVALID_GRANT.to_owned()));
    assert!(!grants(&r).contains_key(&Key::Access(secret_digest(&answer.access_token))));
    assert!(matches!(
        r.f.rows(NOW).get(&refresh_key(&token)),
        Some(Record::Tombstone(_))
    ));
    Ok(())
}

#[test]
fn only_the_authenticated_client_learns_that_it_is_denied_and_nothing_of_the_token() -> Result {
    let mut r = Refreshing::new()?;
    let token = issued(&mut r)?;
    let other = r.f.refreshing_client("other")?;
    change(&mut r, Refresh::Denied)?;
    let secret = r.secret.clone();
    let unknown = "A".repeat(43);
    for (client, secret, token, status, body) in [
        (RC, &other, &token, 401, r#"{"error":"invalid_client"}"#),
        ("other", &other, &token, 400, INVALID_GRANT),
        (RC, &secret, &token, 400, UNAUTHORIZED),
        (RC, &secret, &unknown, 400, UNAUTHORIZED),
    ] {
        let response = r.rotate_as(client, secret, token, None, NOW)?;
        assert_eq!(error_of(&response), (status, body.to_owned()), "{client}");
    }
    Ok(())
}
