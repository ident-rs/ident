use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{CB, CLIENT, NOW, registration};
use ident_base::{Failure, Store};
use ident_oidc_provider::{
    Client, Commit, ConsentPolicy, Key, Load, Outcome, Pkce, Record, Refresh, Step,
};
use token_rig::{
    Fixture, access_bytes, digest_of, error_of, failures_when_created, failures_when_rewritten,
    guards, redemption, remove, secret_digest, settle_on,
};

fn signed(f: &mut Fixture, code: &str) -> Result<Load> {
    let req = redemption(CLIENT, &f.secret, code)?;
    settle_on(
        &f.rig.provider,
        &mut f.rig.store,
        &req,
        NOW,
        &mut f.rig.entropy,
    )
}

fn settled(f: &mut Fixture, load: Load) -> Result<(u16, String)> {
    let rows = f
        .rig
        .store
        .load(load.keys(), NOW)
        .map_err(|e| format!("{e:?}"))?;
    match load.resume(rows, &mut f.rig.entropy) {
        Step::Done(Outcome::Respond(r)) => Ok(error_of(&r)),
        other => Err(format!("not an answer: {other:?}").into()),
    }
}

#[test]
fn a_client_that_is_gone_by_the_commit_is_invalid_client_and_writes_nothing() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let load = signed(&mut f, &code)?;
    remove(&mut f, Key::Client(digest_of(CLIENT)))?;
    let before = f.rows(NOW);
    assert_eq!(
        settled(&mut f, load)?,
        (401, r#"{"error":"invalid_client"}"#.to_owned())
    );
    assert_eq!(f.rows(NOW), before);
    Ok(())
}

#[test]
fn a_code_that_is_gone_by_the_commit_is_invalid_grant_and_writes_nothing() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let load = signed(&mut f, &code)?;
    remove(&mut f, Key::Code(secret_digest(&code)))?;
    let before = f.rows(NOW);
    assert_eq!(
        settled(&mut f, load)?,
        (400, r#"{"error":"invalid_grant"}"#.to_owned())
    );
    assert_eq!(f.rows(NOW), before);
    assert!(!f.rows(NOW).keys().any(|k| matches!(k, Key::Access(_))));
    Ok(())
}

fn committed(f: &mut Fixture, load: Load) -> Result<Commit> {
    let rows = f
        .rig
        .store
        .load(load.keys(), NOW)
        .map_err(|e| format!("{e:?}"))?;
    match load.resume(rows, &mut f.rig.entropy) {
        Step::Commit(commit) => Ok(commit),
        other => Err(format!("not a commit: {other:?}").into()),
    }
}

#[test]
fn a_client_given_another_secret_by_the_commit_is_invalid_client_and_writes_nothing() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let load = signed(&mut f, &code)?;
    remove(&mut f, Key::Client(digest_of(CLIENT)))?;
    let (client, _) = Client::confidential(
        registration(CLIENT, &[CB], Refresh::Denied)?,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut f.rig.entropy,
    );
    f.rig.add(client)?;
    let before = f.rows(NOW);
    assert_eq!(
        settled(&mut f, load)?,
        (401, r#"{"error":"invalid_client"}"#.to_owned())
    );
    assert_eq!(f.rows(NOW), before);
    assert!(!f.rows(NOW).keys().any(|k| matches!(k, Key::Access(_))));
    Ok(())
}

#[test]
fn the_settled_exchange_is_guarded_on_the_client_and_the_code_it_decided_on_and_creates_the_access_row()
-> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let load = signed(&mut f, &code)?;
    let commit = committed(&mut f, load)?;
    let client = Key::Client(digest_of(CLIENT));
    let spent = Key::Code(secret_digest(&code));
    let access = commit
        .effect()
        .puts()
        .map(|(key, _, _)| *key)
        .find(|key| matches!(key, Key::Access(_)))
        .ok_or("no access row is created")?;
    let mut want = vec![
        (client, "unchanged"),
        (spent, "unchanged"),
        (access, "absent"),
    ];
    want.sort();
    assert_eq!(guards(&commit), want);
    assert_eq!(commit.effect().deletes().count(), 0);
    for key in [&client, &spent] {
        assert_eq!(
            failures_when_rewritten(&f, &commit, key)?,
            [(*key, Failure::Changed)],
            "{key:?}"
        );
    }
    let token = Record::decode(&access_bytes(
        CLIENT,
        "alice",
        &["openid"],
        NOW.secs() + 3_600,
    ))?;
    assert_eq!(
        failures_when_created(&f, &commit, access, token)?,
        [(access, Failure::Present)]
    );
    Ok(())
}
