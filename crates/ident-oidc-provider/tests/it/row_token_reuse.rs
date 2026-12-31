use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{CLIENT, NOW};
use ident_base::{Failure, UnixTime};
use ident_oidc_provider::{Key, Record};
use ident_testkit::seeded;
use token_rig::{
    Fixture, OPEN, PUBLIC, access_bytes, digest_of, error_of, failures_when_created,
    failures_when_rewritten, gone, guards, redemption, redemption_with, secret_digest, spent_bytes,
    tokens,
};

fn open_attempt(f: &mut Fixture, code: &str) -> Result<(u16, String)> {
    let secret = f.open_secret.clone();
    Ok(error_of(&f.redeem_as(OPEN, &secret, code, NOW)?))
}

#[test]
fn a_second_use_by_the_client_that_used_it_is_refused_and_revokes_its_access_token() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let first = tokens(&f.redeem(&code, NOW)?)?;
    let access = Key::Access(secret_digest(&first.access_token));
    let spent = Key::Code(secret_digest(&code));
    let before = f.rows(NOW);
    assert!(before.contains_key(&access));
    let again = f.redeem(&code, NOW)?;
    assert_eq!(error_of(&again), gone());
    let after = f.rows(NOW);
    assert!(!after.contains_key(&access), "the access token is revoked");
    assert_eq!(
        after.get(&spent).map(ident_oidc_provider::Record::encode),
        Some(spent_bytes(
            CLIENT,
            &secret_digest(&first.access_token),
            NOW.secs() + 3_600
        )),
        "the code stays spent"
    );
    assert_eq!(after.len(), before.len() - 1);
    assert_eq!(error_of(&f.redeem(&code, NOW)?), gone(), "and again");
    assert_eq!(
        f.rows(NOW),
        after,
        "a third use finds nothing more to revoke"
    );
    Ok(())
}

#[test]
fn another_client_using_the_spent_code_revokes_nothing() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let first = tokens(&f.redeem(&code, NOW)?)?;
    let before = f.rows(NOW);
    assert_eq!(open_attempt(&mut f, &code)?, gone());
    assert_eq!(f.rows(NOW), before);
    assert_eq!(
        before
            .get(&Key::Access(secret_digest(&first.access_token)))
            .map(ident_oidc_provider::Record::encode),
        Some(access_bytes(
            CLIENT,
            "alice",
            &["openid"],
            NOW.secs() + 3_600
        ))
    );
    let r = f.redeem_as(OPEN, "not-the-secret", &code, NOW)?;
    assert_eq!(
        error_of(&r),
        (401, r#"{"error":"invalid_client"}"#.to_owned())
    );
    assert_eq!(
        f.rows(NOW),
        before,
        "an unauthenticated caller revokes nothing"
    );
    Ok(())
}

#[test]
fn another_clients_live_code_is_not_spent_by_a_stranger() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let before = f.rows(NOW);
    assert_eq!(open_attempt(&mut f, &code)?, gone());
    assert_eq!(f.rows(NOW), before);
    assert_eq!(f.redeem(&code, NOW)?.status(), 200);
    Ok(())
}

#[test]
fn the_spent_row_lives_as_long_as_the_access_token_and_then_the_code_is_unknown() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    tokens(&f.redeem(&code, NOW)?)?;
    let last = UnixTime::new(NOW.secs() + 3_599);
    assert_eq!(error_of(&f.redeem(&code, last)?), gone());
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let first = tokens(&f.redeem(&code, NOW)?)?;
    let end = UnixTime::new(NOW.secs() + 3_600);
    assert_eq!(error_of(&f.redeem(&code, end)?), gone());
    assert!(
        !f.rows(end)
            .contains_key(&Key::Access(secret_digest(&first.access_token)))
    );
    Ok(())
}

#[test]
fn a_public_client_that_uses_a_code_twice_has_its_access_token_revoked() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("client_id", PUBLIC)])?;
    let request = redemption_with(None, &code, &[("client_id", PUBLIC)])?;
    let first = tokens(&f.exchange(&request, NOW)?)?;
    let access = Key::Access(secret_digest(&first.access_token));
    assert!(f.rows(NOW).contains_key(&access));
    let again = f.exchange(&request, NOW)?;
    assert_eq!(error_of(&again), gone());
    assert!(!f.rows(NOW).contains_key(&access));
    Ok(())
}

#[test]
fn a_reuse_leaves_another_exchanges_access_token_alone() -> Result {
    let mut f = Fixture::new()?;
    let kept = f.issue(&[])?;
    let code = f.code(&[])?;
    tokens(&f.redeem(&code, NOW)?)?;
    f.redeem(&code, NOW)?;
    assert!(
        f.rows(NOW)
            .contains_key(&Key::Access(secret_digest(&kept.access_token)))
    );
    Ok(())
}

#[test]
fn a_revocation_is_guarded_on_the_client_the_spent_code_and_the_access_row_it_read() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let first = tokens(&f.redeem(&code, NOW)?)?;
    let client = Key::Client(digest_of(CLIENT));
    let spent = Key::Code(secret_digest(&code));
    let access = Key::Access(secret_digest(&first.access_token));
    let again = redemption(CLIENT, &f.secret, &code)?;
    let commit = f.commit_of(&again, NOW, &mut seeded(1))?;
    let mut want = vec![
        (client, "unchanged"),
        (spent, "unchanged"),
        (access, "unchanged"),
    ];
    want.sort();
    assert_eq!(guards(&commit), want);
    assert_eq!(commit.effect().deletes().collect::<Vec<_>>(), [&access]);
    assert_eq!(commit.effect().puts().count(), 0);
    for key in [&client, &spent, &access] {
        assert_eq!(
            failures_when_rewritten(&f, &commit, key)?,
            [(*key, Failure::Changed)],
            "{key:?}"
        );
    }
    Ok(())
}

#[test]
fn a_revocation_that_finds_no_access_row_guards_it_absent() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let first = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(error_of(&f.redeem(&code, NOW)?), gone());
    let access = Key::Access(secret_digest(&first.access_token));
    assert!(!f.rows(NOW).contains_key(&access));
    let again = redemption(CLIENT, &f.secret, &code)?;
    let commit = f.commit_of(&again, NOW, &mut seeded(1))?;
    let mut want = vec![
        (Key::Client(digest_of(CLIENT)), "unchanged"),
        (Key::Code(secret_digest(&code)), "unchanged"),
        (access, "absent"),
    ];
    want.sort();
    assert_eq!(guards(&commit), want);
    assert_eq!(commit.effect().deletes().count(), 0);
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
