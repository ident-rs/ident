use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{GENERATION, NOW};
use ident_base::UnixTime;
use ident_oidc_provider::{Email, Group, Key, Name, Profile, Step, SubjectState, Username};
use serde::Deserialize;
use token_rig::{Fixture, Walk, bearer, secret_digest};

fn asked(f: &mut Fixture, token: &str, now: UnixTime) -> Result<(Vec<Vec<Key>>, String)> {
    let rig = &mut f.rig;
    let step = rig.provider.userinfo(&bearer(token)?, now);
    let mut walk = Walk::new(now)?;
    let rows_only = |step: &Step| !matches!(step, Step::Load(_));
    match walk.until(step, &mut rig.store, &mut rig.entropy, rows_only)? {
        Step::Done(outcome) => {
            let response = common::rig::response(outcome)?;
            assert_eq!(response.status(), 200);
            Ok((walk.loads, String::from_utf8(response.body().clone())?))
        }
        other => Err(format!("UserInfo asked for {other:?}").into()),
    }
}

fn body(scope: &str) -> Result<String> {
    let mut f = Fixture::new()?;
    let token = f.issue(&[("scope", scope)])?.access_token;
    Ok(asked(&mut f, &token, NOW)?.1)
}

#[test]
fn every_scope_answers_its_claims_in_order_with_no_whitespace() -> Result {
    assert_eq!(
        body("openid profile email groups")?,
        concat!(
            r#"{"sub":"alice","name":"Alice Liddell","preferred_username":"alice","#,
            r#""email":"a@example.org","email_verified":true,"groups":["admin","staff"]}"#
        )
    );
    Ok(())
}

#[test]
fn a_scope_the_token_lacks_adds_no_member() -> Result {
    assert_eq!(
        body("openid profile")?,
        r#"{"sub":"alice","name":"Alice Liddell","preferred_username":"alice"}"#
    );
    assert_eq!(
        body("openid email")?,
        r#"{"sub":"alice","email":"a@example.org","email_verified":true}"#
    );
    assert_eq!(
        body("openid groups")?,
        r#"{"sub":"alice","groups":["admin","staff"]}"#
    );
    assert_eq!(
        body("openid profile groups")?,
        r#"{"sub":"alice","name":"Alice Liddell","preferred_username":"alice","groups":["admin","staff"]}"#
    );
    Ok(())
}

#[test]
fn an_unverified_email_an_escaped_name_and_no_groups_are_written_as_they_are() -> Result {
    let mut f = Fixture::new()?;
    f.answer = SubjectState::new(
        GENERATION,
        true,
        Profile::new(
            Username::parse("zoe")?,
            Email::parse("zoe@example.org")?,
            false,
            Name::parse("Zo\u{eb} \"Z\" Liddell")?,
            Vec::new(),
        )?,
    );
    let token = f
        .issue(&[("scope", "openid profile email groups")])?
        .access_token;
    assert_eq!(
        asked(&mut f, &token, NOW)?.1,
        concat!(
            "{\"sub\":\"alice\",\"name\":\"Zo\u{eb} \\\"Z\\\" Liddell\",",
            "\"preferred_username\":\"zoe\",\"email\":\"zoe@example.org\",",
            "\"email_verified\":false,\"groups\":[]}"
        )
    );
    Ok(())
}

#[test]
fn userinfo_loads_the_access_row_then_the_client_and_never_asks_the_host() -> Result {
    let mut f = Fixture::new()?;
    let token = f
        .issue(&[("scope", "openid profile email groups")])?
        .access_token;
    let (loads, _) = asked(&mut f, &token, NOW)?;
    let client = loads
        .get(1)
        .and_then(|keys| keys.first())
        .copied()
        .ok_or("no client load")?;
    assert!(matches!(client, Key::Client(_)), "{client:?}");
    assert_eq!(
        loads,
        vec![vec![Key::Access(secret_digest(&token))], vec![client]]
    );
    Ok(())
}

#[test]
fn a_profile_changed_after_issue_reads_the_old_values_until_the_token_lapses() -> Result {
    let mut f = Fixture::new()?;
    let token = f
        .issue(&[("scope", "openid profile email groups")])?
        .access_token;
    let before = asked(&mut f, &token, NOW)?.1;
    f.answer = SubjectState::new(
        GENERATION,
        true,
        Profile::new(
            Username::parse("alice")?,
            Email::parse("changed@example.org")?,
            false,
            Name::parse("Changed")?,
            vec![Group::parse("other")?],
        )?,
    );
    let later = UnixTime::new(NOW.secs() + 3_599);
    assert_eq!(asked(&mut f, &token, later)?.1, before);
    let lapsed = UnixTime::new(NOW.secs() + 3_600);
    let step = f.rig.provider.userinfo(&bearer(&token)?, lapsed);
    let response = common::rig::response(f.rig.run(step, lapsed)?)?;
    assert_eq!(response.status(), 401);
    Ok(())
}

#[test]
fn the_document_offers_openid_profile_email_groups_and_offline_access_and_no_other_scope() -> Result
{
    #[derive(Deserialize)]
    struct Doc {
        scopes_supported: Vec<String>,
    }
    let f = Fixture::new()?;
    let doc: Doc = serde_json::from_slice(f.rig.provider.metadata_json())?;
    assert_eq!(
        doc.scopes_supported,
        ["openid", "profile", "email", "groups", "offline_access"]
    );
    Ok(())
}
