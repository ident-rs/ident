use crate::common;
use crate::refresh_rig;
use crate::token_rig;

use common::Result;
use common::rig::{GENERATION, NOW, profile_of};
use ident_oidc_provider::{
    Email, Generation, Group, Key, MAX_ROTATIONS, Name, Profile, Record, SubjectState, Username,
};
use refresh_rig::{
    DEADLINE, LATER, RC, Refreshing, claims, refresh_bytes, refresh_key, rotation, text_of,
    tombstone_bytes,
};
use token_rig::{AUTH_TIME, NONCE, error_of, headers, refused, secret_digest, tokens};

fn all(r: &Refreshing, now: ident_base::UnixTime) -> std::collections::BTreeMap<Key, Vec<u8>> {
    r.f.rows(now)
        .into_iter()
        .map(|(k, v)| (k, Record::encode(&v)))
        .collect()
}

const FULL: [&str; 3] = ["email", "offline_access", "openid"];

#[test]
fn a_rotation_answers_a_new_token_tombstones_the_old_and_keeps_the_deadline() -> Result {
    let mut r = Refreshing::public()?;
    let first = r.issue()?;
    let old = first.refresh_token.clone().ok_or("no refresh_token")?;
    let response = r.rotate(&old, None, LATER)?;
    assert_eq!(
        headers(&response),
        vec![
            ("cache-control".to_owned(), "no-store".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
            ("pragma".to_owned(), "no-cache".to_owned()),
        ]
    );
    let second = tokens(&response)?;
    let new = second.refresh_token.clone().ok_or("no refresh_token")?;
    assert_ne!(new, old);
    assert_eq!(new.len(), 43);
    assert_eq!(second.expires_in, 3_600);
    assert_eq!(second.scope, "email offline_access openid");
    let want = format!(
        r#"{{"access_token":"{}","token_type":"Bearer","expires_in":3600,"scope":"email offline_access openid","refresh_token":"{new}","id_token":"{}"}}"#,
        second.access_token, second.id_token
    );
    assert_eq!(String::from_utf8(response.body().clone())?, want);
    common::assert_members(
        &want,
        &[
            "access_token",
            "token_type",
            "expires_in",
            "scope",
            "refresh_token",
            "id_token",
        ],
    )?;
    assert_eq!(
        r.bytes(&refresh_key(&new), LATER),
        Some(refresh_bytes(
            &FULL,
            DEADLINE,
            &secret_digest(&second.access_token),
            1
        )),
        "the successor has the same deadline to the second and rotation 1"
    );
    assert_eq!(
        r.bytes(&refresh_key(&old), LATER),
        Some(tombstone_bytes(RC, &secret_digest(&new), DEADLINE)),
        "the old row is the tombstone naming the successor"
    );
    assert!(
        r.f.rows(LATER)
            .contains_key(&Key::Access(secret_digest(&second.access_token)))
    );
    Ok(())
}

#[test]
fn the_id_token_keeps_the_login_and_takes_a_new_iat_no_nonce_and_the_email_now() -> Result {
    let mut r = Refreshing::new()?;
    let first = r.issue()?;
    let before = claims(&first.id_token)?;
    assert_eq!(
        before.nonce.as_deref(),
        Some(NONCE),
        "the original ID token has the nonce"
    );
    assert_eq!(before.email.as_deref(), Some("a@example.org"));
    r.f.answer = SubjectState::new(GENERATION, true, profile_of("new@example.org", true)?);
    let old = first.refresh_token.ok_or("no refresh_token")?;
    let second = tokens(&r.rotate(&old, None, LATER)?)?;
    let after = claims(&second.id_token)?;
    assert_eq!(
        (&after.iss, &after.sub, &after.aud),
        (&before.iss, &before.sub, &before.aud)
    );
    assert_eq!(after.auth_time, AUTH_TIME);
    assert_eq!(after.sid, "sid-1");
    assert_eq!(after.acr, "https://ident.rs/acr/pwd");
    assert_eq!(after.amr, ["pwd", "mfa"]);
    assert_eq!(
        (&after.sid, &after.acr, &after.amr),
        (&before.sid, &before.acr, &before.amr)
    );
    assert_eq!(before.iat, NOW.secs());
    assert_eq!(after.iat, LATER.secs());
    assert_eq!(after.exp, LATER.secs() + 600);
    assert_eq!(after.nonce, None, "no nonce");
    assert_eq!(after.email.as_deref(), Some("new@example.org"));
    assert_eq!(after.email_verified, Some(true));
    Ok(())
}

#[test]
fn a_rotation_tells_the_account_as_it_is_now_and_only_what_its_scopes_release() -> Result {
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid profile email groups offline_access")?;
    let secret = r.secret.clone();
    let first = tokens(&r.f.redeem_as(RC, &secret, &code, NOW)?)?;
    r.f.tells_the_same(&first, NOW)?;
    let changed = Profile::new(
        Username::parse("alice")?,
        Email::parse("new@example.org")?,
        true,
        Name::parse("Alice Hargreaves")?,
        vec![Group::parse("guests")?],
    )?;
    r.f.answer = SubjectState::new(GENERATION, true, changed);
    let old = first.refresh_token.ok_or("no refresh_token")?;
    let second = tokens(&r.rotate(&old, None, LATER)?)?;
    assert_eq!(
        r.f.tells_the_same(&second, LATER)?,
        r#","name":"Alice Hargreaves","preferred_username":"alice","email":"new@example.org","email_verified":true,"groups":["guests"]}"#
    );
    let old = second.refresh_token.ok_or("no refresh_token")?;
    let third = tokens(&r.rotate(&old, Some("groups openid"), LATER)?)?;
    let want = r#","groups":["guests"]}"#;
    assert_eq!(r.f.tells_the_same(&third, LATER)?, want);
    Ok(())
}

#[test]
fn a_request_without_the_token_or_with_it_twice_is_invalid_request_and_a_bad_client_invalid_client()
-> Result {
    let mut r = Refreshing::new()?;
    let first = r.issue()?;
    let token = first.refresh_token.ok_or("no refresh_token")?;
    let before = all(&r, NOW);
    let auth = token_rig::basic(RC, &r.secret);
    for (name, params) in [
        ("absent", vec![("grant_type", "refresh_token")]),
        (
            "twice",
            vec![
                ("grant_type", "refresh_token"),
                ("refresh_token", token.as_str()),
                ("refresh_token", token.as_str()),
            ],
        ),
    ] {
        let response =
            r.f.exchange(&token_rig::request(Some(&auth), &params)?, NOW)?;
        assert_eq!(
            error_of(&response),
            refused(400, "invalid_request"),
            "{name}"
        );
    }
    let wrong = rotation(RC, "not-the-secret", &token, None)?;
    assert_eq!(
        error_of(&r.f.exchange(&wrong, NOW)?),
        refused(401, "invalid_client")
    );
    assert_eq!(all(&r, NOW), before, "nothing written");
    Ok(())
}

#[test]
fn the_scope_may_only_narrow_and_keep_openid_and_the_successor_keeps_the_whole_grant() -> Result {
    let mut r = Refreshing::public()?;
    let first = r.issue()?;
    let token = first.refresh_token.ok_or("no refresh_token")?;
    let before = all(&r, NOW);
    for (name, scope) in [
        ("wider", "openid email offline_access profile"),
        ("without openid", "email"),
        ("malformed", "a\"b"),
    ] {
        let response = r.rotate(&token, Some(scope), LATER)?;
        assert_eq!(error_of(&response), refused(400, "invalid_scope"), "{name}");
        assert_eq!(all(&r, LATER), before, "{name} wrote nothing");
    }
    let narrow = tokens(&r.rotate(&token, Some("openid"), LATER)?)?;
    assert_eq!(narrow.scope, "openid");
    let new = narrow.refresh_token.ok_or("no refresh_token")?;
    assert_eq!(
        r.bytes(&refresh_key(&new), LATER),
        Some(refresh_bytes(
            &FULL,
            DEADLINE,
            &secret_digest(&narrow.access_token),
            1
        )),
        "the successor keeps the scopes of the token presented"
    );
    let access = r.bytes(&Key::Access(secret_digest(&narrow.access_token)), LATER);
    assert!(access.is_some_and(|bytes| bytes.windows(6).any(|w| w == b"openid")));
    Ok(())
}

#[test]
fn a_token_that_cannot_be_rotated_is_invalid_grant_and_writes_nothing() -> Result {
    let mut r = Refreshing::public()?;
    let first = r.issue()?;
    let token = first.refresh_token.clone().ok_or("no refresh_token")?;
    let other = r.f.refreshing_client("other")?;
    let access = secret_digest(&first.access_token);
    let at_bound = text_of(0x77);
    r.put(
        refresh_key(&at_bound),
        Record::decode(&refresh_bytes(&FULL, DEADLINE, &access, MAX_ROTATIONS))?,
    )?;
    let before = all(&r, NOW);
    let rotation_of =
        |client: &str, secret: &str, token: &str| rotation(client, secret, token, None);
    let secret = r.secret.clone();
    for (name, request) in [
        ("another client", rotation_of("other", &other, &token)?),
        ("unknown", rotation_of(RC, &secret, &text_of(0x55))?),
        ("not 43 characters", rotation_of(RC, &secret, "short")?),
        ("at the bound", rotation_of(RC, &secret, &at_bound)?),
    ] {
        assert_eq!(
            error_of(&r.f.exchange(&request, NOW)?),
            refused(400, "invalid_grant"),
            "{name}"
        );
        assert_eq!(all(&r, NOW), before, "{name} wrote nothing");
    }
    let past = ident_base::UnixTime::new(DEADLINE);
    let request = rotation_of(RC, &secret, &token)?;
    assert_eq!(
        error_of(&r.f.exchange(&request, past)?),
        refused(400, "invalid_grant"),
        "at the deadline"
    );
    let below = text_of(0x78);
    r.put(
        refresh_key(&below),
        Record::decode(&refresh_bytes(&FULL, DEADLINE, &access, MAX_ROTATIONS - 1))?,
    )?;
    let live = tokens(&r.rotate(&below, None, LATER)?)?;
    assert_eq!(
        live.scope, "email offline_access openid",
        "one below the bound rotates"
    );
    Ok(())
}

#[test]
fn the_subject_is_asked_before_every_rotation_and_a_refusal_ends_the_family() -> Result {
    let mut r = Refreshing::new()?;
    let first = r.issue()?;
    let old = first.refresh_token.ok_or("no refresh_token")?;
    let (response, asked) = r.asking(
        &rotation(RC, &r.secret.clone(), &old, None)?,
        Some(r.f.answer.clone()),
        LATER,
    )?;
    assert_eq!(asked, ["alice"], "asked once, for the token's subject");
    let new = tokens(&response)?.refresh_token.ok_or("no refresh_token")?;
    let (response, asked) = r.asking(
        &rotation(RC, &r.secret.clone(), &new, None)?,
        Some(r.f.answer.clone()),
        LATER,
    )?;
    assert_eq!(asked, ["alice"], "asked again for the next rotation");
    assert!(response.status().is_success());
    for (name, answer) in [
        ("an unknown account", None),
        (
            "an account that is not active",
            Some(SubjectState::new(
                GENERATION,
                false,
                profile_of("a@example.org", true)?,
            )),
        ),
        (
            "another generation",
            Some(SubjectState::new(
                Generation::new(GENERATION.get() + 1),
                true,
                profile_of("a@example.org", true)?,
            )),
        ),
    ] {
        let mut r = Refreshing::new()?;
        let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
        let before = all(&r, LATER);
        let (response, asked) = r.asking(
            &rotation(RC, &r.secret.clone(), &token, None)?,
            answer,
            LATER,
        )?;
        assert_eq!(error_of(&response), refused(400, "invalid_grant"), "{name}");
        assert_eq!(asked, ["alice"], "{name}");
        assert_eq!(
            r.bytes(&refresh_key(&token), LATER),
            Some(tombstone_bytes(RC, &secret_digest(&token), DEADLINE)),
            "{name}: the token is its family's final tombstone"
        );
        let after = all(&r, LATER);
        assert_eq!(after.len(), before.len(), "{name}: nothing issued");
        let again = r.rotate(&token, None, LATER)?;
        assert_eq!(
            error_of(&again),
            refused(400, "invalid_grant"),
            "{name}: a retry"
        );
    }
    Ok(())
}

#[test]
fn a_signature_that_fails_or_is_wrong_writes_nothing() -> Result {
    let mut r = Refreshing::new()?;
    let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
    let before = all(&r, LATER);
    let request = rotation(RC, &r.secret.clone(), &token, None)?;
    for (name, answered) in [
        ("a flipped bit", {
            let step = r.f.rig.provider.token(&request, LATER);
            r.f.finish(step, &token_rig::Flipped, LATER)?
        }),
        ("a signer that fails", {
            let step = r.f.rig.provider.token(&request, LATER);
            r.f.finish(step, &common::rig::NoSign, LATER)?
        }),
    ] {
        assert_eq!(
            error_of(&answered),
            (500, r#"{"error":"server_error"}"#.to_owned()),
            "{name}"
        );
        assert_eq!(all(&r, LATER), before, "{name} wrote nothing");
    }
    assert!(r.rotate(&token, None, LATER)?.status().is_success());
    Ok(())
}
