use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{CB, CLIENT, GENERATION, NOW, profile_of, registration};
use ident_base::SecretBytes;
use ident_oidc_provider::{
    Client, DeviceGrant, Email, Group, Key, Name, Profile, Record, Refresh, RoleClaim,
    SubjectState, Username,
};
use token_rig::{
    Fixture, NONCE, access_bytes_with, bearer, half_hash, id_head, id_payload, profile_bytes,
    redemption_with, request, secret_digest, tokens,
};

#[test]
fn each_scope_adds_its_claims_after_at_hash_as_userinfo_gives_them() -> Result {
    let name = r#","name":"Alice Liddell","preferred_username":"alice""#;
    let email = r#","email":"a@example.org","email_verified":true"#;
    let groups = r#","groups":["admin","staff"]"#;
    for (scope, want) in [
        ("openid", String::new()),
        ("openid profile", name.to_owned()),
        ("openid email", email.to_owned()),
        ("openid groups", groups.to_owned()),
        (
            "openid profile email groups",
            format!("{name}{email}{groups}"),
        ),
    ] {
        let mut f = Fixture::new()?;
        let t = f.issue(&[("nonce", NONCE), ("scope", scope)])?;
        let head = id_head(&half_hash(&t.access_token));
        assert_eq!(id_payload(&t.id_token)?, format!("{head}{want}}}"));
        assert_eq!(f.tells_the_same(&t, NOW)?, format!("{want}}}"));
    }
    Ok(())
}

fn defining(name: &str, roles: &[(&str, &str)]) -> Result<Client> {
    let roles = roles
        .iter()
        .map(|(group, value)| Ok((Group::parse(group)?, (*value).to_owned())))
        .collect::<Result<_>>()?;
    let r = registration("spa", &[CB], Refresh::Allowed)?.with_device_grant(DeviceGrant::Allowed);
    Ok(Client::public(
        r.with_role_claim(RoleClaim::new(name, roles)?),
    ))
}

pub(crate) fn in_groups(groups: &[&str]) -> Result<SubjectState> {
    let profile = Profile::new(
        Username::parse("alice")?,
        Email::parse("a@example.org")?,
        true,
        Name::parse("Alice Liddell")?,
        groups
            .iter()
            .map(|group| Ok(Group::parse(group)?))
            .collect::<Result<_>>()?,
    )?;
    Ok(SubjectState::new(GENERATION, true, profile))
}

#[test]
fn a_client_gets_its_claim_with_the_value_of_the_first_group_that_matches() -> Result {
    let (admin, staff) = (("admin", "Admin"), ("staff", "a \"b\""));
    let (spa, open) = (("client_id", "spa"), ("scope", "openid offline_access"));
    let all = ("scope", "openid groups");
    for (scope, roles, groups, want) in [
        (
            open,
            [admin, staff],
            &["staff", "admin"][..],
            r#","app_role":"Admin"}"#,
        ),
        (
            open,
            [staff, admin],
            &["staff", "admin"],
            r#","app_role":"a \"b\""}"#,
        ),
        (
            open,
            [admin, staff],
            &["guests", "staff"],
            r#","app_role":"a \"b\""}"#,
        ),
        (open, [admin, staff], &["guests"], "}"),
        (open, [admin, staff], &[], "}"),
        (
            all,
            [admin, staff],
            &["admin"],
            r#","groups":["admin"],"app_role":"Admin"}"#,
        ),
    ] {
        let mut f = Fixture::new()?;
        f.rig.add(defining("app_role", &roles)?)?;
        f.answer = in_groups(groups)?;
        let code = f.code(&[spa, scope])?;
        let t = tokens(&f.exchange(&redemption_with(None, &code, &[spa])?, NOW)?)?;
        assert_eq!(f.tells_the_same(&t, NOW)?, want, "{roles:?} {groups:?}");
    }
    Ok(())
}

#[test]
fn a_role_follows_the_groups_at_a_refresh_and_the_clients_row_at_userinfo() -> Result {
    let mut f = Fixture::new()?;
    let roles = [("admin", "Admin"), ("staff", "Editor")];
    f.rig.add(defining("app_role", &roles)?)?;
    let spa = ("client_id", "spa");
    let code = f.code(&[spa, ("scope", "openid offline_access")])?;
    let mut t = tokens(&f.exchange(&redemption_with(None, &code, &[spa])?, NOW)?)?;
    assert_eq!(f.tells_the_same(&t, NOW)?, r#","app_role":"Admin"}"#);
    for (groups, want) in [
        (&["staff"][..], r#","app_role":"Editor"}"#),
        (&["guests"], "}"),
    ] {
        f.answer = in_groups(groups)?;
        let old = t.refresh_token.ok_or("no refresh token")?;
        let ask = [
            spa,
            ("grant_type", "refresh_token"),
            ("refresh_token", &old),
        ];
        t = tokens(&f.exchange(&request(None, &ask)?, NOW)?)?;
        assert_eq!(f.tells_the_same(&t, NOW)?, want);
    }

    f.rig
        .remove(Key::Client(SecretBytes::new(b"spa".to_vec()).digest()))?;
    f.rig.add(defining("app_role", &[("guests", "Viewer")])?)?;
    let step = f.rig.provider.userinfo(&bearer(&t.access_token)?, NOW);
    let told = common::rig::response(f.rig.run(step, NOW)?)?;
    let want = br#"{"sub":"alice","app_role":"Viewer"}"#;
    assert_eq!(told.body(), want, "a list that changed since the token");
    Ok(())
}

#[test]
fn the_email_is_the_subject_states_and_not_the_one_at_login() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("nonce", NONCE), ("scope", "openid email")])?;
    f.answer = SubjectState::new(GENERATION, true, profile_of("changed@example.org", false)?);
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(
        id_payload(&t.id_token)?,
        format!(
            r#"{},"email":"changed@example.org","email_verified":false}}"#,
            id_head(&half_hash(&t.access_token))
        )
    );
    Ok(())
}

#[test]
fn the_access_row_records_the_profile_the_wait_answered() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("scope", "openid email")])?;
    f.answer = SubjectState::new(GENERATION, true, profile_of("changed@example.org", false)?);
    let t = tokens(&f.redeem(&code, NOW)?)?;
    let row = f
        .rows(NOW)
        .remove(&Key::Access(secret_digest(&t.access_token)))
        .map(|r: Record| r.encode());
    let profile = profile_bytes(
        "alice",
        "changed@example.org",
        false,
        "Alice Liddell",
        &["admin", "staff"],
    );
    assert_eq!(
        row,
        Some(access_bytes_with(
            CLIENT,
            "alice",
            &["email", "openid"],
            NOW.secs() + 3_600,
            &profile
        ))
    );
    Ok(())
}
