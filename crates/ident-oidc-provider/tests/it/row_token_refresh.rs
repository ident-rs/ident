use crate::common;
use crate::refresh_rig;
use crate::token_rig;

use common::Result;
use common::rig::NOW;
use ident_base::b64url_decode;
use ident_oidc_provider::Key;
use refresh_rig::{DEADLINE, RC, Refreshing, refresh_bytes, refresh_key, spent_naming};
use token_rig::{Fixture, secret_digest, tokens};

#[test]
fn a_code_without_offline_access_issues_no_refresh_token() -> Result {
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid email")?;
    let secret = r.secret.clone();
    let response = r.f.redeem_as(RC, &secret, &code, NOW)?;
    let issued = tokens(&response)?;
    assert_eq!(issued.refresh_token, None);
    let text = String::from_utf8(response.body().clone())?;
    assert_eq!(text.matches("refresh_token").count(), 0);
    assert!(
        !r.f.rows(NOW).keys().any(|k| matches!(k, Key::Refresh(_))),
        "no refresh row"
    );
    Ok(())
}

#[test]
fn a_client_that_may_not_refresh_gets_none_though_it_asked() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("scope", "openid offline_access")])?;
    let issued = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(issued.refresh_token, None);
    assert_eq!(issued.scope, "openid");
    Ok(())
}

#[test]
fn offline_access_issues_a_43_character_token_stored_under_its_digest_to_the_family_deadline()
-> Result {
    let mut r = Refreshing::new()?;
    let issued = r.issue()?;
    let token = issued.refresh_token.clone().ok_or("no refresh_token")?;
    assert_eq!(token.len(), 43);
    assert_eq!(b64url_decode(&token)?.len(), 32);
    assert_eq!(issued.scope, "email offline_access openid");
    let access = secret_digest(&issued.access_token);
    assert_eq!(
        r.bytes(&refresh_key(&token), NOW),
        Some(refresh_bytes(
            &["email", "offline_access", "openid"],
            DEADLINE,
            &access,
            0
        )),
        "the row holds the grant, the deadline now plus the lifetime and rotation 0"
    );
    Ok(())
}

#[test]
fn the_spent_code_names_the_refresh_token_and_expires_at_the_family_deadline() -> Result {
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid email offline_access")?;
    let secret = r.secret.clone();
    let issued = tokens(&r.f.redeem_as(RC, &secret, &code, NOW)?)?;
    let token = issued.refresh_token.ok_or("no refresh_token")?;
    assert_eq!(
        r.bytes(&Key::Code(secret_digest(&code)), NOW),
        Some(spent_naming(
            RC,
            &secret_digest(&issued.access_token),
            &secret_digest(&token),
            DEADLINE
        ))
    );
    Ok(())
}

#[test]
fn the_body_holds_refresh_token_between_scope_and_id_token() -> Result {
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid offline_access")?;
    let secret = r.secret.clone();
    let response = r.f.redeem_as(RC, &secret, &code, NOW)?;
    let issued = tokens(&response)?;
    let want = format!(
        r#"{{"access_token":"{}","token_type":"Bearer","expires_in":3600,"scope":"offline_access openid","refresh_token":"{}","id_token":"{}"}}"#,
        issued.access_token,
        issued.refresh_token.ok_or("no refresh_token")?,
        issued.id_token
    );
    assert_eq!(String::from_utf8(response.body().clone())?, want);
    Ok(())
}
