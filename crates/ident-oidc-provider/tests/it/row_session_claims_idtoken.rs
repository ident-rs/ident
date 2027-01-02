use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{GENERATION, NOW, browser, code_of, consent, login, query, session_claim};
use ident_base::{BrowserBinding, Secret};
use ident_oidc_provider::{Browser, Decision, Grant};
use token_rig::{AUTH_TIME, Fixture, NONCE, half_hash, id_head, id_payload, tokens};

#[test]
fn the_id_token_carries_acr_amr_and_sid_after_at_hash_with_amr_in_the_order_given() -> Result {
    let mut f = Fixture::new()?;
    f.session = true;
    let t = f.issue(&[("nonce", NONCE)])?;
    assert_eq!(
        id_payload(&t.id_token)?,
        format!(
            r#"{},"acr":"https://ident.rs/acr/pwd","amr":["pwd","mfa"],"sid":"sid-1"}}"#,
            id_head(&half_hash(&t.access_token))
        )
    );
    Ok(())
}

#[test]
fn the_session_claims_come_before_the_email_claims() -> Result {
    let mut f = Fixture::new()?;
    f.session = true;
    let t = f.issue(&[("nonce", NONCE), ("scope", "openid email")])?;
    assert_eq!(
        id_payload(&t.id_token)?,
        format!(
            r#"{},"acr":"https://ident.rs/acr/pwd","amr":["pwd","mfa"],"sid":"sid-1","email":"a@example.org","email_verified":true}}"#,
            id_head(&half_hash(&t.access_token))
        )
    );
    Ok(())
}

#[test]
fn a_session_logged_in_through_a_ticket_reaches_the_id_token_by_the_login_and_by_the_consent()
-> Result {
    let mut f = Fixture::new()?;
    let bare = browser(None)?;
    let claim = session_claim("alice", AUTH_TIME, GENERATION)?;
    let q = query(&[("nonce", NONCE), ("prompt", "consent")], &[])?;
    let asked = login(f.rig.get(&q, &bare, NOW)?)?;
    let logged_in = Decision::LoggedIn(claim.clone());
    let ask = consent(f.rig.resume(asked.ticket(), &bare, logged_in, NOW)?)?;
    let grant = Decision::Consented(Grant::new(ask.scopes().clone(), None));
    let later = Browser::new(BrowserBinding::from(&Secret::new([7; 32])), Some(claim));
    let code = code_of(f.rig.resume(ask.ticket(), &later, grant, NOW)?)?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(
        id_payload(&t.id_token)?,
        format!(
            r#"{},"acr":"https://ident.rs/acr/pwd","amr":["pwd","mfa"],"sid":"sid-1"}}"#,
            id_head(&half_hash(&t.access_token))
        )
    );
    Ok(())
}

#[test]
fn a_login_that_resumes_a_ticket_straight_to_a_code_carries_its_session() -> Result {
    let mut f = Fixture::new()?;
    let bare = browser(None)?;
    let claim = session_claim("alice", AUTH_TIME, GENERATION)?;
    let q = query(&[("nonce", NONCE)], &[])?;
    let asked = login(f.rig.get(&q, &bare, NOW)?)?;
    let logged_in = Decision::LoggedIn(claim);
    let code = code_of(f.rig.resume(asked.ticket(), &bare, logged_in, NOW)?)?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(
        id_payload(&t.id_token)?,
        format!(
            r#"{},"acr":"https://ident.rs/acr/pwd","amr":["pwd","mfa"],"sid":"sid-1"}}"#,
            id_head(&half_hash(&t.access_token))
        )
    );
    Ok(())
}
