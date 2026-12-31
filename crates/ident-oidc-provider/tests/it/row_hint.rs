use crate::common;

use common::rig::{
    CLIENT, ISSUER, NOW, Rig, browser, error, es_kid, flipped, hint, kid, query, redirect, signed,
    signed_es, signed_with,
};
use common::{Result, a2_pair, es_pair, published, rsa_pair};
use ident_oidc_provider::{ConsentPolicy, KeyPurpose, Outcome, Pkce, Reauth, Refresh, SigningKeys};

fn rig() -> Result<Rig> {
    client(Rig::new()?)
}

fn client(mut rig: Rig) -> Result<Rig> {
    rig.confidential(
        CLIENT,
        &[common::rig::CB],
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        Refresh::Denied,
    )?;
    Ok(rig)
}

fn claims(iss: &str, rest: &str) -> String {
    format!(r#"{{"iss":"{iss}","aud":"{CLIENT}","exp":1000{rest}}}"#)
}

fn refused(rig: &mut Rig, token: &str) -> Result {
    let q = query(&[("id_token_hint", token)], &[])?;
    let outcome = rig.get(&q, &browser(None)?, NOW)?;
    assert_eq!(error(outcome, Some("xyz"))?, "invalid_request", "{token}");
    Ok(())
}

fn read_back(rig: &mut Rig, token: &str) -> Result {
    let b = browser(Some(("alice", 1_699_999_990)))?;
    let q = query(&[("id_token_hint", token)], &[])?;
    let r = redirect(rig.get(&q, &b, NOW)?)?;
    assert_eq!((r.status, r.names()), (302, vec!["code", "state", "iss"]));
    Ok(())
}

const ALICE: &str = r#","sub":"alice""#;

#[test]
fn an_expired_token_of_this_issuer_is_read_back() -> Result {
    let mut rig = rig()?;
    read_back(&mut rig, &hint("alice")?)?;
    let b = browser(Some(("alice", 1_699_999_990)))?;
    let q = query(&[("id_token_hint", &hint("bob")?)], &[])?;
    let Outcome::NeedLogin(n) = rig.get(&q, &b, NOW)? else {
        return Err("the hint's subject is not the browser's, so a login".into());
    };
    assert_eq!(n.reauth(), Reauth::NotRequired);
    assert!(n.fresh_enough(NOW, NOW));
    Ok(())
}

#[test]
fn a_token_of_another_issuer_than_this_one_is_invalid_request() -> Result {
    let mut rig = rig()?;
    read_back(&mut rig, &signed(&claims(ISSUER, ALICE))?)?;
    for iss in [
        "https://other.example",
        "https://op.example/",
        "HTTPS://op.example",
        "https://op.example/x",
        "",
    ] {
        refused(&mut rig, &signed(&claims(iss, ALICE))?)?;
    }
    refused(
        &mut rig,
        &signed(&format!(r#"{{"sub":"alice","aud":"{CLIENT}","exp":1000}}"#))?,
    )
}

#[test]
fn a_token_under_a_kid_this_provider_does_not_publish_is_invalid_request() -> Result {
    let mut rig = rig()?;
    read_back(&mut rig, &signed_with(&kid()?, &claims(ISSUER, ALICE))?)?;
    refused(&mut rig, &signed_with("frodo", &claims(ISSUER, ALICE))?)
}

#[test]
fn a_token_whose_signature_is_changed_or_missing_is_invalid_request() -> Result {
    let mut rig = rig()?;
    let good = hint("alice")?;
    read_back(&mut rig, &good)?;
    let (body, _) = good.rsplit_once('.').ok_or("compact")?;
    let none = {
        let header =
            ident_base::b64url_encode(format!(r#"{{"alg":"none","kid":"{}"}}"#, kid()?).as_bytes());
        let payload = ident_base::b64url_encode(claims(ISSUER, ALICE).as_bytes());
        format!("{header}.{payload}.")
    };
    for token in [flipped(&good)?, format!("{body}."), none] {
        refused(&mut rig, &token)?;
    }
    Ok(())
}

#[test]
fn a_token_without_a_usable_subject_or_audience_or_not_a_jwt_is_invalid_request() -> Result {
    let mut rig = rig()?;
    let long = format!(r#","sub":"{}""#, "s".repeat(256));
    for token in [
        signed(&claims(ISSUER, ""))?,
        signed(&claims(ISSUER, r#","sub":"""#))?,
        signed(&claims(ISSUER, &long))?,
        signed(&format!(r#"{{"iss":"{ISSUER}","sub":"alice","exp":1000}}"#))?,
        "a.b.c".to_owned(),
    ] {
        refused(&mut rig, &token)?;
    }
    Ok(())
}

#[test]
fn a_token_may_be_issued_or_valid_from_a_few_seconds_ahead_of_the_clock_and_no_more() -> Result {
    let mut rig = rig()?;
    let ahead = |name: &str, by: u64| {
        signed(&claims(
            ISSUER,
            &format!(r#"{ALICE},"{name}":{}"#, NOW.secs() + by),
        ))
    };
    for name in ["iat", "nbf"] {
        read_back(&mut rig, &ahead(name, 30)?)?;
        refused(&mut rig, &ahead(name, 31)?)?;
    }
    Ok(())
}

#[test]
fn an_es256_token_of_this_issuer_is_read_back() -> Result {
    let mut rig = rig()?;
    let good = signed_es(&claims(ISSUER, ALICE))?;
    read_back(&mut rig, &good)?;
    refused(&mut rig, &flipped(&good)?)?;
    refused(&mut rig, &signed_with(&es_kid()?, &claims(ISSUER, ALICE))?)
}

#[test]
fn a_token_signed_under_an_access_token_key_is_invalid_request() -> Result {
    let keys = SigningKeys::new(vec![
        published(&rsa_pair()?, KeyPurpose::AccessToken)?,
        published(&a2_pair()?, KeyPurpose::IdToken)?,
        published(&es_pair()?, KeyPurpose::IdToken)?,
    ])?;
    let mut rig = client(Rig::with_keys(keys)?)?;
    refused(&mut rig, &signed(&claims(ISSUER, ALICE))?)?;
    read_back(&mut rig, &signed_es(&claims(ISSUER, ALICE))?)
}
