use crate::common;
use crate::token_rig;

use common::rig::{CLIENT, NOW, es_kid, kid};
use common::{Result, a2_pair, es_pair, published, rsa_pair};
use ident_jose::JwkEntry;
use ident_oidc_provider::{KeyPurpose, Route, SigningKeys, Step, TokenAlg};
use token_rig::{Fixture, error_of};

const ES: &str = "es-client";

#[test]
fn an_id_token_is_signed_under_the_id_token_key_though_the_access_token_key_is_first() -> Result {
    let mut f = Fixture::new()?;
    let jwks = f.rig.provider.jwks();
    let first = match jwks.entries().next() {
        Some(JwkEntry::Public(key)) => key.kid().map(|k| k.as_str().to_owned()),
        _ => None,
    };
    assert_eq!(first, Some(a2_pair()?.kid.as_str().to_owned()));
    let code = f.code(&[])?;
    let secret = f.secret.clone();
    let Step::Sign(request) = f.until_signed(CLIENT, &secret, &code, NOW)? else {
        return Err("no signature asked for".into());
    };
    assert_eq!(request.purpose(), KeyPurpose::IdToken);
    assert_eq!(request.alg(), TokenAlg::Rs256);
    assert_eq!(request.kid().as_str(), kid()?);
    assert_ne!(request.kid().as_str(), first.unwrap_or_default());
    Ok(())
}

#[test]
fn an_es256_key_of_the_access_token_purpose_never_signs_an_id_token() -> Result {
    let keys = SigningKeys::new(vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
        published(&es_pair()?, KeyPurpose::AccessToken)?,
    ])?;
    let mut f = Fixture::with_keys(keys)?;
    let secret = f.client_of(ES, TokenAlg::Es256)?;
    let code = f.code(&[("client_id", ES)])?;
    let before = f.rows(NOW);
    let response = f.redeem_as(ES, &secret, &code, NOW)?;
    assert_eq!(
        error_of(&response),
        (500, r#"{"error":"server_error"}"#.to_owned())
    );
    assert_eq!(f.rows(NOW), before);
    let jwks = f.rig.provider.respond(Route::Jwks).ok_or("no JWKS")?;
    assert!(String::from_utf8_lossy(jwks.body()).contains(&es_kid()?));
    Ok(())
}
