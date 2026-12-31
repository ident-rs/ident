use crate::common;
use crate::token_rig;

use common::rig::{CLIENT, ISSUER, NOW, NoSign, es_kid, kid};
use common::{
    Discovery, Host, Members, Result, a2_pair, es_pair, kid_of, published, rfc7638, rs256_keys,
    rsa_pair, synthetic,
};
use ident_base::{UnixTime, b64url_decode};
use ident_jose::{AnyVerifyKey, Jwk, JwkEntry, JwkSet, Jwt, SigningAlg};
use ident_oidc_provider::{
    ErrorKind, KeyLead, KeyPurpose, PublishedKey, Route, SigningKeys, Step, TokenAlg,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use token_rig::{Fixture, Flipped, error_of, half_hash, header_of, id_payload, tokens};

const ES: &str = "es-client";

fn make(members: &Members) -> Result<Jwk> {
    Ok(Jwk::decode(&serde_json::to_vec(members)?)?)
}

fn offered(members: &Members) -> Result<core::result::Result<PublishedKey, ErrorKind>> {
    Ok(PublishedKey::new(
        make(members)?,
        KeyPurpose::IdToken,
        KeyLead::Standard,
        UnixTime::new(0),
    )
    .map_err(|e| e.kind()))
}

fn with(members: &Members, change: &[(&str, Option<&str>)]) -> Members {
    let mut map = members.clone();
    for (name, value) in change {
        match value {
            Some(value) => map.insert((*name).to_owned(), (*value).to_owned()),
            None => map.remove(*name),
        };
    }
    map
}

fn named(members: &Members, alg: Option<&str>, usage: Option<&str>) -> Result<Members> {
    let bare = with(
        members,
        &[("kid", None), ("alg", None), ("use", None), ("d", None)],
    );
    let kid = kid_of(&make(&bare)?);
    Ok(with(
        &bare,
        &[("kid", Some(kid.as_str())), ("alg", alg), ("use", usage)],
    ))
}

fn keys_file(name: &str) -> Result<Members> {
    let mut all: BTreeMap<String, Members> =
        serde_json::from_str(include_str!("../../../../vectors/node-interop/keys.json"))?;
    Ok(all.remove(name).ok_or("no such key")?)
}

fn p384() -> Result<Members> {
    keys_file("ES384")
}

fn p256() -> Result<Members> {
    keys_file("ES256")
}

#[test]
fn rfc_7638_3_1_key_is_accepted_under_its_thumbprint_as_rs256() -> Result {
    let (members, thumbprint) = rfc7638()?;
    let key = offered(&named(&members, Some("RS256"), Some("sig"))?)?;
    assert_eq!(
        key.as_ref().map(|k| k.kid().as_str()),
        Ok(thumbprint.as_str())
    );
    assert_eq!(key.as_ref().map(PublishedKey::alg), Ok(TokenAlg::Rs256));
    assert_eq!(
        key.as_ref().map(PublishedKey::purpose),
        Ok(KeyPurpose::IdToken)
    );
    Ok(())
}

#[test]
fn a_kid_that_is_not_the_thumbprint_is_malformed_and_no_kid_is_missing() -> Result {
    let (members, _) = rfc7638()?;
    let good = named(&members, Some("RS256"), Some("sig"))?;
    assert_eq!(
        offered(&with(&good, &[("kid", Some("2011-04-29"))]))?.err(),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        offered(&with(&good, &[("kid", None)]))?.err(),
        Some(ErrorKind::Missing)
    );
    Ok(())
}

#[test]
fn an_alg_or_use_other_than_the_policys_is_malformed() -> Result {
    let (members, _) = rfc7638()?;
    for (alg, usage) in [
        (None, Some("sig")),
        (Some("RS384"), Some("sig")),
        (Some("PS256"), Some("sig")),
        (Some("ES256"), Some("sig")),
        (Some("RS256"), None),
        (Some("RS256"), Some("enc")),
    ] {
        assert_eq!(
            offered(&named(&members, alg, usage)?)?.err(),
            Some(ErrorKind::Malformed),
            "{alg:?} {usage:?}"
        );
    }
    Ok(())
}

#[test]
fn es256_is_taken_on_a_p256_key_and_nothing_else_is() -> Result {
    let key = offered(&named(&p256()?, Some("ES256"), Some("sig"))?)?;
    assert_eq!(key.as_ref().map(PublishedKey::alg), Ok(TokenAlg::Es256));
    assert_eq!(
        key.as_ref().map(|k| k.kid().as_str().to_owned()),
        Ok(es_kid()?)
    );
    for (members, alg) in [(p384()?, "ES256"), (p384()?, "ES384"), (p256()?, "RS256")] {
        assert_eq!(
            offered(&named(&members, Some(alg), Some("sig"))?)?.err(),
            Some(ErrorKind::Malformed),
            "{alg}"
        );
    }
    let (rsa, _) = rfc7638()?;
    assert_eq!(
        offered(&named(&rsa, Some("ES256"), Some("sig"))?)?.err(),
        Some(ErrorKind::Malformed)
    );
    Ok(())
}

#[test]
fn a_set_needs_an_rs256_key_for_each_purpose() -> Result {
    let new = |keys: Vec<PublishedKey>| SigningKeys::new(keys).map(|_| ()).map_err(|e| e.kind());
    let access = || published(&a2_pair()?, KeyPurpose::AccessToken);
    let id = || published(&rsa_pair()?, KeyPurpose::IdToken);
    let es_id = || published(&es_pair()?, KeyPurpose::IdToken);
    let es_access = || published(&es_pair()?, KeyPurpose::AccessToken);
    assert_eq!(new(vec![access()?, id()?]), Ok(()));
    assert_eq!(new(vec![access()?, es_id()?]), Err(ErrorKind::Missing));
    assert_eq!(new(vec![id()?, es_id()?]), Err(ErrorKind::Missing));
    assert_eq!(new(vec![id()?, es_access()?]), Err(ErrorKind::Missing));
    assert_eq!(new(vec![access()?]), Err(ErrorKind::Missing));
    assert_eq!(new(vec![id()?]), Err(ErrorKind::Missing));
    assert_eq!(
        new(vec![
            published(&a2_pair()?, KeyPurpose::IdToken)?,
            published(&rsa_pair()?, KeyPurpose::IdToken)?
        ]),
        Err(ErrorKind::Missing)
    );
    assert_eq!(
        new(vec![synthetic(1, KeyPurpose::IdToken)?]),
        Err(ErrorKind::Missing)
    );
    Ok(())
}

#[test]
fn the_algorithm_map_into_jose_is_total_and_injective() {
    let all = [TokenAlg::Es256, TokenAlg::Rs256, TokenAlg::MlDsa65];
    assert_eq!(
        all.map(TokenAlg::signing_alg),
        [SigningAlg::Es256, SigningAlg::Rs256, SigningAlg::MlDsa65]
    );
    assert_eq!(all.map(TokenAlg::name), ["ES256", "RS256", "ML-DSA-65"]);
}

fn es_set() -> Result<SigningKeys> {
    Ok(SigningKeys::new(vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&es_pair()?, KeyPurpose::IdToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
    ])?)
}

fn algs(keys: SigningKeys) -> Result<Vec<String>> {
    let p = common::provider_with(ISSUER, keys)?;
    let doc: Discovery = serde_json::from_slice(p.metadata_json())?;
    Ok(doc.id_token_signing_alg_values_supported)
}

#[test]
fn the_discovery_list_is_strongest_first_whatever_the_set_order() -> Result {
    assert_eq!(algs(es_set()?)?, ["ES256", "RS256"]);
    assert_eq!(algs(common::keys()?)?, ["ES256", "RS256"]);
    assert_eq!(algs(rs256_keys()?)?, ["RS256"]);
    Ok(())
}

#[derive(Deserialize)]
struct Claims {
    aud: String,
    at_hash: String,
}

fn es_client() -> Result<(Fixture, String)> {
    let mut f = Fixture::new()?;
    let secret = f.client_of(ES, TokenAlg::Es256)?;
    Ok((f, secret))
}

fn id_token_of(f: &mut Fixture, client: &str, secret: &str) -> Result<token_rig::Tokens> {
    let code = f.code(&[("client_id", client)])?;
    tokens(&f.redeem_as(client, secret, &code, NOW)?)
}

#[test]
fn an_es256_clients_id_token_is_es256_under_the_es256_key() -> Result {
    let (mut f, secret) = es_client()?;
    let t = id_token_of(&mut f, ES, &secret)?;
    assert_eq!(
        header_of(&t.id_token)?,
        format!(r#"{{"alg":"ES256","kid":"{}","typ":"JWT"}}"#, es_kid()?)
    );
    let signature = t.id_token.rsplit('.').next().ok_or("no signature")?;
    assert_eq!(b64url_decode(signature)?.len(), 64);
    let served = f
        .rig
        .provider
        .respond(Route::Jwks)
        .ok_or("no JWKS answer")?;
    let set = JwkSet::decode_public(served.body())?;
    let jwt = Jwt::parse(&t.id_token)?;
    let kid = jwt.kid().cloned().ok_or("no kid")?;
    let Some(JwkEntry::Public(jwk)) = set.find(&kid) else {
        return Err("the kid is not published".into());
    };
    let verified = jwt.verify_any(&AnyVerifyKey::from_jwk_for(jwk, SigningAlg::Es256)?)?;
    let claims: Claims = serde_json::from_str(&id_payload(&t.id_token)?)?;
    drop(verified);
    assert_eq!(claims.at_hash, half_hash(&t.access_token));
    assert_eq!(claims.aud, ES);
    Ok(())
}

fn refused(
    f: &Fixture,
    response: &http::Response<Vec<u8>>,
    before: &std::collections::BTreeMap<ident_oidc_provider::Key, ident_oidc_provider::Record>,
) {
    assert_eq!(error_of(response), token_rig::refused(500, "server_error"));
    assert!(!String::from_utf8_lossy(response.body()).contains("id_token"));
    assert_eq!(&f.rows(NOW), before);
}

#[test]
fn a_flipped_bit_in_the_signature_is_server_error_and_commits_nothing() -> Result {
    for client in [CLIENT, ES] {
        let (mut f, es) = es_client()?;
        let secret = if client == ES { es } else { f.secret.clone() };
        let code = f.code(&[("client_id", client)])?;
        let before = f.rows(NOW);
        let request = token_rig::redemption(client, &secret, &code)?;
        let step = f.rig.provider.token(&request, NOW);
        let response = f.finish(step, &Flipped, NOW)?;
        refused(&f, &response, &before);
    }
    Ok(())
}

#[test]
fn a_signature_of_the_other_algorithm_is_server_error() -> Result {
    for (client, other) in [(CLIENT, es_kid()?), (ES, kid()?)] {
        let (mut f, es) = es_client()?;
        let secret = if client == ES { es } else { f.secret.clone() };
        let code = f.code(&[("client_id", client)])?;
        let before = f.rows(NOW);
        let Step::Sign(request) = f.until_signed(client, &secret, &code, NOW)? else {
            return Err("no signature asked for".into());
        };
        let host = Host::new()?;
        let mut e = ident_testkit::seeded(3);
        let other_kid = ident_jose::Kid::new(&other)?;
        let alg = if client == ES {
            SigningAlg::Rs256
        } else {
            SigningAlg::Es256
        };
        let signature = ident_jose::AnySigner::sign(
            &host,
            alg,
            Some(&other_kid),
            request.signing_input(),
            &mut e,
        )?;
        let Step::Done(ident_oidc_provider::Outcome::Respond(response)) =
            request.resume(&signature)
        else {
            return Err("not an answer".into());
        };
        refused(&f, &response, &before);
    }
    Ok(())
}

#[test]
fn drive_asks_the_signer_for_the_requests_kid_and_algorithm_and_a_failing_signer_commits_nothing()
-> Result {
    let (mut f, secret) = es_client()?;
    let code = f.code(&[("client_id", ES)])?;
    let before = f.rows(NOW);
    let request = token_rig::redemption(ES, &secret, &code)?;
    let host = Host::new()?;
    let step = f.rig.provider.token(&request, NOW);
    let response = f.finish(step, &host, NOW)?;
    assert_eq!(response.status(), 200);
    assert_eq!(
        host.asked(),
        [(SigningAlg::Es256, Some(ident_jose::Kid::new(&es_kid()?)?))]
    );
    let code = f.code(&[("client_id", ES)])?;
    let before_failure = f.rows(NOW);
    let request = token_rig::redemption(ES, &secret, &code)?;
    let step = f.rig.provider.token(&request, NOW);
    let response = f.finish(step, &NoSign, NOW)?;
    refused(&f, &response, &before_failure);
    let _ = before;
    Ok(())
}

#[test]
fn published_keys_are_equal_by_kid_algorithm_purpose_and_signing_time() -> Result {
    let at = |pair: &common::Pair, purpose, lead, published| {
        PublishedKey::new(pair.public.clone(), purpose, lead, UnixTime::new(published))
    };
    let (rsa, a2) = (rsa_pair()?, a2_pair()?);
    let key = at(&rsa, KeyPurpose::IdToken, KeyLead::Standard, 0)?;
    assert_eq!(key, at(&rsa, KeyPurpose::IdToken, KeyLead::Standard, 0)?);
    assert_ne!(key, at(&a2, KeyPurpose::IdToken, KeyLead::Standard, 0)?);
    assert_ne!(
        key,
        at(&rsa, KeyPurpose::AccessToken, KeyLead::Standard, 0)?
    );
    assert_ne!(key, at(&rsa, KeyPurpose::IdToken, KeyLead::Emergency, 0)?);
    assert_ne!(key, at(&rsa, KeyPurpose::IdToken, KeyLead::Standard, 1)?);
    Ok(())
}
