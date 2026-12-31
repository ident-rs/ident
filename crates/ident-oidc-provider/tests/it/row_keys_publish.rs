use crate::common;
use crate::token_rig;

use common::rig::{ISSUER, NOW, es_kid};
use common::{Result, a2_pair, es_pair, rsa_pair, synthetic};
use ident_base::UnixTime;
use ident_jose::{JwkEntry, Kid};
use ident_oidc_provider::{
    EMERGENCY_LEAD_SECS, JWKS_MAX_AGE_SECS, KeyLead, KeyPurpose, PublishedKey, Route,
    STANDARD_LEAD_SECS, SigningKeys, Step, TokenAlg,
};
use token_rig::{Fixture, error_of, header_of, refused, tokens};

#[derive(serde::Deserialize)]
struct Jwks {
    keys: Vec<common::Members>,
}

const ES: &str = "es-client";

fn at(
    pair: &common::Pair,
    purpose: KeyPurpose,
    lead: KeyLead,
    published: u64,
) -> Result<PublishedKey> {
    Ok(PublishedKey::new(
        pair.public.clone(),
        purpose,
        lead,
        UnixTime::new(published),
    )?)
}

fn es_set(lead: KeyLead, es: u64) -> Result<SigningKeys> {
    Ok(SigningKeys::new(vec![
        at(&a2_pair()?, KeyPurpose::AccessToken, KeyLead::Standard, 0)?,
        at(&rsa_pair()?, KeyPurpose::IdToken, KeyLead::Standard, 0)?,
        at(&es_pair()?, KeyPurpose::IdToken, lead, es)?,
    ])?)
}

fn answered(f: &mut Fixture, secret: &str, code: &str, now: UnixTime) -> Result<(u16, String)> {
    let response = f.redeem_as(ES, secret, code, now)?;
    let (status, body) = error_of(&response);
    if status == 200 {
        let t = tokens(&response)?;
        return Ok((200, header_of(&t.id_token)?));
    }
    Ok((status, body))
}

#[test]
fn the_constants_are_derived_not_chosen() {
    assert_eq!(JWKS_MAX_AGE_SECS, 300);
    assert_eq!(EMERGENCY_LEAD_SECS, JWKS_MAX_AGE_SECS + 900);
    assert_eq!(EMERGENCY_LEAD_SECS, 1_200);
    assert_eq!(STANDARD_LEAD_SECS, 7 * 86_400);
}

#[test]
fn a_key_signs_from_its_publication_plus_its_lead() -> Result {
    let es = es_pair()?;
    for (lead, secs) in [
        (KeyLead::Standard, STANDARD_LEAD_SECS),
        (KeyLead::Emergency, EMERGENCY_LEAD_SECS),
    ] {
        let key = at(&es, KeyPurpose::IdToken, lead, 5_000)?;
        assert_eq!(key.signs_from(), UnixTime::new(5_000 + secs));
    }
    Ok(())
}

#[test]
fn a_key_published_but_not_yet_signing_is_in_the_jwks_and_signs_nothing() -> Result {
    let published = NOW.secs() + 1 - STANDARD_LEAD_SECS;
    let mut f = Fixture::with_keys(es_set(KeyLead::Standard, published)?)?;
    let secret = f.client_of(ES, TokenAlg::Es256)?;
    let jwks = f.rig.provider.respond(Route::Jwks).ok_or("no JWKS")?;
    let doc: Jwks = serde_json::from_slice(jwks.body())?;
    let kids: Vec<_> = doc
        .keys
        .iter()
        .filter_map(|k| k.get("kid").map(String::as_str))
        .collect();
    assert!(kids.contains(&es_kid()?.as_str()));
    let code = f.code(&[("client_id", ES)])?;
    let before = f.rows(NOW);
    let answer = answered(&mut f, &secret, &code, NOW)?;
    assert_eq!(answer, refused(500, "server_error"));
    assert_eq!(f.rows(NOW), before);
    let signed = answered(&mut f, &secret, &code, UnixTime::new(NOW.secs() + 1))?;
    assert_eq!(
        signed,
        (
            200,
            format!(r#"{{"alg":"ES256","kid":"{}","typ":"JWT"}}"#, es_kid()?)
        )
    );
    Ok(())
}

#[test]
fn an_emergency_key_published_at_t_signs_at_t_plus_1200_and_not_at_t_plus_1199() -> Result {
    let t = NOW.secs() - (EMERGENCY_LEAD_SECS - 1);
    let mut f = Fixture::with_keys(es_set(KeyLead::Emergency, t)?)?;
    let secret = f.client_of(ES, TokenAlg::Es256)?;
    let code = f.code(&[("client_id", ES)])?;
    assert_eq!(NOW.secs(), t + 1_199);
    assert_eq!(
        answered(&mut f, &secret, &code, NOW)?,
        refused(500, "server_error")
    );
    let (status, _) = answered(&mut f, &secret, &code, UnixTime::new(t + 1_200))?;
    assert_eq!(status, 200);
    Ok(())
}

fn chosen(keys: SigningKeys) -> Result<(Kid, TokenAlg, KeyPurpose)> {
    let mut f = Fixture::with_keys(keys)?;
    let code = f.code(&[])?;
    let secret = f.secret.clone();
    let Step::Sign(request) = f.until_signed(common::rig::CLIENT, &secret, &code, NOW)? else {
        return Err("no signature asked for".into());
    };
    Ok((request.kid().clone(), request.alg(), request.purpose()))
}

#[test]
fn of_two_keys_of_one_pair_the_latest_signs_from_at_or_before_now_signs() -> Result {
    let (rsa, a2) = (rsa_pair()?, a2_pair()?);
    let set = |rsa_at: u64, a2_at: u64, flip: bool| -> Result<SigningKeys> {
        let mut keys = vec![
            synthetic(1, KeyPurpose::AccessToken)?,
            at(&rsa, KeyPurpose::IdToken, KeyLead::Emergency, rsa_at)?,
            at(&a2, KeyPurpose::IdToken, KeyLead::Emergency, a2_at)?,
        ];
        if flip {
            keys.swap(1, 2);
        }
        Ok(SigningKeys::new(keys)?)
    };
    let now = NOW.secs();
    for flip in [false, true] {
        let key = |keys| -> Result<Kid> { Ok(chosen(keys)?.0) };
        assert_eq!(
            key(set(now - 5_000, now - 4_000, flip)?)?,
            a2.kid,
            "later wins"
        );
        assert_eq!(
            key(set(now - 4_000, now - 5_000, flip)?)?,
            rsa.kid,
            "later wins"
        );
        assert_eq!(
            key(set(now - 5_000, now - 1_199, flip)?)?,
            rsa.kid,
            "a key not yet signing is passed over"
        );
        assert_eq!(
            key(set(now - 5_000, now - 1_200, flip)?)?,
            a2.kid,
            "a key signing from now signs"
        );
    }
    let (kid, alg, purpose) = chosen(set(now - 5_000, now - 4_000, false)?)?;
    assert_eq!(
        (kid, alg, purpose),
        (a2.kid, TokenAlg::Rs256, KeyPurpose::IdToken)
    );
    Ok(())
}

#[test]
fn a_client_of_an_algorithm_no_key_signs_is_server_error_and_never_signed_otherwise() -> Result {
    let mut f = Fixture::new()?;
    let secret = f.client_of(ES, TokenAlg::MlDsa65)?;
    let code = f.code(&[("client_id", ES)])?;
    let before = f.rows(NOW);
    assert_eq!(
        answered(&mut f, &secret, &code, NOW)?,
        refused(500, "server_error")
    );
    assert_eq!(f.rows(NOW), before);
    Ok(())
}

#[test]
fn the_jwks_is_json_cached_for_the_max_age_and_the_document_carries_no_cache_header() -> Result {
    let p = common::provider(ISSUER)?;
    let jwks = p.respond(Route::Jwks).ok_or("no JWKS")?;
    let mut headers: Vec<_> = jwks
        .headers()
        .iter()
        .map(|(n, v)| {
            (
                n.as_str().to_owned(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    headers.sort();
    assert_eq!(
        headers,
        [
            ("cache-control".to_owned(), "public, max-age=300".to_owned()),
            ("content-type".to_owned(), "application/json".to_owned()),
        ]
    );
    assert_eq!(JWKS_MAX_AGE_SECS, 300);
    let document = p.respond(Route::Metadata).ok_or("no document")?;
    assert_eq!(
        document.headers().get("content-type").map(|v| v.as_bytes()),
        Some(&b"application/json"[..])
    );
    assert!(document.headers().get("cache-control").is_none());
    let entries = p
        .jwks()
        .entries()
        .filter(|e| matches!(e, JwkEntry::Public(_)))
        .count();
    assert_eq!(entries, 3);
    Ok(())
}
