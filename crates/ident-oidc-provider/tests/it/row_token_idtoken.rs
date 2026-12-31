use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{CLIENT, ISSUER, NOW, NoSign, kid};
use ident_base::{UnixTime, b64url_decode};
use ident_jose::{
    Audience, Issuer, Jwk, JwkEntry, JwkSet, Jwt, Leeway, Policy, Rs256, TokenKind, Typ,
};
use ident_oidc_provider::{Key, Route};
use serde::Deserialize;
use token_rig::{
    AUTH_TIME, Fixture, Flipped, NONCE, error_of, half_hash, id_payload, redemption, secret_digest,
    tokens,
};

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    auth_time: u64,
    nonce: Option<String>,
    at_hash: String,
}

struct IdToken;

impl TokenKind for IdToken {
    const TYP: Typ = Typ::Generic;
    type Claims = Claims;
}

fn published(f: &Fixture) -> Result<JwkSet> {
    let r = f
        .rig
        .provider
        .respond(Route::Jwks)
        .ok_or("no JWKS answer")?;
    Ok(JwkSet::decode_public(r.body())?)
}

fn verified(f: &Fixture, token: &str, at: UnixTime) -> Result<Claims> {
    let jwt = Jwt::parse(token)?;
    let kid = jwt.kid().cloned().ok_or("the token names no key")?;
    let set = published(f)?;
    let Some(JwkEntry::Public(jwk)) = set.find(&kid) else {
        return Err("the kid is not in the published JWKS".into());
    };
    let policy = Policy::<IdToken>::new(
        Issuer::new(ISSUER)?,
        Audience::new(CLIENT)?,
        Leeway::new(0)?,
    )?;
    Ok(jwt
        .verify(&Jwk::verify_key::<Rs256>(jwk)?)?
        .claims(&policy, at)?)
}

#[test]
fn the_claims_are_exactly_these_under_a_fixed_clock_and_verify_under_the_published_jwks() -> Result
{
    let mut f = Fixture::new()?;
    let code = f.code(&[("nonce", NONCE)])?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(
        verified(&f, &t.id_token, NOW)?,
        Claims {
            iss: ISSUER.to_owned(),
            sub: "alice".to_owned(),
            aud: CLIENT.to_owned(),
            exp: NOW.secs() + 600,
            iat: NOW.secs(),
            auth_time: AUTH_TIME,
            nonce: Some(NONCE.to_owned()),
            at_hash: half_hash(&t.access_token),
        }
    );
    assert_eq!(
        id_payload(&t.id_token)?,
        format!(
            r#"{{"iss":"{ISSUER}","sub":"alice","aud":"{CLIENT}","exp":1700000600,"iat":1700000000,"auth_time":1699999990,"nonce":"{NONCE}","at_hash":"{}"}}"#,
            half_hash(&t.access_token)
        )
    );
    Ok(())
}

#[test]
fn the_header_is_rs256_under_the_id_token_key_by_its_thumbprint_and_typ_jwt() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    let header = String::from_utf8(b64url_decode(
        t.id_token.split('.').next().ok_or("header")?,
    )?)?;
    assert_eq!(
        header,
        format!(r#"{{"alg":"RS256","kid":"{}","typ":"JWT"}}"#, kid()?)
    );
    assert_eq!(verified(&f, &t.id_token, NOW)?.sub, "alice");
    Ok(())
}

#[test]
fn a_nonce_is_echoed_when_the_request_had_one_and_absent_when_it_had_none() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[("nonce", "a nonce/with+odd chars")])?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    assert_eq!(
        verified(&f, &t.id_token, NOW)?.nonce.as_deref(),
        Some("a nonce/with+odd chars")
    );
    let code = f.code(&[])?;
    let t = tokens(&f.redeem(&code, NOW)?)?;
    let text = id_payload(&t.id_token)?;
    assert!(!text.contains("nonce"), "{text}");
    assert_eq!(verified(&f, &t.id_token, NOW)?.nonce, None);
    Ok(())
}

#[test]
fn at_hash_is_the_left_half_of_the_sha256_of_this_responses_access_token() -> Result {
    let mut f = Fixture::new()?;
    let first = f.issue(&[])?;
    let second = f.issue(&[])?;
    assert_ne!(first.access_token, second.access_token);
    for t in [&first, &second] {
        let hash = verified(&f, &t.id_token, NOW)?.at_hash;
        assert_eq!(hash, half_hash(&t.access_token));
        assert_eq!(hash.len(), 22);
    }
    assert_ne!(
        verified(&f, &first.id_token, NOW)?.at_hash,
        verified(&f, &second.id_token, NOW)?.at_hash
    );
    Ok(())
}

#[test]
fn the_token_expires_a_lifetime_after_it_is_issued() -> Result {
    let mut f = Fixture::new()?;
    let t = f.issue(&[])?;
    assert_eq!(
        verified(&f, &t.id_token, UnixTime::new(NOW.secs() + 599))?.exp,
        NOW.secs() + 600
    );
    let expired = verified(&f, &t.id_token, UnixTime::new(NOW.secs() + 600));
    assert_eq!(
        expired.err().and_then(|e| e
            .downcast_ref::<ident_jose::Error>()
            .map(ident_jose::Error::kind)),
        Some(ident_jose::ErrorKind::Expired)
    );
    Ok(())
}

#[test]
fn every_claim_the_token_carries_is_advertised() -> Result {
    let mut f = Fixture::new()?;
    f.session = true;
    let t = f.issue(&[("nonce", NONCE), ("scope", "openid profile email groups")])?;
    #[derive(Deserialize)]
    struct Doc {
        claims_supported: Vec<String>,
    }
    let doc: Doc = serde_json::from_slice(f.rig.provider.metadata_json())?;
    let carried: std::collections::BTreeMap<String, serde::de::IgnoredAny> =
        serde_json::from_str(&id_payload(&t.id_token)?)?;
    let mut names: Vec<_> = carried.keys().cloned().collect();
    names.sort();
    let mut advertised = doc.claims_supported;
    advertised.sort();
    assert_eq!(names, advertised);
    Ok(())
}

#[test]
fn a_signature_that_does_not_verify_releases_nothing_and_leaves_the_code_unspent() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let before = f.rows(NOW);
    let req = redemption(CLIENT, &f.secret, &code)?;
    for (name, answered) in [
        ("a flipped bit", {
            let step = f.rig.provider.token(&req, NOW);
            f.finish(step, &Flipped, NOW)?
        }),
        ("a signer that fails", {
            let step = f.rig.provider.token(&req, NOW);
            f.finish(step, &NoSign, NOW)?
        }),
    ] {
        assert_eq!(
            error_of(&answered),
            (500, r#"{"error":"server_error"}"#.to_owned()),
            "{name}"
        );
        assert_eq!(f.rows(NOW), before, "{name} wrote nothing");
    }
    let t = tokens(&f.exchange(&req, NOW)?)?;
    assert!(
        f.rows(NOW)
            .contains_key(&Key::Access(secret_digest(&t.access_token))),
        "the code is still good for the real signer"
    );
    Ok(())
}
