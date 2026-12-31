use crate::common;
use crate::token_rig;

use common::rig::{CLIENT, ISSUER, NOW, NoSign, browser, error, es_kid, kid, query};
use common::{
    Discovery, Members, Result, a2_pair, es_pair, mldsa_pair, published, rfc9964, rsa_pair,
};
use ident_base::{UnixTime, b64url_decode, b64url_encode};
use ident_jose::{AnyVerifyKey, Jwk, JwkEntry, JwkSet, Jws, Jwt, SigningAlg};
use ident_oidc_provider::{
    ErrorKind, KeyLead, KeyPurpose, PublishedKey, Route, SigningKeys, Step, TokenAlg,
};
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::process::{Command, Stdio};
use token_rig::{Fixture, Tokens, error_of, id_payload, tokens};

const PQ: &str = "pq-client";
const ES: &str = "es-client";

/// RFC 9964 A.1.
const KID: &str = "Suiu29qbfuaBaR4Ats-c6XQBePB_OpAxAwcTR_0KXVM";

fn keys() -> Result<SigningKeys> {
    Ok(SigningKeys::new(vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&mldsa_pair()?, KeyPurpose::IdToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
        published(&es_pair()?, KeyPurpose::IdToken)?,
    ])?)
}

fn offered(
    change: &[(&str, Option<&str>)],
) -> Result<core::result::Result<PublishedKey, ErrorKind>> {
    let mut members: Members = rfc9964()?;
    members.remove("priv");
    members.insert("use".to_owned(), "sig".to_owned());
    for (name, value) in change {
        match value {
            Some(value) => members.insert((*name).to_owned(), (*value).to_owned()),
            None => members.remove(*name),
        };
    }
    let jwk = Jwk::decode(&serde_json::to_vec(&members)?)?;
    let lead = KeyLead::Standard;
    Ok(PublishedKey::new(jwk, KeyPurpose::IdToken, lead, UnixTime::new(0)).map_err(|e| e.kind()))
}

#[test]
fn an_akp_key_is_accepted_as_ml_dsa_65_under_its_printed_kid() -> Result {
    let key = offered(&[])?;
    assert_eq!(key.as_ref().map(|k| k.kid().as_str()), Ok(KID));
    assert_eq!(key.as_ref().map(PublishedKey::alg), Ok(TokenAlg::MlDsa65));
    for (change, kind) in [
        (("kid", Some("k")), ErrorKind::Malformed),
        (("use", Some("enc")), ErrorKind::Malformed),
        (("use", None), ErrorKind::Malformed),
        (("kid", None), ErrorKind::Missing),
    ] {
        assert_eq!(offered(&[change])?.err(), Some(kind), "{change:?}");
    }
    Ok(())
}

#[derive(Deserialize)]
struct Served {
    keys: Vec<Members>,
}

#[test]
fn the_set_lists_the_algorithm_first_and_serves_the_public_key_alone() -> Result {
    let p = common::provider_with(ISSUER, keys()?)?;
    let doc: Discovery = serde_json::from_slice(p.metadata_json())?;
    assert_eq!(
        doc.id_token_signing_alg_values_supported,
        ["ML-DSA-65", "ES256", "RS256"]
    );
    let jwks = p.respond(Route::Jwks).ok_or("no JWKS")?;
    let served: Served = serde_json::from_slice(jwks.body())?;
    let mut want = rfc9964()?;
    want.remove("priv");
    want.insert("use".to_owned(), "sig".to_owned());
    assert_eq!(served.keys.len(), 4);
    assert_eq!(served.keys.get(1), Some(&want));
    Ok(())
}

fn clients() -> Result<(Fixture, String, String)> {
    let mut f = Fixture::with_keys(keys()?)?;
    let pq = f.client_of(PQ, TokenAlg::MlDsa65)?;
    let es = f.client_of(ES, TokenAlg::Es256)?;
    Ok((f, pq, es))
}

fn issued(f: &mut Fixture, client: &str, secret: &str) -> Result<Tokens> {
    let code = f.code(&[("client_id", client)])?;
    tokens(&f.redeem_as(client, secret, &code, NOW)?)
}

fn parts(token: &str) -> Result<Vec<Vec<u8>>> {
    Ok(token
        .split('.')
        .map(b64url_decode)
        .collect::<core::result::Result<_, _>>()?)
}

fn changed(token: &str, part: usize, at: usize) -> Result<String> {
    let mut parts = parts(token)?;
    *parts
        .get_mut(part)
        .and_then(|octets| octets.get_mut(at))
        .ok_or("no such octet")? ^= 1;
    let texts: Vec<String> = parts.iter().map(|octets| b64url_encode(octets)).collect();
    Ok(texts.join("."))
}

#[test]
fn an_ml_dsa_65_id_token_verifies_from_the_served_set_and_a_changed_bit_does_not() -> Result {
    let (mut f, secret, _) = clients()?;
    let token = issued(&mut f, PQ, &secret)?.id_token;
    let octets = parts(&token)?;
    assert_eq!(
        octets
            .first()
            .map(|h| String::from_utf8_lossy(h).into_owned()),
        Some(format!(
            r#"{{"alg":"ML-DSA-65","kid":"{KID}","typ":"JWT"}}"#
        ))
    );
    assert_eq!(
        id_payload(&token)?,
        format!(
            r#"{{"iss":"{ISSUER}","sub":"alice","aud":"{PQ}","exp":1700000600,"iat":1700000000,"auth_time":1699999990}}"#
        )
    );
    assert_eq!(octets.get(2).map(Vec::len), Some(3_309));

    let served = f.rig.provider.respond(Route::Jwks).ok_or("no JWKS")?;
    let set = JwkSet::decode_public(served.body())?;
    let named = Jwt::parse(&token)?.kid().cloned().ok_or("no kid")?;
    let Some(JwkEntry::Public(jwk)) = set.find(&named) else {
        return Err("the kid is not published".into());
    };
    let key = AnyVerifyKey::from_jwk_for(jwk, SigningAlg::MlDsa65)?;
    let verdict = |token: &str| {
        let verified = Jws::parse(token).and_then(|jws| jws.verify_any(&key).map(|_| ()));
        verified.map_err(|e| e.kind())
    };
    assert_eq!(verdict(&token), Ok(()));
    for (part, at) in [(1, 8), (2, 0), (2, 1_700), (2, 3_308)] {
        assert_eq!(
            verdict(&changed(&token, part, at)?),
            Err(ident_jose::ErrorKind::BadSignature),
            "part {part}, octet {at}"
        );
    }
    Ok(())
}

#[test]
fn a_client_of_another_algorithm_is_never_signed_for_under_the_ml_dsa_65_key() -> Result {
    let (mut f, _, es) = clients()?;
    let rs = f.secret.clone();
    for (client, secret, alg, kid) in [(ES, es, "ES256", es_kid()?), (CLIENT, rs, "RS256", kid()?)]
    {
        let token = issued(&mut f, client, &secret)?.id_token;
        assert_eq!(
            parts(&token)?
                .first()
                .map(|h| String::from_utf8_lossy(h).into_owned()),
            Some(format!(r#"{{"alg":"{alg}","kid":"{kid}","typ":"JWT"}}"#))
        );
    }
    Ok(())
}

#[test]
fn an_ml_dsa_65_id_token_comes_back_as_an_id_token_hint() -> Result {
    let (mut f, secret, _) = clients()?;
    let token = issued(&mut f, PQ, &secret)?.id_token;
    f.code(&[("client_id", PQ), ("id_token_hint", &token)])?;
    let hint = changed(&token, 2, 0)?;
    let asked = query(&[("client_id", PQ), ("id_token_hint", &hint)], &["state"])?;
    let outcome = f.rig.get(&asked, &browser(None)?, NOW)?;
    assert_eq!(error(outcome, None)?, "invalid_request");
    Ok(())
}

fn signed(input: &[u8], context: &[u8]) -> Result<Vec<u8>> {
    let seed = b64url_decode(rfc9964()?.get("priv").ok_or("no seed")?)?;
    let seed = ml_dsa::Seed::try_from(seed.as_slice())?;
    let key = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
    let signature = key
        .sign_deterministic(input, context)
        .map_err(|e| e.to_string())?;
    Ok(signature.encode().to_vec())
}

type Spoil = fn(&[u8]) -> Result<Vec<u8>>;

#[test]
fn only_3309_octets_under_the_empty_context_are_released() -> Result {
    let (mut f, secret, _) = clients()?;
    let code = f.code(&[("client_id", PQ)])?;
    let before = f.rows(NOW);
    let mut answer = |make: Spoil| -> Result<_> {
        let Step::Sign(request) = f.until_signed(PQ, &secret, &code, NOW)? else {
            return Err("no signature asked for".into());
        };
        assert_eq!(
            (request.alg(), request.purpose(), request.kid().as_str()),
            (TokenAlg::MlDsa65, KeyPurpose::IdToken, KID)
        );
        let signature = make(request.signing_input())?;
        let response = f.finish(request.resume(&signature), &NoSign, NOW)?;
        Ok((signature, response, f.rows(NOW)))
    };
    let refused: [(&str, usize, Spoil); 4] = [
        ("a context", 3_309, |input| signed(input, b"ident")),
        ("an octet short", 3_308, |input| {
            let mut signature = signed(input, b"")?;
            signature.pop();
            Ok(signature)
        }),
        ("an octet over", 3_310, |input| {
            let mut signature = signed(input, b"")?;
            signature.push(0);
            Ok(signature)
        }),
        ("a changed bit", 3_309, |input| {
            let mut signature = signed(input, b"")?;
            *signature.first_mut().ok_or("empty")? ^= 1;
            Ok(signature)
        }),
    ];
    for (what, len, make) in refused {
        let (signature, response, rows) = answer(make)?;
        assert_eq!(signature.len(), len, "{what}");
        assert_eq!(
            error_of(&response),
            (500, r#"{"error":"server_error"}"#.to_owned()),
            "{what}"
        );
        assert_eq!(rows, before, "{what}");
    }
    let (signature, response, _) = answer(|input| signed(input, b""))?;
    assert_eq!(
        parts(&tokens(&response)?.id_token)?.get(2),
        Some(&signature)
    );
    Ok(())
}

#[derive(Serialize)]
struct Asked<'a> {
    kid: &'a str,
    token: String,
}

#[derive(Serialize)]
struct Bundle<'a> {
    jwks: &'a JwkSet,
    tokens: Vec<Asked<'a>>,
}

#[test]
fn node_verifies_the_id_token_from_the_served_set_and_refuses_a_changed_bit() -> Result {
    let (mut f, secret, _) = clients()?;
    let token = issued(&mut f, PQ, &secret)?.id_token;
    let served = f.rig.provider.respond(Route::Jwks).ok_or("no JWKS")?;
    let ask = |token| Asked { kid: KID, token };
    let bundle = Bundle {
        jwks: &JwkSet::decode_public(served.body())?,
        tokens: vec![
            ask(token.clone()),
            ask(changed(&token, 0, 8)?),
            ask(changed(&token, 1, 8)?),
            ask(changed(&token, 2, 1_700)?),
        ],
    };
    let mut child = Command::new("node")
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/node_ext/mldsa.mjs"
        ))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdin.take().ok_or("no stdin")?;
    pipe.write_all(&serde_json::to_vec(&bundle)?)?;
    drop(pipe);
    let out = child.wait_with_output()?;
    assert!(out.status.success());
    let verdicts: Vec<bool> = serde_json::from_slice(&out.stdout)?;
    assert_eq!(verdicts, [true, false, false, false]);
    Ok(())
}
