use crate::common;
use crate::jwt_rig;
use crate::token_rig;

use common::rig::{ISSUER, NOW, browser, error, query, response};
use common::{Host, Result, es_pair, mldsa_pair, rsa_pair};
use ident_base::{Store, UnixTime, b64url_decode};
use ident_jose::{
    Audience, Es256, Issuer, Jwk, JwkEntry, JwkSet, Jwt, Leeway, MlDsa65, Policy, PublicAlg, Rs256,
    TokenKind, Typ,
};
use ident_oidc_provider::{
    ConsentPolicy, Decision, ErrorKind, Grant, Key, NeedConsent, Outcome, Record, ResourceId,
    Route, Scopes, Step, TokenAlg,
};
use ident_testkit::seeded;
use jwt_rig::{API, BOUND, Bound, MCP, es_access_published_now, named, parts, resource_key};
use token_rig::{
    Fixture, bearer, digest_of, error_of, guards, half_hash, id_payload, refused, secret_digest,
    settle_on, spent_bytes, tokens,
};

struct AccessToken;

impl TokenKind for AccessToken {
    const TYP: Typ = Typ::ACCESS_TOKEN;
    type Claims = jwt_rig::Named;
}

fn accepted<A: PublicAlg>(f: &Fixture, token: &str) -> Result<jwt_rig::Named> {
    let served = f.rig.provider.respond(Route::Jwks).ok_or("no JWKS")?;
    let set = JwkSet::decode_public(served.body())?;
    let jwt = Jwt::parse(token)?;
    let kid = jwt.kid().ok_or("no kid")?;
    let Some(JwkEntry::Public(jwk)) = set.find(kid) else {
        return Err("the kid is not published".into());
    };
    let policy =
        Policy::<AccessToken>::new(Issuer::new(ISSUER)?, Audience::new(API)?, Leeway::new(0)?)?;
    Ok(jwt
        .verify(&Jwk::verify_key::<A>(jwk)?)?
        .claims(&policy, NOW)?)
}

#[test]
fn a_token_for_a_resource_is_a_jwt_that_the_resource_verifies_by_itself() -> Result {
    for (alg, name, pair) in [
        (TokenAlg::Rs256, "RS256", rsa_pair()?),
        (TokenAlg::Es256, "ES256", es_pair()?),
        (TokenAlg::MlDsa65, "ML-DSA-65", mldsa_pair()?),
    ] {
        let mut b = Bound::new(alg, ConsentPolicy::Preauthorized)?;
        let mut jtis = Vec::new();
        for (asked, told) in [
            ("openid read write", ""),
            ("groups openid read write", r#","groups":["admin","staff"]"#),
        ] {
            let code = b.code(asked, API)?;
            let t = tokens(&b.redeem(&code, &[API])?)?;
            assert_eq!((t.token_type.as_str(), t.expires_in), ("Bearer", 3_600));
            assert_eq!(t.scope, "read write");
            let claims = match alg {
                TokenAlg::Es256 => accepted::<Es256>(&b.f, &t.access_token)?,
                TokenAlg::MlDsa65 => accepted::<MlDsa65>(&b.f, &t.access_token)?,
                _ => accepted::<Rs256>(&b.f, &t.access_token)?,
            };
            assert_eq!(claims.jti.len(), 43);
            assert_eq!(b64url_decode(&claims.jti)?.len(), 32);
            let (header, payload) = parts(&t.access_token)?;
            assert_eq!(
                header,
                format!(
                    r#"{{"alg":"{name}","kid":"{}","typ":"at+jwt"}}"#,
                    pair.kid.as_str()
                )
            );
            assert_eq!(
                payload,
                format!(
                    r#"{{"iss":"{ISSUER}","sub":"alice","aud":"{API}","exp":1700003600,"iat":1700000000,"jti":"{}","client_id":"{BOUND}","scope":"read write"{told}}}"#,
                    claims.jti
                )
            );
            let id = id_payload(&t.id_token)?;
            assert!(id.contains(&format!(r#""aud":"{BOUND}""#)), "{id}");
            let hash = format!(r#""at_hash":"{}""#, half_hash(&t.access_token));
            assert!(id.contains(&hash), "{id}");
            let rows = b.f.rows(NOW);
            assert!(!rows.keys().any(|k| matches!(k, Key::Access(_))));
            assert_eq!(
                rows.get(&Key::Code(secret_digest(&code)))
                    .map(Record::encode),
                Some(spent_bytes(
                    BOUND,
                    &secret_digest(&claims.jti),
                    1_700_003_600
                ))
            );
            assert_eq!(
                error_of(&b.redeem(&code, &[API])?),
                refused(400, "invalid_grant")
            );
            for text in [&t.access_token, &claims.jti] {
                let step = b.f.rig.provider.userinfo(&bearer(text)?, NOW);
                let answer = response(b.f.rig.run(step, NOW)?)?;
                assert_eq!(
                    answer.status(),
                    401,
                    "UserInfo takes no token of a resource"
                );
            }
            jtis.push(claims.jti);
        }
        jtis.dedup();
        assert_eq!(jtis.len(), 2);
    }
    Ok(())
}

#[test]
fn a_token_carries_the_scopes_that_the_resource_the_grant_and_the_request_share() -> Result {
    let mut b = Bound::new(TokenAlg::Rs256, ConsentPolicy::Preauthorized)?;
    for (asked, carried) in [
        ("openid read", "read"),
        ("write openid read", "read write"),
        ("openid read admin list", "read"),
        ("openid profile email address phone groups read", "read"),
    ] {
        let code = b.code(asked, API)?;
        let t = tokens(&b.redeem(&code, &[API])?)?;
        assert_eq!(t.scope, carried, "{asked}");
        assert_eq!(named(&t.access_token)?.scope, carried, "{asked}");
    }
    let code = b.code("openid read write", MCP)?;
    let t = tokens(&b.redeem(&code, &[MCP])?)?;
    assert_eq!(named(&t.access_token)?.scope, "read");
    for asked in ["openid", "openid groups", "openid admin", "openid list"] {
        let set = [("client_id", BOUND), ("scope", asked), ("resource", API)];
        let outcome = b.f.rig.get(&query(&set, &[])?, &browser(None)?, NOW)?;
        assert_eq!(error(outcome, Some("xyz"))?, "invalid_scope", "{asked}");
    }
    Ok(())
}

#[test]
fn a_request_for_a_resource_needs_a_challenge_whatever_the_client_is() -> Result {
    let mut b = Bound::new(TokenAlg::Rs256, ConsentPolicy::Preauthorized)?;
    let bare = ["code_challenge", "code_challenge_method"];
    let set = [("client_id", BOUND), ("scope", "openid read")];
    assert_eq!(b.f.code_without(&set, &bare)?.len(), 43);
    for id in [API, "https://gone.example"] {
        let set = [&set[..], &[("resource", id)]].concat();
        let outcome = b.f.rig.get(&query(&set, &bare)?, &browser(None)?, NOW)?;
        assert_eq!(error(outcome, Some("xyz"))?, "invalid_request");
    }
    Ok(())
}

#[test]
fn a_code_is_redeemed_for_the_resource_it_holds_and_for_no_other() -> Result {
    let target = refused(400, "invalid_target");
    let mut b = Bound::new(TokenAlg::Rs256, ConsentPolicy::Preauthorized)?;
    let code = b.code("openid read", API)?;
    let before = b.f.rows(NOW);
    for wrong in [
        &[MCP][..],
        &["https://api.example/v1/"][..],
        &[API, API][..],
        &[API, MCP][..],
    ] {
        assert_eq!(error_of(&b.redeem(&code, wrong)?), target, "{wrong:?}");
        assert_eq!(b.f.rows(NOW), before);
    }
    for right in [&[API][..], &[], &[""]] {
        let code = b.code("openid read", API)?;
        let t = tokens(&b.redeem(&code, right)?)?;
        assert_eq!(named(&t.access_token)?.aud, API, "{right:?}");
    }
    let code = b.code("openid read", "")?;
    assert_eq!(error_of(&b.redeem(&code, &[API])?), target);
    let t = tokens(&b.redeem(&code, &[])?)?;
    assert_eq!(
        t.scope, "openid",
        "no resource was named, so nobody declared the other"
    );
    assert_eq!(t.access_token.len(), 43);
    let opaque = Key::Access(secret_digest(&t.access_token));
    assert!(b.f.rows(NOW).contains_key(&opaque));
    Ok(())
}

fn settled(b: &mut Bound, scopes: &str) -> Result<Step> {
    b.rescope("read write")?;
    let code = b.code("openid read write", API)?;
    let request = b.redemption(&code, &[API])?;
    let mut entropy = seeded(5);
    let rig = &mut b.f.rig;
    let load = settle_on(&rig.provider, &mut rig.store, &request, NOW, &mut entropy)?;
    b.rescope(scopes)?;
    let rows = b.f.rig.store.load(load.keys(), NOW);
    Ok(load.resume(rows.map_err(|e| format!("{e:?}"))?, &mut entropy))
}

#[test]
fn the_exchange_is_decided_again_on_the_resource_as_it_is_after_the_signatures() -> Result {
    let mut b = Bound::new(TokenAlg::Rs256, ConsentPolicy::Preauthorized)?;
    let Step::Commit(commit) = settled(&mut b, "more read write")? else {
        return Err("not a commit".into());
    };
    let client = (Key::Client(digest_of(BOUND)), "unchanged");
    let got = guards(&commit);
    assert_eq!(got.len(), 3, "{got:?}");
    assert!(got.contains(&client));
    assert!(got.contains(&(resource_key(API), "unchanged")));
    for (scopes, status, error) in [
        ("read", 500, "server_error"),
        ("admin", 400, "invalid_scope"),
    ] {
        let Step::Done(Outcome::Respond(answer)) = settled(&mut b, scopes)? else {
            return Err("not an answer".into());
        };
        assert_eq!(error_of(&answer), refused(status, error));
    }
    Ok(())
}

#[test]
fn a_resource_whose_algorithm_no_key_signs_yet_is_server_error() -> Result {
    let mut b = Bound::new(TokenAlg::Es256, ConsentPolicy::Preauthorized)?;
    b.f.rig.provider = common::provider_with(ISSUER, es_access_published_now()?)?;
    let code = b.code("openid read", API)?;
    let before = b.f.rows(NOW);
    let request = b.redemption(&code, &[API])?;
    let step = b.f.rig.provider.token(&request, NOW);
    let host = Host::new()?;
    let answer = b.f.finish(step, &host, NOW)?;
    assert_eq!(error_of(&answer), refused(500, "server_error"));
    assert_eq!(host.asked(), []);
    assert_eq!(b.f.rows(NOW), before);
    Ok(())
}

#[test]
fn a_refused_subject_spends_the_code_on_the_rows_that_decide_it() -> Result {
    let mut b = Bound::new(TokenAlg::Rs256, ConsentPolicy::Preauthorized)?;
    let code = b.code("openid read", API)?;
    let request = b.redemption(&code, &[API])?;
    let spent = Key::Code(secret_digest(&code));
    let keys = b.keys_when_refused(&request)?;
    assert_eq!(keys, [Key::Client(digest_of(BOUND)), spent]);
    Ok(())
}

#[test]
fn a_consent_is_for_the_resource_it_was_asked_for() -> Result {
    let mut b = Bound::new(TokenAlg::Rs256, ConsentPolicy::Ask)?;
    let alice = browser(Some(("alice", NOW.secs())))?;
    let asked = |b: &mut Bound, id: &str| -> Result<Outcome> {
        let set = [
            ("client_id", BOUND),
            ("scope", "openid read"),
            ("resource", id),
        ];
        b.f.rig.get(&query(&set, &[])?, &alice, NOW)
    };
    let consent = |outcome| -> Result<NeedConsent> {
        match outcome {
            Outcome::NeedConsent(consent) => Ok(consent),
            other => Err(format!("not a consent: {other:?}").into()),
        }
    };
    assert_eq!(consent(asked(&mut b, "")?)?.resource(), None);
    let ask = consent(asked(&mut b, API)?)?;
    assert_eq!(ask.resource().map(ResourceId::as_str), Some(API));
    let until = UnixTime::new(NOW.secs() + 9);
    let grant = Grant::new(ask.scopes().clone(), Some(until));
    let answer =
        b.f.rig
            .resume(ask.ticket(), &alice, Decision::Consented(grant), NOW)?;
    let first = response(answer)?;
    assert_eq!(first.status(), 303);
    let code = b.code("openid read", API)?;
    assert_eq!(consent(asked(&mut b, MCP)?)?.scopes(), ask.scopes());
    consent(asked(&mut b, "")?)?;
    for (scope, id, want) in [
        ("openid nonsense address read", "", "openid"),
        ("openid nonsense read list", API, "list openid read"),
    ] {
        let set = [("client_id", BOUND), ("scope", scope), ("resource", id)];
        let put = consent(b.f.rig.get(&query(&set, &[])?, &alice, NOW)?)?;
        assert_eq!(put.scopes(), &Scopes::parse(want)?, "{scope} at {id}");
    }
    let location = first
        .headers()
        .get("location")
        .ok_or("no location")?
        .to_str()?;
    let (_, rest) = location.split_once("code=").ok_or("no code")?;
    let ticketed = rest.split('&').next().unwrap_or_default().to_owned();
    for code in [ticketed, code] {
        let t = tokens(&b.redeem(&code, &[API])?)?;
        assert_eq!(named(&t.access_token)?.aud, API);
    }
    Ok(())
}

#[test]
fn a_binding_byte_other_than_bearer_is_malformed() -> Result {
    let b = Bound::new(TokenAlg::Rs256, ConsentPolicy::Preauthorized)?;
    let rows = b.f.rows(NOW);
    for (key, at) in [
        (Key::Client(digest_of(BOUND)), 2 + 33 + 6),
        (resource_key(API), 2 + 1),
    ] {
        let mut bytes = rows.get(&key).ok_or("no row")?.encode();
        assert_eq!(bytes.get(at), Some(&0));
        for other in 1..=255 {
            *bytes.get_mut(at).ok_or("short")? = other;
            assert_eq!(
                Record::decode(&bytes).err().map(|e| e.kind()),
                Some(ErrorKind::Malformed),
                "{other}"
            );
        }
    }
    Ok(())
}
