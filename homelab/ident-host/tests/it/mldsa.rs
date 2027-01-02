use crate::common;
use crate::logouts;
use crate::token::{BROWSER, Tokens, code_in, userinfo};

use common::custody::{entry_with, held, kek, kid_of, names, open, seal};
use common::passkey::{Authenticator, staff_in};
use common::ring::rs;
use common::{
    CB, Check, Rig, T0, address, admitted, at, authorize_request, block_on, browser_cookie, lent,
    ok, pages, provider, request, undressed,
};
use http::Request;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use ident_accounts::{BrowserToken, KeyVersion};
use ident_base::{Entropy, Store, b64url_decode, b64url_encode};
use ident_host::{
    CustodyError, Deployment, Generated, KeyCustody, ProviderKey, Ring, RingEntry, SignIn,
    SoftCustody, Tried, WrappedKey, run_notice, serve, tell_applications,
};
use ident_jose::{AnyVerifyKey, ErrorKind, Jwk, JwkEntry, JwkSet, Jws, Kid, MlDsa65};
use ident_oidc_provider::{
    BackchannelLogout, Client, ClientId, ConsentPolicy, Ended, IssuerUrl, KeyLead, KeyPurpose,
    Pkce, Provider, RedirectUri, Refresh, Registration, TokenAlg, register,
};
use ident_testkit::vectors::{Outcome, run};
use ident_testkit::{Counted, form, seeded, unhex, vector};
use p256::pkcs8::EncodePrivateKey as _;

const ID: KeyPurpose = KeyPurpose::IdToken;
const ML: TokenAlg = TokenAlg::MlDsa65;
const INPUT: &[u8] = b"header.payload";

#[derive(serde::Deserialize)]
struct KeyGen {
    seed: String,
    pk: String,
}

/// The first keyGen case of ACVP.
fn acvp() -> (Vec<u8>, Vec<u8>) {
    let mut found = None;
    let tally = run::<KeyGen>(vector!("acvp/ML-DSA-keyGen-FIPS204.json"), 25, |case| {
        found.get_or_insert((unhex(&case.seed), unhex(&case.pk)));
        Outcome::Checked
    });
    assert_eq!(tally.checked(), 25);
    found.unwrap_or_default()
}

/// The `seed` choice of RFC 9881 6.
fn document(seed: &[u8]) -> Vec<u8> {
    let mut out = unhex("3034020100300b060960864801650304031204228020");
    out.extend_from_slice(seed);
    out
}

struct Tape(Vec<u8>);

impl Entropy for Tape {
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = if self.0.is_empty() {
                0
            } else {
                self.0.remove(0)
            };
        }
    }
}

fn signed(
    custody: &SoftCustody,
    entry: &RingEntry,
    seed: u64,
) -> Result<Result<Vec<u8>, CustodyError>, String> {
    let mut entropy = Counted::new(seeded(seed));
    let signature = block_on(custody.sign(entry, INPUT, &mut entropy))?;
    let draws = match signature {
        Ok(_) => 1,
        Err(_) => 0,
    };
    assert_eq!(entropy.count, draws);
    Ok(signature)
}

fn verdict(jwk: &Jwk, input: &[u8], signature: &[u8]) -> Result<Option<ErrorKind>, String> {
    let key = ok(jwk.verify_key::<MlDsa65>())?;
    Ok(key
        .verify_signature(input, signature)
        .err()
        .map(|e| e.kind()))
}

#[test]
fn soft_custody_generates_and_signs_ml_dsa_65() -> Check {
    let a = held(&[(1, 101)])?;
    let (seed, public) = acvp();
    let made = ok(block_on(a.generate(ID, ML, &mut Tape(seed.clone())))?)?;
    let kid = kid_of(&made)?;
    assert_eq!(
        ok(String::from_utf8(ok(serde_json::to_vec(made.jwk()))?))?,
        format!(
            r#"{{"kty":"AKP","pub":"{}","kid":"{kid}","alg":"ML-DSA-65","use":"sig"}}"#,
            b64url_encode(&public)
        )
    );
    assert_eq!(kid, Kid::from_thumbprint(&made.jwk().thumbprint()).as_str());
    let opened = open(&kek(101), &names(1, 1, 3, &kid)?, made.wrapped())?;
    assert_eq!(opened, document(&seed));

    let entry = entry_with(&made, ID, ML)?;
    let first = ok(signed(&a, &entry, 21)?)?;
    assert_eq!(first.len(), 3_309);
    assert_eq!(verdict(made.jwk(), INPUT, &first)?, None);
    let bad = Some(ErrorKind::BadSignature);
    assert_eq!(verdict(made.jwk(), b"header.payloae", &first)?, bad);
    let second = ok(signed(&a, &entry, 22)?)?;
    assert_ne!(first, second, "the signing is not hedged");
    assert_eq!(verdict(made.jwk(), INPUT, &second)?, None);

    let both = held(&[(1, 101), (2, 102)])?;
    let moved = ok(block_on(both.rewrap(&entry, &mut seeded(8)))?)?;
    assert_eq!(moved.kek(), KeyVersion::new(2));
    let moved = entry_with(&Generated::new(made.jwk().clone(), moved), ID, ML)?;
    let alone = held(&[(2, 102)])?;
    let third = ok(signed(&alone, &moved, 23)?)?;
    assert_eq!(verdict(made.jwk(), INPUT, &third)?, None);
    assert_eq!(signed(&alone, &entry, 24)?, Err(CustodyError::KekMissing));
    Ok(())
}

#[test]
fn only_the_seed_form_of_an_ml_dsa_65_key_signs() -> Check {
    let a = held(&[(1, 101)])?;
    let (seed, _) = acvp();
    let made = ok(block_on(a.generate(ID, ML, &mut Tape(seed.clone())))?)?;
    let kid = kid_of(&made)?;
    let sealed = |document: &[u8]| -> Result<RingEntry, String> {
        let nonce = [7; 12];
        let sealed = seal(&kek(101), &names(1, 1, 3, &kid)?, nonce, document)?;
        let wrapped = WrappedKey::new(KeyVersion::new(1), nonce, sealed);
        entry_with(&Generated::new(made.jwk().clone(), wrapped), ID, ML)
    };
    let honest = document(&seed);
    let signature = ok(signed(&a, &sealed(&honest)?, 1)?)?;
    assert_eq!(verdict(made.jwk(), INPUT, &signature)?, None);
    let mut other_set = honest.clone();
    if let Some(arc) = other_set.get_mut(17) {
        *arc = 0x11; // id-ml-dsa-44
    }
    let mut longer = honest.clone();
    longer.push(0);
    let curve = ok(p256::ecdsa::SigningKey::from_slice(&seed))?;
    let curve = ok(curve.to_pkcs8_der())?;
    for (what, wrong) in [
        ("no byte", &[][..]),
        ("the seed alone", &seed),
        ("one byte less", honest.get(..53).unwrap_or_default()),
        ("one byte more", &longer),
        ("another parameter set", &other_set),
        ("a P-256 key", curve.as_bytes()),
    ] {
        let refused = signed(&a, &sealed(wrong)?, 1)?;
        assert_eq!(refused, Err(CustodyError::Unwrap), "{what}");
    }
    Ok(())
}

#[test]
fn ml_dsa_65_signs_id_tokens_refreshes_and_back_channel_logouts_end_to_end() -> Check {
    let mut rig = Rig::new()?;
    let custody = held(&[(1, 7)])?;
    let mldsa = ok(block_on(custody.generate(ID, ML, &mut seeded(41)))?)?;
    let es = ok(block_on(custody.generate(
        ID,
        TokenAlg::Es256,
        &mut seeded(42),
    ))?)?;
    let entries = vec![
        rs(
            vector!("rfc7638/thumbprint.json"),
            "s31-rsa",
            KeyPurpose::AccessToken,
        )?,
        rs(
            vector!("rfc7515/jws.json"),
            "a2-rs256-valid",
            KeyPurpose::IdToken,
        )?,
        ok(RingEntry::new(
            es,
            KeyPurpose::IdToken,
            TokenAlg::Es256,
            KeyLead::Standard,
            at(1_000),
        ))?,
        ok(RingEntry::new(
            mldsa,
            KeyPurpose::IdToken,
            TokenAlg::MlDsa65,
            KeyLead::Standard,
            at(1_000),
        ))?,
    ];
    let start = ok(Ring::start(entries, &mut seeded(43)))?;
    ok(ok(rig.mem.store.borrow_mut().apply(&start, at(T0)))?)?;
    let ring = ok(block_on(Ring::read(&rig.mem, rig.mem.clock()))?)?.ok_or("no ring")?;
    rig.provider = ok(Provider::new(
        ok(IssuerUrl::parse(crate::token::ID))?,
        provider()?.lifetimes(),
        ok(ring.signing_keys())?,
    ))?;

    let mut reg_e = seeded(44);
    let registration = ok(Registration::new(
        ok(ClientId::parse("lattice"))?,
        vec![ok(RedirectUri::parse(CB))?],
        Refresh::Allowed,
        TokenAlg::MlDsa65,
        admitted("staff")?,
    ))?;
    let registration = ok(
        registration.with_backchannel_logout(ok(BackchannelLogout::new(
            "https://lattice.example/bye",
            true,
        ))?),
    )?;
    let (client, secret) = Client::confidential(
        registration,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut reg_e,
    );
    let effect = register(client, &mut reg_e);
    let lifted = ok(effect.lift(ProviderKey::Provider, |record| {
        ident_base::Codec::encode(&record)
    }))?;
    ok(ok(rig.mem.store.borrow_mut().apply(&lifted, at(T0)))?)?;
    let secret = secret.to_text();

    let mut device = Authenticator::new();
    let live = staff_in(
        &rig,
        &BrowserToken::generate(&mut seeded(BROWSER)),
        &mut device,
        T0,
    )?;
    let account = live.token().account().clone();
    let deployment = Deployment::new(
        address(crate::token::ID)?,
        provider()?.lifetimes(),
        pages::none()?,
    );
    let send = |req: &Request<Vec<u8>>, seed: u64| -> Result<http::Response<Vec<u8>>, String> {
        rig.mem.seed.set(seed);
        rig.mem.forget();
        let shell = lent(&rig.mem, &custody);
        undressed(block_on(serve(
            &shell,
            &rig.core,
            &deployment,
            req.clone(),
        ))?)
    };

    #[derive(serde::Deserialize)]
    struct Header {
        alg: String,
        typ: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct AkpJwk {
        kty: String,
        alg: String,
    }
    #[derive(serde::Deserialize)]
    struct JwtClaims {
        sub: String,
        aud: String,
        nonce: Option<String>,
    }
    #[derive(serde::Deserialize)]
    struct UserInfoBody {
        sub: String,
    }

    // 1. /jwks.json publishes the ML-DSA-65 AKP key
    let jwks_resp = send(
        &request("GET", &format!("{}/jwks.json", crate::token::ID), &[])?,
        50,
    )?;
    assert_eq!(jwks_resp.status().as_u16(), 200);
    let jwks = ok(JwkSet::decode_public(jwks_resp.body()))?;
    let verify_mldsa = |jwt: &str, expected_typ: Option<&str>| -> Result<JwtClaims, String> {
        let jws = ok(Jws::parse(jwt))?;
        let head: Header = ok(serde_json::from_slice(&ok(b64url_decode(
            jwt.split('.').next().ok_or("no header")?,
        ))?))?;
        assert_eq!(head.alg, "ML-DSA-65");
        if let Some(typ) = expected_typ {
            assert_eq!(head.typ.as_deref(), Some(typ));
        }
        let [kid] = jws.kids() else {
            return Err("expected one kid".to_owned());
        };
        let Some(JwkEntry::Public(jwk)) = jwks.find(kid) else {
            return Err("kid not published in jwks".to_owned());
        };
        let jwk_json: AkpJwk = ok(serde_json::from_slice(&ok(serde_json::to_vec(jwk))?))?;
        assert_eq!(jwk_json.kty, "AKP");
        assert_eq!(jwk_json.alg, "ML-DSA-65");
        ok(jws.verify_any(&ok(AnyVerifyKey::from_jwk(jwk))?))?;

        // Tampering 1 byte of the signature must fail verification
        let mut parts: Vec<String> = jwt.split('.').map(str::to_owned).collect();
        let mut sig = ok(b64url_decode(parts.get(2).ok_or("no sig")?))?;
        if let Some(first) = sig.first_mut() {
            *first ^= 1;
        }
        if let Some(slot) = parts.get_mut(2) {
            *slot = b64url_encode(&sig);
        }
        let forged = parts.join(".");
        let forged_jws = ok(Jws::parse(&forged))?;
        assert_eq!(
            forged_jws
                .verify_any(&ok(AnyVerifyKey::from_jwk(jwk))?)
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::BadSignature)
        );
        ok(serde_json::from_slice(&ok(b64url_decode(
            jwt.split('.').nth(1).ok_or("no payload")?,
        ))?))
    };

    // 2. Authorize + PKCE -> Token exchange -> ML-DSA-65 ID token
    let auth_req = authorize_request(
        &[
            ("client_id", "lattice"),
            ("scope", "openid offline_access"),
            ("nonce", "mldsa-nonce-1"),
        ],
        &[browser_cookie(BROWSER), rig.session_cookie(live.token())],
    )?;
    let code = code_in(&send(&auth_req, 51)?)?;
    let redirect = CB.replace(':', "%3A").replace('/', "%2F");
    let token_body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={redirect}&code_verifier={}",
        vector!("rfc7636/pkce.json").string("b-valid", "verifier")
    );
    let token_req = ok(Request::builder()
        .method("POST")
        .uri(format!("{}/token", crate::token::ID))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, form::basic("lattice", &secret))
        .body(token_body.into_bytes()))?;
    let token_resp = send(&token_req, 52)?;
    assert_eq!(token_resp.status().as_u16(), 200);
    let issued: Tokens = ok(serde_json::from_slice(token_resp.body()))?;
    let claims = verify_mldsa(&issued.id_token, None)?;
    assert_eq!(claims.sub, account.to_string());
    assert_eq!(claims.aud, "lattice");
    assert_eq!(claims.nonce.as_deref(), Some("mldsa-nonce-1"));

    // 3. UserInfo with access token + Refresh token -> refreshed ML-DSA-65 ID token
    let ui_resp = send(&userinfo(Some(&issued.access_token))?, 53)?;
    assert_eq!(ui_resp.status().as_u16(), 200);
    let ui_json: UserInfoBody = ok(serde_json::from_slice(ui_resp.body()))?;
    assert_eq!(ui_json.sub, account.to_string());

    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    let refresh_req = ok(Request::builder()
        .method("POST")
        .uri(format!("{}/token", crate::token::ID))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(AUTHORIZATION, form::basic("lattice", &secret))
        .body(format!("grant_type=refresh_token&refresh_token={refresh}").into_bytes()))?;
    let refresh_resp = send(&refresh_req, 54)?;
    assert_eq!(refresh_resp.status().as_u16(), 200);
    let refreshed: Tokens = ok(serde_json::from_slice(refresh_resp.body()))?;
    let refreshed_claims = verify_mldsa(&refreshed.id_token, None)?;
    assert_eq!(refreshed_claims.sub, account.to_string());

    // 4. Back-channel logout token signed with ML-DSA-65 and verified against /jwks.json
    rig.mem.post.open(&[1]);
    rig.mem.post.hears.set(Some(204));
    rig.mem.seed.set(55);
    let shell = lent(&rig.mem, &custody);
    let count = ok(block_on(tell_applications(
        &shell,
        &deployment,
        &account,
        Ended::All,
        SignIn::Shut,
    ))?)?;
    assert!(count >= 1);
    let notices = rig.mem.post.notices.take();
    for sealed_notice in &notices {
        rig.mem.seed.set(56);
        assert_eq!(
            block_on(run_notice(&shell, &deployment, sealed_notice, 1))?,
            Tried::Done
        );
    }
    let delivered = rig.mem.post.told.take();
    assert_eq!(delivered.len(), notices.len());
    for (uri, media, form_body) in delivered {
        assert_eq!(uri, "https://lattice.example/bye");
        assert_eq!(media, "application/x-www-form-urlencoded");
        let token = form_body
            .strip_prefix("logout_token=")
            .ok_or("missing logout_token")?;
        let logout_claims = verify_mldsa(token, Some("logout+jwt"))?;
        assert_eq!(logout_claims.aud, "lattice");
        assert_eq!(logout_claims.sub, account.to_string());
    }
    let _ = logouts::OUTSIDE;
    Ok(())
}
