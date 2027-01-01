//! `cargo +nightly fuzz run jose`, from the root of the repository.
#![no_main]

use std::fmt::Debug;
use std::sync::LazyLock;

use ident_base::{Entropy, UnixTime, b64url_encode};
use ident_jose::{
    AnyVerifyKey, Audience, Compact, EdDsa, ErrorKind, Es256, Header, Issuer, Jwk, JwkEntry,
    JwkSet, Jws, Jwt, Kid, Leeway, MAX_JWKS_KEYS, MlDsa65, Policy, SecretJwk, SignAlg, Signer,
    SigningAlg, SigningKey, TokenKind, Typ, Unsigned,
};
use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};

const NOW: u64 = 1_000;
const CLAIMS: &str = r#"{"iss":"i","aud":["a"],"exp":1001,"nbf":1000,"iat":1000}"#;
const HEADERS: [&str; 3] = [
    r#"{"alg":"EdDSA","kid":"k","typ":"JWT"}"#,
    r#"{"alg":"EdDSA","crit":["x"],"x":1}"#,
    r#"{"alg":"EdDSA","b64":true}"#,
];

struct Any;

impl TokenKind for Any {
    const TYP: Typ = Typ::Generic;
    type Claims = Value;
}

/// The keys of the tests: those that sign here, and the public half of each.
struct Keys {
    ed: SigningKey<EdDsa>,
    es: SigningKey<Es256>,
    ml: SigningKey<MlDsa65>,
    public: Vec<AnyVerifyKey>,
    policy: Policy<Any>,
    /// Keys and a set of keys as JSON, for an input to edit.
    texts: Vec<String>,
}

fn ok<T, E: Debug>(result: Result<T, E>) -> T {
    result.expect("a fixed value is refused")
}

static KEYS: LazyLock<Keys> = LazyLock::new(|| {
    let mut keys: Value = ok(serde_json::from_str(include_str!(
        "../../vectors/node-interop/keys.json"
    )));
    let rfc9964: Value = ok(serde_json::from_str(include_str!(
        "../../vectors/rfc9964/appendix-a.json"
    )));
    keys["ML-DSA-65"] = (rfc9964["sections"].as_array().into_iter().flatten())
        .flat_map(|section| section["blocks"].as_array().into_iter().flatten())
        .map(|block| &block["json"]["jwk"])
        .find(|jwk| jwk["alg"] == "ML-DSA-65")
        .cloned()
        .expect("RFC 9964 has the key");
    let secret = |alg: &str| ok(SecretJwk::decode(keys[alg].to_string().as_bytes()));
    let algs = ["EdDSA", "ES256", "ML-DSA-65", "ES384", "RS256", "PS256"];
    let public = algs.map(|alg| secret(alg).public().expect("the key has a public half"));
    let mut texts: Vec<_> = public.iter().map(printed).collect();
    texts.push(format!(r#"{{"keys":[{}]}}"#, texts.join(",")));
    texts.extend(["EdDSA", "ES256", "ML-DSA-65"].map(|alg| keys[alg].to_string()));
    Keys {
        ed: ok(secret("EdDSA").signing_key()),
        es: ok(secret("ES256").signing_key()),
        ml: ok(secret("ML-DSA-65").signing_key()),
        public: public.iter().map(AnyVerifyKey::from_jwk).map(ok).collect(),
        policy: ok(Policy::new(
            ok(Issuer::new("i")),
            ok(Audience::new("a")),
            ok(Leeway::new(0)),
        )),
        texts,
    }
});

struct Tape<'a>(&'a [u8]);

impl Entropy for Tape<'_> {
    fn fill(&mut self, out: &mut [u8]) {
        for byte in out {
            *byte = self.0.split_off_first().copied().unwrap_or_default();
        }
    }
}

/// No fixed key takes a text that it did not sign.
fn refused(token: &str) {
    for key in &KEYS.public {
        let taken = Jwt::parse(token).and_then(|jwt| jwt.verify_any(key));
        assert!(taken.is_err(), "{:?} took {token}", key.alg());
    }
}

/// What one key signed is read back by that key alone, and as it was signed.
fn read_back(alg: SigningAlg, token: &str, kid: Option<&Kid>, payload: &[u8]) {
    let jwt = Jwt::parse(token).expect("our own token is not read");
    assert_eq!(jwt.kid(), kid);
    for key in &KEYS.public {
        let taken = Jws::parse(token).and_then(|jws| jws.verify_any(key));
        assert_eq!(taken.is_ok(), key.alg() == alg);
        if let Ok(read) = taken {
            assert_eq!(read.bytes(), payload);
        }
    }
}

fn claims(alg: SigningAlg, token: &str) -> Result<Value, ErrorKind> {
    let key = KEYS.public.iter().find(|key| key.alg() == alg);
    Jwt::parse(token)
        .and_then(|jwt| jwt.verify_any(key.expect("the key is fixed")))
        .and_then(|jwt| jwt.claims(&KEYS.policy, UnixTime::new(NOW)))
        .map_err(|e| e.kind())
}

fn signed<A: SignAlg>(
    kid: Option<&Kid>,
    payload: &[u8],
    flip: &[u8],
    sign: impl Fn(Unsigned<A>) -> Result<Compact, ident_jose::Error>,
) {
    let header = || match kid {
        Some(kid) => Header::<A>::new().with_kid(kid.clone()),
        None => Header::new(),
    };

    // the payload as it came
    let Ok(token) = Unsigned::jws(header(), payload).and_then(&sign) else {
        return; // longer than a token may be
    };
    read_back(A::ALG, token.as_str(), kid, payload);
    let came = serde_json::from_slice::<Value>(payload);
    if let Ok(claims) = claims(A::ALG, token.as_str()) {
        let audience = &claims["aud"];
        assert_eq!(claims["iss"], "i");
        assert!(audience == "a" || audience.as_array().is_some_and(|a| a.contains(&json!("a"))));
        assert!(claims["exp"].as_f64().is_some_and(|exp| exp > NOW as f64));
        for start in ["nbf", "iat"].map(|name| claims.get(name)) {
            assert!(start.is_none_or(|start| start.as_f64().is_some_and(|at| at <= NOW as f64)));
        }
        assert_eq!(came.as_ref().ok(), Some(&claims));
    }

    // the same with claims that are to be taken
    if let Ok(Value::Object(mut wanted)) = came {
        wanted.remove("nbf");
        wanted.remove("iat");
        wanted.extend([
            ("iss".to_owned(), json!("i")),
            ("aud".to_owned(), json!("a")),
            ("exp".to_owned(), json!(NOW + 1)),
        ]);
        let wanted = Value::Object(wanted);
        if let Ok(token) = Unsigned::jwt::<Any>(header(), &wanted).and_then(&sign) {
            match claims(A::ALG, token.as_str()) {
                Ok(claims) => assert_eq!(
                    claims,
                    ok(serde_json::from_str::<Value>(&wanted.to_string()))
                ),
                Err(kind) => assert_eq!(kind, ErrorKind::TooLarge),
            }
        }
    }

    // one byte is another: base64url has one text for the same bytes, so this holds for its unused bits too
    let [near, far, bits, ..] = *flip else {
        return;
    };
    let mut changed = token.as_str().to_owned().into_bytes();
    let from_end = usize::from(u16::from_le_bytes([near, far])) % changed.len();
    let at = changed.len() - 1 - from_end;
    changed[at] ^= bits.max(1);
    if let Ok(changed) = String::from_utf8(changed) {
        refused(&changed);
    }
}

/// The text with some of its bytes replaced, since chance alone seldom writes a key or a header.
fn edited(text: &str, edit: &[u8]) -> Vec<u8> {
    let mut out = text.as_bytes().to_vec();
    if let [near, far, cut, new @ ..] = edit {
        let at = usize::from(u16::from_le_bytes([*near, *far])) % out.len();
        let end = out.len().min(at + usize::from(*cut));
        out.splice(at..end, new.iter().copied());
    }
    out
}

/// A signature by the key does not make up for a header that is not to be taken.
fn under_any_header(header: &[u8], payload: &[u8]) {
    let input = [header, payload].map(b64url_encode).join(".");
    let signature = ok(Signer::<EdDsa>::sign(&KEYS.ed, input.as_bytes()));
    let token = format!("{input}.{}", b64url_encode(&signature));
    for key in &KEYS.public {
        let Ok(jws) = Jws::parse(&token) else { return };
        let kid = jws.kids().first().cloned();
        let Ok(read) = jws.verify_any(key) else {
            continue;
        };
        assert_eq!((key.alg(), read.bytes()), (SigningAlg::EdDsa, payload));
        let header: Value = ok(serde_json::from_slice(header));
        assert_eq!(header["alg"], "EdDSA");
        assert!(header.get("crit").is_none() && header.get("b64").is_none());
        assert!(kid.is_none_or(|kid| header["kid"] == kid.as_str()));
    }
}

fn printed(key: &Jwk) -> String {
    ok(serde_json::to_string(key))
}

fn keys(json: &[u8]) {
    let (public, secret) = (Jwk::decode(json), SecretJwk::decode(json));
    assert!(public.is_err() || secret.is_err());
    let half = secret.ok().and_then(|key| key.public());
    for key in public.ok().iter().chain(&half) {
        let text = printed(key);
        let again = Jwk::decode(text.as_bytes()).expect("a key that we print is not read");
        assert_eq!(printed(&again), text);
        assert_eq!(again.thumbprint(), key.thumbprint());
        if let Ok(verifier) = AnyVerifyKey::from_jwk(key) {
            assert_eq!(Some(verifier.alg()), key.sig_alg());
        }
    }

    if let Ok(set) = JwkSet::decode_public(json) {
        assert!(set.entries().len() <= MAX_JWKS_KEYS);
        for entry in set.entries() {
            let JwkEntry::Public(key) = entry else {
                panic!("a secret key in a public set");
            };
            let found = key.kid().map(|kid| set.find(kid));
            if let Some(found) = found {
                assert!(matches!(found, Some(JwkEntry::Public(found)) if std::ptr::eq(found, key)));
            }
        }
        let text = ok(serde_json::to_string(&set));
        let again =
            JwkSet::decode_public(text.as_bytes()).expect("a set that we print is not read");
        assert_eq!(ok(serde_json::to_string(&again)), text);
    }
    let _ = JwkSet::decode(json);
}

fuzz_target!(|bytes: &[u8]| {
    keys(bytes);
    for key in &KEYS.public {
        assert!(
            Jws::parse_json(bytes)
                .and_then(|jws| jws.verify_any(key))
                .is_err()
        );
    }
    if let Ok(text) = str::from_utf8(bytes) {
        refused(text);
        if let Ok(alg) = SigningAlg::parse(text) {
            assert_eq!(alg.name(), text);
        }
    }

    // a byte that no JSON has parts the input into the parts of a token, and what else a run needs
    let mut parts = bytes.splitn(4, |byte| *byte == 0xff);
    let mut part = || parts.next().unwrap_or_default();
    let (first, payload, kid, last) = (part(), part(), part(), part());
    refused(&[first, payload, last].map(b64url_encode).join("."));

    under_any_header(first, payload);
    if let Some((which, edit)) = last.split_first() {
        let header = HEADERS[usize::from(*which) % HEADERS.len()];
        under_any_header(&edited(header, edit), payload);
        keys(&edited(
            &KEYS.texts[usize::from(*which) % KEYS.texts.len()],
            edit,
        ));
    }

    let kid = str::from_utf8(kid).ok().and_then(|kid| Kid::new(kid).ok());
    let kid = kid.as_ref();
    let payload = &match kid {
        Some(_) => payload.to_vec(),
        None => edited(CLAIMS, payload),
    };
    match first.len() % 3 {
        0 => signed(kid, payload, last, |u| u.sign(&KEYS.ed)),
        1 => signed(kid, payload, last, |u| u.sign(&KEYS.es)),
        _ => signed(kid, payload, last, |u| {
            u.sign_hedged(&KEYS.ml, &mut Tape(last))
        }),
    }
});
