use crate::common_sections;

use std::collections::BTreeMap;

use ident_jose::{AnyVerifyKey, Error, Jwk, JwkEntry, JwkSet, Jws, Kid};
use ident_testkit::vector;
use ident_testkit::vectors::{Json, Outcome, assert_verdict, run};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
struct Expect {
    ok: bool,
    kind: Option<String>,
    kids: Option<Vec<String>>,
    found: Option<bool>,
    without_ml_dsa: Option<Box<Expect>>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    op: String,
    jwks: Option<Json>,
    jwks_json: Option<String>,
    keys: Option<Vec<Json>>,
    kid: Option<String>,
    token: Option<String>,
    expect: Expect,
}

#[derive(Deserialize)]
struct Published {
    id: String,
    jws: String,
}

#[derive(Deserialize)]
struct Example {
    jwk: Alg,
    jws: String,
}

#[derive(Deserialize)]
struct Alg {
    alg: String,
}

fn tokens() -> BTreeMap<String, String> {
    let mut tokens = BTreeMap::new();
    let tally = run::<Published>(vector!("rfc7515/jws.json"), 1, |case| {
        tokens.insert(format!("rfc7515/jws.json#{}", case.id), case.jws.clone());
        Outcome::Checked
    });
    assert_eq!(tally.checked(), tally.total());
    let appendix = common_sections::all(vector!("rfc9964/appendix-a.json"));
    let blocks = appendix.iter().flat_map(|a| a.section.blocks.iter());
    for example in blocks.filter_map(|b| b.json.as_ref()) {
        let example: Example = example.parse();
        let name = format!("rfc9964/appendix-a.json#{}", example.jwk.alg);
        tokens.insert(name, example.jws);
    }
    tokens
}

fn kids(set: &JwkSet) -> Vec<String> {
    let kid = |entry| match entry {
        JwkEntry::Public(key) => key.kid().map(|kid| kid.as_str().to_owned()),
        JwkEntry::Secret(key) => key.kid().map(|kid| kid.as_str().to_owned()),
        _ => None,
    };
    set.entries().filter_map(kid).collect()
}

fn rewritten(keys: &[Json]) -> Result<(String, String), Error> {
    type Members = BTreeMap<String, String>;
    type Document = BTreeMap<String, Vec<Members>>;
    let jwks: Result<Vec<Jwk>, Error> = keys
        .iter()
        .map(|k| Jwk::decode(k.text().as_bytes()))
        .collect();
    let set = JwkSet::new(jwks?)?;
    let given = Document::from([("keys".to_owned(), keys.iter().map(Json::parse).collect())]);
    let written: Document = serde_json::to_string(&set)
        .and_then(|text| serde_json::from_str(&text))
        .unwrap_or_default();
    Ok((format!("{given:?}"), format!("{written:?}")))
}

fn follow(set: &JwkSet, kid: &str, token: &str) -> Result<bool, Error> {
    let Some(JwkEntry::Public(jwk)) = set.find(&Kid::new(kid)?) else {
        return Ok(false);
    };
    let key = AnyVerifyKey::from_jwk(jwk)?;
    Jws::parse(token)?.verify_any(&key).map(|_| true)
}

#[test]
fn sets_of_every_algorithm() {
    let tokens = tokens();
    let mut ops: BTreeMap<String, usize> = BTreeMap::new();
    let tally = run::<Case>(vector!("jose-derived/jwks-multi-alg.json"), 16, |case| {
        let id = &case.id;
        let off = case.expect.without_ml_dsa.as_deref();
        let expect = off
            .filter(|_| !cfg!(feature = "ml-dsa"))
            .unwrap_or(&case.expect);
        *ops.entry(case.op.clone()).or_default() += 1;
        let text = case.jwks.as_ref().map(Json::text);
        let text = text.or(case.jwks_json.as_deref()).unwrap_or_default();
        let set = match case.op.as_str() {
            "jwks_decode_public" => JwkSet::decode_public(text.as_bytes()),
            _ => JwkSet::decode(text.as_bytes()),
        };
        let outcome = match case.op.as_str() {
            "jwks_new" => {
                rewritten(case.keys.as_deref().unwrap_or_default()).map(|(given, text)| {
                    assert!(given.contains("kty"), "{id}");
                    assert_eq!(text, given, "{id}");
                })
            }
            "jwks_verify" => {
                let token = case.token.as_ref().and_then(|name| tokens.get(name));
                assert!(token.is_some(), "{id}");
                let token = token.map(String::as_str).unwrap_or_default();
                let kid = case.kid.as_deref().unwrap_or_default();
                set.and_then(|set| follow(&set, kid, token)).map(|found| {
                    assert_eq!(found, expect.found.unwrap_or(true), "{id}");
                })
            }
            _ => set.map(|set| assert_eq!(Some(kids(&set)), expect.kids, "{id}")),
        };
        assert_verdict(&outcome, expect.ok, expect.kind.as_deref(), Error::kind, id);
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (16, 16));
    let ops: Vec<(&str, usize)> = ops.iter().map(|(op, n)| (op.as_str(), *n)).collect();
    assert_eq!(
        ops,
        [
            ("jwks_decode", 7),
            ("jwks_decode_public", 1),
            ("jwks_new", 2),
            ("jwks_verify", 6)
        ]
    );
}
