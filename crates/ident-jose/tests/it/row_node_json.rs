use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use ident_base::{b64url_decode, b64url_encode};
use ident_jose::{
    Compact, EdDsa, ErrorKind, Es256, Header, Jws, Kid, LocalAlg, SecretJwk, Unsigned,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

type Fail = Box<dyn std::error::Error>;
type Members = BTreeMap<String, Box<RawValue>>;

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_ext/json.mjs");
const JWS_KEYS_PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../vectors/node-interop/keys.json"
);
const JWS_KEYS: &str = include_str!("../../../../vectors/node-interop/keys.json");

const NODE_CHECKS_JOSE: usize = 4 + 4;
const JOSE_CHECKS_NODE: usize = 4;
const REFUSALS: usize = 2 + 2;

#[derive(Clone, Serialize, Deserialize)]
struct JwsDoc {
    payload: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signatures: Option<Vec<JwsEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Members>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
struct JwsEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    protected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    header: Option<Members>,
    signature: String,
}

#[derive(Serialize, Deserialize)]
struct Item<D> {
    name: String,
    doc: D,
    content: String,
}

#[derive(Serialize, Deserialize)]
struct Bundle {
    jws: Vec<Item<JwsDoc>>,
}

#[derive(Deserialize)]
struct Kidded {
    kid: String,
}

fn members(json: &str) -> Result<Members, Fail> {
    Ok(serde_json::from_str(json)?)
}

fn jws_jwk(alg: &str) -> Result<String, Fail> {
    let mut all: BTreeMap<String, Box<RawValue>> = serde_json::from_str(JWS_KEYS)?;
    Ok(all.remove(alg).ok_or("no such key")?.get().to_owned())
}

fn node(mode: &str, stdin: &str) -> Result<(bool, String, String), Fail> {
    let script = std::env::var("INTEROP_NODE_JSON").unwrap_or_else(|_| SCRIPT.to_owned());
    let mut child = Command::new("node")
        .args([script.as_str(), mode, JWS_KEYS_PATH])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdin.take().ok_or("no stdin")?;
    pipe.write_all(stdin.as_bytes())?;
    drop(pipe);
    let out = child.wait_with_output()?;
    Ok((
        out.status.success(),
        String::from_utf8(out.stderr)?,
        String::from_utf8(out.stdout)?,
    ))
}

fn node_issues() -> Result<Bundle, Fail> {
    let (ok, report, out) = node("issue", "")?;
    assert!(ok, "node failed to issue: {report}");
    Ok(serde_json::from_str(&out)?)
}

fn passes(report: &str, what: &str) -> usize {
    report
        .lines()
        .filter(|l| l.starts_with("PASS ") && l.contains(what))
        .count()
}

fn sign<A: LocalAlg>(jwk: &str, payload: &str) -> Result<Compact, Fail> {
    let kid = serde_json::from_str::<Kidded>(jwk)?.kid;
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(&kid)?);
    Ok(Unsigned::<A>::jws(header, payload.as_bytes())?.sign(&key)?)
}

fn jose_issues() -> Result<Bundle, Fail> {
    let payload = r#"{"iss":"interop","note":"written by jose"}"#;
    let es = sign::<Es256>(&jws_jwk("ES256")?, payload)?;
    let ed = sign::<EdDsa>(&jws_jwk("EdDSA")?, payload)?;
    let mut general: JwsDoc = serde_json::from_str(&Compact::general(&[es.clone(), ed.clone()])?)?;
    for (entry, note) in general
        .signatures
        .iter_mut()
        .flatten()
        .zip(["first", "second"])
    {
        entry.header = Some(members(&format!(r#"{{"x-note":"{note}"}}"#))?);
    }
    let flat = |token: &Compact, note: &str| -> Result<JwsDoc, Fail> {
        let mut doc: JwsDoc = serde_json::from_str(&token.flattened())?;
        doc.header = Some(members(&format!(r#"{{"x-note":"{note}"}}"#))?);
        Ok(doc)
    };
    let item = |name: &str, doc| Item {
        name: name.to_owned(),
        doc,
        content: payload.to_owned(),
    };
    let jws = vec![
        item("general", general),
        item("flattened ES256", flat(&es, "es")?),
        item("flattened EdDSA", flat(&ed, "ed")?),
    ];
    Ok(Bundle { jws })
}

fn verify_under<A: ident_jose::Alg>(alg: &str, doc: &JwsDoc) -> Result<Vec<u8>, ident_jose::Error> {
    let jwk = jws_jwk(alg).map_err(|_| ErrorKind::Malformed)?;
    let key = SecretJwk::decode(jwk.as_bytes())?.verify_key::<A>()?;
    let text = serde_json::to_string(doc).map_err(|_| ErrorKind::Malformed)?;
    Ok(Jws::parse_json(text.as_bytes())?
        .verify(&key)?
        .bytes()
        .to_vec())
}
fn verify(alg: &str, doc: &JwsDoc) -> Result<Vec<u8>, ident_jose::Error> {
    match alg {
        "ES256" => verify_under::<Es256>(alg, doc),
        "EdDSA" => verify_under::<EdDsa>(alg, doc),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}

fn parse_jws(doc: &JwsDoc) -> Option<ErrorKind> {
    let text = serde_json::to_string(doc).ok()?;
    Jws::parse_json(text.as_bytes()).err().map(|e| e.kind())
}
fn flip(b64: &str) -> Result<String, Fail> {
    let mut bytes = b64url_decode(b64).map_err(|_| "not base64url")?;
    let mid = bytes.len() / 2;
    *bytes.get_mut(mid).ok_or("empty")? ^= 1;
    Ok(b64url_encode(&bytes))
}

fn find<'a, D>(items: &'a [Item<D>], name: &str) -> Result<&'a Item<D>, Fail> {
    Ok(items
        .iter()
        .find(|i| i.name == name)
        .ok_or("no such document")?)
}

#[test]
fn json_serializations_both_ways() -> Result<(), Fail> {
    let (ok, report, _) = node("check", &serde_json::to_string(&jose_issues()?)?)?;
    assert!(ok, "node refused: {report}");
    assert!(!report.contains("FAIL"), "{report}");
    for (what, n) in [("node verifies jose jws", 4), ("node refuses jose jws", 4)] {
        assert_eq!(passes(&report, what), n, "{what}: {report}");
    }
    let mut checked = report.lines().filter(|l| l.starts_with("PASS ")).count();
    assert_eq!(checked, NODE_CHECKS_JOSE);

    let bundle = node_issues()?;
    for Item { name, doc, content } in &bundle.jws {
        let algs: &[&str] = match name.as_str() {
            "general" => &["ES256", "EdDSA"],
            "flattened ES256" => &["ES256"],
            _ => &["EdDSA"],
        };
        for alg in algs {
            assert_eq!(verify(alg, doc)?, content.as_bytes(), "{name} {alg}");
            checked += 1;
        }
    }
    assert_eq!(checked, NODE_CHECKS_JOSE + JOSE_CHECKS_NODE);
    Ok(())
}

#[test]
fn refusals() -> Result<(), Fail> {
    let bundle = node_issues()?;
    let general = &find(&bundle.jws, "general")?.doc;
    let flat = &find(&bundle.jws, "flattened ES256")?.doc;
    let payload = find(&bundle.jws, "general")?.content.as_bytes();
    let mut refused = 0;
    let mut expect = |got: Option<ErrorKind>, want: ErrorKind, what: &str| {
        assert_eq!(got, Some(want), "{what}");
        refused += 1;
    };

    for alg in ["ES256", "EdDSA"] {
        assert_eq!(verify(alg, general)?, payload, "control {alg}");
    }
    assert_eq!(verify("ES256", flat)?, payload, "control flattened");

    let mut d = flat.clone();
    d.header = Some(members(r#"{"alg":"ES256"}"#)?);
    expect(
        parse_jws(&d),
        ErrorKind::DuplicateMember,
        "jws flattened: alg in both",
    );
    let mut d = general.clone();
    if let Some(entry) = d.signatures.iter_mut().flatten().nth(1) {
        entry.header = Some(members(r#"{"kid":"ed25519"}"#)?);
    }
    expect(
        parse_jws(&d),
        ErrorKind::DuplicateMember,
        "jws general: kid in both",
    );

    for (n, (bad, good)) in [("ES256", "EdDSA"), ("EdDSA", "ES256")]
        .into_iter()
        .enumerate()
    {
        let mut d = general.clone();
        if let Some(entry) = d.signatures.iter_mut().flatten().nth(n) {
            entry.signature = flip(&entry.signature)?;
        }
        expect(
            verify(bad, &d).err().map(|e| e.kind()),
            ErrorKind::BadSignature,
            &format!("{bad} signature changed"),
        );
        assert_eq!(verify(good, &d)?, payload, "{good} still verifies");
    }
    assert_eq!(refused, REFUSALS);
    Ok(())
}
