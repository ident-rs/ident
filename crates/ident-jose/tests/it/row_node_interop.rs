use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};

use ident_jose::{
    Alg, EdDsa, ErrorKind, Es256, Es384, Es512, Header, Hs256, Jws, Kid, LocalAlg, MlDsa65, Ps256,
    Ps384, Ps512, Rs256, SecretJwk, Unsigned,
};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

struct Half {
    env: &'static str,
    script: &'static str,
    keys_path: &'static str,
    keys: &'static str,
    section: Option<&'static str>,
    algs: &'static [&'static str],
}

const CORE: Half = Half {
    env: "INTEROP_NODE",
    script: concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/node-interop/node.mjs"
    ),
    keys_path: concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/node-interop/keys.json"
    ),
    keys: include_str!("../../../../vectors/node-interop/keys.json"),
    section: None,
    algs: &["RS256", "PS256", "ES256", "ES384", "EdDSA", "HS256"],
};

const EXT: Half = Half {
    env: "INTEROP_NODE_EXT",
    script: concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_ext/ext.mjs"),
    keys_path: concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_ext/ext-keys.json"),
    keys: include_str!("../node_ext/ext-keys.json"),
    section: Some("jws"),
    algs: &["ES512", "PS384", "PS512", "ML-DSA-65"],
};

const PRIVATE: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "k", "priv"];

type Fail = Box<dyn std::error::Error>;
type Members = BTreeMap<String, Box<RawValue>>;

#[derive(Serialize, Deserialize)]
struct Item {
    alg: String,
    token: String,
    payload: String,
}

#[derive(Serialize)]
struct Jwks {
    keys: Vec<Members>,
}

#[derive(Serialize)]
struct Issued {
    jwks: Jwks,
    tokens: Vec<Item>,
    tampered: Vec<Item>,
    wrong_kid: Vec<Item>,
}

#[derive(Deserialize)]
struct Received {
    tokens: Vec<Item>,
    tampered: Vec<Item>,
}

fn node(half: &Half, mode: &str, stdin: &str) -> Result<(bool, String, String), Fail> {
    let script = std::env::var(half.env).unwrap_or_else(|_| half.script.to_owned());
    let mut child = Command::new("node")
        .args([script.as_str(), mode, half.keys_path])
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

fn payload(alg: &str) -> String {
    format!(r#"{{"iss":"interop","alg":"{alg}"}}"#)
}

fn key(half: &Half, alg: &str) -> Result<(String, Members), Fail> {
    let mut keys: BTreeMap<String, Members> = match half.section {
        None => serde_json::from_str(half.keys)?,
        Some(name) => {
            let root: BTreeMap<String, Box<RawValue>> = serde_json::from_str(half.keys)?;
            serde_json::from_str(root.get(name).ok_or("no such section")?.get())?
        }
    };
    let jwk = keys.remove(alg).ok_or("key missing")?;
    let kid = serde_json::from_str(jwk.get("kid").ok_or("no kid")?.get())?;
    Ok((kid, jwk))
}

fn sign_local<A: LocalAlg>(jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(kid)?);
    Ok(Unsigned::<A>::jws(header, payload.as_bytes())?
        .sign(&key)?
        .as_str()
        .to_owned())
}

fn sign_rsa<A: ident_jose::BlindedAlg>(
    jwk: &str,
    kid: &str,
    payload: &str,
) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<A>()?;
    let header = Header::<A>::new().with_kid(Kid::new(kid)?);
    let mut entropy = ident_testkit::seeded(7);
    let token = Unsigned::<A>::jws(header, payload.as_bytes())?.sign_blinded(&key, &mut entropy)?;
    Ok(token.as_str().to_owned())
}

fn sign_ml_dsa(jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    let key = SecretJwk::decode(jwk.as_bytes())?.signing_key::<MlDsa65>()?;
    let header = Header::<MlDsa65>::new().with_kid(Kid::new(kid)?);
    let token = Unsigned::<MlDsa65>::jws(header, payload.as_bytes())?
        .sign_hedged(&key, &mut ident_testkit::seeded(7))?;
    Ok(token.as_str().to_owned())
}

fn sign(alg: &str, jwk: &str, kid: &str, payload: &str) -> Result<String, Fail> {
    match alg {
        "RS256" => sign_rsa::<Rs256>(jwk, kid, payload),
        "PS256" => sign_rsa::<Ps256>(jwk, kid, payload),
        "PS384" => sign_rsa::<Ps384>(jwk, kid, payload),
        "PS512" => sign_rsa::<Ps512>(jwk, kid, payload),
        "ES512" => sign_local::<Es512>(jwk, kid, payload),
        "ES256" => sign_local::<Es256>(jwk, kid, payload),
        "ES384" => sign_local::<Es384>(jwk, kid, payload),
        "EdDSA" => sign_local::<EdDsa>(jwk, kid, payload),
        "HS256" => sign_local::<Hs256>(jwk, kid, payload),
        "ML-DSA-65" => sign_ml_dsa(jwk, kid, payload),
        other => Err(format!("unknown alg {other}").into()),
    }
}

fn verify_with<A: Alg>(jwk: &str, token: &str) -> Result<Vec<u8>, ident_jose::Error> {
    let key = SecretJwk::decode(jwk.as_bytes())?.verify_key::<A>()?;
    Ok(Jws::parse(token)?.verify(&key)?.bytes().to_vec())
}

fn verify(alg: &str, jwk: &str, token: &str) -> Result<Vec<u8>, ident_jose::Error> {
    match alg {
        "RS256" => verify_with::<Rs256>(jwk, token),
        "PS256" => verify_with::<Ps256>(jwk, token),
        "PS384" => verify_with::<Ps384>(jwk, token),
        "PS512" => verify_with::<Ps512>(jwk, token),
        "ES512" => verify_with::<Es512>(jwk, token),
        "ES256" => verify_with::<Es256>(jwk, token),
        "ES384" => verify_with::<Es384>(jwk, token),
        "EdDSA" => verify_with::<EdDsa>(jwk, token),
        "HS256" => verify_with::<Hs256>(jwk, token),
        "ML-DSA-65" => verify_with::<MlDsa65>(jwk, token),
        _ => Err(ErrorKind::UnsupportedAlg.into()),
    }
}

fn flip(token: &str) -> Result<String, Fail> {
    let (head, signature) = token.rsplit_once('.').ok_or("not compact")?;
    let at = signature.len() / 2;
    let swapped = signature
        .char_indices()
        .map(|(i, c)| {
            if i == at {
                if c == 'A' { 'B' } else { 'A' }
            } else {
                c
            }
        })
        .collect::<String>();
    Ok(format!("{head}.{swapped}"))
}

fn issue(half: &Half) -> Result<Issued, Fail> {
    let mut issued = Issued {
        jwks: Jwks { keys: vec![] },
        tokens: vec![],
        tampered: vec![],
        wrong_kid: vec![],
    };
    for &alg in half.algs {
        let (kid, mut members) = key(half, alg)?;
        let (jwk, payload) = (serde_json::to_string(&members)?, payload(alg));
        let item = |token: String| Item {
            alg: alg.to_owned(),
            token,
            payload: payload.clone(),
        };
        let token = sign(alg, &jwk, &kid, &payload)?;
        let tampered = flip(&token)?;
        assert_ne!(tampered, token, "{alg}: the tamper changed nothing");
        issued.tampered.push(item(tampered));
        issued.tokens.push(item(token));
        issued
            .wrong_kid
            .push(item(sign(alg, &jwk, "no-such-kid", &payload)?));
        if alg != "HS256" {
            for name in PRIVATE {
                members.remove(name);
            }
            issued.jwks.keys.push(members);
        }
    }
    let set = ident_jose::JwkSet::decode_public(serde_json::to_string(&issued.jwks)?.as_bytes())?;
    assert_eq!(
        set.entries().len(),
        half.algs.iter().filter(|alg| **alg != "HS256").count(),
        "ident-jose dropped a published key"
    );
    Ok(issued)
}

#[test]
fn node_verifies_what_jose_issues() -> Result<(), Fail> {
    for half in [&CORE, &EXT] {
        let n = half.algs.len();
        let (ok, report, _) = node(half, "verify", &serde_json::to_string(&issue(half)?)?)?;
        assert!(ok, "node refused: {report}");
        for what in [
            "node verifies jose",
            "node refuses jose",
            "node lookup fails for jose",
        ] {
            let got = report
                .lines()
                .filter(|l| l.starts_with("PASS ") && l.contains(what))
                .count();
            assert_eq!(got, n, "{what}: {report}");
        }
        assert!(!report.contains("FAIL"), "{report}");
    }
    Ok(())
}

#[test]
fn jose_verifies_what_node_issues() -> Result<(), Fail> {
    for half in [&CORE, &EXT] {
        let (ok, report, out) = node(half, "issue", "")?;
        assert!(ok, "node failed to issue: {report}");
        let bundle: Received = serde_json::from_str(&out)?;
        assert_eq!(bundle.tokens.len(), half.algs.len());
        assert_eq!(bundle.tampered.len(), half.algs.len());
        for (item, &alg) in bundle.tokens.iter().zip(half.algs) {
            assert_eq!(item.alg, alg);
            let jwk = serde_json::to_string(&key(half, &item.alg)?.1)?;
            assert_eq!(
                verify(&item.alg, &jwk, &item.token)?,
                item.payload.as_bytes(),
                "{alg}"
            );
        }
        for (item, &alg) in bundle.tampered.iter().zip(half.algs) {
            let jwk = serde_json::to_string(&key(half, &item.alg)?.1)?;
            let got = verify(&item.alg, &jwk, &item.token).map_err(|e| e.kind());
            assert_eq!(got, Err(ErrorKind::BadSignature), "{alg}");
        }
    }
    Ok(())
}
