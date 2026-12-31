use crate::common_sections;

use ident_base::{b64url_decode, b64url_encode};
use ident_jose::{AnyVerifyKey, ErrorKind, Jws, Kid, SecretJwk};
use ident_testkit::vector;
use ident_testkit::vectors::Json;
use serde::Deserialize;

#[derive(Deserialize)]
struct Example {
    jwk: Json,
    jws: String,
}

#[derive(Deserialize)]
struct Printed {
    alg: String,
    kid: String,
}

fn examples() -> Vec<(Printed, Example)> {
    let file = common_sections::all(vector!("rfc9964/appendix-a.json"));
    let blocks = file.iter().flat_map(|a| a.section.blocks.iter());
    blocks
        .filter_map(|b| b.json.as_ref())
        .map(Json::parse::<Example>)
        .map(|example| (example.jwk.parse(), example))
        .collect()
}

fn verifier() -> Result<AnyVerifyKey, String> {
    let (_, example) = ml_dsa_65()?;
    SecretJwk::decode(example.jwk.text().as_bytes())
        .and_then(|k| k.public().ok_or(ErrorKind::Malformed.into()))
        .and_then(|k| AnyVerifyKey::from_jwk(&k))
        .map_err(|e| e.to_string())
}

fn ml_dsa_65() -> Result<(Printed, Example), String> {
    let found = examples().into_iter().find(|(p, _)| p.alg == "ML-DSA-65");
    found.ok_or("no ML-DSA-65 example".to_owned())
}

fn kind(token: &str, key: &AnyVerifyKey) -> Option<ErrorKind> {
    let verified = Jws::parse(token).and_then(|jws| jws.verify_any(key));
    verified.err().map(|e| e.kind())
}

#[test]
fn appendix_a_1() -> Result<(), String> {
    let key = verifier()?;
    let mut seen = Vec::new();
    for (printed, example) in examples() {
        let secret = SecretJwk::decode(example.jwk.text().as_bytes());
        let refused = secret.as_ref().err().map(|e| e.kind());
        seen.push((printed.alg, refused, kind(&example.jws, &key)));
        let Ok(secret) = secret else { continue };
        let kid = Kid::new(&printed.kid).ok();
        assert_eq!(Some(Kid::from_thumbprint(&secret.thumbprint())), kid);
        let public = secret.public();
        assert_eq!(public.as_ref().and_then(|k| k.kid()), kid.as_ref());
        let made = public.map(|k| Kid::from_thumbprint(&k.thumbprint()));
        assert_eq!(made, kid);
    }
    let (key, token) = (
        Some(ErrorKind::UnsupportedAlg),
        Some(ErrorKind::AlgMismatch),
    );
    assert_eq!(
        seen,
        [
            ("ML-DSA-44".to_owned(), key, token),
            ("ML-DSA-65".to_owned(), None, None),
            ("ML-DSA-87".to_owned(), key, token),
        ]
    );
    Ok(())
}

#[test]
fn a_changed_jws_does_not_verify() -> Result<(), String> {
    let (key, (printed, example)) = (verifier()?, ml_dsa_65()?);
    let kind = |parts: &[Vec<u8>]| {
        let parts: Vec<String> = parts.iter().map(|part| b64url_encode(part)).collect();
        kind(&parts.join("."), &key)
    };
    let parts: Vec<Vec<u8>> = example
        .jws
        .split('.')
        .filter_map(|part| b64url_decode(part).ok())
        .collect();
    assert_eq!(kind(&parts), None);
    let header = parts.first().map(|h| String::from_utf8_lossy(h));
    let kid = header.and_then(|h| h.find(&printed.kid)).ok_or("no kid")?;
    let mut changes = [0; 3];
    for (part, octets) in parts.iter().enumerate() {
        let range = match part {
            0 => (kid..kid + printed.kid.len()).step_by(1),
            1 => (0..octets.len()).step_by(1),
            _ => (0..octets.len()).step_by(29),
        };
        for at in range {
            let mut changed = parts.clone();
            if let Some(byte) = changed.get_mut(part).and_then(|p| p.get_mut(at)) {
                *byte = match (part, *byte) {
                    (0, b'A') => b'B',
                    (0, _) => b'A',
                    (_, byte) => byte ^ 1,
                };
            }
            let refused = Some(ErrorKind::BadSignature);
            assert_eq!(kind(&changed), refused, "part {part}, octet {at}");
            if let Some(count) = changes.get_mut(part) {
                *count += 1;
            }
        }
    }
    assert_eq!(changes, [43, 56, 115]);
    Ok(())
}
