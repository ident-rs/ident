use ident_base::b64url_encode;
use ident_jose::{AnyVerifyKey, Jwk, JwkSet, Jws, Jwt, SecretJwk, SigningAlg};
use ident_testkit::vector;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::TestRunner;

use crate::common::config;
use crate::{common_figures, common_sections};

fn read(input: &[u8]) {
    let public = Jwk::decode(input).ok();
    let private = SecretJwk::decode(input).ok().and_then(|key| key.public());
    for key in public.into_iter().chain(private) {
        for name in ["RS256", "PS256", "ES256", "ES384", "EdDSA"] {
            let bound =
                SigningAlg::parse(name).and_then(|alg| AnyVerifyKey::from_jwk_for(&key, alg));
            let Ok(bound) = bound else { continue };
            let header = b64url_encode(format!(r#"{{"alg":"{name}"}}"#).as_bytes());
            for len in [0, 1, 64, 96, 256] {
                let token = format!("{header}.e30.{}", b64url_encode(&vec![1; len]));
                let verified = Jws::parse(&token).and_then(|jws| jws.verify_any(&bound));
                assert_eq!(verified.map(|p| p.bytes().len()).ok(), None);
            }
        }
    }
    let _ = JwkSet::decode(input).map(|set| serde_json::to_string(&set));
    let _ = JwkSet::decode_public(input);
    let _ = Jws::parse_json(input);
    let _ = str::from_utf8(input).map(Jwt::parse);
}

fn documents() -> Vec<String> {
    let files = [vector!("rfc7520/jwk.json"), vector!("rfc7520/jws.json")].map(common_figures::all);
    let figures = files
        .iter()
        .flat_map(|file| &file.examples)
        .flat_map(|e| &e.figures);
    let edwards = common_sections::all(vector!("rfc8037/appendix-a.json"));
    let blocks = edwards.iter().flat_map(|a| &a.section.blocks);
    let keys = figures.map(|f| {
        f.json
            .as_ref()
            .map_or(f.joined.as_str(), |json| json.text())
    });
    keys.chain(blocks.map(|b| b.joined.as_str()))
        .flat_map(|text| [text.to_owned(), format!(r#"{{"keys":[{text}]}}"#)])
        .collect()
}

#[test]
fn a_document_changed_or_cut_never_panics() -> Result<(), String> {
    let documents = documents();
    let change = (any::<Index>(), any::<Index>(), any::<Option<u8>>());
    TestRunner::new(config(1000, 0x5eed_0010))
        .run(&change, |(which, at, byte)| {
            let mut input = which.get(&documents).clone().into_bytes();
            let at = at.index(input.len());
            match (byte, input.get_mut(at)) {
                (Some(byte), Some(old)) => *old = byte,
                _ => input.truncate(at),
            }
            read(&input);
            Ok(())
        })
        .map_err(|e| e.to_string())
}

#[test]
fn an_rsa_key_of_unusable_numbers_never_panics() {
    let even = |len: usize| b64url_encode(&vec![0x80; len]);
    let odd = |len: usize| b64url_encode(&vec![0xff; len]);
    let numbers = ["AQ".to_owned(), "Ag".to_owned(), even(128), odd(128)];
    for n in [even(256), odd(256)] {
        for e in ["AQ", "Ag", "AQAB"] {
            read(format!(r#"{{"kty":"RSA","n":"{n}","e":"{e}"}}"#).as_bytes());
            for (p, q) in numbers
                .iter()
                .flat_map(|p| numbers.iter().map(move |q| (p, q)))
            {
                let key =
                    format!(r#"{{"kty":"RSA","n":"{n}","e":"{e}","d":"{p}","p":"{p}","q":"{q}"}}"#);
                read(key.as_bytes());
            }
        }
    }
}
