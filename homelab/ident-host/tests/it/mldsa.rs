use crate::common;

use common::custody::{entry_with, held, kek, kid_of, names, open, seal};
use common::{Check, block_on, ok};
use ident_accounts::KeyVersion;
use ident_base::{Entropy, b64url_encode};
use ident_host::{CustodyError, Generated, KeyCustody, RingEntry, SoftCustody, WrappedKey};
use ident_jose::{ErrorKind, Jwk, Kid, MlDsa65};
use ident_oidc_provider::{KeyPurpose, TokenAlg};
use ident_testkit::vectors::{Outcome, run};
use ident_testkit::{Counted, seeded, unhex, vector};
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
