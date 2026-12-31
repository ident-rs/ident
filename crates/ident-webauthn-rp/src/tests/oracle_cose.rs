use ident_testkit::vectors::{Outcome, run};
use serde::Deserialize;

use super::hex::hex;
use super::refusal;
use crate::cbor::{Order, decode};
use crate::cose::{CoseAlgorithm, CoseKey};

#[derive(Deserialize)]
struct Expect {
    alg: Option<i64>,
    #[serde(flatten)]
    verdict: refusal::Expect,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(deserialize_with = "hex")]
    input: Vec<u8>,
    expect: Expect,
}

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/cose.json"),
        50,
        |c| {
            let key = decode(&c.input, Order::Canonical).and_then(|value| CoseKey::parse(&value));
            c.expect.verdict.check(&c.id, None, &key);
            if let Ok(key) = key {
                let number = match key.algorithm() {
                    CoseAlgorithm::Es256 => -7,
                    CoseAlgorithm::EdDsa => -8,
                    CoseAlgorithm::Es384 => -35,
                    CoseAlgorithm::Rs256 => -257,
                    CoseAlgorithm::MlDsa44 => -48,
                    CoseAlgorithm::MlDsa65 => -49,
                    CoseAlgorithm::MlDsa87 => -50,
                };
                assert_eq!(c.expect.alg, Some(number), "{}", c.id);
            }
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (50, 50));
}
