use ident_testkit::vector;
use ident_testkit::vectors::{Outcome, run};
use serde::Deserialize;

use super::hex::hex;
use super::refusal::Expect;
use crate::cbor::{Order, decode};
use crate::cose::CoseKey;
use crate::{MAX_CBOR_DEPTH, MAX_CBOR_ITEMS};

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(default, deserialize_with = "hex")]
    input: Vec<u8>,
    bound: Option<String>,
    expect: Expect,
}

fn past(bound: &str) -> Vec<u8> {
    match bound {
        "ident_webauthn_rp::MAX_CBOR_DEPTH" => [vec![0x81; MAX_CBOR_DEPTH + 1], vec![0]].concat(),
        "ident_webauthn_rp::MAX_CBOR_ITEMS" => {
            [vec![0x99, 0x04, 0x00], vec![0; MAX_CBOR_ITEMS]].concat()
        }
        _ => Vec::new(),
    }
}

pub(crate) fn cases() {
    let tally = run::<Case>(vector!("webauthn-rp-derived/cbor.json"), 21, |c| {
        let bytes = c.bound.as_deref().map_or_else(|| c.input.clone(), past);
        let decoded = decode(&bytes, Order::Canonical);
        c.expect.check(&c.id, None, &decoded);
        if let (Ok(value), "cose-key-canonical") = (&decoded, c.id.as_str()) {
            assert!(matches!(CoseKey::parse(value), Ok(CoseKey::Es256 { .. })));
        }
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (21, 21));
}
