use super::hex::hex_opt;
use super::{oracle_cbor, oracle_cose};

#[test]
fn cbor() {
    oracle_cbor::cases();
}

#[test]
fn cose() {
    oracle_cose::cases();
}

fn bytes(text: Option<&str>) -> Vec<u8> {
    let text = text.unwrap_or_default();
    let bytes = hex_opt(serde_json::Value::String(text.to_owned())).unwrap_or_default();
    assert_eq!(bytes.as_ref().map(Vec::len), Some(text.len() / 2), "{text}");
    bytes.unwrap_or_default()
}

mod limits {
    use ident_testkit::vectors::{Outcome, run};
    use serde::Deserialize;
    use sha2::{Digest as _, Sha256};

    use super::super::refusal::Expect;
    use super::bytes;
    use crate::cbor::{Order, decode};

    #[derive(Deserialize)]
    struct Case {
        id: String,
        op: String,
        input: Option<String>,
        input_len: Option<usize>,
        input_sha256: Option<String>,
        expect: Expect,
    }

    #[test]
    fn each_cbor_bound_holds_and_one_past_is_refused() {
        let tally = run::<Case>(
            ident_testkit::vector!("webauthn-rp-derived/limits.json"),
            4,
            |c| {
                if c.op != "cbor_limit" {
                    return Outcome::NotApplicable;
                }
                let input = bytes(c.input.as_deref());
                assert_eq!(
                    Some(input.len()),
                    c.input_len,
                    "{}: the case's length",
                    c.id
                );
                assert_eq!(
                    Sha256::digest(&input).as_slice(),
                    bytes(c.input_sha256.as_deref()),
                    "{}: the case's SHA-256",
                    c.id
                );
                c.expect
                    .check(&c.id, None, &decode(&input, Order::Canonical));
                Outcome::Checked
            },
        );
        assert_eq!((tally.total(), tally.checked()), (48, 4));
    }
}

mod wycheproof {
    use ident_testkit::vector;
    use ident_testkit::vectors::{Expected, Group, Outcome, Vector, wycheproof};

    use super::bytes;
    use crate::cose::CoseKey;
    use crate::error::ErrorKind;

    fn verifies(file: Vector, total: usize, checked: usize, read: fn(&Group) -> Option<CoseKey>) {
        let tally = wycheproof(file, checked, |group, case| {
            let want = match case.result {
                Expected::Valid => Ok(()),
                Expected::Invalid => Err(ErrorKind::Signature),
                _ => return Outcome::NotApplicable,
            };
            let Some(key) = read(group) else {
                return Outcome::NotApplicable;
            };
            let outcome = key
                .verify(&bytes(case.msg.as_deref()), &bytes(case.sig.as_deref()))
                .map_err(|e| e.kind());
            assert_eq!(outcome, want, "{}: {}", case.tc_id, case.comment);
            Outcome::Checked
        });
        assert_eq!((tally.total(), tally.checked()), (total, checked));
    }

    fn point<const N: usize>(group: &Group) -> Option<([u8; N], [u8; N])> {
        let point = bytes(group.public_key.as_ref()?.uncompressed.as_deref());
        let (x, y) = point.get(1..)?.split_at_checked(N)?;
        Some((x.try_into().ok()?, y.try_into().ok()?))
    }

    #[test]
    fn es256_der_signatures() {
        verifies(
            vector!("wycheproof/ecdsa_secp256r1_sha256_test.json"),
            484,
            484,
            |group| point(group).map(|(x, y)| CoseKey::Es256 { x, y }),
        );
    }

    #[test]
    fn es384_der_signatures() {
        verifies(
            vector!("wycheproof/ecdsa_secp384r1_sha384_test.json"),
            504,
            504,
            |group| point(group).map(|(x, y)| CoseKey::Es384 { x, y }),
        );
    }

    #[test]
    fn ed25519_signatures() {
        verifies(vector!("wycheproof/ed25519_test.json"), 210, 181, |group| {
            let pk = bytes(group.public_key.as_ref()?.pk.as_deref());
            pk.try_into().ok().map(CoseKey::EdDsa)
        });
    }

    #[test]
    fn rs256_signatures() {
        verifies(
            vector!("wycheproof/rsa_signature_2048_sha256_test.json"),
            259,
            258,
            |group| {
                let jwk = group.key_jwk.as_ref()?;
                let read = |text: Option<&String>| ident_base::b64url_decode(text?).ok();
                Some(CoseKey::Rs256 {
                    n: read(jwk.n.as_ref())?,
                    e: read(jwk.e.as_ref())?,
                })
            },
        );
    }
}
