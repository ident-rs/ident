use ident_jose::{Es256, Es384, Jwk, PublicAlg};
use ident_testkit::vectors::{Expected, Outcome, Vector, wycheproof};
use ident_testkit::{unhex, vector};

fn row<A: PublicAlg>(file: Vector, curve: &str, size: usize, total: usize, der: bool) {
    let tally = wycheproof(file, 100, |group, case| {
        let point = unhex(
            group
                .public_key
                .as_ref()
                .and_then(|k| k.uncompressed.as_deref())
                .unwrap_or_default(),
        );
        assert_eq!(point.len(), 1 + 2 * size);
        let coordinate = |range: std::ops::Range<usize>| {
            ident_base::b64url_encode(point.get(range).unwrap_or_default())
        };
        let jwk = format!(
            r#"{{"kty":"EC","crv":"{curve}","x":"{}","y":"{}"}}"#,
            coordinate(1..1 + size),
            coordinate(1 + size..1 + 2 * size)
        );
        let key = Jwk::decode(jwk.as_bytes()).and_then(|jwk| jwk.verify_key::<A>());
        assert_eq!(key.as_ref().err().map(|e| e.kind()), None, "{}", case.tc_id);
        let message = unhex(case.msg.as_deref().unwrap_or_default());
        let signature = unhex(case.sig.as_deref().unwrap_or_default());
        let outcome = key.and_then(|key| key.verify_signature(&message, &signature));
        let refused = match case.result {
            _ if der => Some(ident_jose::ErrorKind::BadSignature),
            Expected::Acceptable => return Outcome::NotApplicable,
            Expected::Valid => None,
            _ => Some(ident_jose::ErrorKind::BadSignature),
        };
        assert_eq!(
            outcome.err().map(|e| e.kind()),
            refused,
            "{}: {}",
            case.tc_id,
            case.comment
        );
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (total, total));
}

#[test]
fn p256_p1363() {
    row::<Es256>(
        vector!("wycheproof/ecdsa_secp256r1_sha256_p1363_test.json"),
        "P-256",
        32,
        262,
        false,
    );
}

#[test]
fn p384_p1363() {
    row::<Es384>(
        vector!("wycheproof/ecdsa_secp384r1_sha384_p1363_test.json"),
        "P-384",
        48,
        280,
        false,
    );
}

#[test]
fn a_der_signature_is_refused() {
    let file = vector!("wycheproof/ecdsa_secp256r1_sha256_test.json");
    row::<Es256>(file, "P-256", 32, 484, true);
}
