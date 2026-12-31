use ident_base::SecretBytes;
use ident_jose::{Alg, ErrorKind, Hs256, Hs384, Hs512, SecretJwk};
use ident_testkit::vectors::{Expected, Outcome, Vector, wycheproof};
use ident_testkit::{unhex, vector};

fn row<A: Alg>(file: Vector, hash_bits: u32, checked: usize) {
    let tally = wycheproof(file, 100, |group, case| {
        let key = unhex(case.key.as_deref().unwrap_or_default());
        let jwk = SecretJwk::from_oct(SecretBytes::new(key));
        let verifier = jwk.verify_key::<A>();
        if group.key_size.is_some_and(|bits| bits < hash_bits) {
            assert_eq!(
                verifier.err().map(|e| e.kind()),
                Some(ErrorKind::WeakKey),
                "{}",
                case.tc_id
            );
            return Outcome::NotApplicable;
        }
        let message = unhex(case.msg.as_deref().unwrap_or_default());
        let tag = unhex(case.tag.as_deref().unwrap_or_default());
        let outcome = verifier.and_then(|key| key.verify_signature(&message, &tag));
        let full = group.tag_size == Some(hash_bits);
        match (case.result, full) {
            (Expected::Valid, true) => assert_eq!(
                outcome.err().map(|e| e.kind()),
                None,
                "{}: {}",
                case.tc_id,
                case.comment
            ),
            (Expected::Acceptable, _) => return Outcome::NotApplicable,
            _ => assert_eq!(
                outcome.err().map(|e| e.kind()),
                Some(ErrorKind::BadSignature),
                "{}: {}",
                case.tc_id,
                case.comment
            ),
        }
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (174, checked));
}

#[test]
fn hmac_sha256() {
    row::<Hs256>(vector!("wycheproof/hmac_sha256_test.json"), 256, 168);
}

#[test]
fn hmac_sha384() {
    row::<Hs384>(vector!("wycheproof/hmac_sha384_test.json"), 384, 168);
}

#[test]
fn hmac_sha512() {
    row::<Hs512>(vector!("wycheproof/hmac_sha512_test.json"), 512, 168);
}
