use ident_jose::{Jwk, Ps256, Ps384, Ps512, PublicAlg, Rs256, Rs384, Rs512};
use ident_testkit::vectors::{Expected, Outcome, Vector, wycheproof};
use ident_testkit::{unhex, vector};

fn row<A: PublicAlg>(file: Vector, total: usize, not_applicable: usize) {
    let tally = wycheproof(file, 100, |group, case| {
        if case.result == Expected::Acceptable {
            return Outcome::NotApplicable;
        }
        let jwk = group.key_jwk.as_ref().or(group.public_key_jwk.as_ref());
        let member = |text: Option<&String>| text.cloned().unwrap_or_default();
        let json = format!(
            r#"{{"kty":"RSA","n":"{}","e":"{}"}}"#,
            member(jwk.and_then(|k| k.n.as_ref())),
            member(jwk.and_then(|k| k.e.as_ref()))
        );
        let key = Jwk::decode(json.as_bytes()).and_then(|jwk| jwk.verify_key::<A>());
        assert_eq!(key.as_ref().err().map(|e| e.kind()), None, "{}", case.tc_id);
        let message = unhex(case.msg.as_deref().unwrap_or_default());
        let signature = unhex(case.sig.as_deref().unwrap_or_default());
        let outcome = key.and_then(|key| key.verify_signature(&message, &signature));
        assert_eq!(
            outcome.err().map(|e| e.kind()),
            (case.result != Expected::Valid).then_some(ident_jose::ErrorKind::BadSignature),
            "{}: {}",
            case.tc_id,
            case.comment
        );
        Outcome::Checked
    });
    assert_eq!(
        (tally.total(), tally.checked(), tally.not_applicable()),
        (total, total - not_applicable, not_applicable)
    );
}

#[test]
fn rs256() {
    row::<Rs256>(
        vector!("wycheproof/rsa_signature_2048_sha256_test.json"),
        259,
        1,
    );
}

#[test]
fn rs384() {
    row::<Rs384>(
        vector!("wycheproof/rsa_signature_3072_sha384_test.json"),
        259,
        1,
    );
}

#[test]
fn rs512() {
    row::<Rs512>(
        vector!("wycheproof/rsa_signature_4096_sha512_test.json"),
        259,
        1,
    );
}

#[test]
fn ps256() {
    row::<Ps256>(
        vector!("wycheproof/rsa_pss_2048_sha256_mgf1_32_test.json"),
        108,
        0,
    );
}

#[test]
fn ps384() {
    row::<Ps384>(
        vector!("wycheproof/rsa_pss_2048_sha384_mgf1_48_test.json"),
        141,
        0,
    );
}

#[test]
fn ps512() {
    row::<Ps512>(
        vector!("wycheproof/rsa_pss_4096_sha512_mgf1_64_test.json"),
        179,
        0,
    );
}
