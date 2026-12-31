use ident_jose::{EdDsa, Jwk};
use ident_testkit::vectors::{Expected, Outcome, wycheproof};
use ident_testkit::{unhex, vector};

#[test]
fn ed25519() {
    let tally = wycheproof(
        vector!("wycheproof/ed25519_test.json"),
        100,
        |group, case| {
            if case.result == Expected::Acceptable {
                return Outcome::NotApplicable;
            }
            let pk = group.public_key.as_ref().and_then(|k| k.pk.as_deref());
            let x = ident_base::b64url_encode(&unhex(pk.unwrap_or_default()));
            let jwk = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{x}"}}"#);
            let key = Jwk::decode(jwk.as_bytes()).and_then(|jwk| jwk.verify_key::<EdDsa>());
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
        },
    );
    assert_eq!((tally.total(), tally.checked()), (210, 181));
}
