use ident_base::b64url_encode;
use ident_jose::{Error, ErrorKind, Jwk, MLDSA65_SIGNATURE_LEN, MlDsa65};
use ident_testkit::vectors::{Expected, Outcome, wycheproof};
use ident_testkit::{unhex, vector};

fn kind<T>(outcome: &Result<T, Error>) -> Option<ErrorKind> {
    outcome.as_ref().err().map(Error::kind)
}

#[test]
fn verify() {
    let (mut other_context, mut other_length) = (0, 0);
    let tally = wycheproof(
        vector!("wycheproof/mldsa_65_verify_test.json"),
        210,
        |group, case| {
            let id = case.tc_id;
            let octets = group.public_key.as_ref().and_then(|k| k.encoded.as_deref());
            let octets = b64url_encode(&unhex(octets.unwrap_or_default()));
            let jwk = format!(r#"{{"kty":"AKP","alg":"ML-DSA-65","pub":"{octets}"}}"#);
            let key = Jwk::decode(jwk.as_bytes()).and_then(|jwk| jwk.verify_key::<MlDsa65>());
            if case.flags.iter().any(|f| f == "IncorrectPublicKeyLength") {
                assert_eq!(kind(&key), Some(ErrorKind::Malformed), "{id}");
                return Outcome::Checked;
            }
            assert_eq!(kind(&key), None, "{id}");
            let empty = case.ctx.as_deref().unwrap_or_default().is_empty();
            let valid = case.result == Expected::Valid;
            let message = unhex(case.msg.as_deref().unwrap_or_default());
            let signature = unhex(case.sig.as_deref().unwrap_or_default());
            other_context += usize::from(valid && !empty);
            other_length += usize::from(signature.len() != MLDSA65_SIGNATURE_LEN);
            let outcome = key.and_then(|key| key.verify_signature(&message, &signature));
            assert_eq!(
                kind(&outcome),
                (!(valid && empty)).then_some(ErrorKind::BadSignature),
                "{id}: {}",
                case.comment
            );
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (210, 210));
    assert_eq!((other_context, other_length), (2, 3));
}
