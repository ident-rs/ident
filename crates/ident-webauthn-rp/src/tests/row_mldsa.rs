use ident_testkit::vectors::{Expected, Outcome, Vector, run, wycheproof};
use ident_testkit::{unhex, vector};
use serde::Deserialize;

use crate::cbor::{Order, Value, decode};
use crate::cose::{CoseAlgorithm, CoseKey, verify_mldsa};
use crate::error::ErrorKind;

type Entries<'a> = Vec<(Value<'a>, Value<'a>)>;

const KTY: Value<'static> = Value::Unsigned(1);
const ALG: Value<'static> = Value::Unsigned(3);
const PUB: Value<'static> = Value::Negative(0);
const PRIV: Value<'static> = Value::Negative(1);

fn parse(entries: Entries<'_>) -> Result<CoseKey, ErrorKind> {
    CoseKey::parse(&Value::Map(entries)).map_err(|e| e.kind())
}

fn with<'a>(entries: &Entries<'a>, label: &Value<'a>, value: Option<Value<'a>>) -> Entries<'a> {
    let mut entries = entries.clone();
    entries.retain(|(l, _)| l != label);
    entries.extend(value.map(|value| (label.clone(), value)));
    entries
}

fn akp(alg: u64, octets: &[u8]) -> Result<CoseKey, ErrorKind> {
    parse(vec![
        (KTY, Value::Unsigned(7)),
        (ALG, Value::Negative(alg - 1)),
        (PUB, Value::Bytes(octets)),
    ])
}

#[derive(Deserialize)]
struct Example {
    id: String,
    key: String,
    raw_to_be_signed: String,
    raw_signature: String,
}

#[test]
fn the_keys_of_rfc_9964_are_read_without_priv_and_their_signatures_verify() {
    let tally = run::<Example>(vector!("rfc9964/cose.json"), 3, |c| {
        let (algorithm, length) = match c.id.as_str() {
            "ML-DSA-44" => (CoseAlgorithm::MlDsa44, 1_312),
            "ML-DSA-65" => (CoseAlgorithm::MlDsa65, 1_952),
            _ => (CoseAlgorithm::MlDsa87, 2_592),
        };
        let id = &c.id;
        let encoded = unhex(&c.key);
        let read = decode(&encoded, Order::TopTolerant);
        let Ok(Value::Map(private)) = read else {
            assert_eq!(read, Ok(Value::Null), "{id}: a map");
            return Outcome::Checked;
        };
        let malformed = Err(ErrorKind::Malformed);
        assert_eq!(parse(private.clone()), malformed, "{id}: priv");
        let public = with(&private, &PRIV, None);
        let key = parse(public.clone());
        assert_eq!(key.as_ref().map(CoseKey::algorithm), Ok(algorithm), "{id}");

        let octets = match public.iter().find(|(label, _)| *label == PUB) {
            Some((_, Value::Bytes(octets))) => *octets,
            _ => &[],
        };
        assert_eq!(octets.len(), length, "{id}");
        let long = [octets, &[0]].concat();
        let short = octets.get(1..).unwrap_or_default();
        for wrong in [Value::Bytes(&long), Value::Bytes(short), Value::Text("pub")] {
            assert_eq!(parse(with(&public, &PUB, Some(wrong))), malformed, "{id}");
        }
        for label in [KTY, ALG, PUB] {
            assert_eq!(parse(with(&public, &label, None)), malformed, "{id}");
        }
        for kty in [1, 2, 3, 4, 6] {
            let other = with(&public, &KTY, Some(Value::Unsigned(kty)));
            assert_eq!(parse(other), Err(ErrorKind::Algorithm), "{id}: kty {kty}");
        }
        for alg in [6, 34, 7, 256, 46, 50] {
            let other = with(&public, &ALG, Some(Value::Negative(alg)));
            assert_eq!(parse(other), Err(ErrorKind::Algorithm), "{id}: -1 - {alg}");
        }

        let (message, signature) = (unhex(&c.raw_to_be_signed), unhex(&c.raw_signature));
        let verify = |message: &[u8], signature: &[u8]| {
            let key = key.as_ref().map_err(|kind| *kind)?;
            key.verify(message, signature).map_err(|e| e.kind())
        };
        assert_eq!(verify(&message, &signature), Ok(()), "{id}");
        let refused = Err(ErrorKind::Signature);
        assert_eq!(verify(b"another", &signature), refused, "{id}");
        assert_eq!(verify(&message, &[]), refused, "{id}: empty");
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (3, 3));
}

fn verifies(file: Vector, alg: u64, total: usize) {
    let mut under_a_context = 0;
    let tally = wycheproof(file, total, |group, case| {
        let id = case.tc_id;
        let octets = group.public_key.as_ref().and_then(|k| k.encoded.as_deref());
        let key = akp(alg, &unhex(octets.unwrap_or_default()));
        if case.flags.iter().any(|f| f == "IncorrectPublicKeyLength") {
            assert_eq!(key, Err(ErrorKind::Malformed), "{id}");
            return Outcome::Checked;
        }
        let empty = case.ctx.as_deref().unwrap_or_default().is_empty();
        let valid = case.result == Expected::Valid;
        under_a_context += usize::from(valid && !empty);
        let message = unhex(case.msg.as_deref().unwrap_or_default());
        let signature = unhex(case.sig.as_deref().unwrap_or_default());
        let outcome = key.and_then(|key| key.verify(&message, &signature).map_err(|e| e.kind()));
        let want = if valid && empty {
            Ok(())
        } else {
            Err(ErrorKind::Signature)
        };
        assert_eq!(outcome, want, "{id}: {}", case.comment);
        Outcome::Checked
    });
    assert_eq!((tally.total(), tally.checked()), (total, total));
    assert_eq!(under_a_context, 2);
}

#[test]
fn wycheproof_ml_dsa_44() {
    verifies(vector!("wycheproof/mldsa_44_verify_test.json"), 48, 180);
}

#[test]
fn wycheproof_ml_dsa_65() {
    verifies(vector!("wycheproof/mldsa_65_verify_test.json"), 49, 210);
}

#[test]
fn wycheproof_ml_dsa_87() {
    verifies(vector!("wycheproof/mldsa_87_verify_test.json"), 50, 241);
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigVer {
    id: String,
    parameter_set: Option<String>,
    test_passed: bool,
    pk: String,
    message: String,
    context: String,
    signature: String,
}

fn acvp(file: Vector, total: usize) {
    let mut valid = 0;
    let tally = run::<SigVer>(file, total, |c| {
        let [pk, message, context, signature] =
            [&c.pk, &c.message, &c.context, &c.signature].map(|text| unhex(text));
        let (alg, under) = match c.parameter_set.as_deref() {
            Some("ML-DSA-44") => (
                48,
                verify_mldsa::<ml_dsa::MlDsa44>(&pk, &context, &message, &signature),
            ),
            Some("ML-DSA-87") => (
                50,
                verify_mldsa::<ml_dsa::MlDsa87>(&pk, &context, &message, &signature),
            ),
            _ => (
                49,
                verify_mldsa::<ml_dsa::MlDsa65>(&pk, &context, &message, &signature),
            ),
        };
        assert_eq!(under.is_some(), c.test_passed, "{}", c.id);
        let without =
            akp(alg, &pk).and_then(|key| key.verify(&message, &signature).map_err(|e| e.kind()));
        assert_eq!(without, Err(ErrorKind::Signature), "{}", c.id);
        valid += usize::from(c.test_passed);
        Outcome::Checked
    });
    assert_eq!((tally.total(), valid), (total, total / 5));
}

#[test]
fn acvp_signature_verification() {
    acvp(vector!("acvp/ML-DSA-sigVer-FIPS204.json"), 15);
    acvp(vector!("acvp/ML-DSA-44-87-sigVer-FIPS204.json"), 30);
}

#[cfg(feature = "packed")]
mod recorded {
    use super::*;
    use crate::attestation::{Statement, verify};
    use crate::authdata::AuthData;
    use crate::policy::KeyEnforcement;
    use crate::response::{sha256, split};
    use crate::trust::AttestationType;

    #[derive(Deserialize)]
    struct Made {
        client_data_json: String,
        attestation_object: String,
    }

    #[derive(Deserialize)]
    struct SignedIn {
        client_data_json: String,
        authenticator_data: String,
        signature: String,
    }

    #[derive(Deserialize)]
    struct Recorded {
        id: String,
        registration: Made,
        sign_in: SignedIn,
    }

    #[test]
    fn a_security_key_attests_its_ml_dsa_keys_and_signs_with_them() {
        let _ = run::<Recorded>(vector!("webauthn-recorded/yubikey-ml-dsa.json"), 3, |c| {
            let id = &c.id;
            let object = unhex(&c.registration.attestation_object);
            let client = sha256(&unhex(&c.registration.client_data_json));
            let read = split(&object).and_then(|parts| {
                let auth = AuthData::parse(parts.auth_data_bytes)?;
                let statement = Statement {
                    att_stmt: &parts.att_stmt,
                    auth_data: &auth,
                    auth_data_bytes: parts.auth_data_bytes,
                    client_data_hash: *client.as_bytes(),
                    android_key: KeyEnforcement::TrustedEnvironment,
                };
                let kind = verify(parts.fmt, &statement)?.kind;
                Ok((kind, auth.attested.map(|a| a.public_key)))
            });
            let Ok((kind, Some(key))) = read else {
                assert_eq!(read.map(|_| ()).map_err(|e| e.kind()), Ok(()), "{id}");
                return Outcome::NotApplicable;
            };
            assert_eq!(kind, AttestationType::Uncertain, "{id}");
            let algorithm = match id.as_str() {
                "yubikey-ml-dsa-44" => CoseAlgorithm::MlDsa44,
                "yubikey-ml-dsa-65" => CoseAlgorithm::MlDsa65,
                _ => CoseAlgorithm::MlDsa87,
            };
            assert_eq!(key.algorithm(), algorithm, "{id}");
            let client = sha256(&unhex(&c.sign_in.client_data_json));
            let mut signed = unhex(&c.sign_in.authenticator_data);
            signed.extend_from_slice(client.as_bytes());
            let signature = unhex(&c.sign_in.signature);
            let verified = |signed: &[u8]| key.verify(signed, &signature).map_err(|e| e.kind());
            assert_eq!(verified(&signed), Ok(()), "{id}");
            signed.push(0);
            assert_eq!(verified(&signed), Err(ErrorKind::Signature), "{id}");
            Outcome::Checked
        });
    }
}
