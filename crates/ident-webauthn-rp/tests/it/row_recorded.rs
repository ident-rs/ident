use ident_store_memory::MemStore;
use ident_testkit::vectors::Vector;
use ident_webauthn_rp::{
    AssertionVerification, Counter, CredentialId, CrossOrigin, ErrorKind, Requirement,
    TrustDecision, UserHandle,
};
use serde::Deserialize;

use crate::ceremony::{Authentication, Registration, attested_id, authenticate, register};
use crate::hex::hex;
use crate::oracle_registration::{algorithm, cases};
use crate::rig::{Asked, USER, relying_party};

#[derive(Deserialize)]
struct Registered {
    id: String,
    challenge: String,
    pub_key_cred_params: Vec<i64>,
    now: u64,
    #[serde(deserialize_with = "hex")]
    client_data_json: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    attestation_object: Vec<u8>,
}

#[derive(Deserialize)]
struct Expect {
    user_verified: bool,
    sign_count: u32,
}

#[derive(Deserialize)]
struct SignIn {
    id: String,
    registration: String,
    rp_id: String,
    origin: String,
    challenge: String,
    #[serde(deserialize_with = "hex")]
    client_data_json: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    authenticator_data: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    signature: Vec<u8>,
    expect: Expect,
}

#[derive(Deserialize)]
struct File {
    cases: Vec<Registered>,
    sign_ins: Vec<SignIn>,
}

fn sign_in(
    file: &File,
    s: &SignIn,
    signature: &[u8],
) -> Result<Result<(bool, Counter), ErrorKind>, &'static str> {
    let mut of = file.cases.iter().filter(|c| c.id == s.registration);
    let c = of.next().ok_or("no such registration")?;
    let rp = relying_party(&s.rp_id, &s.origin, CrossOrigin::Deny)?;
    let mut store = MemStore::default();
    let challenge = ident_base::b64url_decode(&c.challenge).map_err(|_| "challenge")?;
    let algorithms = c.pub_key_cred_params.iter();
    let algorithms: Vec<_> = algorithms.filter_map(|a| algorithm(*a)).collect();
    let made = Registration {
        challenge: &challenge,
        client_data_json: &c.client_data_json,
        attestation_object: &c.attestation_object,
        requirement: Requirement::Preferred,
        algorithms: &algorithms,
        raw_id: None,
        browsers: None,
        trust: &Asked::new(TrustDecision::Unknown),
        now: c.now,
    };
    let made = register(&mut store, &rp, &made)?;
    made.result.map_err(|_| "registration")?;
    let challenge = ident_base::b64url_decode(&s.challenge).map_err(|_| "challenge")?;
    let id = CredentialId::from_bytes(&attested_id(&c.attestation_object)).map_err(|_| "id")?;
    let parts = Authentication {
        id: &id,
        user: &UserHandle::from_stored(USER).map_err(|_| "handle")?,
        challenge: &challenge,
        client_data_json: &s.client_data_json,
        authenticator_data: &s.authenticator_data,
        signature,
    };
    let done = authenticate(&mut store, &rp, &parts)?;
    Ok(done
        .map(|a| {
            let present = a.user_verification() == AssertionVerification::PresenceOnly;
            (!present, a.counter())
        })
        .map_err(|e| e.kind()))
}

fn check(name: &'static str, json: &'static str, registrations: usize, sign_ins: usize) {
    cases(Vector::new(name, json), registrations);
    let file: Result<File, _> = serde_json::from_str(json);
    assert_eq!(file.as_ref().err().map(ToString::to_string), None, "{name}");
    let Ok(file) = file else { return };
    assert_eq!(file.sign_ins.len(), sign_ins, "{name}");
    for s in &file.sign_ins {
        let counter = match s.expect.sign_count {
            0 => Counter::Unsupported,
            seen => Counter::Advanced(seen),
        };
        let want = Ok(Ok((s.expect.user_verified, counter)));
        assert_eq!(sign_in(&file, s, &s.signature), want, "{}", s.id);
        let mut changed = s.signature.clone();
        if let Some(last) = changed.last_mut() {
            *last ^= 1;
        }
        let refused = Ok(Err(ErrorKind::Signature));
        assert_eq!(sign_in(&file, s, &changed), refused, "{}", s.id);
    }
}

#[test]
fn of_java_webauthn_server() {
    check(
        "webauthn-recorded/java-webauthn-server.json",
        include_str!("../../../../vectors/webauthn-recorded/java-webauthn-server.json"),
        6,
        3,
    );
}

#[test]
fn of_webauthn_framework() {
    check(
        "webauthn-recorded/webauthn-framework.json",
        include_str!("../../../../vectors/webauthn-recorded/webauthn-framework.json"),
        5,
        1,
    );
}

#[test]
fn of_py_webauthn() {
    check(
        "webauthn-recorded/py_webauthn.json",
        include_str!("../../../../vectors/webauthn-recorded/py_webauthn.json"),
        3,
        1,
    );
}

#[test]
fn of_simplewebauthn() {
    check(
        "webauthn-recorded/simplewebauthn.json",
        include_str!("../../../../vectors/webauthn-recorded/simplewebauthn.json"),
        2,
        0,
    );
}
