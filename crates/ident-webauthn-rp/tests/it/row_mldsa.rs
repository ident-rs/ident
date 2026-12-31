use ident_store_memory::MemStore;
use ident_webauthn_rp::{
    CoseAlgorithm, CredentialId, ErrorKind, Key, MAX_SIGNATURE, Record, Requirement, SpecStep,
    UserHandle,
};
use ml_dsa::{ExpandedSigningKey, KeyExport as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed};

use crate::ceremony::{Authentication, Registration, authenticate, register};
use crate::rig::{ID, NOW, USER, Unknown, client_data, device, rp, sha};

type Rows = MemStore<Key, Record>;
type Refusal = Option<(ErrorKind, Option<SpecStep>)>;

type Sign = Box<dyn Fn(&[u8]) -> Vec<u8>>;

struct Signer {
    cose: Vec<u8>,
    sign: Sign,
}

fn signer<P: MlDsaParams + 'static>(alg: u8) -> Signer {
    let key = ExpandedSigningKey::<P>::from_seed(&Seed::default());
    let octets = key.verifying_key().to_bytes();
    let length = u16::try_from(octets.len()).unwrap_or(0).to_be_bytes();
    let head = [0xa3, 1, 7, 3, 0x38, alg - 1, 0x20, 0x59];
    Signer {
        cose: [&head[..], &length, octets.as_slice()].concat(),
        sign: Box::new(move |message| {
            let made = key.sign_deterministic(message, &[]);
            made.map(|s| s.encode().to_vec()).unwrap_or_default()
        }),
    }
}

fn object(
    cose: &[u8],
    challenge: &[u8],
    attest: impl FnOnce(&[u8]) -> Vec<u8>,
) -> (Vec<u8>, Vec<u8>) {
    let json = client_data("webauthn.create", challenge);
    let id_length = u16::try_from(ID.len()).unwrap_or(0).to_be_bytes();
    let data = [
        &sha(b"example.org")[..],
        &[0x45, 0, 0, 0, 0],
        &[7; 16],
        &id_length,
        ID,
        cose,
    ]
    .concat();
    let statement = attest(&[&data[..], &sha(&json)].concat());
    let length = u16::try_from(data.len()).unwrap_or(0).to_be_bytes();
    let object = [&statement[..], b"\x68authData\x59", &length, &data].concat();
    (json, object)
}

fn none(_: &[u8]) -> Vec<u8> {
    b"\xa3\x63fmt\x64none\x67attStmt\xa0".to_vec()
}

fn registering(
    store: &mut Rows,
    (json, object): &(Vec<u8>, Vec<u8>),
    offered: CoseAlgorithm,
) -> Result<Refusal, &'static str> {
    let registration = Registration {
        challenge: &[1; 32],
        client_data_json: json,
        attestation_object: object,
        requirement: Requirement::Required,
        algorithms: &[offered],
        raw_id: None,
        browsers: None,
        trust: &Unknown,
        now: NOW,
    };
    let done = register(store, &rp()?, &registration)?;
    Ok(done.result.err().map(|e| (e.kind(), e.spec_step())))
}

fn asserting(
    store: &mut Rows,
    round: u8,
    sign: impl FnOnce(&[u8]) -> Vec<u8>,
) -> Result<Refusal, &'static str> {
    let challenge = [10 + round; 32];
    let json = client_data("webauthn.get", &challenge);
    let data = [&sha(b"example.org")[..], &[5, 0, 0, 0, round]].concat();
    let signature = sign(&[&data[..], &sha(&json)].concat());
    let authentication = Authentication {
        id: &CredentialId::from_bytes(ID).map_err(|_| "id")?,
        user: &UserHandle::from_stored(USER).map_err(|_| "user")?,
        challenge: &challenge,
        client_data_json: &json,
        authenticator_data: &data,
        signature: &signature,
    };
    let done = authenticate(store, &rp()?, &authentication)?;
    Ok(done.err().map(|e| (e.kind(), e.spec_step())))
}

const SIGNATURE: Refusal = Some((ErrorKind::Signature, Some(SpecStep::Authentication(21))));
const TOO_LARGE: Refusal = Some((ErrorKind::TooLarge, Some(SpecStep::Authentication(21))));

fn registers_and_signs_in(
    signer: &Signer,
    algorithm: CoseAlgorithm,
    key: usize,
) -> Result<(), &'static str> {
    let made = object(&signer.cose, &[1; 32], none);
    let not_offered = Some((ErrorKind::Algorithm, Some(SpecStep::Registration(20))));
    assert_eq!(
        registering(&mut Rows::default(), &made, CoseAlgorithm::Es256)?,
        not_offered
    );

    let mut store = Rows::default();
    assert_eq!(registering(&mut store, &made, algorithm)?, None);
    let rows = store.contents(ident_base::UnixTime::new(NOW));
    let lengths: Vec<_> = rows
        .values()
        .map(|record| match record {
            Record::Credential(c) => (Some(c.algorithm()), record.encode().map(|row| row.len())),
            _ => (None, record.encode().map(|row| row.len())),
        })
        .collect();
    let row = 2 + 4 + ID.len() + 1 + key + 4 + 1 + 1 + 1 + 4 + USER.len() + 16 + 3 + 1 + 1;
    assert_eq!(lengths, [(Some(algorithm), Ok(row))]);

    assert_eq!(asserting(&mut store, 1, &signer.sign)?, None);
    assert_eq!(
        asserting(&mut store, 2, |_| (signer.sign)(b"x"))?,
        SIGNATURE
    );
    let changed = |change: fn(&mut Vec<u8>)| {
        move |message: &[u8]| {
            let mut signature = (signer.sign)(message);
            change(&mut signature);
            signature
        }
    };
    let shorter = changed(|s| s.truncate(s.len() - 1));
    assert_eq!(asserting(&mut store, 3, shorter)?, SIGNATURE);
    let longer = asserting(&mut store, 6, changed(|s| s.push(0)))?;
    assert_eq!(longer.map(|(kind, _)| kind), Some(ErrorKind::TooLarge));
    let flipped = changed(|s| s.iter_mut().take(1).for_each(|b| *b ^= 1));
    assert_eq!(asserting(&mut store, 4, flipped)?, SIGNATURE);
    assert_eq!(asserting(&mut store, 7, &signer.sign)?, None);
    Ok(())
}

#[test]
fn each_parameter_set_registers_and_signs_in() -> Result<(), &'static str> {
    registers_and_signs_in(&signer::<MlDsa44>(48), CoseAlgorithm::MlDsa44, 1_312)?;
    registers_and_signs_in(&signer::<MlDsa65>(49), CoseAlgorithm::MlDsa65, 1_952)?;
    registers_and_signs_in(&signer::<MlDsa87>(50), CoseAlgorithm::MlDsa87, 2_592)
}

#[test]
fn the_longer_bound_is_for_ml_dsa_alone() -> Result<(), &'static str> {
    let mut store = Rows::default();
    let made = device(0).create(&[1; 32], true);
    let made = (made.client_data, made.attestation_object);
    assert_eq!(registering(&mut store, &made, CoseAlgorithm::Es256)?, None);
    let at_bound = asserting(&mut store, 1, |_| vec![0; MAX_SIGNATURE])?;
    assert_eq!(at_bound, SIGNATURE);
    let past = asserting(&mut store, 2, |_| vec![0; MAX_SIGNATURE + 1])?;
    assert_eq!(past, TOO_LARGE);
    Ok(())
}

#[cfg(feature = "packed")]
#[test]
fn packed_self_attestation_verifies_with_an_ml_dsa_key() -> Result<(), &'static str> {
    let signer = signer::<MlDsa87>(50);
    let statement = |signature: Vec<u8>| {
        let length = u16::try_from(signature.len()).unwrap_or(0).to_be_bytes();
        let head = b"\xa3\x63fmt\x66packed\x67attStmt\xa2\x63alg\x38\x31\x63sig\x59";
        [&head[..], &length, &signature].concat()
    };
    let good = object(&signer.cose, &[1; 32], |m| statement((signer.sign)(m)));
    let other = object(&signer.cose, &[1; 32], |_| statement((signer.sign)(b"x")));
    let offered = CoseAlgorithm::MlDsa87;
    assert_eq!(registering(&mut Rows::default(), &good, offered)?, None);
    let invalid = Some((
        ErrorKind::AttestationInvalid,
        Some(SpecStep::Registration(22)),
    ));
    assert_eq!(registering(&mut Rows::default(), &other, offered)?, invalid);
    Ok(())
}
