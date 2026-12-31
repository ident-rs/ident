use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use super::split;
use super::{AuthenticationResponse, RegistrationResponse, sha256};
use crate::authdata::AuthData;
use crate::client_data::ClientData;
use crate::cose::LONGEST_SIGNATURE;
use crate::error::{ErrorKind, SpecStep};
use crate::extensions::ClientOutputs;
use crate::options::Transport;
use crate::record::{CredentialId, Key};
use crate::{MAX_ATTESTATION_OBJECT, MAX_AUTHENTICATOR_DATA, MAX_USER_HANDLE};

const CHALLENGE: &str = "CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk";

fn json() -> Vec<u8> {
    format!(r#"{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":"https://example.org"}}"#)
        .into_bytes()
}

fn data(flags: u8) -> Vec<u8> {
    [&[3; 32][..], &[flags], &[0, 0, 0, 6]].concat()
}

fn kind<T>(r: Result<T, crate::error::Error>) -> Option<ErrorKind> {
    r.err().map(|e| e.kind())
}

#[test]
fn parts_are_parsed_and_located() -> Result<(), crate::error::Error> {
    let r = AuthenticationResponse::new(b"id", &json(), &data(1), b"sig", Some(b"user"))?;
    assert_eq!(
        (
            r.raw_id.as_bytes(),
            r.signature.as_slice(),
            r.authenticator_data.len(),
            r.client_data_json.len()
        ),
        (&b"id"[..], &b"sig"[..], 37, json().len())
    );
    assert_eq!(
        r.user_handle.as_ref().map(|u| u.as_bytes()),
        Some(&b"user"[..])
    );
    let lookup = r.locate();
    assert_eq!(lookup.ceremony(), &Key::Ceremony(sha256(&[9; 32])));
    assert_eq!(
        lookup.credential(),
        &Key::Credential(CredentialId::from_bytes(b"id")?)
    );
    assert_eq!(lookup.user().map(|u| u.as_bytes()), Some(&b"user"[..]));
    assert!(
        AuthenticationResponse::new(b"id", &json(), &data(1), b"sig", None)?
            .locate()
            .user()
            .is_none()
    );
    assert!(
        AuthenticationResponse::new(b"id", &json(), &data(1), b"sig", Some(b""))?
            .user_handle
            .is_none()
    );
    Ok(())
}

#[test]
fn every_part_is_bounded() {
    let new = |id: &[u8], cd: &[u8], ad: &[u8], sig: &[u8], user: &[u8]| {
        AuthenticationResponse::new(id, cd, ad, sig, Some(user))
    };
    assert_eq!(
        kind(new(b"", &json(), &data(1), b"s", b"u")),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(new(&[1; 1024], &json(), &data(1), b"s", b"u")),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        new(&[1; 1023], &json(), &data(1), b"s", b"u")
            .map(|r| (r.raw_id.as_bytes().to_vec(), r.signature)),
        Ok((vec![1; 1023], b"s".to_vec()))
    );
    assert_eq!(
        new(b"i", &json(), &data(1), &[0; LONGEST_SIGNATURE], b"u").map(|r| r.signature),
        Ok(vec![0; LONGEST_SIGNATURE])
    );
    assert_eq!(
        kind(new(
            b"i",
            &json(),
            &data(1),
            &[0; LONGEST_SIGNATURE + 1],
            b"u"
        )),
        Some(ErrorKind::TooLarge)
    );
    let padded = [data(1), vec![0; MAX_AUTHENTICATOR_DATA]].concat();
    assert_eq!(
        kind(new(
            b"i",
            &json(),
            &padded[..MAX_AUTHENTICATOR_DATA + 1],
            b"s",
            b"u"
        )),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        new(b"i", &json(), &data(1), b"s", &[1; MAX_USER_HANDLE])
            .map(|r| r.user_handle.map(|u| u.as_bytes().to_vec())),
        Ok(Some(vec![1; MAX_USER_HANDLE]))
    );
    assert_eq!(
        kind(new(
            b"i",
            &json(),
            &data(1),
            b"s",
            &[1; MAX_USER_HANDLE + 1]
        )),
        Some(ErrorKind::TooLarge)
    );
}

#[test]
fn client_data_failures_name_step_9_and_keep_their_kind() {
    let step = Some(SpecStep::Authentication(9));
    let broken =
        AuthenticationResponse::new(b"i", b"type=webauthn.get", &data(1), b"s", None).err();
    assert_eq!(
        broken.map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Malformed, step))
    );
    let huge = AuthenticationResponse::new(b"i", &vec![b' '; 16_385], &data(1), b"s", None).err();
    assert_eq!(
        huge.map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::TooLarge, step))
    );
}

#[test]
fn authenticator_data_must_be_an_assertion() {
    assert_eq!(
        kind(AuthenticationResponse::new(
            b"i",
            &json(),
            &data(0x41),
            b"s",
            None
        )),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        kind(AuthenticationResponse::new(
            b"i",
            &json(),
            &data(1)[..36],
            b"s",
            None
        )),
        Some(ErrorKind::Malformed)
    );
}

#[test]
fn debug_prints_no_part() -> Result<(), crate::error::Error> {
    let r = AuthenticationResponse::new(
        b"marker-id",
        &json(),
        &data(1),
        b"marker-sig",
        Some(b"marker-user"),
    )?;
    let registration = RegistrationResponse {
        id: CredentialId::from_bytes(b"x")?,
        client_data_json: b"marker".to_vec(),
        client_data: ClientData::parse(&json())?,
        attestation_object: b"marker".to_vec(),
        auth_data: AuthData::parse(&data(1))?,
        transports: vec![],
        extensions: ClientOutputs::default(),
    };
    for shown in [format!("{r:?}"), format!("{registration:?}")] {
        assert!(
            !shown.contains("marker") && !shown.contains("example.org"),
            "{shown}"
        );
    }
    assert!(format!("{r:?}").starts_with("AuthenticationResponse"));
    assert!(format!("{registration:?}").starts_with("RegistrationResponse"));
    Ok(())
}

fn registration(rp: &[u8; 32], flags: u8) -> Result<(Vec<u8>, Vec<u8>), crate::error::Error> {
    let (_, cose, _) = crate::testing::key()?;
    let data = crate::testing::auth_data(rp, flags, 0, b"cred", &cose);
    Ok((format!(r#"{{"type":"webauthn.create","challenge":"{CHALLENGE}","origin":"https://example.org"}}"#).into_bytes(), data))
}

#[test]
fn a_registration_is_parsed_and_located() -> Result<(), crate::error::Error> {
    let (json, data) = registration(&[3; 32], 0x41)?;
    let object = crate::testing::attestation("none", &[0xa0], &data);
    let r = RegistrationResponse::new(
        b"cred",
        &json,
        &object,
        &[Transport::Nfc, Transport::Usb, Transport::Nfc],
    )?;
    assert_eq!(
        (r.id().as_bytes(), r.transports.as_slice()),
        (&b"cred"[..], &[Transport::Nfc, Transport::Usb][..])
    );
    assert_eq!(r.locate(), Key::Ceremony(sha256(&[9; 32])));
    assert_eq!(
        (r.attestation_object.len(), r.client_data_json.len()),
        (object.len(), json.len())
    );
    assert_eq!(r.auth_data.sign_count, 0);
    let reordered = [&[0xa3][..], &object[19..], &object[1..19]].concat();
    assert_eq!(
        split(&reordered).map(|s| (s.fmt, s.auth_data_bytes == data.as_slice())),
        Ok(("none", true))
    );
    assert_eq!(
        RegistrationResponse::new(b"cred", &json, &reordered, &[])
            .map(|r| r.id().as_bytes().to_vec()),
        Ok(b"cred".to_vec())
    );
    Ok(())
}

#[test]
fn a_registration_names_the_step_that_refused_it() -> Result<(), crate::error::Error> {
    let (json, data) = registration(&[3; 32], 0x41)?;
    let object = crate::testing::attestation("none", &[0xa0], &data);
    let seen = |id: &[u8], json: &[u8], object: &[u8]| {
        RegistrationResponse::new(id, json, object, &[])
            .err()
            .map(|e| (e.kind(), e.spec_step()))
    };
    let step = |n: u8| Some(SpecStep::Registration(n));
    assert_eq!(
        seen(b"cred", b"nope", &object),
        Some((ErrorKind::Malformed, step(6)))
    );
    assert_eq!(
        seen(b"cred", &json, &[0x01]),
        Some((ErrorKind::Malformed, step(13)))
    );
    assert_eq!(
        seen(b"cred", &json, &[]),
        Some((ErrorKind::Malformed, step(13)))
    );
    let no_attested = crate::testing::attestation("none", &[0xa0], &data[..37]);
    assert_eq!(
        seen(b"cred", &json, &no_attested),
        Some((ErrorKind::Malformed, step(13)))
    );
    let fourth = [&[0xa4][..], &object[1..], &[0x61, b'x', 0x01]].concat();
    assert_eq!(
        seen(b"cred", &json, &fourth),
        Some((ErrorKind::Malformed, step(13)))
    );
    let missing = [&[0xa2][..], &object[..1], &object[1..29]].concat();
    assert_eq!(
        seen(b"cred", &json, &missing),
        Some((ErrorKind::Malformed, step(13)))
    );
    let wrong_type = crate::testing::attestation("none", &[0x80], &data);
    assert_eq!(
        seen(b"cred", &json, &wrong_type),
        Some((ErrorKind::Malformed, step(13)))
    );
    assert_eq!(
        seen(b"other", &json, &object),
        Some((ErrorKind::CredentialIdInvalid, None))
    );
    let long = |n: usize| {
        let (_, cose, _) = crate::testing::key()?;
        Ok::<_, crate::error::Error>(crate::testing::attestation(
            "none",
            &[0xa0],
            &crate::testing::auth_data(&[3; 32], 0x41, 0, &vec![1; n], &cose),
        ))
    };
    assert_eq!(seen(&[1; 1023], &json, &long(1023)?), None);
    assert_eq!(
        seen(&[1; 1023], &json, &long(1024)?),
        Some((ErrorKind::CredentialIdInvalid, step(25)))
    );
    let padded = [object.clone(), vec![0; MAX_ATTESTATION_OBJECT]].concat();
    assert_eq!(
        seen(b"cred", &json, &padded[..MAX_ATTESTATION_OBJECT + 1]),
        Some((ErrorKind::TooLarge, None))
    );
    Ok(())
}
