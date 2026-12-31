//! v1 rows are in stores: a new format is a new version, and these files stay as they are.
use ident_webauthn_rp::{
    Aaguid, AttestationType, Backup, BackupState, CoseAlgorithm, Format, Record, Transport, Trust,
    UserVerification,
};

const NAMES: [&str; 17] = [
    "registration",
    "registration_conditional",
    "authentication",
    "authentication_plain",
    "credential_es256",
    "credential_es384",
    "credential_eddsa",
    "credential_rs256",
    "credential_single_device",
    "registration_variants_1",
    "registration_variants_2",
    "registration_variants_3",
    "credential_variants_1",
    "credential_variants_2",
    "credential_variants_3",
    "credential_variants_4",
    "credential_variants_5",
];

fn golden(name: &str) -> Vec<u8> {
    let mut lines = include_str!("../golden/records.txt")
        .lines()
        .filter_map(|line| line.split_once(' '));
    let hex = lines.find(|(named, _)| *named == name);
    hex.map(|(_, hex)| ident_testkit::unhex(hex))
        .unwrap_or_default()
}

fn decoded(name: &str) -> Option<Record> {
    Record::decode(&golden(name)).ok()
}

#[test]
fn committed_v1_bytes_re_encode_byte_for_byte() {
    for name in NAMES {
        let bytes = golden(name);
        assert_eq!(bytes.first(), Some(&1), "{name}: version byte");
        let again = decoded(name).map(|r| r.encode());
        assert_eq!(again, Some(Ok(bytes.clone())), "{name}");
    }
}

#[test]
fn committed_v1_bytes_decode_to_their_stated_values() {
    let shown: Vec<String> = NAMES
        .iter()
        .map(|n| decoded(n).map_or_else(String::new, |r| format!("{n}: {r:?}\n")))
        .collect();
    assert_eq!(shown.concat(), include_str!("../golden/debug.txt"));
}

#[test]
fn the_credential_fixture_reads_through_the_public_accessors() -> Result<(), String> {
    let Some(Record::Credential(c)) = decoded("credential_es256") else {
        return Err("credential_es256 is not a credential".into());
    };
    assert_eq!(c.id().as_bytes(), b"credential");
    assert_eq!(c.user().as_bytes(), b"user");
    assert_eq!(c.sign_count(), 0x0102_0304);
    assert_eq!(c.algorithm(), CoseAlgorithm::Es256);
    assert_eq!(c.uv_initialized(), UserVerification::PresenceOnly);
    assert_eq!(c.backup(), Backup::MultiDevice(BackupState::BackedUp));
    assert_eq!(c.transports(), &[Transport::Usb, Transport::Internal]);
    assert_eq!(c.aaguid(), Aaguid::from_bytes([6; 16]));
    assert_eq!(c.attestation().format(), Format::Packed);
    assert_eq!(c.attestation().kind(), AttestationType::AttCa);
    assert_eq!(c.attestation().trust(), Trust::Anchored);
    assert_eq!(c.attestation().chain().len(), 2);
    Ok(())
}
