use ident_webauthn_rp::{AttestationType, Format, TrustDecision, TrustPolicy};

use crate::attested::{Rows, asserting, attesting, refusal, trusted_as_stated};
use crate::rig::Asked;
use crate::w3c::{field, sections};

fn check(
    file: &str,
    number: &str,
    format: Format,
    kind: AttestationType,
    aaguid: Option<[u8; 16]>,
) -> Result<(), &'static str> {
    let all = sections(file);
    let [s] = all.as_slice() else {
        return Err("one section");
    };
    assert_eq!(s.section, number);
    let reg = s.block("registration").ok_or("registration")?;
    let sent = field(reg, "aaguid");
    assert_ne!(sent, [0; 16]);
    let aaguid = aaguid.map_or(sent, |a| a.to_vec());
    trusted_as_stated(s, format, kind, &aaguid)?;
    let mut store = Rows::default();
    let object = field(reg, "attestationObject");
    let source = Asked::new(TrustDecision::Unknown);
    let done = attesting(
        &mut store,
        s,
        &object,
        &source,
        TrustPolicy::AcceptUntrusted,
    )?;
    assert_eq!(refusal(&done), None);
    let auth = s.block("authentication").ok_or("authentication")?;
    assert_eq!(asserting(&mut store, s, &field(auth, "signature"))?, None);
    Ok(())
}

#[cfg(feature = "fido-u2f")]
#[test]
fn a_u2f_key_registers_without_the_aaguid_its_client_sent() -> Result<(), &'static str> {
    check(
        include_str!("../../../../vectors/w3c-webauthn-3/fido-u2f.json"),
        "16.16",
        Format::FidoU2f,
        AttestationType::Uncertain,
        Some([0; 16]),
    )
}

#[cfg(feature = "apple")]
#[test]
fn an_apple_certificate_attests_the_credential_key() -> Result<(), &'static str> {
    check(
        include_str!("../../../../vectors/w3c-webauthn-3/apple.json"),
        "16.15",
        Format::Apple,
        AttestationType::AnonCa,
        None,
    )
}

#[cfg(feature = "android-key")]
#[test]
fn an_android_keystore_attests_the_credential_key() -> Result<(), &'static str> {
    check(
        include_str!("../../../../vectors/w3c-webauthn-3/android-key.json"),
        "16.14",
        Format::AndroidKey,
        AttestationType::Basic,
        None,
    )
}

#[cfg(feature = "tpm")]
#[test]
fn a_tpm_certifies_the_credential_key() -> Result<(), &'static str> {
    check(
        include_str!("../../../../vectors/w3c-webauthn-3/tpm.json"),
        "16.13",
        Format::Tpm,
        AttestationType::AttCa,
        None,
    )
}
