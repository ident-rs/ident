use ident_base::UnixTime;
use ident_webauthn_rp::{
    Allow, Attachment, AuthenticationOptions, Conveyance, CoseAlgorithm, CredentialDescriptor,
    CredentialId, DisplayName, Format, Hint, MAX_TIMEOUT_SECS, Mediation, RegistrationOptions,
    Requirement, ResidentKey, Timeout, Transport, UserEntity, UserHandle, UserName,
};

use crate::rig;
use rig::{Fixed, ID, NOW, USER, binding, rp};

const KNOWN: &str = r#"{"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","timeout":300000,"rpId":"example.org","allowCredentials":[{"type":"public-key","id":"dmlydHVhbC1jcmVkZW50aWFs","transports":["internal","hybrid"]},{"type":"public-key","id":"-_8"}],"userVerification":"required","hints":["client-device","hybrid"]}"#;
const ANYONE: &str = r#"{"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","timeout":60000,"rpId":"example.org","allowCredentials":[],"userVerification":"preferred"}"#;
const ROAMING: &str = r#"{"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","timeout":600000,"rpId":"example.org","allowCredentials":[{"type":"public-key","id":"AA","transports":["usb","nfc","ble","smart-card"]}],"userVerification":"discouraged","hints":["security-key"]}"#;

fn timeout(secs: u32) -> Result<Timeout, &'static str> {
    Timeout::from_secs(secs).map_err(|_| "timeout")
}

fn descriptor(id: &[u8], transports: &[Transport]) -> Result<CredentialDescriptor, &'static str> {
    let id = CredentialId::from_bytes(id).map_err(|_| "id")?;
    Ok(CredentialDescriptor::new(id, transports))
}

fn written(allow: Allow<'_>, options: &AuthenticationOptions) -> Result<String, &'static str> {
    let mut entropy = Fixed(vec![9; 32], ident_testkit::seeded(7));
    let (request, _) = rp()?
        .start_authentication(allow, options, &binding(), UnixTime::new(NOW), &mut entropy)
        .map_err(|_| "start")?;
    serde_json::to_string(&request).map_err(|_| "write")
}

fn known() -> Result<String, &'static str> {
    let user = UserHandle::from_stored(USER).map_err(|_| "user")?;
    let credentials = [
        descriptor(
            ID,
            &[Transport::Internal, Transport::Hybrid, Transport::Internal],
        )?,
        descriptor(&[0xfb, 0xff], &[])?,
    ];
    let options = AuthenticationOptions::new(Requirement::Required, timeout(300)?)
        .hint(Hint::ClientDevice)
        .hint(Hint::Hybrid)
        .hint(Hint::ClientDevice);
    written(
        Allow::User {
            user: &user,
            credentials: &credentials,
        },
        &options,
    )
}

fn anyone() -> Result<String, &'static str> {
    let options = AuthenticationOptions::new(Requirement::Preferred, timeout(60)?);
    written(Allow::Discoverable, &options)
}

fn anyone_by_user() -> Result<String, &'static str> {
    let user = UserHandle::from_stored(USER).map_err(|_| "user")?;
    let options = AuthenticationOptions::new(Requirement::Preferred, timeout(60)?);
    written(
        Allow::User {
            user: &user,
            credentials: &[],
        },
        &options,
    )
}

fn roaming() -> Result<String, &'static str> {
    let user = UserHandle::from_stored(USER).map_err(|_| "user")?;
    let credentials = [descriptor(
        &[0],
        &[
            Transport::Usb,
            Transport::Nfc,
            Transport::Ble,
            Transport::SmartCard,
        ],
    )?];
    let options = AuthenticationOptions::new(Requirement::Discouraged, timeout(MAX_TIMEOUT_SECS)?)
        .hint(Hint::SecurityKey);
    written(
        Allow::User {
            user: &user,
            credentials: &credentials,
        },
        &options,
    )
}

#[test]
fn the_options_are_written_as_this_text() {
    assert_eq!(known(), Ok(KNOWN.to_string()));
    assert_eq!(anyone(), Ok(ANYONE.to_string()));
    assert_eq!(roaming(), Ok(ROAMING.to_string()));
    assert_eq!(anyone_by_user(), Ok(ANYONE.to_string()));
}

const PLAIN: &str = r#"{"rp":{"id":"example.org","name":"Example"},"user":{"id":"dXNlci1oYW5kbGU","name":"ada","displayName":""},"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","pubKeyCredParams":[{"type":"public-key","alg":-7}],"timeout":60000,"excludeCredentials":[],"authenticatorSelection":{"residentKey":"preferred","requireResidentKey":false,"userVerification":"preferred"},"attestation":"none"}"#;
const FULL: &str = r#"{"rp":{"id":"example.org","name":"Example"},"user":{"id":"-_8","name":"zo\"e\\","displayName":"Zoë 日本"},"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","pubKeyCredParams":[{"type":"public-key","alg":-8},{"type":"public-key","alg":-7},{"type":"public-key","alg":-35},{"type":"public-key","alg":-257}],"timeout":600000,"excludeCredentials":[{"type":"public-key","id":"dmlydHVhbC1jcmVkZW50aWFs","transports":["internal","hybrid"]},{"type":"public-key","id":"-_8"}],"authenticatorSelection":{"authenticatorAttachment":"cross-platform","residentKey":"required","requireResidentKey":true,"userVerification":"required"},"hints":["security-key","hybrid"],"attestation":"enterprise","attestationFormats":["fido-u2f","apple","android-key","tpm","packed","none"]}"#;
const DIRECT: &str = r#"{"rp":{"id":"example.org","name":"Example"},"user":{"id":"AA","name":"ada","displayName":"Ada"},"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","pubKeyCredParams":[{"type":"public-key","alg":-7}],"timeout":1000,"excludeCredentials":[],"authenticatorSelection":{"authenticatorAttachment":"platform","residentKey":"discouraged","requireResidentKey":false,"userVerification":"discouraged"},"attestation":"direct"}"#;

fn created(
    [handle, name, display]: [&[u8]; 3],
    exclude: &[CredentialDescriptor],
    options: &RegistrationOptions,
) -> Result<String, &'static str> {
    let text = |bytes| core::str::from_utf8(bytes).map_err(|_| "text");
    let user = UserEntity::new(
        UserHandle::from_stored(handle).map_err(|_| "handle")?,
        UserName::parse(text(name)?).map_err(|_| "name")?,
        DisplayName::parse(text(display)?).map_err(|_| "display")?,
    );
    let mut entropy = Fixed(vec![9; 32], ident_testkit::seeded(7));
    let (creation, _) = rp()?
        .start_registration(
            &user,
            exclude,
            options,
            &binding(),
            UnixTime::new(NOW),
            &mut entropy,
        )
        .map_err(|_| "start")?;
    serde_json::to_string(&creation).map_err(|_| "write")
}

fn plain(mediation: Mediation) -> Result<String, &'static str> {
    let options =
        RegistrationOptions::new(Requirement::Preferred, ResidentKey::Preferred, timeout(60)?)
            .mediation(mediation);
    created([USER, b"ada", b""], &[], &options)
}

fn full() -> Result<String, &'static str> {
    let exclude = [
        descriptor(
            ID,
            &[Transport::Internal, Transport::Hybrid, Transport::Internal],
        )?,
        descriptor(&[0xfb, 0xff], &[])?,
    ];
    let options = [
        CoseAlgorithm::EdDsa,
        CoseAlgorithm::Es256,
        CoseAlgorithm::Es384,
        CoseAlgorithm::EdDsa,
        CoseAlgorithm::Rs256,
    ]
    .into_iter()
    .fold(
        RegistrationOptions::new(
            Requirement::Required,
            ResidentKey::Required,
            timeout(MAX_TIMEOUT_SECS)?,
        ),
        RegistrationOptions::algorithm,
    );
    let options = [
        Format::FidoU2f,
        Format::Apple,
        Format::AndroidKey,
        Format::FidoU2f,
        Format::Tpm,
        Format::Packed,
        Format::None,
    ]
    .into_iter()
    .fold(options, RegistrationOptions::attestation_format)
    .attachment(Attachment::CrossPlatform)
    .attestation(Conveyance::Enterprise)
    .hint(Hint::SecurityKey)
    .hint(Hint::Hybrid)
    .hint(Hint::SecurityKey);
    created(
        [
            &[0xfb, 0xff],
            br#"zo"e\"#,
            "Zo\u{eb} \u{65e5}\u{672c}".as_bytes(),
        ],
        &exclude,
        &options,
    )
}

fn direct() -> Result<String, &'static str> {
    let options = RegistrationOptions::new(
        Requirement::Discouraged,
        ResidentKey::Discouraged,
        timeout(1)?,
    )
    .attachment(Attachment::Platform)
    .attestation(Conveyance::Direct);
    created([&[0], b"ada", b"Ada"], &[], &options)
}

#[test]
fn the_creation_options_are_written_as_this_text() {
    assert_eq!(plain(Mediation::Optional), Ok(PLAIN.to_string()));
    assert_eq!(full(), Ok(FULL.to_string()));
    assert_eq!(direct(), Ok(DIRECT.to_string()));
    assert_eq!(plain(Mediation::Conditional), Ok(PLAIN.to_string()));
}
