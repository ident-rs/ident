use ident_accounts::AccountId;
use ident_testkit::Authenticator;
use ident_webauthn_rp::{AuthenticationResponse, RegistrationResponse};

use super::office::raw;
use super::{Any, ok};

pub(crate) const CREDENTIAL: &[u8] = b"virtual-credential";

fn passkey() -> Authenticator {
    Authenticator::new("example.org", "https://example.org", CREDENTIAL, &[3; 32])
}

/// A registration of format "none" (WebAuthn L3 section 8.7).
pub(crate) fn registration(challenge: &[u8]) -> Any<RegistrationResponse> {
    let made = passkey().create(challenge, true);
    ok(RegistrationResponse::new(
        CREDENTIAL,
        &made.client_data,
        &made.attestation_object,
        &[],
    ))
}

pub(crate) fn assertion(challenge: &[u8], account: &AccountId) -> Any<AuthenticationResponse> {
    let signed = passkey().get(challenge, true);
    ok(AuthenticationResponse::new(
        CREDENTIAL,
        &signed.client_data,
        &signed.authenticator_data,
        &signed.signature,
        Some(&raw(account)?),
    ))
}
