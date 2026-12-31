use crate::oracle_assertion;
use crate::oracle_attestation_object;
use crate::oracle_limits;
use crate::oracle_origins;
use crate::oracle_registration;

#[test]
fn client_data() {
    oracle_assertion::cases(
        ident_testkit::vector!("webauthn-rp-derived/client-data.json"),
        20,
        false,
    );
}

#[test]
fn authenticator_data() {
    oracle_assertion::cases(
        ident_testkit::vector!("webauthn-rp-derived/authenticator-data.json"),
        20,
        false,
    );
}

#[test]
fn registration() {
    oracle_registration::cases(
        ident_testkit::vector!("webauthn-rp-derived/registration.json"),
        17,
    );
}

#[cfg(feature = "packed")]
#[test]
fn packed_attestation() {
    oracle_registration::cases(
        ident_testkit::vector!("webauthn-rp-derived/attestation.json"),
        32,
    );
}

#[cfg(feature = "android-key")]
#[test]
fn android_key_attestation() {
    oracle_registration::cases(
        ident_testkit::vector!("webauthn-rp-derived/attestation-android-key.json"),
        33,
    );
}

#[cfg(feature = "apple")]
#[test]
fn apple_attestation() {
    oracle_registration::cases(
        ident_testkit::vector!("webauthn-rp-derived/attestation-apple.json"),
        16,
    );
}

#[cfg(feature = "fido-u2f")]
#[test]
fn fido_u2f_attestation() {
    oracle_registration::cases(
        ident_testkit::vector!("webauthn-rp-derived/attestation-fido-u2f.json"),
        17,
    );
}

#[cfg(feature = "tpm")]
#[test]
fn tpm_attestation() {
    oracle_registration::cases(
        ident_testkit::vector!("webauthn-rp-derived/attestation-tpm.json"),
        66,
    );
}

mod authentication {
    #[test]
    fn steps_5_and_6() {
        super::oracle_assertion::cases(
            ident_testkit::vector!("webauthn-rp-derived/authentication.json"),
            16,
            false,
        );
    }
}

mod registration_ids {
    #[test]
    fn the_raw_id_is_the_attested_id() {
        super::oracle_registration::cases(
            ident_testkit::vector!("webauthn-rp-derived/registration-ids.json"),
            6,
        );
    }
}

mod browser_binding {
    use ident_testkit::vectors::run;
    use serde::Deserialize;

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Case {
        Registration(super::oracle_registration::Case),
        Assertion(super::oracle_assertion::Case),
    }

    #[test]
    fn the_finishing_browser_is_the_starting_one() {
        let tally = run::<Case>(
            ident_testkit::vector!("webauthn-rp-derived/browser-binding.json"),
            8,
            |c| match c {
                Case::Registration(c) => super::oracle_registration::check(c),
                Case::Assertion(c) => super::oracle_assertion::check(c, None),
            },
        );
        assert_eq!(tally.checked(), tally.total());
    }
}

mod origins {
    #[test]
    fn origins_rp_ids_and_app_ids() {
        super::oracle_origins::cases();
    }
}

mod attestation_object {
    #[test]
    fn the_object_has_exactly_three_members() {
        super::oracle_attestation_object::cases();
    }
}

mod limits {
    #[test]
    fn every_bound_holds_and_one_past_is_refused() {
        super::oracle_limits::cases();
    }
}

#[cfg(feature = "serde")]
mod json {
    #[test]
    fn an_authentication_response_is_read_as_the_oracle_states() {
        crate::oracle_response_json::cases();
    }

    #[test]
    fn the_request_options_are_written_as_the_oracle_states() {
        crate::oracle_options_json::cases();
    }

    #[test]
    fn a_registration_response_is_read_as_the_oracle_states() {
        crate::oracle_response_json::registrations();
    }

    #[test]
    fn the_creation_options_are_written_as_the_oracle_states() {
        crate::oracle_creation_json::cases();
    }

    #[test]
    fn the_signals_and_the_related_origins_are_written_as_the_oracle_states() {
        crate::oracle_signal_json::cases();
    }
}
