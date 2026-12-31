use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{RegistrationResponse, SpecStep};
use serde::Deserialize;

use crate::ceremony::attested_id;
use crate::hex::hex;
use crate::refusal::Expect;

#[derive(Deserialize)]
struct Case {
    id: String,
    #[serde(deserialize_with = "hex")]
    input: Vec<u8>,
    expect: Expect,
}

const CLIENT_DATA: &[u8] = br#"{"type":"webauthn.create","challenge":"EijdmqrPNtPCSCR4aUB_y-czWE3Q7fYuiakE10n5Mdc","origin":"https://example.org","crossOrigin":false}"#;

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/attestation-object.json"),
        22,
        |c| {
            let read =
                RegistrationResponse::new(&attested_id(&c.input), CLIENT_DATA, &c.input, &[]);
            c.expect.check(&c.id, Some(SpecStep::Registration), &read);
            Outcome::Checked
        },
    );
    assert_eq!(tally.checked(), tally.total());
}
