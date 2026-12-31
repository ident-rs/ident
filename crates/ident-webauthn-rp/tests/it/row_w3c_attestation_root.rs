use ident_webauthn_rp::{TrustAnchor, certificate_digest};

use crate::hex::encode;
use crate::w3c::{field, sections};

const FILE: &str = include_str!("../../../../vectors/w3c-webauthn-3/attestation-root.json");

// `openssl asn1parse -strparse 4`, then SHA-256
const SIGNED_PART: &str = "a080e11fbe55b5d3c76fc94f91f8d64a3cf539c3cf94336881e399edcb0c27fb";

#[test]
fn the_root_is_an_anchor_named_by_its_signed_part() -> Result<(), &'static str> {
    let all = sections(FILE);
    let [root] = all.as_slice() else {
        return Err("one section");
    };
    assert_eq!(root.section, "16.1");
    let der = root
        .block("")
        .map(|b| field(b, "attestation_ca_cert"))
        .ok_or("block")?;
    assert!(der.len() > 300, "the certificate is in the file");
    let anchor = TrustAnchor::from_der(&der).map_err(|_| "the root is a certificate")?;
    assert_eq!(encode(anchor.digest().as_bytes()), SIGNED_PART);
    assert_eq!(certificate_digest(&der), Ok(anchor.digest()));
    Ok(())
}
