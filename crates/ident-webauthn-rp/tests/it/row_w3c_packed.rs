use ident_base::Digest;
use ident_webauthn_rp::{
    AttestationType, CoseAlgorithm, ErrorKind, Format, Requirement, SpecStep, Trust, TrustAnchor,
    TrustDecision, TrustPolicy, TrustQuery, TrustSource, certificate_digest,
};

use crate::attested::{
    FOUR, POLICIES, ROOT, Rows, UNTRUSTED, asserting, attesting, leaf, refusal, root, signed_part,
    trusted_as_stated,
};
use crate::ceremony::{Registering, Registration, register};
use crate::rig::{Asked, NOW, Unknown, rp};
use crate::w3c::{Block, Section, field, sections};

const FILE: &str = include_str!("../../../../vectors/w3c-webauthn-3/packed.json");

fn section(number: &str) -> Result<Section, &'static str> {
    let all = sections(FILE);
    assert_eq!(all.len(), 7, "packed.json holds 16.3 and 16.7 to 16.12");
    all.into_iter()
        .find(|s| s.section == number)
        .ok_or("the section is in the file")
}

fn registering(
    store: &mut Rows,
    block: &Block,
    client_data_json: &[u8],
    attestation_object: &[u8],
    offered: &[CoseAlgorithm],
) -> Result<Registering, &'static str> {
    let registration = Registration {
        challenge: &field(block, "challenge"),
        client_data_json,
        attestation_object,
        requirement: Requirement::Preferred,
        algorithms: offered,
        raw_id: Some(&field(block, "credential_id")),
        browsers: None,
        trust: &Unknown,
        now: NOW,
    };
    register(store, &rp()?, &registration)
}

fn unattested(object: &[u8]) -> Result<Vec<u8>, &'static str> {
    let label = b"\x68authData";
    let at = object
        .windows(label.len())
        .position(|w| w == label)
        .ok_or("authData")?;
    let head = b"\xa3\x63fmt\x64none\x67attStmt\xa0";
    Ok([&head[..], object.get(at..).ok_or("authData")?].concat())
}

fn last_bit_flipped(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    if let Some(last) = bytes.last_mut() {
        *last ^= 1;
    }
    bytes
}

#[test]
fn self_attestation_registers_and_its_key_signs_in() -> Result<(), &'static str> {
    let s = section("16.3")?;
    let reg = s.block("registration").ok_or("registration")?;
    let (json, object) = (
        field(reg, "clientDataJSON"),
        field(reg, "attestationObject"),
    );
    let mut store = Rows::default();
    let done = registering(&mut store, reg, &json, &object, &[])?;
    assert_eq!(refusal(&done), None);
    let registered = done.result.map_err(|_| "registered")?;
    let credential = registered.credential();
    assert_eq!(
        credential.id().as_bytes(),
        field(reg, "credential_id").as_slice()
    );
    assert_eq!(
        credential.aaguid().as_bytes().as_slice(),
        field(reg, "aaguid").as_slice()
    );
    let attestation = credential.attestation();
    assert_eq!(
        (
            attestation.format(),
            attestation.kind(),
            attestation.trust()
        ),
        (
            Format::Packed,
            AttestationType::SelfAttestation,
            Trust::Unanchored
        )
    );
    let auth = s.block("authentication").ok_or("authentication")?;
    assert_eq!(asserting(&mut store, &s, &field(auth, "signature"))?, None);
    Ok(())
}

#[test]
fn the_attested_signature_covers_the_client_data_as_received() -> Result<(), &'static str> {
    let s = section("16.3")?;
    let reg = s.block("registration").ok_or("registration")?;
    let object = field(reg, "attestationObject");
    let json = String::from_utf8(field(reg, "clientDataJSON")).map_err(|_| "text")?;
    let extra = json.replacen("\"extraData\":\"c", "\"extraData\":\"C", 1);
    let spaced = json.replacen(":false", ": false", 1);
    for changed in [extra, spaced] {
        assert_ne!(changed, json);
        let mut store = Rows::default();
        let done = registering(&mut store, reg, changed.as_bytes(), &object, &[])?;
        assert_eq!(
            refusal(&done),
            Some((
                ErrorKind::AttestationInvalid,
                Some(SpecStep::Registration(22))
            )),
            "{changed}"
        );
        assert_eq!((done.finished, done.left.len()), (true, 0));
    }
    Ok(())
}

#[test]
fn a_key_of_each_algorithm_signs_in_when_offered() -> Result<(), &'static str> {
    for (number, algorithm) in [
        ("16.7", CoseAlgorithm::Es256),
        ("16.8", CoseAlgorithm::Es384),
        ("16.10", CoseAlgorithm::Rs256),
        ("16.11", CoseAlgorithm::EdDsa),
    ] {
        let s = section(number)?;
        let reg = s.block("registration").ok_or("registration")?;
        let auth = s.block("authentication").ok_or("authentication")?;
        let json = field(reg, "clientDataJSON");
        let object = unattested(&field(reg, "attestationObject"))?;
        let others: Vec<_> = FOUR.into_iter().filter(|a| *a != algorithm).collect();
        let done = registering(&mut Rows::default(), reg, &json, &object, &others)?;
        assert_eq!(
            refusal(&done),
            Some((ErrorKind::Algorithm, Some(SpecStep::Registration(20)))),
            "{number}: not offered"
        );
        let signature = field(auth, "signature");
        let refused = Some((ErrorKind::Signature, Some(SpecStep::Authentication(21))));
        for (signature, want) in [(last_bit_flipped(&signature), refused), (signature, None)] {
            let mut store = Rows::default();
            let done = registering(&mut store, reg, &json, &object, &[algorithm])?;
            assert_eq!(refusal(&done), None, "{number}");
            assert_eq!(asserting(&mut store, &s, &signature)?, want, "{number}");
        }
    }
    Ok(())
}

fn tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>, &'static str> {
    let [high, low] = u16::try_from(value.len())
        .map_err(|_| "length")?
        .to_be_bytes();
    let head = match (high, low) {
        (0, 0..128) => vec![tag, low],
        (0, _) => vec![tag, 0x81, low],
        _ => vec![tag, 0x82, high, low],
    };
    Ok([head.as_slice(), value].concat())
}

fn mirrored(cert: &[u8]) -> Result<Vec<u8>, &'static str> {
    use p256::ecdsa::Signature;
    let algorithm = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    let tbs = signed_part(cert)?;
    let bits = cert.get(4 + tbs.len() + algorithm.len()..);
    let Some([3, _, 0, signature @ ..]) = bits else {
        return Err("signature");
    };
    let (r, s) = Signature::from_der(signature)
        .map_err(|_| "signature")?
        .split_scalars();
    let other = Signature::from_scalars(r, -s).map_err(|_| "signature")?;
    let bits = tlv(3, &[&[0], other.to_der().as_bytes()].concat())?;
    tlv(0x30, &[tbs, algorithm, &bits].concat())
}

fn with_x5c(object: &[u8], x5c: &[&[u8]]) -> Result<Vec<u8>, &'static str> {
    let own = leaf(object)?;
    let at = object
        .windows(own.len())
        .position(|w| w == own)
        .ok_or("x5c")?;
    let mut out = object.get(..at - 4).ok_or("x5c")?.to_vec();
    out.push(0x80 | u8::try_from(x5c.len()).map_err(|_| "x5c")?);
    for cert in x5c {
        let length = u16::try_from(cert.len()).map_err(|_| "length")?;
        out.push(0x59);
        out.extend(length.to_be_bytes());
        out.extend_from_slice(cert);
    }
    out.extend_from_slice(object.get(at + own.len()..).ok_or("authData")?);
    Ok(out)
}

#[test]
fn full_attestation_is_trusted_as_the_source_and_the_policy_say() -> Result<(), &'static str> {
    for number in ["16.7", "16.8", "16.10", "16.11"] {
        let s = section(number)?;
        let reg = s.block("registration").ok_or("registration")?;
        let aaguid = field(reg, "aaguid");
        trusted_as_stated(&s, Format::Packed, AttestationType::Uncertain, &aaguid)?;
    }
    Ok(())
}

struct DenyList<'a> {
    anchors: &'a [TrustAnchor],
    listed: Option<Digest>,
}

impl TrustSource for DenyList<'_> {
    fn decide(&self, query: &TrustQuery<'_>) -> TrustDecision<'_> {
        if query.chain().iter().any(|d| Some(*d) == self.listed) {
            TrustDecision::Denied
        } else {
            TrustDecision::Anchors(self.anchors)
        }
    }
}

#[test]
fn a_denied_certificate_stays_denied_under_its_other_signature() -> Result<(), &'static str> {
    let all = sections(ROOT);
    let ca = all.first().and_then(|s| s.block("")).ok_or("16.1")?;
    let ca = field(ca, "attestation_ca_cert");
    let anchors = [root()?];
    let s = section("16.7")?;
    let object = field(
        s.block("registration").ok_or("registration")?,
        "attestationObject",
    );
    let leaf = leaf(&object)?;
    let (other_leaf, other_ca) = (mirrored(leaf)?, mirrored(&ca)?);
    assert!(other_leaf != leaf && other_ca != ca);
    let digests = [leaf, &ca].map(certificate_digest);
    let [Ok(leaf_digest), Ok(ca_digest)] = digests else {
        return Err("two certificates");
    };
    for x5c in [
        [leaf, &ca],
        [&other_leaf, &ca],
        [leaf, &other_ca],
        [&other_leaf, &other_ca],
    ] {
        let object = with_x5c(&object, &x5c)?;
        for listed in [None, Some(leaf_digest), Some(ca_digest)] {
            let source = DenyList {
                anchors: &anchors,
                listed,
            };
            let done = attesting(
                &mut Rows::default(),
                &s,
                &object,
                &source,
                TrustPolicy::RequireTrusted,
            )?;
            assert_eq!(refusal(&done), UNTRUSTED.filter(|_| listed.is_some()));
            if let Ok(registered) = done.result {
                let stored = registered.credential().attestation().chain().to_vec();
                assert_eq!(stored, [leaf_digest, ca_digest]);
            }
        }
    }
    Ok(())
}

#[test]
fn a_leaf_of_another_version_is_refused_with_the_statement() -> Result<(), &'static str> {
    let s = section("16.7")?;
    let object = field(
        s.block("registration").ok_or("registration")?,
        "attestationObject",
    );
    let mut cert = leaf(&object)?.to_vec();
    let version = cert.get_mut(8..13).ok_or("version")?;
    assert_eq!(version, [0xa0, 3, 2, 1, 2]);
    version.copy_from_slice(&[0xa0, 3, 2, 1, 1]);
    let object = with_x5c(&object, &[&cert])?;
    let done = attesting(
        &mut Rows::default(),
        &s,
        &object,
        &Unknown,
        TrustPolicy::AcceptUntrusted,
    )?;
    let invalid = (
        ErrorKind::AttestationInvalid,
        Some(SpecStep::Registration(22)),
    );
    assert_eq!(refusal(&done), Some(invalid));
    Ok(())
}

#[test]
fn a_broken_chain_is_refused_though_no_anchor_is_known() -> Result<(), &'static str> {
    let s = section("16.7")?;
    let object = field(
        s.block("registration").ok_or("registration")?,
        "attestationObject",
    );
    let leaf = leaf(&object)?;
    let invalid = (
        ErrorKind::AttestationInvalid,
        Some(SpecStep::Registration(24)),
    );
    for (x5c, want) in [(vec![leaf], None), (vec![leaf, leaf], Some(invalid))] {
        let object = with_x5c(&object, &x5c)?;
        let done = attesting(
            &mut Rows::default(),
            &s,
            &object,
            &Unknown,
            TrustPolicy::AcceptUntrusted,
        )?;
        assert_eq!(refusal(&done), want);
    }
    Ok(())
}

#[test]
fn a_statement_without_a_trust_path_is_never_asked_about_nor_trusted() -> Result<(), &'static str> {
    let anchors = [root()?];
    for (number, with_none) in [("16.3", false), ("16.7", true)] {
        let s = section(number)?;
        let reg = s.block("registration").ok_or("registration")?;
        let object = field(reg, "attestationObject");
        let object = if with_none {
            unattested(&object)?
        } else {
            object
        };
        for (policy, want) in POLICIES.into_iter().zip([None, UNTRUSTED]) {
            let source = Asked::new(TrustDecision::Anchors(&anchors));
            let done = attesting(&mut Rows::default(), &s, &object, &source, policy)?;
            assert_eq!(refusal(&done), want, "{number}");
            assert!(source.queries.into_inner().is_empty(), "{number}");
        }
    }
    Ok(())
}

#[test]
fn es512_and_ed448_keys_are_never_offered() -> Result<(), &'static str> {
    for number in ["16.9", "16.12"] {
        let s = section(number)?;
        let reg = s.block("registration").ok_or("registration")?;
        let (json, object) = (
            field(reg, "clientDataJSON"),
            field(reg, "attestationObject"),
        );
        let done = registering(&mut Rows::default(), reg, &json, &object, &FOUR)?;
        assert_eq!(
            (refusal(&done), done.finished),
            (
                Some((ErrorKind::Algorithm, Some(SpecStep::Registration(20)))),
                false
            ),
            "{number}"
        );
    }
    Ok(())
}
