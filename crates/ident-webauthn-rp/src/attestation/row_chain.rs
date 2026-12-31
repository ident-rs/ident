use ident_base::UnixTime;
use ident_testkit::vectors::{Outcome, run};
use serde::Deserialize;

use super::{LeafDates, Walk, walk};
use crate::error::ErrorKind;
use crate::tests::hex::hex_list;
use crate::{MAX_CERTIFICATE, MAX_RSA_BITS, MIN_RSA_BITS, TrustAnchor};

#[derive(Clone, Deserialize)]
struct Expect {
    ok: bool,
    outcome: Option<String>,
    kind: Option<String>,
}

#[derive(Clone, Deserialize)]
struct Case {
    id: String,
    op: String,
    #[serde(deserialize_with = "hex_list")]
    x5c: Vec<Vec<u8>>,
    #[serde(deserialize_with = "hex_list")]
    anchors: Vec<Vec<u8>>,
    now: u64,
    expect: Expect,
}

impl Case {
    fn walk(&self) -> Result<Walk, ErrorKind> {
        let anchors: Vec<&[u8]> = self.anchors.iter().map(Vec::as_slice).collect();
        walk(
            &self.x5c,
            &anchors,
            UnixTime::new(self.now),
            LeafDates::Checked,
        )
        .map_err(|e| e.kind())
    }
}

#[test]
fn each_chain_ends_as_the_oracle_states() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/chains.json"),
        54,
        |c| {
            assert_eq!(c.op, "x5c_walk", "{}", c.id);
            let seen = c.walk();
            let name = match seen {
                Ok(Walk::Anchored(_)) => "Anchored".to_owned(),
                Ok(Walk::Unanchored) => "Unanchored".to_owned(),
                Err(kind) => format!("{kind:?}"),
            };
            let want = c.expect.outcome.as_ref().or(c.expect.kind.as_ref());
            assert_eq!(Some(&name), want, "{}", c.id);
            assert_eq!(
                matches!(seen, Ok(Walk::Anchored(_))),
                c.expect.ok,
                "{}",
                c.id
            );
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (54, 54));
}

fn case(id: &str) -> Result<Case, &'static str> {
    #[derive(Deserialize)]
    struct File {
        cases: Vec<Case>,
    }
    serde_json::from_str::<File>(include_str!(
        "../../../../vectors/webauthn-rp-derived/chains.json"
    ))
    .map_err(|_| "chains.json")?
    .cases
    .into_iter()
    .find(|c| c.id == id)
    .ok_or("the case is in the file")
}

const ANCHORED: fn(usize) -> Result<Walk, ErrorKind> = |at| Ok(Walk::Anchored(at));
const UNANCHORED: Result<Walk, ErrorKind> = Ok(Walk::Unanchored);
const INVALID: Result<Walk, ErrorKind> = Err(ErrorKind::AttestationInvalid);

#[test]
fn the_anchor_met_is_named_by_its_place() -> Result<(), &'static str> {
    assert_eq!(case("shared-subject-decoy-first")?.walk(), ANCHORED(1));
    assert_eq!(case("shared-subject-decoy-last")?.walk(), ANCHORED(0));
    Ok(())
}

fn aged(cert: &[u8]) -> Result<Vec<u8>, &'static str> {
    let is_time = |w: &[u8]| w.starts_with(&[0x17, 13]) && w.ends_with(b"Z");
    let mut ends = cert.windows(15).enumerate().filter(|(_, w)| is_time(w));
    let (_, old) = ends.next_back().ok_or("a UTCTime")?;
    swap(cert, old, b"\x17\x0d000101000000Z")
}

#[test]
fn an_anchor_that_may_not_issue_hides_no_other() -> Result<(), &'static str> {
    let mut c = case("anchored-leaf-int")?;
    let good = c.anchors.concat();
    let old = aged(&good)?;
    c.anchors = vec![old.clone(), good];
    assert_eq!(c.walk(), ANCHORED(1));
    c.anchors = vec![old];
    assert_eq!(c.walk(), INVALID);
    Ok(())
}

#[test]
fn an_empty_chain_or_a_part_that_is_no_certificate_is_invalid() -> Result<(), &'static str> {
    let mut c = case("anchored-leaf-int")?;
    let whole = c.x5c.clone();
    c.x5c.clear();
    assert_eq!(c.walk(), INVALID);
    c.x5c = whole.clone();
    c.x5c.push(b"not a certificate".to_vec());
    assert_eq!(c.walk(), INVALID);
    c.x5c = whole;
    c.x5c.push(vec![0x30; MAX_CERTIFICATE + 1]);
    assert_eq!(c.walk(), Err(ErrorKind::TooLarge));
    Ok(())
}

/// The chain of `path-length-one-respected` with its last certificate taken out of `x5c` and made the anchor: a leaf, a CA, and an anchor whose path length of 1 allows that CA.
fn under_a_path_length() -> Result<Case, &'static str> {
    let mut c = case("path-length-one-respected")?;
    c.anchors = vec![c.x5c.pop().ok_or("the upper CA")?];
    assert_eq!((c.x5c.len(), c.walk()), (2, ANCHORED(0)));
    Ok(c)
}

#[test]
fn an_anchors_path_length_counts_the_cas_below_it() -> Result<(), &'static str> {
    let mut c = under_a_path_length()?;
    let anchor = c.anchors.first_mut().ok_or("anchor")?;
    // basicConstraints: cA TRUE, and the path length 1, then 0
    *anchor = swap(
        anchor,
        b"\x30\x06\x01\x01\xff\x02\x01\x01",
        b"\x30\x06\x01\x01\xff\x02\x01\x00",
    )?;
    assert_eq!(c.walk(), INVALID);
    Ok(())
}

#[test]
fn an_anchor_of_another_name_is_not_met_though_its_key_signed() -> Result<(), &'static str> {
    let mut c = under_a_path_length()?;
    let anchor = c.anchors.first_mut().ok_or("anchor")?;
    *anchor = swap(anchor, b"Derived Int Path1", b"Derived Int Path2")?;
    assert_eq!(c.walk(), UNANCHORED);
    Ok(())
}

#[test]
fn a_good_link_above_an_unsupported_one_anchors_nothing() -> Result<(), &'static str> {
    let mut c = case("path-length-one-respected")?;
    assert_eq!((c.x5c.len(), c.walk()), (3, ANCHORED(0)));
    // ecdsa-with-SHA256, then ecdsa-with-SHA512, inside the leaf's signed part and outside it
    let (own, other) = (
        b"\x2a\x86\x48\xce\x3d\x04\x03\x02",
        b"\x2a\x86\x48\xce\x3d\x04\x03\x04",
    );
    let leaf = c.x5c.first_mut().ok_or("leaf")?;
    let [tbs, algorithm, signature] = parts(leaf)?;
    let (tbs, algorithm) = (swap(&tbs, own, other)?, swap(&algorithm, own, other)?);
    *leaf = tlv(0x30, &[tbs, algorithm, signature].concat());
    assert_eq!(c.walk(), UNANCHORED);
    Ok(())
}

fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let len = u16::try_from(value.len()).unwrap_or(0).to_be_bytes();
    let head = match value.len() {
        n if n < 128 => vec![tag, len[1]],
        n if n < 256 => vec![tag, 0x81, len[1]],
        _ => vec![tag, 0x82, len[0], len[1]],
    };
    [&head[..], value].concat()
}

fn swap(whole: &[u8], old: &[u8], new: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut at = whole
        .windows(old.len())
        .enumerate()
        .filter(|(_, w)| *w == old)
        .map(|(i, _)| i);
    let (Some(start), None) = (at.next(), at.next()) else {
        return Err("held once");
    };
    let (head, tail) = whole.split_at(start);
    Ok([head, new, tail.get(old.len()..).unwrap_or_default()].concat())
}

fn parts(cert: &[u8]) -> Result<[Vec<u8>; 3], &'static str> {
    use der::{Reader, SliceReader};
    SliceReader::new(cert)
        .and_then(|mut r| {
            r.sequence(|r| {
                Ok::<_, der::Error>([
                    r.tlv_bytes()?.to_vec(),
                    r.tlv_bytes()?.to_vec(),
                    r.tlv_bytes()?.to_vec(),
                ])
            })
        })
        .map_err(|_| "a certificate")
}

#[test]
fn a_signature_of_another_key_type_is_invalid() -> Result<(), &'static str> {
    let rsa_sha256 = b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0b\x05\x00";
    let ecdsa_sha256 = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
    for (id, own, other) in [
        ("anchored-leaf-int", &ecdsa_sha256[..], &rsa_sha256[..]),
        (
            "rsa-intermediate-signs-leaf",
            &rsa_sha256[..],
            &ecdsa_sha256[..],
        ),
    ] {
        let mut c = case(id)?;
        assert_eq!(c.walk(), ANCHORED(0), "{id}");
        let leaf = c.x5c.first_mut().ok_or("leaf")?;
        let [tbs, _, signature] = parts(leaf)?;
        let body = parts_body(&swap(&tbs, own, other)?)?;
        *leaf = tlv(0x30, &[&tlv(0x30, &body), other, &signature].concat());
        assert_eq!(c.walk(), INVALID, "{id}");
    }
    Ok(())
}

// RFC 5280 4.1.1.2
#[test]
fn an_outer_algorithm_that_is_not_the_signed_one_is_invalid() -> Result<(), &'static str> {
    let whole = case("anchored-leaf-int")?;
    assert_eq!(whole.walk(), ANCHORED(0));
    let renamed = |cert: &[u8], outer: &[u8]| -> Result<Vec<u8>, &'static str> {
        let [tbs, _, signature] = parts(cert)?;
        Ok(tlv(0x30, &[&tbs, outer, &signature].concat()))
    };
    for outer in [
        &b"\x30\x0c\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02\x05\x00"[..],
        b"\x30\x09\x06\x07\x2a\x86\x48\xce\x3d\x04\x01",
    ] {
        let mut c = whole.clone();
        let leaf = c.x5c.first_mut().ok_or("leaf")?;
        *leaf = renamed(leaf, outer)?;
        assert_eq!(c.walk(), INVALID);
        let mut c = whole.clone();
        let anchor = c.anchors.first_mut().ok_or("anchor")?;
        TrustAnchor::from_der(anchor).map_err(|_| "a certificate in order")?;
        *anchor = renamed(anchor, outer)?;
        let refused = TrustAnchor::from_der(anchor).map_err(|e| e.kind());
        assert_eq!(refused.err(), Some(ident_webauthn_rp::ErrorKind::Malformed));
        assert_eq!(c.walk(), INVALID);
    }
    Ok(())
}

#[test]
fn a_key_bound_to_another_use_verifies_no_chain_signature() -> Result<(), &'static str> {
    let ec = b"\x2a\x86\x48\xce\x3d\x02";
    let rsa = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01";
    for (id, arcs, own, other) in [
        ("anchored-leaf-int", &ec[..], 1, 2),
        ("rsa-intermediate-signs-leaf", &rsa[..], 1, 10),
    ] {
        let mut c = case(id)?;
        c.anchors.clear();
        assert_eq!(c.walk(), UNANCHORED, "{id}");
        let issuer = c.x5c.get_mut(1).ok_or("issuer")?;
        *issuer = swap(issuer, &[arcs, &[own]].concat(), &[arcs, &[other]].concat())?;
        assert_eq!(c.walk(), INVALID, "{id}");
    }
    Ok(())
}

#[test]
fn an_issuer_that_only_lacks_the_ca_flag_is_invalid() -> Result<(), &'static str> {
    let mut c = case("intermediate-no-key-usage")?;
    c.anchors.clear();
    assert_eq!(c.walk(), UNANCHORED);
    let issuer = c.x5c.get_mut(1).ok_or("issuer")?;
    *issuer = swap(issuer, b"\x30\x03\x01\x01\xff", b"\x30\x03\x02\x01\x00")?;
    assert_eq!(c.walk(), INVALID);
    Ok(())
}

fn with_modulus(bits: usize) -> Result<Case, &'static str> {
    let mut c = case("rsa-intermediate-signs-leaf")?;
    c.anchors.clear();
    let issuer = c.x5c.get_mut(1).ok_or("issuer")?;
    let [tbs, algorithm, signature] = parts(issuer)?;
    let start = tbs
        .windows(8)
        .position(|w| w == b"\x30\x82\x01\x22\x30\x0d\x06\x09")
        .ok_or("a 2048-bit key")?;
    let old = tbs.get(start..start + 0x126).ok_or("key")?;
    let mut n = vec![0xff; bits.div_ceil(8)];
    if let Some(first) = n.first_mut() {
        *first >>= spare_bits(bits);
    }
    if n.first().is_some_and(|b| *b >= 0x80) {
        n.insert(0, 0);
    }
    let key = tlv(0x30, &[tlv(2, &n), tlv(2, &[1, 0, 1])].concat());
    let spki = tlv(
        0x30,
        &[
            &b"\x30\x0d\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01\x05\x00"[..],
            &tlv(3, &[&[0], &key[..]].concat()),
        ]
        .concat(),
    );
    let body = parts_body(&swap(&tbs, old, &spki)?)?;
    *issuer = tlv(0x30, &[tlv(0x30, &body), algorithm, signature].concat());
    Ok(c)
}

fn spare_bits(bits: usize) -> usize {
    bits.div_ceil(8) * 8 - bits
}

fn parts_body(sequence: &[u8]) -> Result<Vec<u8>, &'static str> {
    match sequence {
        [0x30, 0x82, _, _, body @ ..] => Ok(body.to_vec()),
        _ => Err("a long sequence"),
    }
}

#[test]
fn an_rsa_key_outside_the_bounds_is_unanchored_and_a_wrong_one_within_invalid()
-> Result<(), &'static str> {
    for (bits, want) in [
        (MIN_RSA_BITS - 1, UNANCHORED),
        (MIN_RSA_BITS, INVALID),
        (MAX_RSA_BITS, INVALID),
        (MAX_RSA_BITS + 1, UNANCHORED),
    ] {
        assert_eq!(with_modulus(bits)?.walk(), want, "{bits}");
    }
    Ok(())
}

#[test]
fn an_unsupported_algorithm_excuses_no_other_fault() -> Result<(), &'static str> {
    let mut c = case("ecdsa-sha1-leaf")?;
    assert_eq!(c.walk(), UNANCHORED);
    c.now = 0;
    assert_eq!(c.walk(), INVALID);
    Ok(())
}
