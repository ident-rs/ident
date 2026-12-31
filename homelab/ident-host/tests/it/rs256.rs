use crate::common;

use common::custody::{entry_with as entry, held as custody, kek, kid_of, names, open, seal};
use common::{Check, block_on, ok};
use ident_accounts::KeyVersion;
use ident_base::{Entropy, b64url_decode, b64url_encode};
use ident_host::{CustodyError, Generated, KeyCustody, Ring, RingEntry, SoftCustody, WrappedKey};
use ident_jose::{
    AnySigner, AnyUnsigned, AnyVerifyKey, Header, Jwk, Jws, Kid, Rs256 as JoseRs256, SigningAlg,
    Unsigned,
};
use ident_oidc_provider::{ErrorKind, KeyPurpose, SigningKeys, TokenAlg};
use ident_testkit::{Counted, Seeded, seeded};
use rsa::pkcs8::DecodePrivateKey as _;
use rsa::traits::PublicKeyParts as _;

const ID: KeyPurpose = KeyPurpose::IdToken;
const ACCESS: KeyPurpose = KeyPurpose::AccessToken;
const INPUT: &[u8] = b"header.payload";

fn count(seed: u64) -> Counted<Seeded> {
    Counted::new(seeded(seed))
}

fn generate(
    custody: &SoftCustody,
    purpose: KeyPurpose,
    alg: TokenAlg,
    entropy: &mut dyn Entropy,
) -> Result<Generated, String> {
    ok(block_on(custody.generate(purpose, alg, entropy))?)
}

fn verifies(jwk: &Jwk, input: &[u8], signature: &[u8]) -> Result<bool, String> {
    let key = ok(jwk.verify_key::<JoseRs256>())?;
    Ok(match key.verify_signature(input, signature) {
        Ok(()) => true,
        Err(_) => false,
    })
}

fn signed(
    custody: &SoftCustody,
    entry: &RingEntry,
    input: &[u8],
    entropy: &mut dyn Entropy,
) -> Result<Result<Vec<u8>, CustodyError>, String> {
    block_on(custody.sign(entry, input, entropy))
}

#[derive(serde::Deserialize)]
struct Members {
    kty: String,
    alg: String,
    #[serde(rename = "use")]
    usage: String,
    n: String,
    e: String,
}

fn members(jwk: &Jwk) -> Result<Members, String> {
    ok(serde_json::from_slice(&ok(serde_json::to_vec(jwk))?))
}

#[test]
fn soft_custody_generates_and_signs_rs256() -> Check {
    let a = custody(&[(1, 101)])?;
    let g = generate(&a, ID, TokenAlg::Rs256, &mut seeded(3))?;
    let h = generate(&a, ACCESS, TokenAlg::Rs256, &mut seeded(4))?;
    let kid = kid_of(&g)?;
    let m = members(g.jwk())?;
    assert_eq!(m.kty, "RSA");
    assert_eq!(m.alg, "RS256");
    assert_eq!(m.usage, "sig");
    assert_eq!(m.e, "AQAB");
    assert_eq!(ok(b64url_decode(&m.n))?.len(), 384);
    assert_eq!(kid.len(), 43);
    assert_eq!(kid, Kid::from_thumbprint(&g.jwk().thumbprint()).as_str());
    entry(&g, ID, TokenAlg::Rs256)?;
    entry(&g, ACCESS, TokenAlg::Rs256)?;
    assert_eq!(g.wrapped().kek(), KeyVersion::new(1));

    let document = open(&kek(101), &names(1, 1, 2, &kid)?, g.wrapped())?;
    let key = ok(rsa::PrivateKey::from_pkcs8_der(&document))?;
    assert_eq!(
        b64url_encode(&key.n().as_ref().to_be_bytes_trimmed_vartime()),
        m.n
    );
    assert_eq!(b64url_encode(&key.e().to_be_bytes_trimmed_vartime()), m.e);

    let again = generate(&a, ID, TokenAlg::Rs256, &mut seeded(3))?;
    assert_eq!(
        ok(serde_json::to_vec(again.jwk()))?,
        ok(serde_json::to_vec(g.jwk()))?
    );
    assert_eq!(again.wrapped().nonce(), g.wrapped().nonce());
    assert_eq!(again.wrapped().sealed(), g.wrapped().sealed());

    let e = entry(&g, ID, TokenAlg::Rs256)?;
    let mut first = count(21);
    let s = ok(signed(&a, &e, INPUT, &mut first)?)?;
    assert_eq!(s.len(), 384);
    assert!(first.count > 0, "an RS256 signature drew nothing");
    assert!(verifies(g.jwk(), INPUT, &s)?, "under its own JWK");
    assert!(!verifies(h.jwk(), INPUT, &s)?, "under another JWK");
    assert!(
        !verifies(g.jwk(), b"header.payloae", &s)?,
        "for another input"
    );
    let mut broken = s.clone();
    if let Some(byte) = broken.last_mut() {
        *byte ^= 1;
    }
    assert!(!verifies(g.jwk(), INPUT, &broken)?, "with a flipped byte");
    let mut second = count(22);
    let t = ok(signed(&a, &e, INPUT, &mut second)?)?;
    assert!(second.count > 0);
    assert_eq!(t, s, "the bytes depend on the entropy");

    let es = generate(&a, ID, TokenAlg::Es256, &mut seeded(5))?;
    let ee = entry(&es, ID, TokenAlg::Es256)?;
    let mut none = count(23);
    let sig = ok(signed(&a, &ee, INPUT, &mut none)?)?;
    assert_eq!(sig.len(), 64);
    assert_eq!(none.count, 0, "an ES256 signature drew from the entropy");
    Ok(())
}

#[test]
fn an_rs256_wrap_binds_its_algorithm() -> Check {
    let a = custody(&[(1, 101)])?;
    let g = generate(&a, ID, TokenAlg::Rs256, &mut seeded(3))?;
    let es = generate(&a, ID, TokenAlg::Es256, &mut seeded(5))?;
    let kid = kid_of(&g)?;
    let es_kid = kid_of(&es)?;
    let honest = entry(&g, ID, TokenAlg::Rs256)?;
    let honest_es = entry(&es, ID, TokenAlg::Es256)?;
    let expected = ok(signed(&a, &honest, INPUT, &mut count(1))?)?;
    assert_eq!(expected.len(), 384);

    let es_document = open(&kek(101), &names(1, 1, 1, &es_kid)?, es.wrapped())?;
    let nonce = [7_u8; 12];
    let sealed = seal(&kek(101), &names(1, 1, 2, &kid)?, nonce, &es_document)?;
    let swapped = Generated::new(
        g.jwk().clone(),
        WrappedKey::new(KeyVersion::new(1), nonce, sealed),
    );
    let rs_with_ec = entry(&swapped, ID, TokenAlg::Rs256)?;
    assert_eq!(
        signed(&a, &rs_with_ec, INPUT, &mut count(1))?,
        Err(CustodyError::Unwrap)
    );

    let rs_document = open(&kek(101), &names(1, 1, 2, &kid)?, g.wrapped())?;
    let sealed = seal(&kek(101), &names(1, 1, 1, &es_kid)?, nonce, &rs_document)?;
    let swapped = Generated::new(
        es.jwk().clone(),
        WrappedKey::new(KeyVersion::new(1), nonce, sealed),
    );
    let ec_with_rs = entry(&swapped, ID, TokenAlg::Es256)?;
    assert_eq!(
        signed(&a, &ec_with_rs, INPUT, &mut count(1))?,
        Err(CustodyError::Unwrap)
    );
    assert_eq!(
        signed(&a, &honest, INPUT, &mut count(1))?,
        Ok(expected.clone())
    );
    assert_eq!(
        signed(&a, &honest_es, INPUT, &mut count(1))?.map(|s| s.len()),
        Ok(64)
    );

    let only_two = custody(&[(2, 102)])?;
    assert_eq!(
        signed(&only_two, &honest, INPUT, &mut count(1))?,
        Err(CustodyError::KekMissing)
    );
    let both = custody(&[(1, 101), (2, 102)])?;
    let moved = ok(block_on(both.rewrap(&honest, &mut seeded(8)))?)?;
    assert_eq!(moved.kek(), KeyVersion::new(2));
    let moved = entry(&Generated::new(g.jwk().clone(), moved), ID, TokenAlg::Rs256)?;
    assert_eq!(
        signed(&only_two, &moved, INPUT, &mut count(1))?,
        Ok(expected)
    );
    Ok(())
}

#[test]
fn a_custody_ring_with_rs256_makes_signing_keys() -> Check {
    let a = custody(&[(1, 101)])?;
    let es = generate(&a, ID, TokenAlg::Es256, &mut seeded(5))?;
    let rid = generate(&a, ID, TokenAlg::Rs256, &mut seeded(3))?;
    let rac = generate(&a, ACCESS, TokenAlg::Rs256, &mut seeded(4))?;
    let ees = entry(&es, ID, TokenAlg::Es256)?;
    let eid = entry(&rid, ID, TokenAlg::Rs256)?;
    let eac = entry(&rac, ACCESS, TokenAlg::Rs256)?;
    let ring = ok(Ring::new(1, vec![ees.clone(), eid.clone(), eac.clone()]))?;

    let keys = ok(SigningKeys::new(
        ring.entries().iter().map(|e| e.public().clone()).collect(),
    ))?;
    let kids: Vec<&str> = keys.kids().collect();
    assert_eq!(
        kids,
        [ees.kid().as_str(), eid.kid().as_str(), eac.kid().as_str()]
    );
    let both = ok(SigningKeys::new(vec![
        eid.public().clone(),
        eac.public().clone(),
    ]))?;
    assert_eq!(both.kids().count(), 2);
    match SigningKeys::new(vec![ees.public().clone(), eid.public().clone()]) {
        Err(e) => assert_eq!(e.kind(), ErrorKind::Missing),
        Ok(_) => return Err("a ring without an RS256 access-token key made SigningKeys".to_owned()),
    }

    let signer = a.signer(&ring);
    let got = ok(signer.sign(SigningAlg::Rs256, Some(eid.kid()), INPUT, &mut count(31)))?;
    let want = ok(signed(&a, &eid, INPUT, &mut count(32))?)?;
    assert_eq!(got, want);
    assert_eq!(got.len(), 384);

    let unsigned = ok(Unsigned::<JoseRs256>::jws(
        Header::new().with_kid(eac.kid().clone()),
        b"payload",
    ))?;
    let compact = ok(AnyUnsigned::from(unsigned).sign(&signer, &mut count(33)))?;
    let under_access = ok(AnyVerifyKey::from_jwk(rac.jwk()))?;
    let payload = ok(ok(Jws::parse(compact.as_str()))?.verify_any(&under_access))?;
    assert_eq!(payload.bytes(), b"payload");
    let under_id = ok(AnyVerifyKey::from_jwk(rid.jwk()))?;
    match ok(Jws::parse(compact.as_str()))?.verify_any(&under_id) {
        Err(error) => assert_eq!(error.kind(), ident_jose::ErrorKind::BadSignature),
        Ok(_) => return Err("a JWS of the access key verified under the id key".to_owned()),
    }

    assert_eq!(
        signer.sign(SigningAlg::Es256, Some(eid.kid()), INPUT, &mut count(34)),
        Err(ident_jose::ErrorKind::AlgMismatch.into())
    );
    Ok(())
}
