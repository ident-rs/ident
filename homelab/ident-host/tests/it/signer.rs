use crate::common;

use common::custody::{entry, entry_of, held as custody, verifies};
use common::{Check, block_on, ok};
use ident_host::{Generated, KeyCustody, Ring, RingEntry, SoftCustody, WrappedKey};
use ident_jose::{
    AnySigner, AnyUnsigned, AnyVerifyKey, ErrorKind, Es256, Header, Jwk, Jws, Kid, SigningAlg,
    Unsigned,
};
use ident_oidc_provider::{KeyPurpose, TokenAlg};
use ident_testkit::{Counted, Seeded, seeded};

const ID: KeyPurpose = KeyPurpose::IdToken;
const ACCESS: KeyPurpose = KeyPurpose::AccessToken;
const INPUT: &[u8] = b"input";

fn count() -> Counted<Seeded> {
    Counted::new(seeded(9))
}

fn generate(custody: &SoftCustody, purpose: KeyPurpose, seed: u64) -> Result<Generated, String> {
    ok(block_on(custody.generate(
        purpose,
        TokenAlg::Es256,
        &mut seeded(seed),
    ))?)
}

fn flipped_last(wrapped: &WrappedKey) -> WrappedKey {
    let mut sealed = wrapped.sealed().to_vec();
    if let Some(byte) = sealed.last_mut() {
        *byte ^= 1;
    }
    WrappedKey::new(wrapped.kek(), *wrapped.nonce(), sealed)
}

fn ring(entries: &[&RingEntry]) -> Result<Ring, String> {
    ok(Ring::new(
        7,
        entries.iter().map(|entry| (*entry).clone()).collect(),
    ))
}

fn signed(
    signer: &impl AnySigner,
    alg: SigningAlg,
    kid: Option<&Kid>,
    entropy: &mut Counted<Seeded>,
) -> Result<Vec<u8>, ident_jose::Error> {
    signer.sign(alg, kid, INPUT, entropy)
}

fn refused(result: Result<Vec<u8>, ident_jose::Error>, want: ErrorKind, what: &str) -> Check {
    if result == Err(want.into()) {
        Ok(())
    } else {
        Err(format!("{what}: the answer was not exactly Err({want:?})"))
    }
}

fn answers(
    signer: &impl AnySigner,
    entry: &RingEntry,
    jwk: &Jwk,
    entropy: &mut Counted<Seeded>,
    what: &str,
) -> Check {
    let signature = ok(signed(
        signer,
        SigningAlg::Es256,
        Some(entry.kid()),
        entropy,
    ))?;
    if signature.len() != 64 {
        return Err(format!("{what}: a signature of {} bytes", signature.len()));
    }
    if verifies(jwk, INPUT, &signature)? {
        Ok(())
    } else {
        Err(format!(
            "{what}: the signature did not verify under its key"
        ))
    }
}

fn kid(text: &str) -> Result<Kid, String> {
    ok(Kid::new(text))
}

#[test]
fn the_signer_signs_for_the_entry_its_kid_names() -> Check {
    let a = custody(&[(1, 101)])?;
    let b = custody(&[(1, 101), (2, 102)])?;
    let generated = [
        generate(&a, ID, 11)?,
        generate(&a, ACCESS, 12)?,
        generate(&a, ID, 13)?,
    ];
    let entries = [
        entry(&generated[0], ID)?,
        entry(&generated[1], ACCESS)?,
        entry(&generated[2], ID)?,
    ];
    let ring = ring(&[&entries[0], &entries[1], &entries[2]])?;
    let signer = a.signer(&ring);
    let by_b = b.signer(&ring);
    let mut entropy = count();
    for (i, (entry, key)) in entries.iter().zip(&generated).enumerate() {
        let got = ok(signed(
            &signer,
            SigningAlg::Es256,
            Some(entry.kid()),
            &mut entropy,
        ))?;
        let want = ok(block_on(a.sign(entry, INPUT, &mut entropy))?)?;
        assert_eq!(got, want, "entry {i}");
        assert_eq!(got.len(), 64, "entry {i}");
        let same = ok(signed(
            &by_b,
            SigningAlg::Es256,
            Some(entry.kid()),
            &mut entropy,
        ))?;
        assert_eq!(same, want, "entry {i} under the custody that holds more");
        assert!(verifies(key.jwk(), INPUT, &got)?, "entry {i} under its key");
        assert!(
            !verifies(key.jwk(), b"inpux", &got)?,
            "entry {i} for another input"
        );
        for (j, other) in generated.iter().enumerate() {
            if j != i {
                assert!(
                    !verifies(other.jwk(), INPUT, &got)?,
                    "entry {i} under the key of entry {j}"
                );
            }
        }
    }
    let unsigned = ok(Unsigned::<Es256>::jws(
        Header::new().with_kid(entries[1].kid().clone()),
        b"payload",
    ))?;
    let compact = ok(AnyUnsigned::from(unsigned).sign(&signer, &mut entropy))?;
    let under_second = ok(AnyVerifyKey::from_jwk(generated[1].jwk()))?;
    let payload = ok(ok(Jws::parse(compact.as_str()))?.verify_any(&under_second))?;
    assert_eq!(payload.bytes(), b"payload");
    let under_first = ok(AnyVerifyKey::from_jwk(generated[0].jwk()))?;
    let wrong = ok(Jws::parse(compact.as_str()))?.verify_any(&under_first);
    match wrong {
        Err(error) => assert_eq!(error.kind(), ErrorKind::BadSignature),
        Ok(_) => return Err("a JWS of the second entry verified under the first".to_owned()),
    }
    assert_eq!(entropy.count, 0);
    Ok(())
}

#[test]
fn a_request_the_ring_does_not_name_is_refused_by_kind() -> Check {
    let a = custody(&[(1, 101)])?;
    let c = custody(&[(2, 102)])?;
    let generated = [
        generate(&a, ID, 11)?,
        generate(&a, ACCESS, 12)?,
        generate(&a, ID, 13)?,
    ];
    let entries = [
        entry(&generated[0], ID)?,
        entry(&generated[1], ACCESS)?,
        entry(&generated[2], ID)?,
    ];
    let ring = ring(&[&entries[0], &entries[1], &entries[2]])?;
    let signer = a.signer(&ring);
    let mut entropy = count();
    let first = entries[0].kid();
    answers(
        &signer,
        &entries[0],
        generated[0].jwk(),
        &mut entropy,
        "named",
    )?;
    refused(
        signed(&signer, SigningAlg::Es256, None, &mut entropy),
        ErrorKind::Signer,
        "no kid",
    )?;
    refused(
        signed(
            &signer,
            SigningAlg::Es256,
            Some(&kid("nobody")?),
            &mut entropy,
        ),
        ErrorKind::Signer,
        "an unknown kid",
    )?;
    let text = first.as_str();
    let shorter = kid(&text[..text.len() - 1])?;
    let longer = kid(&format!("{text}A"))?;
    let alone = ring_of_one(&entries[0])?;
    let alone_signer = a.signer(&alone);
    answers(
        &alone_signer,
        &entries[0],
        generated[0].jwk(),
        &mut entropy,
        "a ring of one",
    )?;
    for (what, asked) in [("a shorter kid", &shorter), ("a longer kid", &longer)] {
        refused(
            signed(&alone_signer, SigningAlg::Es256, Some(asked), &mut entropy),
            ErrorKind::Signer,
            what,
        )?;
    }
    let empty = ok(Ring::new(0, vec![]))?;
    let none = a.signer(&empty);
    refused(
        signed(&none, SigningAlg::Es256, Some(first), &mut entropy),
        ErrorKind::Signer,
        "an empty ring",
    )?;
    for alg in [
        SigningAlg::Rs256,
        SigningAlg::MlDsa65,
        SigningAlg::Es384,
        SigningAlg::Hs256,
    ] {
        refused(
            signed(&signer, alg, Some(entries[1].kid()), &mut entropy),
            ErrorKind::AlgMismatch,
            &format!("{alg:?}"),
        )?;
    }
    let held_by_c = c.signer(&ring);
    refused(
        signed(&held_by_c, SigningAlg::Es256, Some(first), &mut entropy),
        ErrorKind::Signer,
        "a key that does not open",
    )?;
    refused(
        signed(&held_by_c, SigningAlg::Rs256, Some(first), &mut entropy),
        ErrorKind::AlgMismatch,
        "another algorithm before the key is opened",
    )?;
    refused(
        signed(&held_by_c, SigningAlg::Rs256, None, &mut entropy),
        ErrorKind::Signer,
        "no kid before the algorithm",
    )?;
    assert_eq!(entropy.count, 0);
    Ok(())
}

fn ring_of_one(entry: &RingEntry) -> Result<Ring, String> {
    ok(Ring::new(1, vec![entry.clone()]))
}

#[test]
fn a_custody_refusal_is_signer_and_no_other_key_answers() -> Check {
    let a = custody(&[(1, 101)])?;
    let b = custody(&[(1, 101), (2, 102)])?;
    let first = generate(&a, ID, 11)?;
    let second = generate(&b, ID, 21)?;
    let e1 = entry(&first, ID)?;
    let eb = entry(&second, ID)?;
    assert_eq!(eb.kek().get(), 2);
    let mut entropy = count();

    let held = ring(&[&e1, &eb])?;
    let signer = a.signer(&held);
    refused(
        signed(&signer, SigningAlg::Es256, Some(eb.kid()), &mut entropy),
        ErrorKind::Signer,
        "a key wrapped under a version not held",
    )?;
    answers(
        &signer,
        &e1,
        first.jwk(),
        &mut entropy,
        "the other entry (i)",
    )?;

    let ex = entry_of(&first, flipped_last(first.wrapped()), ID)?;
    let broken = ring(&[&ex, &eb])?;
    let signer = b.signer(&broken);
    refused(
        signed(&signer, SigningAlg::Es256, Some(ex.kid()), &mut entropy),
        ErrorKind::Signer,
        "a wrapped key that does not open",
    )?;
    answers(
        &signer,
        &eb,
        second.jwk(),
        &mut entropy,
        "the other entry (ii)",
    )?;

    let ep = entry_of(&first, first.wrapped().clone(), ACCESS)?;
    let relabeled = ring(&[&ep, &eb])?;
    let signer = b.signer(&relabeled);
    refused(
        signed(&signer, SigningAlg::Es256, Some(ep.kid()), &mut entropy),
        ErrorKind::Signer,
        "an entry that states another purpose",
    )?;
    answers(
        &signer,
        &eb,
        second.jwk(),
        &mut entropy,
        "the other entry (iii)",
    )?;
    let sound = ring(&[&e1, &eb])?;
    answers(
        &b.signer(&sound),
        &e1,
        first.jwk(),
        &mut entropy,
        "the unflipped entry",
    )?;
    assert_eq!(entropy.count, 0);
    Ok(())
}
