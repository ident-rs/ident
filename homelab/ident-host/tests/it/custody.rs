use crate::common;

use common::custody::{
    custody, derive, entry, entry_of, held, kek, kid_of, names, names_under, open, open_under,
    seal, verifies,
};
use common::{Check, block_on, ok};
use ident_accounts::KeyVersion;
use ident_base::Entropy;
use ident_host::{
    CustodyError, Generated, KeyCustody, RingEntry, SecretsError, SoftCustody, WrappedKey,
};
use ident_jose::{Jwk, Kid};
use ident_oidc_provider::{KeyPurpose, TokenAlg};
use ident_testkit::{Same, seeded};
use p256::ecdsa::signature::Signer as _;
use p256::ecdsa::{Signature, SigningKey};
use p256::pkcs8::{DecodePrivateKey as _, EncodePrivateKey as _};

const ID: KeyPurpose = KeyPurpose::IdToken;
const ACCESS: KeyPurpose = KeyPurpose::AccessToken;

fn shut(what: &str, opened: Result<Vec<u8>, String>) -> Check {
    match opened {
        Err(_) => Ok(()),
        Ok(_) => Err(format!("a wrapped key opened with {what}")),
    }
}

fn generate(
    custody: &SoftCustody,
    purpose: KeyPurpose,
    entropy: &mut dyn Entropy,
) -> Result<Generated, String> {
    ok(block_on(custody.generate(
        purpose,
        TokenAlg::Es256,
        entropy,
    ))?)
}

fn signed(
    custody: &SoftCustody,
    entry: &RingEntry,
    input: &[u8],
) -> Result<Result<Vec<u8>, CustodyError>, String> {
    block_on(custody.sign(entry, input, &mut Same(0)))
}

fn signs(custody: &SoftCustody, entry: &RingEntry, jwk: &Jwk) -> Check {
    let signature = ok(signed(custody, entry, b"input")?)?;
    if verifies(jwk, b"input", &signature)? {
        Ok(())
    } else {
        Err("a signature did not verify under the published key".to_owned())
    }
}

fn refuses(custody: &SoftCustody, entry: &RingEntry, want: CustodyError) -> Check {
    assert_eq!(signed(custody, entry, b"input")?, Err(want));
    Ok(())
}

fn rewrapped(
    custody: &SoftCustody,
    entry: &RingEntry,
    entropy: &mut dyn Entropy,
) -> Result<Result<WrappedKey, CustodyError>, String> {
    block_on(custody.rewrap(entry, entropy))
}

fn relabel(wrapped: &WrappedKey, version: u32) -> WrappedKey {
    WrappedKey::new(
        KeyVersion::new(version),
        *wrapped.nonce(),
        wrapped.sealed().to_vec(),
    )
}

fn flipped(wrapped: &WrappedKey, nonce: bool, last: bool) -> WrappedKey {
    let mut parts = (*wrapped.nonce(), wrapped.sealed().to_vec());
    let bytes: &mut [u8] = if nonce { &mut parts.0 } else { &mut parts.1 };
    let byte = if last {
        bytes.last_mut()
    } else {
        bytes.first_mut()
    };
    if let Some(byte) = byte {
        *byte ^= 1;
    }
    WrappedKey::new(wrapped.kek(), parts.0, parts.1)
}

fn uniform(nonce: &[u8; 12]) -> bool {
    nonce.iter().all(|byte| Some(byte) == nonce.first())
}

fn refused_new(keks: &[(u32, u64)], want: SecretsError) -> Check {
    match custody(keks) {
        Err(e) => {
            assert_eq!(e, want, "{keks:?}");
            Ok(())
        }
        Ok(_) => Err(format!("a custody was made of {keks:?}")),
    }
}

#[test]
fn a_wrapped_key_opens_only_under_its_own_names() -> Check {
    let a = held(&[(1, 101)])?;
    let b = held(&[(1, 101), (2, 102)])?;
    let g = generate(&a, ID, &mut seeded(1))?;
    let e = entry(&g, ID)?;
    let kid = kid_of(&g)?;
    let document = open(&kek(101), &names(1, 1, 1, &kid)?, g.wrapped())?;
    assert_eq!(g.wrapped().sealed().len(), document.len() + 16);
    assert_eq!(g.wrapped().kek(), KeyVersion::new(1));
    let key = ok(SigningKey::from_pkcs8_der(&document))?;
    let again = ok(key.to_pkcs8_der())?;
    assert!(
        again.as_bytes() == document.as_slice(),
        "the opened document is not the key's own encoding"
    );
    let signature: Signature = key.sign(b"input");
    assert!(
        verifies(g.jwk(), b"input", &signature.to_bytes())?,
        "the document is not the private half of the published key"
    );

    let mut other_kid = kid.clone();
    let last = other_kid.pop().ok_or("an empty kid")?;
    other_kid.push(if last == 'A' { 'B' } else { 'A' });
    shut(
        "version 2",
        open(&kek(101), &names(2, 1, 1, &kid)?, g.wrapped()),
    )?;
    shut(
        "purpose tag 2",
        open(&kek(101), &names(1, 2, 1, &kid)?, g.wrapped()),
    )?;
    shut(
        "algorithm tag 2",
        open(&kek(101), &names(1, 1, 2, &kid)?, g.wrapped()),
    )?;
    shut(
        "another kid",
        open(&kek(101), &names(1, 1, 1, &other_kid)?, g.wrapped()),
    )?;
    shut(
        "another label",
        open(
            &kek(101),
            &names_under(b"ident/v1/kex", 1, 1, 1, &kid)?,
            g.wrapped(),
        ),
    )?;
    shut(
        "another derivation label",
        open_under(
            &derive(&kek(101), b"ident/v1/seal")?,
            &names(1, 1, 1, &kid)?,
            g.wrapped(),
        ),
    )?;

    signs(&a, &e, g.jwk())?;
    refuses(&a, &entry(&g, ACCESS)?, CustodyError::Unwrap)?;
    let g2 = generate(&a, ID, &mut seeded(2))?;
    refuses(
        &a,
        &entry_of(&g2, g.wrapped().clone(), ID)?,
        CustodyError::Unwrap,
    )?;
    for (nonce, last) in [(true, false), (false, false), (false, true)] {
        let changed = entry_of(&g, flipped(g.wrapped(), nonce, last), ID)?;
        refuses(&a, &changed, CustodyError::Unwrap)?;
    }
    let mut shorter = g.wrapped().sealed().to_vec();
    shorter.pop();
    let dropped = WrappedKey::new(g.wrapped().kek(), *g.wrapped().nonce(), shorter);
    refuses(&a, &entry_of(&g, dropped, ID)?, CustodyError::Unwrap)?;
    let empty = WrappedKey::new(g.wrapped().kek(), *g.wrapped().nonce(), Vec::new());
    refuses(&a, &entry_of(&g, empty, ID)?, CustodyError::Unwrap)?;
    refuses(
        &b,
        &entry_of(&g, relabel(g.wrapped(), 2), ID)?,
        CustodyError::Unwrap,
    )?;
    refuses(&held(&[(1, 103)])?, &e, CustodyError::Unwrap)?;
    let sealed = seal(
        &kek(101),
        &names(1, 1, 1, &kid)?,
        *g.wrapped().nonce(),
        b"not a key",
    )?;
    let not_a_key = WrappedKey::new(g.wrapped().kek(), *g.wrapped().nonce(), sealed);
    refuses(&a, &entry_of(&g, not_a_key, ID)?, CustodyError::Unwrap)?;
    signs(&a, &e, g.jwk())
}

#[test]
fn a_key_under_an_unheld_kek_signs_nothing() -> Check {
    let a = held(&[(1, 101)])?;
    let b = held(&[(1, 101), (2, 102)])?;
    let c = held(&[(2, 102)])?;
    let g = generate(&a, ID, &mut seeded(1))?;
    let e = entry(&g, ID)?;
    refuses(&c, &e, CustodyError::KekMissing)?;
    assert_eq!(
        rewrapped(&c, &e, &mut seeded(1))?,
        Err(CustodyError::KekMissing)
    );
    signs(&b, &e, g.jwk())?;
    let third = entry_of(&g, relabel(g.wrapped(), 3), ID)?;
    refuses(&b, &third, CustodyError::KekMissing)?;
    assert_eq!(
        rewrapped(&b, &third, &mut seeded(1))?,
        Err(CustodyError::KekMissing)
    );
    let empty = WrappedKey::new(KeyVersion::new(3), *g.wrapped().nonce(), Vec::new());
    refuses(&b, &entry_of(&g, empty, ID)?, CustodyError::KekMissing)?;
    let empty = WrappedKey::new(KeyVersion::new(1), *g.wrapped().nonce(), Vec::new());
    refuses(&a, &entry_of(&g, empty, ID)?, CustodyError::Unwrap)
}

#[test]
fn soft_custody_signs_es256_and_jose_verifies() -> Check {
    let a = held(&[(1, 101)])?;
    let other = generate(&a, ID, &mut seeded(4))?;
    for purpose in [ID, ACCESS] {
        let g = generate(&a, purpose, &mut seeded(3))?;
        let e = entry(&g, purpose)?;
        assert_eq!(Some(e.kid()), g.jwk().kid());
        let thumbprint = Kid::from_thumbprint(&g.jwk().thumbprint());
        assert_eq!(Some(&thumbprint), g.jwk().kid());
        assert_eq!(kid_of(&g)?.len(), 43);
        assert_eq!(g.wrapped().kek(), KeyVersion::new(1));
        let s = ok(signed(&a, &e, b"header.payload")?)?;
        assert_eq!(s.len(), 64);
        assert!(verifies(g.jwk(), b"header.payload", &s)?);
        assert!(!verifies(g.jwk(), b"header.payloae", &s)?);
        let mut broken = s.clone();
        if let Some(byte) = broken.last_mut() {
            *byte ^= 1;
        }
        assert!(!verifies(g.jwk(), b"header.payload", &broken)?);
        assert!(!verifies(other.jwk(), b"header.payload", &s)?);
        let empty = ok(signed(&a, &e, b"")?)?;
        assert!(verifies(g.jwk(), b"", &empty)?);
        let again = ok(block_on(a.sign(&e, b"header.payload", &mut Same(255)))?)?;
        assert_eq!(again, s);
    }
    for byte in [255, 0] {
        match block_on(a.generate(ID, TokenAlg::Es256, &mut Same(byte)))? {
            Err(e) => assert_eq!(e, CustodyError::Runtime, "{byte}"),
            Ok(_) => return Err(format!("a draw of {byte} made a key")),
        }
    }
    Ok(())
}

#[test]
fn the_highest_held_version_wraps_and_each_opens_its_own() -> Check {
    refused_new(&[], SecretsError::Missing)?;
    refused_new(&[(1, 101), (2, 102), (3, 103)], SecretsError::TooMany)?;
    refused_new(&[(0, 101)], SecretsError::Malformed)?;
    refused_new(&[(0, 101), (2, 102)], SecretsError::Malformed)?;
    refused_new(&[(4, 101), (4, 102)], SecretsError::Malformed)?;
    refused_new(&[(0, 101), (0, 101), (7, 102)], SecretsError::TooMany)?;
    for keks in [[(1, 101), (5, 105)], [(5, 105), (1, 101)]] {
        let both = held(&keks)?;
        let g = generate(&both, ID, &mut seeded(1))?;
        assert_eq!(g.wrapped().kek(), KeyVersion::new(5));
        let kid = kid_of(&g)?;
        open(&kek(105), &names(5, 1, 1, &kid)?, g.wrapped())?;
        signs(&both, &entry(&g, ID)?, g.jwk())?;
    }
    let a = held(&[(1, 101)])?;
    let b = held(&[(1, 101), (2, 102)])?;
    let old = generate(&a, ID, &mut seeded(2))?;
    assert_eq!(old.wrapped().kek(), KeyVersion::new(1));
    signs(&b, &entry(&old, ID)?, old.jwk())?;
    let new = generate(&b, ID, &mut seeded(3))?;
    assert_eq!(new.wrapped().kek(), KeyVersion::new(2));
    let kid = kid_of(&new)?;
    open(&kek(102), &names(2, 1, 1, &kid)?, new.wrapped())?;
    shut(
        "the other key-encryption key",
        open(&kek(101), &names(2, 1, 1, &kid)?, new.wrapped()),
    )?;
    shut(
        "the other version",
        open(&kek(102), &names(1, 1, 1, &kid)?, new.wrapped()),
    )
}

#[test]
fn a_rewrap_moves_a_key_to_the_current_version() -> Check {
    let a = held(&[(1, 101)])?;
    let b = held(&[(1, 101), (2, 102)])?;
    let c = held(&[(2, 102)])?;
    let g = generate(&a, ID, &mut seeded(5))?;
    let e = entry(&g, ID)?;
    let kid = kid_of(&g)?;
    let d1 = open(&kek(101), &names(1, 1, 1, &kid)?, g.wrapped())?;
    let w = ok(rewrapped(&b, &e, &mut seeded(6))?)?;
    assert_eq!(w.kek(), KeyVersion::new(2));
    assert_ne!(w.nonce(), g.wrapped().nonce());
    assert_ne!(w.sealed(), g.wrapped().sealed());
    assert_eq!(w.sealed().len(), g.wrapped().sealed().len());
    let d2 = open(&kek(102), &names(2, 1, 1, &kid)?, &w)?;
    assert!(d2 == d1, "the re-wrapped document is not the entry's");
    shut(
        "the old version",
        open(&kek(101), &names(1, 1, 1, &kid)?, &w),
    )?;
    let e2 = entry_of(&g, w.clone(), ID)?;
    signs(&c, &e2, g.jwk())?;
    refuses(&a, &e2, CustodyError::KekMissing)?;
    assert!(e.wrapped() == g.wrapped(), "the entry changed");
    signs(&a, &e, g.jwk())?;
    let w2 = ok(rewrapped(&b, &e2, &mut seeded(7))?)?;
    assert_eq!(w2.kek(), KeyVersion::new(2));
    assert_ne!(w2.nonce(), w.nonce());
    let d3 = open(&kek(102), &names(2, 1, 1, &kid)?, &w2)?;
    assert!(d3 == d1, "the second re-wrap changed the document");

    let ga = generate(&a, ACCESS, &mut seeded(8))?;
    let kid_a = kid_of(&ga)?;
    let wa = ok(rewrapped(&b, &entry(&ga, ACCESS)?, &mut seeded(9))?)?;
    open(&kek(102), &names(2, 2, 1, &kid_a)?, &wa)?;
    shut(
        "the other purpose",
        open(&kek(102), &names(2, 1, 1, &kid_a)?, &wa),
    )?;
    assert_eq!(
        rewrapped(
            &b,
            &entry_of(&g, flipped(g.wrapped(), false, true), ID)?,
            &mut seeded(1)
        )?,
        Err(CustodyError::Unwrap)
    );
    assert_eq!(
        rewrapped(&b, &entry(&g, ACCESS)?, &mut seeded(1))?,
        Err(CustodyError::Unwrap)
    );
    Ok(())
}

#[test]
fn each_wrap_draws_its_nonce_from_the_shells_entropy() -> Check {
    let a = held(&[(1, 101)])?;
    let b = held(&[(1, 101), (2, 102)])?;
    let mut shell = seeded(8);
    let keys = [
        generate(&a, ID, &mut shell)?,
        generate(&a, ID, &mut shell)?,
        generate(&a, ID, &mut shell)?,
    ];
    let mut seen = Vec::new();
    for key in &keys {
        assert!(
            !uniform(key.wrapped().nonce()),
            "a nonce of one repeated byte"
        );
        seen.push((kid_of(key)?, *key.wrapped().nonce()));
    }
    for (first, rest) in [(0, [1, 2]), (1, [0, 2])] {
        for second in rest {
            assert_ne!(
                seen.get(first).map(|s| &s.0),
                seen.get(second).map(|s| &s.0)
            );
            assert_ne!(seen.get(first).map(|s| s.1), seen.get(second).map(|s| s.1));
        }
    }

    let g = generate(&a, ID, &mut seeded(10))?;
    let e = entry(&g, ID)?;
    let mut shell = seeded(9);
    let wraps = [
        ok(rewrapped(&b, &e, &mut shell)?)?,
        ok(rewrapped(&b, &e, &mut shell)?)?,
        ok(rewrapped(&b, &e, &mut shell)?)?,
    ];
    for (i, wrap) in wraps.iter().enumerate() {
        assert_ne!(wrap.nonce(), g.wrapped().nonce());
        assert!(!uniform(wrap.nonce()), "a nonce of one repeated byte");
        for other in wraps.iter().skip(i + 1) {
            assert_ne!(wrap.nonce(), other.nonce());
            assert_ne!(wrap.sealed(), other.sealed());
        }
    }

    let twin = held(&[(1, 101)])?;
    let again = generate(&a, ID, &mut seeded(10))?;
    let from_twin = generate(&twin, ID, &mut seeded(10))?;
    for other in [&again, &from_twin] {
        assert_eq!(kid_of(other)?, kid_of(&g)?);
        assert_eq!(other.wrapped().nonce(), g.wrapped().nonce());
        assert_eq!(other.wrapped(), g.wrapped());
    }
    let different = generate(&a, ID, &mut seeded(11))?;
    assert_ne!(kid_of(&different)?, kid_of(&g)?);
    assert_ne!(different.wrapped().nonce(), g.wrapped().nonce());
    let first = ok(rewrapped(&b, &e, &mut seeded(12))?)?;
    let second = ok(rewrapped(&b, &e, &mut seeded(12))?)?;
    assert_eq!(first, second);
    Ok(())
}
