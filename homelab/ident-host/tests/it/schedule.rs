use crate::common;

use common::ring::{jwk, jwk_text, thumbprint_kid, wrapped};
use common::{Check, at, ok};
use ident_accounts::KeyVersion;
use ident_host::{
    Asked, Generated, MAX_RING, Plan, ROTATE_SECS, Ring, RingEntry, RingError, WrappedKey,
};
use ident_jose::{Jwk, Kid};
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};

const ID: (KeyPurpose, TokenAlg) = (KeyPurpose::IdToken, TokenAlg::Es256);
const ACCESS: (KeyPurpose, TokenAlg) = (KeyPurpose::AccessToken, TokenAlg::Es256);
const NO_PAIRS: [(KeyPurpose, TokenAlg); 0] = [];
const NO_KIDS: [Kid; 0] = [];

fn entry(
    seed: u8,
    purpose: KeyPurpose,
    lead: KeyLead,
    published: u64,
) -> Result<RingEntry, String> {
    ok(RingEntry::new(
        Generated::new(jwk(seed)?, wrapped(1)),
        purpose,
        TokenAlg::Es256,
        lead,
        at(published),
    ))
}

fn signing(seed: u8, purpose: KeyPurpose, signs_from: u64) -> Result<RingEntry, String> {
    let published = signs_from
        .checked_sub(604_800)
        .ok_or("signs_from under one lead")?;
    entry(seed, purpose, KeyLead::Standard, published)
}

fn ring(entries: Vec<RingEntry>) -> Result<Ring, String> {
    ok(Ring::new(1, entries))
}

fn kid_of(entry: &RingEntry) -> Kid {
    entry.kid().clone()
}

fn trio() -> Result<(RingEntry, RingEntry, RingEntry), String> {
    Ok((
        entry(1, KeyPurpose::IdToken, KeyLead::Emergency, 1_000_000)?,
        signing(2, KeyPurpose::IdToken, 1_614_800)?,
        entry(3, KeyPurpose::IdToken, KeyLead::Emergency, 1_100_000)?,
    ))
}

fn publish_at(ring: &Ring, secs: u64) -> Vec<(KeyPurpose, TokenAlg)> {
    ring.plan(at(secs), &Asked::UNKNOWN).publish().to_vec()
}

fn remove_at(ring: &Ring, secs: u64) -> Vec<Kid> {
    ring.plan(at(secs), &Asked::UNKNOWN).remove().to_vec()
}

#[test]
fn next_is_published_one_lead_before_rotation() -> Check {
    let first = ring(vec![signing(1, KeyPurpose::IdToken, 1_604_800)?])?;
    let before = first.plan(at(8_775_999), &Asked::UNKNOWN);
    assert!(before.is_empty());
    assert_eq!(before.publish(), NO_PAIRS);
    assert_eq!(before.remove(), NO_KIDS);
    let due = first.plan(at(8_776_000), &Asked::UNKNOWN);
    assert_eq!(due.publish(), [ID]);
    assert_eq!(due.remove(), NO_KIDS);
    assert!(!due.is_empty());
    let successor = entry(2, KeyPurpose::IdToken, KeyLead::Standard, 8_776_000)?;
    assert_eq!(successor.public().signs_from(), at(9_380_800));
    assert_eq!(successor.public().signs_from(), at(1_604_800 + ROTATE_SECS));
    let both = ring(vec![signing(1, KeyPurpose::IdToken, 1_604_800)?, successor])?;
    for secs in [8_776_000, 9_380_800, 16_551_999] {
        assert_eq!(publish_at(&both, secs), NO_PAIRS, "{secs}");
    }
    assert_eq!(publish_at(&both, 16_552_000), [ID]);
    assert_eq!(publish_at(&first, 20_000_000), [ID]);
    let two = ring(vec![
        signing(3, KeyPurpose::AccessToken, 2_000_000)?,
        signing(1, KeyPurpose::IdToken, 1_604_800)?,
    ])?;
    assert_eq!(publish_at(&two, 8_776_000), [ID]);
    assert_eq!(publish_at(&two, 9_171_199), [ID]);
    assert_eq!(publish_at(&two, 9_171_200), [ACCESS, ID]);
    Ok(())
}

#[test]
fn a_superseded_key_leaves_after_its_tokens_and_caches() -> Check {
    let (first, next, early) = trio()?;
    let (k, n, e) = (kid_of(&first), kid_of(&next), kid_of(&early));
    let all = ring(vec![first, next, early])?;
    assert_eq!(remove_at(&all, 1_188_799), NO_KIDS);
    assert_eq!(remove_at(&all, 1_188_800), std::slice::from_ref(&k));
    assert!(!all.plan(at(1_188_800), &Asked::UNKNOWN).is_empty());
    assert_eq!(remove_at(&all, 1_702_399), std::slice::from_ref(&k));
    assert_eq!(remove_at(&all, 1_702_400), [k.clone(), e.clone()]);
    assert!(!remove_at(&all, u64::MAX).contains(&n));
    let pair = ring(vec![
        entry(1, KeyPurpose::IdToken, KeyLead::Emergency, 1_000_000)?,
        signing(2, KeyPurpose::IdToken, 1_614_800)?,
    ])?;
    assert_eq!(remove_at(&pair, 1_702_399), NO_KIDS);
    assert_eq!(remove_at(&pair, 1_702_400), [k]);
    assert_eq!(remove_at(&pair, 1_614_800), NO_KIDS);
    let other = ring(vec![
        signing(1, KeyPurpose::IdToken, 1_604_800)?,
        signing(4, KeyPurpose::AccessToken, 5_000_000)?,
    ])?;
    assert_eq!(remove_at(&other, u64::MAX), NO_KIDS);
    let equal = ring(vec![
        signing(1, KeyPurpose::IdToken, 1_604_800)?,
        signing(2, KeyPurpose::IdToken, 1_604_800)?,
    ])?;
    assert_eq!(remove_at(&equal, u64::MAX), NO_KIDS);
    Ok(())
}

#[test]
fn the_schedule_never_publishes_into_an_empty_pair() -> Check {
    let empty = ok(Ring::new(0, vec![]))?;
    for secs in [0, 8_776_000, u64::MAX] {
        let plan = empty.plan(at(secs), &Asked::UNKNOWN);
        assert!(plan.is_empty(), "{secs}");
        assert_eq!(plan.publish(), NO_PAIRS, "{secs}");
        assert_eq!(plan.remove(), NO_KIDS, "{secs}");
    }
    let one = ring(vec![signing(1, KeyPurpose::IdToken, 1_604_800)?])?;
    for secs in [8_776_000, u64::MAX - 1, u64::MAX] {
        assert_eq!(publish_at(&one, secs), [ID], "{secs}");
    }
    Ok(())
}

#[test]
fn a_plan_applied_plans_nothing() -> Check {
    let (first, next, early) = trio()?;
    let (k, e) = (kid_of(&first), kid_of(&early));
    let before = ring(vec![first, next.clone(), early])?;
    let now = at(8_786_000);
    let plan = before.plan(now, &Asked::UNKNOWN);
    assert_eq!(plan.publish(), [ID]);
    assert_eq!(plan.remove(), [k, e]);
    let applied = Ring::new(
        1,
        vec![
            next.clone(),
            entry(5, KeyPurpose::IdToken, KeyLead::Standard, 8_786_000)?,
        ],
    );
    let applied = ok(applied)?;
    let after = applied.plan(now, &Asked::UNKNOWN);
    assert!(after.is_empty());
    assert_eq!(after.publish(), NO_PAIRS);
    assert_eq!(after.remove(), NO_KIDS);
    let again = ok(Ring::new(
        1,
        vec![
            next,
            entry(5, KeyPurpose::IdToken, KeyLead::Standard, 8_786_000)?,
        ],
    ))?;
    assert_eq!(after, again.plan(now, &Asked::UNKNOWN));
    assert_eq!(plan, before.clone().plan(now, &Asked::UNKNOWN));
    assert_ne!(plan, before.plan(at(1_188_799), &Asked::UNKNOWN));
    Ok(())
}

#[test]
fn the_ring_never_exceeds_max_ring() -> Check {
    assert_eq!(MAX_RING, 24);
    let many = |count: u8| -> Result<Vec<RingEntry>, String> {
        (1..=count)
            .map(|seed| {
                let purpose = if seed % 2 == 0 {
                    KeyPurpose::IdToken
                } else {
                    KeyPurpose::AccessToken
                };
                entry(seed, purpose, KeyLead::Standard, 0)
            })
            .collect()
    };
    let full = many(24)?;
    let kids: Vec<Kid> = full.iter().map(kid_of).collect();
    let built = ok(Ring::new(7, full))?;
    assert_eq!(built.head(), 7);
    assert_eq!(built.entries().len(), 24);
    let named: Vec<Kid> = built.entries().iter().map(kid_of).collect();
    assert_eq!(named, kids);
    assert_eq!(Ring::new(7, many(25)?), Err(RingError::TooLarge));
    let twice = vec![
        entry(1, KeyPurpose::IdToken, KeyLead::Standard, 0)?,
        entry(1, KeyPurpose::AccessToken, KeyLead::Standard, 0)?,
    ];
    assert_eq!(Ring::new(7, twice), Err(RingError::Duplicate));
    let mut over = many(24)?;
    over.push(entry(1, KeyPurpose::IdToken, KeyLead::Standard, 0)?);
    assert_eq!(over.len(), 25);
    assert_eq!(Ring::new(7, over), Err(RingError::TooLarge));
    let two = ring_at(u64::MAX, many(2)?)?;
    assert_eq!(two.head(), u64::MAX);
    Ok(())
}

fn ring_at(head: u64, entries: Vec<RingEntry>) -> Result<Ring, String> {
    ok(Ring::new(head, entries))
}

#[test]
fn an_entry_is_its_published_key_and_its_wrapped_half() -> Check {
    let given = WrappedKey::new(KeyVersion::new(7), [0xA5; 12], vec![0xC3; 48]);
    assert_eq!(given.kek(), KeyVersion::new(7));
    assert_eq!(given.nonce(), &[0xA5; 12]);
    assert_eq!(given.sealed(), [0xC3; 48]);
    let kid = thumbprint_kid(1)?;
    let generated = Generated::new(jwk(1)?, given.clone());
    assert_eq!(generated.wrapped(), &given);
    assert_eq!(generated.jwk().kid().map(Kid::as_str), Some(kid.as_str()));
    let made = ok(RingEntry::new(
        generated.clone(),
        KeyPurpose::AccessToken,
        TokenAlg::Es256,
        KeyLead::Emergency,
        at(1_000_000),
    ))?;
    assert_eq!(made.kid().as_str(), kid);
    assert_eq!(made.purpose(), KeyPurpose::AccessToken);
    assert_eq!(made.alg(), TokenAlg::Es256);
    assert_eq!(made.kek(), KeyVersion::new(7));
    assert_eq!(made.wrapped(), &given);
    assert_eq!(made.public().signs_from(), at(1_001_200));
    assert_eq!(made.public().kid(), made.kid());
    let standard = ok(RingEntry::new(
        generated.clone(),
        KeyPurpose::AccessToken,
        TokenAlg::Es256,
        KeyLead::Standard,
        at(1_000_000),
    ))?;
    assert_eq!(standard.public().signs_from(), at(1_604_800));
    for alg in [TokenAlg::Rs256, TokenAlg::MlDsa65] {
        let refused = RingEntry::new(
            generated.clone(),
            KeyPurpose::AccessToken,
            alg,
            KeyLead::Standard,
            at(0),
        );
        assert_eq!(refused, Err(RingError::Key), "{alg:?}");
    }
    for (name, kid_text, usage) in [
        ("kid", Some("not-the-thumbprint"), "sig"),
        ("use", Some(kid.as_str()), "enc"),
    ] {
        let text = jwk_text(1, kid_text, usage)?;
        let bad = ok(Jwk::decode(text.as_bytes()))?;
        let refused = RingEntry::new(
            Generated::new(bad, given.clone()),
            KeyPurpose::AccessToken,
            TokenAlg::Es256,
            KeyLead::Standard,
            at(0),
        );
        assert_eq!(refused, Err(RingError::Key), "{name}");
    }
    Ok(())
}

#[test]
fn a_wrapped_key_debug_names_its_version_only() -> Check {
    assert_eq!(
        format!("{:?}", wrapped(7)),
        format!("WrappedKey {{ kek: {:?}, .. }}", KeyVersion::new(7))
    );
    let generated = Generated::new(jwk(1)?, wrapped(7));
    let made = ok(RingEntry::new(
        generated.clone(),
        KeyPurpose::IdToken,
        TokenAlg::Es256,
        KeyLead::Standard,
        at(0),
    ))?;
    let held = ring(vec![made.clone()])?;
    let (first, next, _) = trio()?;
    let plan: Plan = ring(vec![first, next])?.plan(at(8_786_000), &Asked::UNKNOWN);
    assert_eq!(plan.publish(), [ID]);
    assert_eq!(plan.remove().len(), 1);
    let texts = [
        format!("{:?}", wrapped(7)),
        format!("{:#?}", wrapped(7)),
        format!("{generated:?}"),
        format!("{generated:#?}"),
        format!("{made:?}"),
        format!("{made:#?}"),
        format!("{held:?}"),
        format!("{held:#?}"),
        format!("{plan:?}"),
        format!("{plan:#?}"),
    ];
    for text in &texts {
        let squeezed: String = text.split_whitespace().collect();
        for run in ["165, 165", "195, 195"] {
            assert!(!text.contains(run), "{run}");
        }
        for run in ["165,165", "195,195"] {
            assert!(!squeezed.contains(run), "{run}");
        }
    }
    for text in texts.iter().take(8) {
        assert!(text.contains("kek"));
    }
    Ok(())
}
