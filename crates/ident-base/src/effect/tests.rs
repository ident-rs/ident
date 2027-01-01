use super::{Builder, Conflict, Effect, Failure, Guard, MAX_EFFECT_SIZE, Pending};
use crate::testing::{Fill, kind};
use crate::{ErrorKind, Row, Scope, StoreKey, UnixTime, Version};
use alloc::format;
use alloc::vec::Vec;
use sha2::{Digest as _, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum K {
    G(u8),
    S(u8),
}

impl StoreKey for K {
    fn scope(&self) -> Scope {
        match self {
            K::G(_) => Scope::Global,
            K::S(_) => Scope::Subject,
        }
    }
}

fn builder(e: &mut Fill) -> Builder<K, u8> {
    Effect::builder(e)
}

fn row(v: u64) -> Row<u8> {
    Row::new(0, Version::new(v))
}

fn absent(e: &mut Fill, keys: impl IntoIterator<Item = u8>) -> Result<Effect<K, u8>, crate::Error> {
    keys.into_iter()
        .fold(builder(e), |b, n| b.expect_absent(K::G(n)))
        .build()
}

#[test]
fn overlap_in_builder() {
    let b = builder(&mut Fill(0))
        .create(K::G(1), 1, None)
        .expect_absent(K::G(1))
        .create(K::G(2), 2, None);
    assert_eq!(kind(b.build()), Some(ErrorKind::Overlap));
}

#[test]
fn overlap_in_merge() -> Result<(), crate::Error> {
    let e = &mut Fill(0);
    assert_eq!(
        kind(absent(e, [1, 2])?.merge(absent(e, [2, 3])?)),
        Some(ErrorKind::Overlap)
    );
    let merged = absent(e, [1])?.merge(absent(e, [2])?)?;
    assert_eq!(
        merged.guards().collect::<Vec<_>>(),
        [Guard::Absent(&K::G(1)), Guard::Absent(&K::G(2))]
    );
    Ok(())
}

#[test]
fn overlap_in_lift() -> Result<(), crate::Error> {
    let e = &mut Fill(0);
    assert_eq!(
        kind(absent(e, [1, 2])?.lift(|_| K::G(9), |r| r)),
        Some(ErrorKind::Overlap)
    );
    let lifted = absent(e, [1, 2])?.lift(|k| if k == K::G(1) { K::G(7) } else { k }, |r| r)?;
    assert_eq!(
        lifted.guards().map(|g| **g.key()).collect::<Vec<_>>(),
        [K::G(2), K::G(7)]
    );
    Ok(())
}

#[test]
fn scope_changed_in_lift() -> Result<(), crate::Error> {
    let e = &mut Fill(0);
    let to_subject = |k| match k {
        K::G(n) | K::S(n) => K::S(n),
    };
    assert_eq!(
        kind(absent(e, [1])?.lift(to_subject, |r| r)),
        Some(ErrorKind::ScopeChanged)
    );
    let lifted = builder(e)
        .create(K::S(1), 4, Some(UnixTime::new(9)))
        .build()?
        .lift(to_subject, u16::from)?;
    assert_eq!(
        lifted.puts().collect::<Vec<_>>(),
        [(&K::S(1), &4u16, Some(UnixTime::new(9)))]
    );
    Ok(())
}

#[test]
fn clone_is_the_same_effect() -> Result<(), crate::Error> {
    let seen = row(4);
    let e = builder(&mut Fill(0))
        .create(K::G(1), 1, Some(UnixTime::new(3)))
        .update(K::G(2), &seen, 2, None)
        .consume(K::S(3))
        .delete(K::G(4), &seen)
        .build()?;
    let copy = e.clone();
    assert_eq!(copy.id(), e.id());
    assert_eq!(
        copy.guards().collect::<Vec<_>>(),
        e.guards().collect::<Vec<_>>()
    );
    assert_eq!(
        copy.puts().collect::<Vec<_>>(),
        e.puts().collect::<Vec<_>>()
    );
    assert_eq!(
        copy.deletes().collect::<Vec<_>>(),
        e.deletes().collect::<Vec<_>>()
    );
    assert_eq!(format!("{copy:?}"), format!("{e:?}"));
    assert_eq!(e.puts().count(), 2);
    assert_eq!(e.deletes().count(), 2);
    let other = builder(&mut Fill(7))
        .create(K::G(1), 1, Some(UnixTime::new(3)))
        .build()?;
    assert_ne!(other.id(), e.id());
    let lifted = e.lift(|k| k, u16::from)?;
    assert_eq!(lifted.id(), copy.id());
    assert_eq!(copy.puts().count(), 2);
    Ok(())
}

#[test]
fn single_ops_are_the_builder_ops() -> Result<(), crate::Error> {
    let (seen, e) = (row(4), &mut Fill(0));
    let pairs = [
        (
            Effect::created(e, K::G(1), 1, Some(UnixTime::new(3))),
            builder(&mut Fill(0)).create(K::G(1), 1, Some(UnixTime::new(3))),
        ),
        (
            Effect::updated(e, K::G(2), &seen, 2, None),
            builder(&mut Fill(1)).update(K::G(2), &seen, 2, None),
        ),
        (
            Effect::consumed(e, K::G(3)),
            builder(&mut Fill(2)).consume(K::G(3)),
        ),
        (
            Effect::deleted(e, K::G(4), &seen),
            builder(&mut Fill(3)).delete(K::G(4), &seen),
        ),
    ];
    for (single, built) in pairs {
        assert_eq!(format!("{single:?}"), format!("{:?}", built.build()?));
    }
    Ok(())
}

#[test]
fn empty_build() {
    assert_eq!(kind(builder(&mut Fill(0)).build()), Some(ErrorKind::Empty));
}

#[test]
fn size_bound() -> Result<(), crate::Error> {
    assert_eq!(MAX_EFFECT_SIZE, 512);
    let e = &mut Fill(0);
    let creates = |e: &mut Fill| (0..=255).fold(builder(e), |b, n| b.create(K::G(n), n, None));
    assert_eq!(creates(e).build()?.puts().count(), 256);
    let b = creates(e).expect_absent(K::S(0));
    assert_eq!(kind(b.build()), Some(ErrorKind::TooLarge));
    let b = builder(e)
        .delete(K::G(0), &row(1))
        .consume(K::G(1))
        .update(K::G(2), &row(1), 0, None);
    let b = (3..=255).fold(b, |b, n| b.expect(K::G(n), &row(1)));
    let b = (0..253).fold(b, |b, n| b.expect(K::S(n), &row(1)));
    let built = b.build()?;
    assert_eq!((built.puts().count(), built.deletes().count()), (1, 2));
    assert_eq!(built.guards().count(), 509);
    let most = |e: &mut Fill| {
        (0..=255)
            .fold(builder(e), |b, n| b.create(K::S(n), n, None))
            .build()
    };
    let half = |e: &mut Fill| {
        (0..128)
            .fold(builder(e), |b, n| b.create(K::S(n), n, None))
            .build()
    };
    let merged = half(e)?.merge(absent(e, 0..=255)?)?;
    assert_eq!(merged.guards().count(), 384);
    assert_eq!(
        kind(most(e)?.merge(absent(e, [0])?)),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(kind(most(e)?.merge(half(e)?)), Some(ErrorKind::TooLarge));
    Ok(())
}

#[test]
fn oversize_builder_stops_growing() {
    let b = (0..=255).fold(builder(&mut Fill(0)), |b, n| {
        b.create(K::G(n), n, None).create(K::S(n), n, None)
    });
    assert_eq!((b.ops.len(), b.size), (256, 514));
    assert_eq!(kind(b.build()), Some(ErrorKind::TooLarge));
    let b = builder(&mut Fill(0))
        .expect_absent(K::G(0))
        .expect_absent(K::G(0));
    let b = (1..=255).fold(b, |b, n| b.expect_absent(K::G(n)));
    assert_eq!(b.ops.len(), 1);
    assert_eq!(kind(b.build()), Some(ErrorKind::Overlap));
}

#[test]
fn domain_of_keys() -> Result<(), crate::Error> {
    let e = &mut Fill(0);
    let two = absent(e, [1, 2])?;
    assert_eq!(two.domain(|_| 'a')?, 'a');
    assert_eq!(kind(two.domain(|k| *k)), Some(ErrorKind::SpansDomains));
    assert_eq!(absent(e, [5])?.domain(|k| *k)?, K::G(5));
    let third_differs = absent(e, [1, 2, 3])?.domain(|k| u8::from(*k == K::G(3)));
    assert_eq!(kind(third_differs), Some(ErrorKind::SpansDomains));
    Ok(())
}

#[test]
fn settle_by_receipt() -> Result<(), crate::Error> {
    let e = &mut Fill(0);
    let mine = Pending::new(7, absent(e, [1])?);
    let other = absent(e, [1])?;
    assert_eq!(other.host_applied().effect_id(), other.id());
    assert_ne!(other.host_applied().effect_id(), mine.effect().id());
    assert_eq!(
        kind(mine.settle(other.host_applied())),
        Some(ErrorKind::WrongReceipt)
    );
    let mine = Pending::new(7, absent(e, [1])?);
    let receipt = mine.effect().host_applied();
    assert_eq!(mine.settle(receipt)?, 7);
    Ok(())
}

#[test]
fn ids() -> Result<(), crate::Error> {
    let e = &mut Fill(4);
    let a = absent(e, [1])?;
    assert_eq!(a.id().as_bytes(), &[5; 16]);
    let b = absent(e, [2])?;
    let want = Sha256::new()
        .chain_update([5; 16])
        .chain_update([6; 16])
        .finalize();
    let merged = a.merge(b)?;
    assert_eq!(merged.id().as_bytes()[..], want[..16]);
    let id = merged.id();
    assert_eq!(merged.lift(|k| k, |r| r)?.id(), id);
    Ok(())
}

#[test]
fn check_names_each_failure() -> Result<(), crate::Error> {
    let effect = builder(&mut Fill(0))
        .consume(K::G(1))
        .update(K::G(2), &row(1), 0, None)
        .expect_absent(K::G(3))
        .expect(K::G(4), &row(1))
        .delete(K::G(5), &row(1))
        .create(K::G(6), 0, None)
        .build()?;
    let held = |k: &K| match k {
        K::G(3) | K::G(6) => None,
        _ => Some(Version::new(1)),
    };
    assert_eq!(effect.check(held), Ok(()));
    let broken = |k: &K| match k {
        K::G(1) | K::G(5) => None,
        K::G(2) => Some(Version::new(2)),
        K::G(3) => Some(Version::new(0)),
        K::G(4) => Some(Version::new(1)),
        _ => None,
    };
    let mut want = Conflict::new(K::G(1), Failure::Missing);
    want.push(K::G(2), Failure::Changed)
        .push(K::G(3), Failure::Present)
        .push(K::G(5), Failure::Missing);
    assert_eq!(effect.check(broken), Err(want.clone()));
    assert_eq!(want.failures().len(), 4);
    Ok(())
}

#[test]
fn views() -> Result<(), crate::Error> {
    let e = builder(&mut Fill(0))
        .create(K::G(1), 10, Some(UnixTime::new(3)))
        .update(K::G(2), &row(4), 20, Some(UnixTime::new(8)))
        .consume(K::G(3))
        .delete(K::G(4), &row(5))
        .expect(K::G(5), &row(6))
        .expect_absent(K::G(6))
        .build()?;
    let v = Version::new;
    assert_eq!(
        e.guards().collect::<Vec<_>>(),
        [
            Guard::Absent(&K::G(1)),
            Guard::Unchanged(&K::G(2), v(4)),
            Guard::Consume(&K::G(3)),
            Guard::Unchanged(&K::G(4), v(5)),
            Guard::Unchanged(&K::G(5), v(6)),
            Guard::Absent(&K::G(6)),
        ]
    );
    assert_eq!(
        e.puts().collect::<Vec<_>>(),
        [
            (&K::G(1), &10, Some(UnixTime::new(3))),
            (&K::G(2), &20, Some(UnixTime::new(8)))
        ]
    );
    assert_eq!(e.deletes().collect::<Vec<_>>(), [&K::G(3), &K::G(4)]);
    Ok(())
}

#[test]
fn seen_rows_of_any_type() -> Result<(), crate::Error> {
    let typed = Row::new("credential", Version::new(3));
    let e = builder(&mut Fill(0))
        .update(K::G(1), &typed, 1, None)
        .delete(K::G(2), &typed)
        .expect(K::G(3), &typed)
        .build()?;
    let v = Version::new(3);
    assert_eq!(
        e.guards().collect::<Vec<_>>(),
        [
            Guard::Unchanged(&K::G(1), v),
            Guard::Unchanged(&K::G(2), v),
            Guard::Unchanged(&K::G(3), v),
        ]
    );
    Ok(())
}

#[test]
fn pending_combinators() -> Result<(), crate::Error> {
    let e = &mut Fill(0);
    let a = Pending::new(1u8, absent(e, [1])?);
    let b = Pending::new('b', absent(e, [2])?);
    let lifted = a.join(b)?.lift(|k| k, |r| r)?;
    assert_eq!(lifted.effect().guards().count(), 2);
    let receipt = lifted.effect().host_applied();
    assert_eq!(lifted.settle(receipt)?, (1, 'b'));
    let clash = Pending::new(1u8, absent(e, [1])?).join(Pending::new(2u8, absent(e, [1])?));
    assert_eq!(kind(clash), Some(ErrorKind::Overlap));
    assert_eq!(
        kind(Pending::new(1u8, absent(e, [1, 2])?).lift(|_| K::G(0), |r| r)),
        Some(ErrorKind::Overlap)
    );
    Ok(())
}

#[test]
fn pending_debug_shows_only_the_effect_id() -> Result<(), crate::Error> {
    let p = Pending::new("session granted", absent(&mut Fill(2), [1])?);
    assert_eq!(
        format!("{p:?}"),
        format!("Pending {{ effect: {:?}, .. }}", p.effect().id())
    );
    Ok(())
}
