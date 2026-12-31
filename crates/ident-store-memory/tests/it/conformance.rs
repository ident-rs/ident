use std::fmt::Debug;

use ident_base::{
    Codec, Effect, Purge, Scope, ServeError, Slot, Store, StoreKey, UnixTime, Version,
};
use ident_store_memory::{Fault, MemStore};
use ident_testkit::{Framed, list_conformance, seeded, store_conformance};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct K(u8);

impl StoreKey for K {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl Codec for K {
    fn encode(&self) -> Vec<u8> {
        vec![self.0]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [b] => Some(Self(*b)),
            _ => None,
        }
    }
}

#[test]
fn memstore() {
    store_conformance(MemStore::<K, u16>::new, K, u16::from);
}

#[test]
fn memstore_through_frames() {
    store_conformance(
        || Framed::new(MemStore::<K, Vec<u8>>::new()),
        K,
        |n| vec![n, n.wrapping_add(1)],
    );
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Down(std::cmp::Reverse<u8>);

impl StoreKey for Down {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl Codec for Down {
    fn encode(&self) -> Vec<u8> {
        vec![self.0.0]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        K::decode(bytes).map(|K(n)| Self(std::cmp::Reverse(n)))
    }
}

#[test]
fn a_walk_gives_every_row() {
    list_conformance(MemStore::new, K);
    list_conformance(|| Framed::new(MemStore::new()), K);
    list_conformance(
        || Framed::new(MemStore::new()),
        |n| Down(std::cmp::Reverse(n)),
    );
}

const NOW: UnixTime = UnixTime::new(1_000);

fn version_of<S: Store<K, Vec<u8>>>(s: &mut S, key: u8) -> Result<Option<Version>, String>
where
    S::Error: Debug,
{
    let rows = s.load(&[K(key)], NOW).map_err(|e| format!("load: {e:?}"))?;
    match rows.get(&K(key)) {
        Some(Slot::Row(row)) => Ok(Some(row.version())),
        Some(Slot::Absent) => Ok(None),
        other => Err(format!("load of K({key}) gave {other:?}")),
    }
}

fn applied<S: Store<K, Vec<u8>>>(s: &mut S, effect: &Effect<K, Vec<u8>>) -> Result<(), String>
where
    S::Error: Debug,
{
    match s.apply(effect, NOW) {
        Ok(Ok(receipt)) if receipt.effect_id() == effect.id() => Ok(()),
        other => Err(format!("apply gave {other:?}")),
    }
}

fn purge_case<S>(mut s: S, reused: S::Error) -> Result<(), String>
where
    S: Store<K, Vec<u8>> + Purge<K, Vec<u8>>,
    S::Error: Debug + PartialEq,
{
    let a = Effect::created(&mut seeded(3), K(1), vec![1], None);
    let b = Effect::created(&mut seeded(4), K(2), vec![2], None);
    let live = Effect::created(&mut seeded(5), K(3), vec![3], Some(UnixTime::new(9_000)));
    for effect in [&a, &b, &live] {
        applied(&mut s, effect)?;
    }
    let before = [
        version_of(&mut s, 1)?,
        version_of(&mut s, 2)?,
        version_of(&mut s, 3)?,
    ];
    assert!(
        before.iter().all(Option::is_some),
        "the three rows are live: {before:?}"
    );

    s.purge().map_err(|e| format!("purge: {e:?}"))?;
    for key in [1, 2, 3] {
        assert_eq!(
            version_of(&mut s, key)?,
            None,
            "K({key}) is absent after the purge, expiry or not"
        );
    }

    applied(&mut s, &a)?;
    assert_eq!(
        version_of(&mut s, 1)?,
        None,
        "a re-apply of an applied id writes nothing"
    );
    let same_id = Effect::builder(&mut seeded(3))
        .expect_absent(K(9))
        .build()
        .map_err(|e| e.to_string())?;
    assert_eq!(
        s.apply(&same_id, NOW).err(),
        Some(reused),
        "the applied id is still recorded"
    );

    let again = Effect::created(&mut seeded(6), K(1), vec![6], None);
    applied(&mut s, &again)?;
    let after = version_of(&mut s, 1)?.ok_or("the new row is live")?;
    let highest = before.iter().flatten().max().copied().ok_or("versions")?;
    assert!(
        after > highest,
        "version {after:?} repeats one from before the purge ({highest:?})"
    );

    s.purge().map_err(|e| format!("second purge: {e:?}"))?;
    assert_eq!(version_of(&mut s, 1)?, None);
    Ok(())
}

#[test]
fn purge_keeps_applied_ids_and_versions() {
    assert_eq!(
        purge_case(MemStore::<K, Vec<u8>>::new(), Fault::ReusedId),
        Ok(())
    );
    assert_eq!(
        purge_case(
            Framed::new(MemStore::<K, Vec<u8>>::new()),
            ServeError::Store(Fault::ReusedId)
        ),
        Ok(())
    );
}
