#![expect(
    clippy::expect_used,
    clippy::panic,
    clippy::disallowed_methods,
    clippy::disallowed_macros,
    reason = "a harness reports a failed claim by panicking"
)]
use std::borrow::Borrow;
use std::collections::BTreeSet;
use std::fmt::Debug;

use ident_base::{Effect, REDECIDE, Store, StoreKey, UnixTime};

use crate::{MemStore, Seeded, seeded};

pub type Decide<'a, K, R, E = Effect<K, R>> =
    &'a dyn Fn(&mut MemStore<K, R>, &mut Seeded) -> Option<E>;

/// Races `ops` from one snapshot in every order, and returns the conflicts.
/// It asserts that each guards what it read, and that the outcome is that of some serial run.
pub fn race<K, R, E>(start: &MemStore<K, R>, ops: &[Decide<'_, K, R, E>], now: UnixTime) -> usize
where
    K: StoreKey + Debug,
    R: Clone + PartialEq + Debug,
    E: Borrow<Effect<K, R>>,
{
    let orders = permutations(ops.len());
    let serials: Vec<_> = orders
        .iter()
        .map(|order| {
            let mut serial = start.clone();
            for &(i, op) in &pick(ops, order) {
                if let Some(held) = decide(&serial, op, seed(i, 0)) {
                    let effect = held.borrow();
                    assert_eq!(
                        serial
                            .apply(effect, now)
                            .expect("reference store")
                            .map(|receipt| receipt.effect_id()),
                        Ok(effect.id()),
                        "serial {order:?}: op {i}"
                    );
                }
            }
            serial.contents(now)
        })
        .collect();
    let (mut conflicts, mut sequences) = (0, Vec::new());
    for order in &orders {
        let mut raced = start.clone();
        let mut written = BTreeSet::new();
        let mut sequence = Vec::new();
        for &(i, op) in &pick(ops, order) {
            sequence.push(i);
            let Some(held) = decide(start, op, seed(i, 0)) else {
                continue;
            };
            let effect = held.borrow();
            match raced.apply(effect, now).expect("reference store") {
                Ok(_) => written.extend(writes(effect)),
                Err(conflict) => {
                    conflicts += 1;
                    let failed: BTreeSet<K> =
                        conflict.failures().iter().map(|(k, _)| k.clone()).collect();
                    assert!(
                        failed.is_subset(&written),
                        "{order:?}: op {i} failed on {failed:?}; winners wrote {written:?}"
                    );
                    written.extend(redecide(&mut raced, op, i, now));
                }
            }
        }
        sequences.push(sequence);
        let outcome = raced.contents(now);
        assert!(
            serials.contains(&outcome),
            "order {order:?} reached {outcome:?}, against every serial run {serials:?}"
        );
    }
    assert_eq!(sequences, orders, "every order raced");
    for (i, op) in ops.iter().enumerate() {
        let Some(held) = decide(start, *op, seed(i, 0)) else {
            continue;
        };
        let effect = held.borrow();
        let mut twice = start.clone();
        let first = twice
            .apply(effect, now)
            .expect("reference store")
            .map(|receipt| receipt.effect_id());
        assert_eq!(
            twice
                .apply(effect, now)
                .expect("reference store")
                .map(|receipt| receipt.effect_id()),
            first,
            "op {i} applied twice"
        );
    }
    conflicts
}

fn decide<K, R, E>(state: &MemStore<K, R>, op: Decide<'_, K, R, E>, seed: u64) -> Option<E>
where
    K: StoreKey + Debug,
    R: Clone,
    E: Borrow<Effect<K, R>>,
{
    let mut view = state.clone();
    view.take_reads();
    let effect = op(&mut view, &mut seeded(seed))?;
    let guarded = guards(effect.borrow());
    let unguarded: Vec<_> = view
        .take_reads()
        .into_iter()
        .filter(|k| !guarded.contains(k))
        .collect();
    assert!(
        unguarded.is_empty(),
        "decision loaded {unguarded:?} without guarding them"
    );
    Some(effect)
}

fn redecide<K, R, E>(
    state: &mut MemStore<K, R>,
    op: Decide<'_, K, R, E>,
    i: usize,
    now: UnixTime,
) -> BTreeSet<K>
where
    K: StoreKey + Debug,
    R: Clone,
    E: Borrow<Effect<K, R>>,
{
    for round in 1..=REDECIDE {
        let Some(held) = decide(state, op, seed(i, round)) else {
            return BTreeSet::new();
        };
        let effect = held.borrow();
        if let Ok(_applied) = state.apply(effect, now).expect("reference store") {
            return writes(effect);
        }
    }
    panic!("op {i} still in conflict after {REDECIDE} re-decisions");
}

fn guards<K: StoreKey, R>(effect: &Effect<K, R>) -> BTreeSet<K> {
    effect.guards().map(|g| (*g.key()).clone()).collect()
}

fn writes<K: StoreKey, R>(effect: &Effect<K, R>) -> BTreeSet<K> {
    effect
        .puts()
        .map(|(k, _, _)| k)
        .chain(effect.deletes())
        .cloned()
        .collect()
}

fn pick<'a, K, R, E>(
    ops: &[Decide<'a, K, R, E>],
    order: &[usize],
) -> Vec<(usize, Decide<'a, K, R, E>)> {
    order
        .iter()
        .filter_map(|&i| ops.get(i).map(|op| (i, *op)))
        .collect()
}

fn seed(op: usize, round: u8) -> u64 {
    u64::try_from(op).expect("op index") * 256 + u64::from(round)
}

pub(crate) fn permutations(n: usize) -> Vec<Vec<usize>> {
    let Some(last) = n.checked_sub(1) else {
        return vec![Vec::new()];
    };
    let mut out = Vec::new();
    for rest in permutations(last) {
        for at in 0..=rest.len() {
            let mut p = rest.clone();
            p.insert(at, last);
            out.push(p);
        }
    }
    out
}
