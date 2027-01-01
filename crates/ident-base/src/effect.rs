use alloc::collections::BTreeMap;
use alloc::collections::btree_map::Entry;
use alloc::vec::Vec;
use core::fmt;

use sha2::{Digest as _, Sha256};

use crate::{Entropy, Error, ErrorKind, Row, StoreKey, UnixTime, Version};

/// A guard counts one, a change of a row two.
pub const MAX_EFFECT_SIZE: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EffectId(pub(crate) [u8; 16]);

impl EffectId {
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    fn merged(a: Self, b: Self) -> Self {
        let mut id = [0; 16];
        let full = Sha256::new().chain_update(a.0).chain_update(b.0).finalize();
        id.iter_mut().zip(full.iter()).for_each(|(d, s)| *d = *s);
        Self(id)
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guard<K> {
    Consume(K),
    Unchanged(K, Version),
    Absent(K),
}

impl<K> Guard<K> {
    pub const fn key(&self) -> &K {
        match self {
            Self::Consume(k) | Self::Unchanged(k, _) | Self::Absent(k) => k,
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Op<R> {
    Create(R, Option<UnixTime>),
    Update(Version, R, Option<UnixTime>),
    Consume,
    Delete(Version),
    Expect(Version),
    ExpectAbsent,
}

impl<R> Op<R> {
    pub(crate) const fn size(&self) -> usize {
        match self {
            Self::Expect(_) | Self::ExpectAbsent => 1,
            Self::Create(..) | Self::Update(..) | Self::Consume | Self::Delete(_) => 2,
        }
    }
}

fn size<K, R>(ops: &BTreeMap<K, Op<R>>) -> usize {
    ops.values().map(Op::size).sum()
}

#[derive(Clone, Debug)]
pub struct Effect<K, R> {
    pub(crate) id: EffectId,
    pub(crate) ops: BTreeMap<K, Op<R>>,
}

#[must_use]
#[derive(Debug)]
pub struct Builder<K, R> {
    id: EffectId,
    ops: BTreeMap<K, Op<R>>,
    size: usize,
    fault: Option<ErrorKind>,
}

#[derive(Debug)]
pub struct Receipt {
    id: EffectId,
}

impl Receipt {
    pub const fn effect_id(&self) -> EffectId {
        self.id
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failure {
    Missing,
    Changed,
    Present,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conflict<K> {
    pub(crate) failures: Vec<(K, Failure)>,
}

#[must_use]
pub struct Pending<T, K, R> {
    verdict: T,
    effect: Effect<K, R>,
}

impl<K: StoreKey, R> Effect<K, R> {
    pub fn builder(e: &mut impl Entropy) -> Builder<K, R> {
        let mut id = [0; 16];
        e.fill(&mut id);
        Builder {
            id: EffectId(id),
            ops: BTreeMap::new(),
            size: 0,
            fault: None,
        }
    }

    fn single(e: &mut impl Entropy, key: K, op: Op<R>) -> Self {
        Self {
            id: Self::builder(e).id,
            ops: BTreeMap::from([(key, op)]),
        }
    }

    pub fn created(e: &mut impl Entropy, key: K, record: R, expiry: Option<UnixTime>) -> Self {
        Self::single(e, key, Op::Create(record, expiry))
    }

    pub fn updated<S>(
        e: &mut impl Entropy,
        key: K,
        seen: &Row<S>,
        record: R,
        expiry: Option<UnixTime>,
    ) -> Self {
        Self::single(e, key, Op::Update(seen.version(), record, expiry))
    }

    pub fn consumed(e: &mut impl Entropy, key: K) -> Self {
        Self::single(e, key, Op::Consume)
    }

    pub fn deleted<S>(e: &mut impl Entropy, key: K, seen: &Row<S>) -> Self {
        Self::single(e, key, Op::Delete(seen.version()))
    }

    pub const fn id(&self) -> EffectId {
        self.id
    }

    pub fn guards(&self) -> impl Iterator<Item = Guard<&K>> {
        self.ops.iter().map(|(k, op)| match op {
            Op::Consume => Guard::Consume(k),
            Op::Update(v, ..) | Op::Delete(v) | Op::Expect(v) => Guard::Unchanged(k, *v),
            Op::Create(..) | Op::ExpectAbsent => Guard::Absent(k),
        })
    }

    pub fn puts(&self) -> impl Iterator<Item = (&K, &R, Option<UnixTime>)> {
        self.ops.iter().filter_map(|(k, op)| match op {
            Op::Create(r, expiry) | Op::Update(_, r, expiry) => Some((k, r, *expiry)),
            _ => None,
        })
    }

    /// Every deleted key, consumed ones included.
    pub fn deletes(&self) -> impl Iterator<Item = &K> {
        self.ops
            .iter()
            .filter_map(|(k, op)| matches!(op, Op::Consume | Op::Delete(_)).then_some(k))
    }

    pub fn check(&self, mut live: impl FnMut(&K) -> Option<Version>) -> Result<(), Conflict<K>> {
        let failures: Vec<_> = self
            .guards()
            .filter_map(|guard| {
                let failure = match (guard, live(guard.key())) {
                    (Guard::Consume(_) | Guard::Unchanged(..), None) => Failure::Missing,
                    (Guard::Unchanged(_, seen), Some(now)) if seen != now => Failure::Changed,
                    (Guard::Absent(_), Some(_)) => Failure::Present,
                    _ => return None,
                };
                Some(((*guard.key()).clone(), failure))
            })
            .collect();
        if failures.is_empty() {
            Ok(())
        } else {
            Err(Conflict { failures })
        }
    }

    pub fn lift<K2: StoreKey, R2>(
        self,
        key: impl Fn(K) -> K2,
        record: impl Fn(R) -> R2,
    ) -> Result<Effect<K2, R2>, Error> {
        let mut ops = BTreeMap::new();
        for (k, op) in self.ops {
            let scope = k.scope();
            let k2 = key(k);
            if k2.scope() != scope {
                return Err(Error::new(ErrorKind::ScopeChanged));
            }
            let op = match op {
                Op::Create(r, expiry) => Op::Create(record(r), expiry),
                Op::Update(seen, r, expiry) => Op::Update(seen, record(r), expiry),
                Op::Consume => Op::Consume,
                Op::Delete(seen) => Op::Delete(seen),
                Op::Expect(seen) => Op::Expect(seen),
                Op::ExpectAbsent => Op::ExpectAbsent,
            };
            if ops.insert(k2, op).is_some() {
                return Err(Error::new(ErrorKind::Overlap));
            }
        }
        Ok(Effect { id: self.id, ops })
    }

    pub fn merge(self, other: Self) -> Result<Self, Error> {
        if size(&self.ops) + size(&other.ops) > MAX_EFFECT_SIZE {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut ops = self.ops;
        for (k, op) in other.ops {
            match ops.entry(k) {
                Entry::Vacant(slot) => slot.insert(op),
                Entry::Occupied(_) => return Err(Error::new(ErrorKind::Overlap)),
            };
        }
        Ok(Self {
            id: EffectId::merged(self.id, other.id),
            ops,
        })
    }

    pub fn domain<D: Eq>(&self, of: impl Fn(&K) -> D) -> Result<D, Error> {
        let mut keys = self.ops.keys();
        let first = keys.next().map(&of).ok_or(Error::new(ErrorKind::Empty))?;
        if keys.all(|k| of(k) == first) {
            Ok(first)
        } else {
            Err(Error::new(ErrorKind::SpansDomains))
        }
    }

    /// Mints a receipt; call it only for an effect that was seen to commit.
    pub const fn host_applied(&self) -> Receipt {
        Receipt { id: self.id }
    }
}

impl<K: StoreKey, R> Builder<K, R> {
    fn op(mut self, key: K, op: Op<R>) -> Self {
        if self.fault.is_some() {
            return self;
        }
        self.size += op.size();
        if self.size > MAX_EFFECT_SIZE {
            self.fault = Some(ErrorKind::TooLarge);
            return self;
        }
        match self.ops.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(op);
            }
            Entry::Occupied(_) => self.fault = Some(ErrorKind::Overlap),
        }
        self
    }

    pub fn create(self, key: K, record: R, expiry: Option<UnixTime>) -> Self {
        self.op(key, Op::Create(record, expiry))
    }

    pub fn update<S>(self, key: K, seen: &Row<S>, record: R, expiry: Option<UnixTime>) -> Self {
        self.op(key, Op::Update(seen.version(), record, expiry))
    }

    /// Deletes the row whatever it holds.
    pub fn consume(self, key: K) -> Self {
        self.op(key, Op::Consume)
    }

    pub fn delete<S>(self, key: K, seen: &Row<S>) -> Self {
        self.op(key, Op::Delete(seen.version()))
    }

    pub fn expect<S>(self, key: K, seen: &Row<S>) -> Self {
        self.op(key, Op::Expect(seen.version()))
    }

    pub fn expect_absent(self, key: K) -> Self {
        self.op(key, Op::ExpectAbsent)
    }

    pub fn build(self) -> Result<Effect<K, R>, Error> {
        let fault = match self.fault {
            Some(kind) => Some(kind),
            None if self.ops.is_empty() => Some(ErrorKind::Empty),
            None => None,
        };
        match fault {
            Some(kind) => Err(Error::new(kind)),
            None => Ok(Effect {
                id: self.id,
                ops: self.ops,
            }),
        }
    }
}

impl<K> Conflict<K> {
    pub fn new(key: K, failure: Failure) -> Self {
        Self {
            failures: alloc::vec![(key, failure)],
        }
    }

    pub fn push(&mut self, key: K, failure: Failure) -> &mut Self {
        self.failures.push((key, failure));
        self
    }

    pub fn failures(&self) -> &[(K, Failure)] {
        &self.failures
    }
}

impl<T, K: StoreKey, R> Pending<T, K, R> {
    /// The effect must guard every key the decision loaded, absent ones too; nothing checks it.
    pub const fn new(verdict: T, effect: Effect<K, R>) -> Self {
        Self { verdict, effect }
    }

    pub const fn effect(&self) -> &Effect<K, R> {
        &self.effect
    }

    pub fn settle(self, receipt: Receipt) -> Result<T, Error> {
        if receipt.id == self.effect.id {
            Ok(self.verdict)
        } else {
            Err(Error::new(ErrorKind::WrongReceipt))
        }
    }

    pub fn lift<K2: StoreKey, R2>(
        self,
        key: impl Fn(K) -> K2,
        record: impl Fn(R) -> R2,
    ) -> Result<Pending<T, K2, R2>, Error> {
        Ok(Pending {
            verdict: self.verdict,
            effect: self.effect.lift(key, record)?,
        })
    }

    pub fn join<U>(self, other: Pending<U, K, R>) -> Result<Pending<(T, U), K, R>, Error> {
        Ok(Pending {
            verdict: (self.verdict, other.verdict),
            effect: self.effect.merge(other.effect)?,
        })
    }
}

impl<T, K, R> fmt::Debug for Pending<T, K, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("effect", &self.effect.id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
