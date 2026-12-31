use std::collections::{BTreeMap, BTreeSet};

use ident_base::{
    Codec, Conflict, Effect, EffectId, List, Listed, Page, Purge, Receipt, Row, Rows, Store,
    StoreKey, UnixTime, Version,
};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault {
    /// Injected: the effect was applied and its result lost.
    Lost,
    Unguarded,
    ReusedId,
}

#[derive(Clone, Debug)]
struct Stored<R> {
    record: R,
    version: Version,
    expiry: Option<UnixTime>,
}

impl<R> Stored<R> {
    fn live(&self, now: UnixTime) -> bool {
        self.expiry.is_none_or(|t| now < t)
    }
}

#[derive(Clone, Debug)]
pub struct MemStore<K, R> {
    rows: BTreeMap<K, Stored<R>>,
    applied: BTreeMap<EffectId, BTreeSet<K>>,
    counter: u64,
    reads: BTreeSet<K>,
    lose: u32,
}

impl<K: StoreKey, R: Clone> MemStore<K, R> {
    pub const fn new() -> Self {
        Self {
            rows: BTreeMap::new(),
            applied: BTreeMap::new(),
            counter: 0,
            reads: BTreeSet::new(),
            lose: 0,
        }
    }

    pub fn lose_next_result(&mut self) -> &mut Self {
        self.lose += 1;
        self
    }

    pub fn take_reads(&mut self) -> BTreeSet<K> {
        std::mem::take(&mut self.reads)
    }

    pub fn contents(&self, now: UnixTime) -> BTreeMap<K, R> {
        self.rows
            .iter()
            .filter(|(_, s)| s.live(now))
            .map(|(k, s)| (k.clone(), s.record.clone()))
            .collect()
    }

    fn version(&self, key: &K, now: UnixTime) -> Option<Version> {
        self.rows
            .get(key)
            .filter(|s| s.live(now))
            .map(|s| s.version)
    }
}

impl<K: StoreKey, R: Clone> Default for MemStore<K, R> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: StoreKey, R: Clone> Store<K, R> for MemStore<K, R> {
    type Error = Fault;

    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, R>, Fault> {
        let mut rows = Rows::new();
        for key in keys {
            self.reads.insert(key.clone());
            let row = self
                .rows
                .get(key)
                .filter(|s| s.live(now))
                .map(|s| Row::new(s.record.clone(), s.version));
            rows.insert(key.clone(), row);
        }
        Ok(rows)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, R>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, Fault> {
        let guarded: BTreeSet<&K> = effect.guards().map(|g| *g.key()).collect();
        if let Some(keys) = self.applied.get(&effect.id()) {
            return if keys.iter().eq(guarded.iter().copied()) {
                Ok(Ok(mint(effect)))
            } else {
                Err(Fault::ReusedId)
            };
        }
        if effect.puts().any(|(k, _, _)| !guarded.contains(k))
            || effect.deletes().any(|k| !guarded.contains(k))
        {
            return Err(Fault::Unguarded);
        }
        if let Err(conflict) = effect.check(|k| self.version(k, now)) {
            return Ok(Err(conflict));
        }
        for key in effect.deletes() {
            self.rows.remove(key);
        }
        for (key, record, expiry) in effect.puts() {
            self.counter += 1;
            let stored = Stored {
                record: record.clone(),
                version: Version::new(self.counter),
                expiry,
            };
            self.rows.insert(key.clone(), stored);
        }
        let keys = guarded.into_iter().cloned().collect();
        self.applied.insert(effect.id(), keys);
        if self.lose > 0 {
            self.lose -= 1;
            return Err(Fault::Lost);
        }
        Ok(Ok(mint(effect)))
    }
}

impl<K: StoreKey, R: Clone> Purge<K, R> for MemStore<K, R> {
    fn purge(&mut self) -> Result<(), Fault> {
        self.rows.clear();
        Ok(())
    }
}

impl<K: StoreKey + Codec> List<K> for MemStore<K, Vec<u8>> {
    fn list(&mut self, after: Option<&K>, now: UnixTime) -> Result<Page<K>, Fault> {
        let after = after.map(Codec::encode);
        // a key's own order need not be that of its bytes
        let live = self.rows.iter().filter(|(_, stored)| stored.live(now));
        let rows: BTreeMap<Vec<u8>, _> = live.map(|row| (row.0.encode(), row)).collect();
        let mut page = Page::new();
        for (bytes, (key, stored)) in rows {
            if after.as_ref().is_some_and(|after| bytes <= *after) {
                continue;
            }
            let row = Row::new(stored.record.clone(), stored.version);
            if !page.push(Listed::new(key.clone(), row, stored.expiry)) {
                break;
            }
        }
        Ok(page)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the reference store's one receipt mint"
)]
fn mint<K: StoreKey, R>(effect: &Effect<K, R>) -> Receipt {
    effect.host_applied()
}
