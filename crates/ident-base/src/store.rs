use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::{Codec, Conflict, Effect, Page, Receipt, UnixTime};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Scope {
    Global,
    /// Unique within one subject, with which the consumer qualifies it.
    Subject,
}

pub trait StoreKey: Ord + Clone {
    fn scope(&self) -> Scope;
}

/// Never repeated for a key.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version(u64);

impl Version {
    pub const fn new(v: u64) -> Self {
        Self(v)
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row<R> {
    record: R,
    version: Version,
}

impl<R> Row<R> {
    pub const fn new(record: R, version: Version) -> Self {
        Self { record, version }
    }

    pub const fn record(&self) -> &R {
        &self.record
    }

    pub const fn version(&self) -> Version {
        self.version
    }

    pub fn into_record(self) -> R {
        self.record
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slot<'a, R> {
    Row(&'a Row<R>),
    Absent,
    /// Never read it as absent.
    Corrupt,
}

#[derive(Debug)]
pub(crate) enum Stored<R> {
    Row(Row<R>),
    Absent,
    Corrupt(Option<Row<()>>),
}

#[derive(Debug)]
pub struct Rows<K, R> {
    pub(crate) slots: BTreeMap<K, Stored<R>>,
}

impl<K: Ord, R> Rows<K, R> {
    pub const fn new() -> Self {
        Self {
            slots: BTreeMap::new(),
        }
    }

    pub fn insert(&mut self, key: K, row: Option<Row<R>>) -> &mut Self {
        self.slots
            .insert(key, row.map_or(Stored::Absent, Stored::Row));
        self
    }

    pub fn corrupt(&mut self, key: K) -> &mut Self {
        self.slots.insert(key, Stored::Corrupt(None));
        self
    }

    pub fn corrupt_at(&mut self, key: K, seen: Version) -> &mut Self {
        let row = Row::new((), seen);
        self.slots.insert(key, Stored::Corrupt(Some(row)));
        self
    }

    pub fn unread(&self, key: &K) -> Option<&Row<()>> {
        match self.slots.get(key) {
            Some(Stored::Corrupt(row)) => row.as_ref(),
            _ => None,
        }
    }

    /// `None` if it was not loaded.
    pub fn get(&self, key: &K) -> Option<Slot<'_, R>> {
        self.slots.get(key).map(|s| match s {
            Stored::Row(row) => Slot::Row(row),
            Stored::Absent => Slot::Absent,
            Stored::Corrupt(_) => Slot::Corrupt,
        })
    }
}

impl<K: Ord, R> Default for Rows<K, R> {
    fn default() -> Self {
        Self::new()
    }
}

pub trait Store<K: StoreKey, R> {
    /// A failure whose outcome is unknown.
    type Error;

    /// Loads the rows live at `now`.
    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, R>, Self::Error>;

    /// Applies `effect` in one transaction, serialized against every other apply on its keys.
    /// `ident_testkit::store_conformance` tests the rest, one effect at a time.
    fn apply(
        &mut self,
        effect: &Effect<K, R>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, Self::Error>;
}

/// A store of one transaction domain that can be dropped whole.
pub trait Purge<K: StoreKey, R>: Store<K, R> {
    /// Drops every row and keeps the applied ids and the versions.
    /// It has no guard: first apply the effect that removes the row every other effect of the domain guards.
    fn purge(&mut self) -> Result<(), Self::Error>;
}

/// A store of one transaction domain that gives every row.
/// No request of a client may lead here.
pub trait List<K: StoreKey + Codec>: Store<K, Vec<u8>> {
    /// The next page of the rows live at `now`, in the order of their keys' bytes.
    fn list(&mut self, after: Option<&K>, now: UnixTime) -> Result<Page<K>, Self::Error>;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retry(u8);

impl Retry {
    pub const fn new(attempts: u8) -> Self {
        Self(attempts)
    }

    pub const fn attempts(self) -> u8 {
        self.0
    }
}

/// Re-applies of the same effect, at the same `now`, after a store's error.
pub const REAPPLY: Retry = Retry::new(2);

pub const REDECIDE: u8 = 3;

#[cfg(test)]
mod tests {
    use super::{REAPPLY, Retry, Row, Rows, Slot, Version};

    #[test]
    fn rows_slots() {
        let mut rows = Rows::new();
        rows.insert(1, Some(Row::new("r", Version::new(9))))
            .insert(2, None)
            .corrupt(3);
        assert_eq!(
            rows.get(&1),
            Some(Slot::Row(&Row::new("r", Version::new(9))))
        );
        assert_eq!(rows.get(&2), Some(Slot::Absent));
        assert_eq!(rows.get(&3), Some(Slot::Corrupt));
        assert_eq!(rows.get(&4), None);
        rows.corrupt_at(4, Version::new(5));
        assert_eq!(rows.get(&4), Some(Slot::Corrupt));
        assert_eq!(rows.unread(&4), Some(&Row::new((), Version::new(5))));
        assert!([1, 2, 3, 5].iter().all(|key| rows.unread(key).is_none()));
        assert!(Rows::<u8, u8>::default().get(&1).is_none());
    }

    #[test]
    fn accessors_return_what_was_given() {
        let row = Row::new(5u8, Version::new(7));
        assert_eq!((*row.record(), row.version().get()), (5, 7));
        assert_eq!(row.into_record(), 5);
        assert_eq!(Retry::new(3).attempts(), 3);
        assert_eq!(REAPPLY.attempts(), 2);
    }
}
