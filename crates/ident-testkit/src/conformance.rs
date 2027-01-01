#![expect(
    clippy::panic,
    clippy::disallowed_macros,
    reason = "a harness reports a failed claim by panicking"
)]
use std::fmt::Debug;

use std::collections::BTreeMap;

use ident_base::{
    Builder, Codec, Conflict, Effect, Failure, List, Listed, Pending, Receipt, Row, Slot, Store,
    StoreKey, UnixTime,
};

use crate::{Seeded, seeded};

/// Run it on the path a shell uses.
/// `key(n)` increases with `n` in one transaction domain, and `key(0)` and `key(1)` differ only in the subject if there is one.
pub fn store_conformance<K, R, S>(
    mut fresh: impl FnMut() -> S,
    key: impl Fn(u8) -> K,
    record: impl Fn(u8) -> R,
) where
    K: StoreKey + Debug,
    R: Clone + PartialEq + Debug,
    S: Store<K, R>,
    S::Error: Debug,
{
    let mut c = Case {
        name: "",
        e: seeded(7),
        key: &key,
        record: &record,
        now: UnixTime::new(1_000),
    };
    c.name = "atomic";
    c.atomic(&mut fresh());
    c.name = "fails_after_write";
    c.fails_after_write(&mut fresh());
    c.name = "expect_shared";
    c.expect_shared(&mut fresh());
    c.name = "disjoint";
    c.disjoint(&mut fresh());
    c.name = "isolated";
    c.isolated(&mut fresh());
    c.name = "reapply";
    c.reapply(&mut fresh());
    c.name = "reused_id";
    c.reused_id(&mut fresh());
    c.name = "conflict_not_applied";
    c.conflict_not_applied(&mut fresh());
    c.name = "duplicate_create";
    c.duplicate_create(&mut fresh());
    c.name = "expired";
    c.expired(&mut fresh());
    c.name = "recreate";
    c.recreate(&mut fresh());
    c.name = "at_bound";
    c.at_bound(&mut fresh());
}

/// Run it on the path a shell uses.
pub fn list_conformance<K, S>(mut fresh: impl FnMut() -> S, key: impl Fn(u8) -> K)
where
    K: StoreKey + Codec + Debug,
    S: List<K>,
    S::Error: Debug,
{
    let mut c = Case {
        name: "",
        e: seeded(8),
        key: &key,
        record: &|n| vec![n; usize::from(n)],
        now: UnixTime::new(1_000),
    };
    c.name = "every_row_once";
    c.every_row_once(&mut fresh());
    c.name = "changed_between_pages";
    c.changed_between_pages(&mut fresh());
    c.record = &|n| vec![n; 32_768];
    c.name = "pages_of_large_records";
    c.pages_of_large_records(&mut fresh());
}

struct Case<'a, K, R> {
    name: &'static str,
    e: Seeded,
    key: &'a dyn Fn(u8) -> K,
    record: &'a dyn Fn(u8) -> R,
    now: UnixTime,
}

impl<K: StoreKey + Debug, R: Clone + PartialEq + Debug> Case<'_, K, R> {
    fn k(&self, n: u8) -> K {
        (self.key)(n)
    }

    fn r(&self, n: u8) -> R {
        (self.record)(n)
    }

    fn fail(&self, what: &str) -> String {
        format!("{}: {what}", self.name)
    }

    fn build(&mut self, f: impl FnOnce(Builder<K, R>, &Self) -> Builder<K, R>) -> Effect<K, R> {
        let b = Effect::builder(&mut self.e);
        f(b, self)
            .build()
            .unwrap_or_else(|e| panic!("{}: conformance effect builds: {e}", self.name))
    }

    fn apply<S: Store<K, R>>(&self, s: &mut S, e: &Effect<K, R>) -> Result<Receipt, Conflict<K>>
    where
        S::Error: Debug,
    {
        s.apply(e, self.now)
            .unwrap_or_else(|err| panic!("{}: apply outcome known: {err:?}", self.name))
    }

    fn applies<S: Store<K, R>>(&self, s: &mut S, e: &Effect<K, R>, what: &str)
    where
        S::Error: Debug,
    {
        let receipt = self
            .apply(s, e)
            .unwrap_or_else(|_| panic!("{}", self.fail(what)));
        assert_eq!(
            receipt.effect_id(),
            e.id(),
            "{}",
            self.fail("an apply answers its own effect's receipt")
        );
    }

    fn conflicts<S: Store<K, R>>(&self, s: &mut S, e: &Effect<K, R>, want: Vec<(K, Failure)>)
    where
        S::Error: Debug,
    {
        let Err(conflict) = self.apply(s, e) else {
            panic!(
                "{}",
                self.fail(&format!("applied; want a conflict on {want:?}"))
            );
        };
        let mut got = conflict.failures().to_vec();
        got.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(
            got,
            want,
            "{}",
            self.fail("conflict names each failed guard")
        );
    }

    fn row<S: Store<K, R>>(&self, s: &mut S, n: u8) -> Option<Row<R>>
    where
        S::Error: Debug,
    {
        let k = self.k(n);
        let rows = s
            .load(std::slice::from_ref(&k), self.now)
            .unwrap_or_else(|err| panic!("{}: load: {err:?}", self.name));
        match rows.get(&k) {
            Some(Slot::Row(row)) => Some(row.clone()),
            Some(Slot::Absent) => None,
            _ => panic!("{}", self.fail("loaded key reported and decodes")),
        }
    }

    fn holds<S: Store<K, R>>(&self, s: &mut S, n: u8, want: Option<&Row<R>>, what: &str)
    where
        S::Error: Debug,
    {
        let got = self.row(s, n).map(|r| (r.version(), r.into_record()));
        let want = want.map(|r| (r.version(), r.record().clone()));
        assert_eq!(got, want, "{}", self.fail(what));
    }

    fn seed<const N: usize, S: Store<K, R>>(&mut self, s: &mut S, ns: [u8; N]) -> [Row<R>; N]
    where
        S::Error: Debug,
    {
        let e = self.build(|b, c| ns.iter().fold(b, |b, &n| b.create(c.k(n), c.r(n), None)));
        self.applies(s, &e, "seed rows apply");
        ns.map(|n| {
            self.row(s, n)
                .unwrap_or_else(|| panic!("{}", self.fail("seeded row loads")))
        })
    }

    // failing guards sort first, so a store that stops at the first failure still writes nothing here
    fn atomic<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let [r1, r2, r3, r4] = &self.seed(s, [1, 2, 3, 4]);
        let broken = self.build(|b, c| {
            b.consume(c.k(0))
                .expect_absent(c.k(1))
                .update(c.k(2), r2, c.r(9), None)
                .delete(c.k(3), r3)
                .consume(c.k(4))
                .create(c.k(6), c.r(6), None)
        });
        self.conflicts(
            s,
            &broken,
            vec![(self.k(0), Failure::Missing), (self.k(1), Failure::Present)],
        );
        for (n, row) in [(1, r1), (2, r2), (3, r3), (4, r4)] {
            self.holds(s, n, Some(row), "a conflicted effect writes nothing");
        }
        self.holds(s, 6, None, "a conflicted effect writes nothing");
        let whole = self.build(|b, c| {
            b.update(c.k(1), r1, c.r(9), None)
                .consume(c.k(2))
                .delete(c.k(3), r3)
                .create(c.k(5), c.r(5), None)
        });
        self.applies(s, &whole, "holding guards apply");
        let after = self
            .row(s, 1)
            .unwrap_or_else(|| panic!("{}", self.fail("updated row")));
        assert!(
            after.record() == &self.r(9) && after.version() != r1.version(),
            "{}",
            self.fail("an update writes a new version")
        );
        self.holds(s, 2, None, "consume deletes");
        self.holds(s, 3, None, "delete deletes");
        self.holds(s, 4, Some(r4), "a row outside the effect stands");
        assert_eq!(
            self.row(s, 5).map(Row::into_record),
            Some(self.r(5)),
            "{}",
            self.fail("create writes")
        );
        let stale = self.build(|b, c| b.expect(c.k(1), r1));
        self.conflicts(s, &stale, vec![(self.k(1), Failure::Changed)]);
    }

    fn fails_after_write<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let [r1] = &self.seed(s, [1]);
        let e = self.build(|b, c| b.create(c.k(0), c.r(0), None).expect_absent(c.k(1)));
        self.conflicts(s, &e, vec![(self.k(1), Failure::Present)]);
        self.holds(
            s,
            0,
            None,
            "a write before the failing guard is rolled back",
        );
        self.holds(s, 1, Some(r1), "the guarded row is untouched");
    }

    // guard-only effects, so a store that bumps every guarded row fails here, not in `disjoint`
    fn expect_shared<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let [row] = &self.seed(s, [0]);
        let a = self.build(|b, c| b.expect(c.k(0), row));
        let b = self.build(|b, c| b.expect(c.k(0), row));
        self.applies(s, &a, "the first expect applies");
        self.applies(s, &b, "a second expect of the same row applies");
        self.holds(s, 0, Some(row), "expect writes nothing");
    }

    fn disjoint<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let [r0, r1] = &self.seed(s, [0, 1]);
        let a = self.build(|b, c| b.update(c.k(0), r0, c.r(5), None));
        let b = self.build(|b, c| b.delete(c.k(1), r1).create(c.k(2), c.r(2), None));
        self.applies(s, &a, "the first of two disjoint effects applies");
        self.applies(s, &b, "the second of two disjoint effects applies");
        assert_eq!(
            self.row(s, 0).map(Row::into_record),
            Some(self.r(5)),
            "{}",
            self.fail("both effects' writes stand")
        );
        self.holds(s, 1, None, "both effects' writes stand");
    }

    fn isolated<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let [r0, r1] = &self.seed(s, [0, 1]);
        let update = self.build(|b, c| b.update(c.k(0), r0, c.r(9), None));
        self.applies(s, &update, "update one key");
        self.holds(s, 1, Some(r1), "an update leaves its sibling alone");
        let consume = self.build(|b, c| b.consume(c.k(0)));
        self.applies(s, &consume, "consume one key");
        self.holds(s, 0, None, "consume deletes");
        self.holds(s, 1, Some(r1), "a consume leaves its sibling alone");
    }

    fn reapply<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let created = self.build(|b, c| b.create(c.k(0), c.r(0), None));
        let pending = Pending::new('v', created);
        self.applies(s, pending.effect(), "first apply");
        let first = self.row(s, 0);
        let receipt = self
            .apply(s, pending.effect())
            .unwrap_or_else(|_| panic!("{}", self.fail("an applied id answers Ok")));
        assert_eq!(
            pending.settle(receipt).ok(),
            Some('v'),
            "{}",
            self.fail("the receipt settles the effect")
        );
        self.holds(s, 0, first.as_ref(), "nothing written twice");
    }

    fn reused_id<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let saved = std::mem::replace(&mut self.e, seeded(1));
        let first = self.build(|b, c| b.create(c.k(0), c.r(0), None));
        self.e = seeded(1);
        let second = self.build(|b, c| b.create(c.k(1), c.r(1), None));
        self.e = saved;
        assert_eq!(first.id(), second.id(), "{}", self.fail("one seed, one id"));
        self.applies(s, &first, "the first apply");
        let receipt = match s.apply(&second, self.now) {
            Ok(Ok(receipt)) => Some(receipt.effect_id()),
            _ => None,
        };
        assert_eq!(
            receipt,
            None,
            "{}",
            self.fail("a reused id with different keys settles no receipt")
        );
    }

    fn conflict_not_applied<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        self.seed(s, [0]);
        let e = self.build(|b, c| b.expect_absent(c.k(0)).create(c.k(1), c.r(1), None));
        self.conflicts(s, &e, vec![(self.k(0), Failure::Present)]);
        let clear = self.build(|b, c| b.consume(c.k(0)));
        self.applies(s, &clear, "clearing the conflict applies");
        self.applies(
            s,
            &e,
            "a conflicted id is not recorded, so it applies later",
        );
        assert_eq!(
            self.row(s, 1).map(Row::into_record),
            Some(self.r(1)),
            "{}",
            self.fail("the later apply writes")
        );
    }

    fn duplicate_create<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let a = self.build(|b, c| b.create(c.k(0), c.r(0), None));
        let b = self.build(|b, c| b.create(c.k(0), c.r(1), None));
        self.applies(s, &a, "first create");
        let first = self.row(s, 0);
        self.conflicts(s, &b, vec![(self.k(0), Failure::Present)]);
        self.holds(s, 0, first.as_ref(), "the first create stands");
    }

    fn expired<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let start = self.now;
        let deadline = start.saturating_add(1);
        let [r2] = &self.seed(s, [2]);
        let e = self.build(|b, c| {
            b.create(c.k(0), c.r(0), Some(deadline))
                .create(c.k(1), c.r(1), Some(deadline))
                .update(c.k(2), r2, c.r(3), Some(deadline))
        });
        self.applies(s, &e, "create and update with a deadline");
        let [seen, updated] = [1, 2].map(|n| {
            self.row(s, n)
                .unwrap_or_else(|| panic!("{}", self.fail("live before its deadline")))
        });
        self.now = deadline;
        self.holds(s, 0, None, "absent to load at its deadline");
        self.holds(s, 2, None, "an update's deadline holds");
        let stale = self.build(|b, c| b.expect(c.k(1), &seen));
        self.conflicts(s, &stale, vec![(self.k(1), Failure::Missing)]);
        let consume = self.build(|b, c| b.consume(c.k(0)));
        self.conflicts(s, &consume, vec![(self.k(0), Failure::Missing)]);
        let update = self.build(|b, c| b.update(c.k(1), &seen, c.r(4), None));
        self.conflicts(s, &update, vec![(self.k(1), Failure::Missing)]);
        let delete = self.build(|b, c| b.delete(c.k(2), &updated));
        self.conflicts(s, &delete, vec![(self.k(2), Failure::Missing)]);
        let again = self.build(|b, c| b.create(c.k(0), c.r(2), None).create(c.k(1), c.r(1), None));
        self.applies(s, &again, "Absent holds over an unpurged expired row");
        // same record as before, so only a fresh version tells the incarnations apart
        let aba = self.build(|b, c| b.expect(c.k(1), &seen));
        self.conflicts(s, &aba, vec![(self.k(1), Failure::Changed)]);
        self.now = start;
    }

    fn recreate<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let [row] = &self.seed(s, [0]);
        let gone = self.build(|b, c| b.delete(c.k(0), row));
        self.applies(s, &gone, "delete");
        self.seed(s, [0]);
        let stale = self.build(|b, c| b.update(c.k(0), row, c.r(1), None));
        self.conflicts(s, &stale, vec![(self.k(0), Failure::Changed)]);
    }

    fn at_bound<S: Store<K, R>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let guards = self.build(|b, c| (0..=255).fold(b, |b, n| b.expect_absent(c.k(n))));
        self.applies(s, &guards, "256 guards apply");
        let creates = self.build(|b, c| (0..=255).fold(b, |b, n| b.create(c.k(n), c.r(n), None)));
        self.applies(s, &creates, "256 creates apply");
        let seen = self.all(s);
        let updates = self.build(|b, c| {
            seen.iter()
                .zip(0..=255)
                .fold(b, |b, (row, n)| b.update(c.k(n), row, c.r(255 - n), None))
        });
        self.applies(s, &updates, "256 updates apply");
        let seen = self.all(s);
        assert!(
            seen.iter()
                .zip(0..=255)
                .all(|(row, n)| row.record() == &self.r(255 - n)),
            "{}",
            self.fail("every row updated")
        );
        let deletes = self.build(|b, c| {
            seen.iter()
                .zip(0..=255)
                .fold(b, |b, (row, n)| b.delete(c.k(n), row))
        });
        self.applies(s, &deletes, "256 deletes apply");
        assert!(
            (0..=255).all(|n| self.row(s, n).is_none()),
            "{}",
            self.fail("every row deleted")
        );
        let again = self.build(|b, c| (0..=255).fold(b, |b, n| b.create(c.k(n), c.r(n), None)));
        self.applies(s, &again, "256 creates apply over deleted rows");
        let consumes = self.build(|b, c| (0..=255).fold(b, |b, n| b.consume(c.k(n))));
        self.applies(s, &consumes, "256 consumes apply");
        assert!(
            (0..=255).all(|n| self.row(s, n).is_none()),
            "{}",
            self.fail("every row consumed")
        );
    }

    fn all<S: Store<K, R>>(&self, s: &mut S) -> Vec<Row<R>>
    where
        S::Error: Debug,
    {
        (0..=255)
            .map(|n| {
                self.row(s, n)
                    .unwrap_or_else(|| panic!("{}", self.fail("every row written")))
            })
            .collect()
    }
}

impl<K: StoreKey + Codec + Debug> Case<'_, K, Vec<u8>> {
    fn page<S: List<K>>(&self, s: &mut S, after: Option<&K>) -> (Vec<Listed<K>>, Option<K>)
    where
        S::Error: Debug,
    {
        let page = s
            .list(after, self.now)
            .unwrap_or_else(|err| panic!("{}: list: {err:?}", self.name));
        (page.rows().to_vec(), page.next().cloned())
    }

    fn walk<S: List<K>>(&self, s: &mut S, mut after: Option<K>) -> Vec<Vec<Listed<K>>>
    where
        S::Error: Debug,
    {
        let mut pages = Vec::new();
        loop {
            let (rows, next) = self.page(s, after.as_ref());
            pages.push(rows);
            assert!(pages.len() <= 256, "{}", self.fail("a walk ends"));
            match next {
                Some(next) => after = Some(next),
                None => return pages,
            }
        }
    }

    fn ordered(&self, ns: impl Iterator<Item = u8>) -> Vec<u8> {
        let keys: BTreeMap<Vec<u8>, u8> = ns.map(|n| (self.k(n).encode(), n)).collect();
        keys.into_values().collect()
    }

    fn loaded<S: List<K>>(&self, s: &mut S, ns: &[u8], expiry: Option<UnixTime>) -> Vec<Listed<K>>
    where
        S::Error: Debug,
    {
        ns.iter()
            .filter_map(|&n| Some(Listed::new(self.k(n), self.row(s, n)?, expiry)))
            .collect()
    }

    fn every_row_once<S: List<K>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        assert_eq!(
            self.walk(s, None),
            [Vec::new()],
            "{}",
            self.fail("an empty store is one empty page")
        );
        for n in 0..200 {
            self.seed(s, [n]);
        }
        let ns = self.ordered(0..200);
        let want = self.loaded(s, &ns, None);
        let pages = self.walk(s, None);
        assert_eq!(
            pages.iter().map(Vec::len).collect::<Vec<_>>(),
            [128, 72],
            "{}",
            self.fail("a page holds 128 rows")
        );
        assert_eq!(pages.concat(), want, "{}", self.fail("each row once"));

        let (start, deadline) = (self.now, self.now.saturating_add(1));
        for n in 200..=255 {
            let e = self.build(|b, c| b.create(c.k(n), c.r(n), Some(deadline)));
            self.applies(s, &e, "create with a deadline");
        }
        let last = self.ordered(200..=255);
        let mut both = [want.clone(), self.loaded(s, &last, Some(deadline))].concat();
        both.sort_by_key(|listed| listed.key().encode());
        assert_eq!(
            self.walk(s, None).concat(),
            both,
            "{}",
            self.fail("a row before its deadline is given with it")
        );
        self.now = deadline;
        assert_eq!(
            self.walk(s, None).concat(),
            want,
            "{}",
            self.fail("a row at its deadline is not given")
        );
        self.now = start;
    }

    fn changed_between_pages<S: List<K>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        let ns = self.ordered(0..=255);
        let [behind, at, gone, changed, made] =
            [3, 128, 140, 150, 160].map(|i| ns.get(i).copied().unwrap_or_default());
        for &n in ns.iter().filter(|n| ![behind, made].contains(n)) {
            self.seed(s, [n]);
        }
        let (first, next) = self.page(s, None);
        assert_eq!(
            (first.len(), next.as_ref()),
            (128, Some(&self.k(at))),
            "{}",
            self.fail("the first page")
        );
        let [seen] = [changed].map(|n| self.row(s, n));
        let seen = seen.unwrap_or_else(|| panic!("{}", self.fail("the row to change")));
        let e = self.build(|b, c| {
            b.create(c.k(behind), c.r(behind), None)
                .consume(c.k(at))
                .consume(c.k(gone))
                .update(c.k(changed), &seen, vec![1, 2, 3], None)
                .create(c.k(made), c.r(made), None)
        });
        self.applies(s, &e, "changes on both sides of the walk");
        let rest: Vec<u8> = ns
            .iter()
            .copied()
            .skip(129)
            .filter(|n| *n != gone)
            .collect();
        let want = self.loaded(s, &rest, None);
        assert_eq!(want.len(), 126, "{}", self.fail("the rows that are left"));
        assert_eq!(
            self.walk(s, next).concat(),
            want,
            "{}",
            self.fail("the rest as it is when its page is read, also after a key that is gone")
        );
    }

    fn pages_of_large_records<S: List<K>>(&mut self, s: &mut S)
    where
        S::Error: Debug,
    {
        for n in 0..70 {
            self.seed(s, [n]);
        }
        let ns = self.ordered(0..70);
        let want = self.loaded(s, &ns, None);
        let pages = self.walk(s, None);
        assert_eq!(
            pages.iter().map(Vec::len).collect::<Vec<_>>(),
            [31, 31, 8],
            "{}",
            self.fail("a page ends before its bound in bytes")
        );
        assert_eq!(pages.concat(), want, "{}", self.fail("each row once"));
    }
}
