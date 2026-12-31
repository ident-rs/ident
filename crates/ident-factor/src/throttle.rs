use ident_base::{Builder, Entropy, Row, UnixTime, Version};

use crate::{Effect, Error, ErrorKind, Key, Record};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attempts {
    count: u32,
    last: UnixTime,
}

impl Attempts {
    pub(crate) const fn new(count: u32, last: UnixTime) -> Self {
        Self { count, last }
    }

    pub(crate) const fn parts(&self) -> (u32, UnixTime) {
        (self.count, self.last)
    }
}

/// How many attempts wait for nothing, matches included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreeAttempts(u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wait(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cap(u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Backoff {
    free: FreeAttempts,
    first: Wait,
    cap: Cap,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Throttle {
    policy: Backoff,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Closed {
    Wait(UnixTime),
}

#[derive(Debug)]
pub struct Permit {
    seen: Option<(Version, Attempts)>,
    at: UnixTime,
    fault: bool,
}

const FAULT_FLOOR: u64 = 86_400;

const fn within<T: Copy>(ok: bool, value: T) -> Result<T, Error> {
    if ok {
        Ok(value)
    } else {
        Err(Error::new(ErrorKind::OutOfRange))
    }
}

impl FreeAttempts {
    pub const fn new(attempts: u32) -> Result<Self, Error> {
        within(matches!(attempts, 1..=10), Self(attempts))
    }
}

impl Wait {
    pub const fn new(secs: u64) -> Result<Self, Error> {
        within(matches!(secs, 1..=3_600), Self(secs))
    }
}

impl Cap {
    pub const fn new(secs: u64) -> Result<Self, Error> {
        within(matches!(secs, 3_600..=86_400), Self(secs))
    }
}

impl Backoff {
    pub const fn new(free: FreeAttempts, first: Wait, cap: Cap) -> Self {
        Self { free, first, cap }
    }

    fn faulted(self, last: UnixTime, now: UnixTime) -> bool {
        last > now.saturating_add(self.cap.0.max(FAULT_FLOOR))
    }

    fn until(self, seen: Attempts) -> Option<UnixTime> {
        let doublings = seen.count.checked_sub(self.free.0)?;
        let wait = 2u64.saturating_pow(doublings).saturating_mul(self.first.0);
        Some(seen.last.saturating_add(wait.min(self.cap.0)))
    }
}

impl Throttle {
    pub const fn new(policy: Backoff) -> Self {
        Self { policy }
    }

    /// The clocks that give `now` for one subject must agree within [`Cap`].
    pub fn check(&self, attempts: Option<Row<&Attempts>>, now: UnixTime) -> Result<Permit, Closed> {
        let seen = attempts.map(|row| (row.version(), **row.record()));
        let fault = seen.is_some_and(|(_, a)| self.policy.faulted(a.last, now));
        if !fault
            && let Some(until) = seen.and_then(|(_, a)| self.policy.until(a))
            && now < until
        {
            return Err(Closed::Wait(until));
        }
        let restamped = |a| Attempts { last: now, ..a };
        let seen = seen.map(|(v, a)| (v, if fault { restamped(a) } else { a }));
        Ok(Permit {
            seen,
            at: now,
            fault,
        })
    }

    /// Clears the count; only for the effect that completes a login.
    pub fn reset(attempts: Row<&Attempts>, e: &mut impl Entropy) -> Effect {
        Effect::deleted(e, Key::Attempts, &attempts)
    }
}

impl Permit {
    /// Whether the stored time was more than a day ahead; alert on it.
    pub const fn clock_fault(&self) -> bool {
        self.fault
    }

    pub(crate) const fn time(&self) -> UnixTime {
        self.at
    }

    pub(crate) fn count(self, e: &mut impl Entropy) -> Builder<Key, Record> {
        let next = |count: u32| {
            Record::Attempts(Attempts {
                count,
                last: self.seen.map_or(self.at, |(_, a)| a.last.max(self.at)),
            })
        };
        match self.seen {
            Some((version, seen)) => Effect::builder(e).update(
                Key::Attempts,
                &Row::new((), version),
                next(seen.count.saturating_add(1)),
                None,
            ),
            None => Effect::builder(e).create(Key::Attempts, next(1), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use ident_base::{Guard, Row, Slot, Store, UnixTime, Version};
    use ident_testkit::{MemStore, Seeded, seeded};

    use super::{Attempts, Backoff, Cap, Closed, FreeAttempts, Throttle, Wait};
    use crate::{Error, Key, Record};

    type Mem = MemStore<Key, Record>;
    const LAST: UnixTime = UnixTime::new(1_000);
    const KEY: &Key = &Key::Attempts;

    fn throttle() -> Result<Throttle, Error> {
        let policy = Backoff::new(FreeAttempts::new(2)?, Wait::new(60)?, Cap::new(3_600)?);
        Ok(Throttle::new(policy))
    }

    fn roomy() -> Result<Throttle, Error> {
        let policy = Backoff::new(FreeAttempts::new(10)?, Wait::new(1)?, Cap::new(3_600)?);
        Ok(Throttle::new(policy))
    }

    fn row(count: u32, last: UnixTime) -> Row<Attempts> {
        Row::new(Attempts { count, last }, Version::new(7))
    }

    fn seen(row: &Row<Attempts>) -> Row<&Attempts> {
        Row::new(row.record(), row.version())
    }

    fn check(t: Throttle, row: &Row<Attempts>, now: u64) -> Result<(), Closed> {
        t.check(Some(seen(row)), UnixTime::new(now)).map(drop)
    }

    fn load(store: &mut Mem) -> Option<Row<Attempts>> {
        match store.load(&[Key::Attempts], LAST).ok()?.get(KEY)? {
            Slot::Row(r) => match r.record() {
                Record::Attempts(a) => Some(Row::new(*a, r.version())),
                _ => None,
            },
            _ => None,
        }
    }

    fn verdict(store: &mut Mem, e: &mut Seeded, now: u64) -> Option<Attempts> {
        let read = load(store);
        let permit = roomy()
            .ok()?
            .check(read.as_ref().map(seen), UnixTime::new(now));
        let effect = permit.ok()?.count(e).build().ok()?;
        let guard = read.map_or(Guard::Absent(KEY), |r| Guard::Unchanged(KEY, r.version()));
        assert_eq!(effect.guards().collect::<Vec<_>>(), [guard]);
        assert_eq!(effect.deletes().count(), 0);
        assert!(
            effect
                .puts()
                .all(|(k, _, expiry)| k == KEY && expiry.is_none())
        );
        store.apply(&effect, LAST).ok()?.ok()?;
        load(store).map(|r| *r.record())
    }

    #[test]
    fn throttle_schedule() -> Result<(), Error> {
        let t = throttle()?;
        for count in [0, 1] {
            assert_eq!(check(t, &row(count, LAST), LAST.secs()), Ok(()));
        }
        let waits = [
            (2, 60),
            (3, 120),
            (4, 240),
            (7, 1_920),
            (8, 3_600),
            (64, 3_600),
            (u32::MAX, 3_600),
        ];
        for (count, wait) in waits {
            let until = LAST.secs() + wait;
            let closed = Err(Closed::Wait(UnixTime::new(until)));
            assert_eq!(check(t, &row(count, LAST), until - 1), closed);
            assert_eq!(check(t, &row(count, LAST), until), Ok(()));
        }
        let end = row(u32::MAX, UnixTime::new(u64::MAX - 1));
        assert_eq!(
            check(t, &end, u64::MAX - 1),
            Err(Closed::Wait(UnixTime::new(u64::MAX)))
        );
        assert_eq!(check(t, &end, u64::MAX), Ok(()));
        assert_eq!(check(t, &end, 0), Ok(()));
        Ok(())
    }

    #[test]
    fn a_guesser_is_never_locked_out_and_gets_8800_tries_a_year_at_most() -> Result<(), Error> {
        let policy = Backoff::new(FreeAttempts::new(10)?, Wait::new(1)?, Cap::new(3_600)?);
        let year = 365 * 86_400;
        let (mut count, mut now) = (0, 0);
        while now < year {
            match check(Throttle::new(policy), &row(count, UnixTime::new(now)), now) {
                Ok(()) => count += 1,
                Err(Closed::Wait(until)) => {
                    now = until.secs();
                    count += 1;
                }
            }
        }
        assert!((8_760..=8_800).contains(&count), "{count} tries");
        Ok(())
    }

    #[test]
    fn a_faulted_row_is_restamped_to_the_present() -> Result<(), Error> {
        let mut e = seeded(5);
        let ahead = UnixTime::new(LAST.secs() + 100 * 365 * 86_400);
        let r = row(9, ahead);
        let permit = throttle()?.check(Some(seen(&r)), LAST);
        let effect = permit.ok().map(|p| p.count(&mut e).build());
        let put = Record::Attempts(Attempts {
            count: 10,
            last: LAST,
        });
        assert!(matches!(effect, Some(Ok(ef)) if ef.puts().all(|(_, rec, _)| *rec == put)));
        Ok(())
    }

    #[test]
    fn skewed_nodes_cannot_trade_permits() -> Result<(), Error> {
        let (mut store, mut e) = (Mem::new(), seeded(8));
        let t = throttle()?;
        let skew = 12 * 3_600;
        let mut permits = 0;
        for i in 0..200u64 {
            let now = UnixTime::new(1_000_000 + i + if i % 2 == 0 { skew } else { 0 });
            let read = load(&mut store);
            let Ok(permit) = t.check(read.as_ref().map(seen), now) else {
                continue;
            };
            assert!(!permit.clock_fault());
            permits += 1;
            let Ok(effect) = permit.count(&mut e).build() else {
                continue;
            };
            assert!(matches!(store.apply(&effect, LAST), Ok(Ok(_))));
        }
        assert!(permits <= 4, "{permits} permits");
        Ok(())
    }

    #[test]
    fn a_row_within_one_cap_ahead_keeps_its_stamp() -> Result<(), Error> {
        let mut e = seeded(6);
        let last = UnixTime::new(LAST.secs() + 3_600);
        let r = row(0, last);
        let effect = throttle()?
            .check(Some(seen(&r)), LAST)
            .ok()
            .map(|p| p.count(&mut e).build());
        let put = Record::Attempts(Attempts { count: 1, last });
        assert!(matches!(effect, Some(Ok(ef)) if ef.puts().all(|(_, rec, _)| *rec == put)));
        Ok(())
    }

    #[test]
    fn verdicts_only_increment() {
        let (mut store, mut e) = (Mem::new(), seeded(3));
        for (count, now, stamp) in [(1, 10, 10), (2, 20, 20), (3, 5, 20)] {
            let last = UnixTime::new(stamp);
            assert_eq!(
                verdict(&mut store, &mut e, now),
                Some(Attempts { count, last })
            );
        }
        let top = row(u32::MAX, LAST);
        let at = UnixTime::new(LAST.secs() + 3_600);
        let effect = throttle()
            .map(|t| t.check(Some(seen(&top)), at))
            .map(|r| r.map(|p| p.count(&mut e).build()));
        let put = Record::Attempts(Attempts {
            count: u32::MAX,
            last: at,
        });
        assert!(matches!(effect, Ok(Ok(Ok(ef))) if ef.puts().all(|(_, r, _)| *r == put)));
    }

    #[test]
    fn reset_only() {
        let (mut store, mut e) = (Mem::new(), seeded(4));
        assert!(verdict(&mut store, &mut e, 1).is_some());
        let stale = load(&mut store).map(|r| Throttle::reset(seen(&r), &mut e));
        let read = load(&mut store).map(|r| (r.version(), Throttle::reset(seen(&r), &mut e)));
        assert!(matches!(&read, Some((v, reset))
            if reset.guards().eq([Guard::Unchanged(KEY, *v)])
            && reset.deletes().eq([KEY])
            && reset.puts().count() == 0));
        assert!(verdict(&mut store, &mut e, 2).is_some());
        assert!(stale.is_some_and(|s| matches!(store.apply(&s, LAST), Ok(Err(_)))));
        let fresh = load(&mut store).map(|r| Throttle::reset(seen(&r), &mut e));
        assert!(fresh.is_some_and(|f| matches!(store.apply(&f, LAST), Ok(Ok(_)))));
        assert!(store.contents(LAST).is_empty());
    }
}
