use ident_oidc_provider::STANDARD_LEAD_SECS;

use crate::ring::{RETIRE_AFTER_SECS, ROTATE_SECS};

#[derive(Clone, Copy)]
pub(crate) struct Slot {
    pub(crate) pair: usize,
    pub(crate) signs_from: u64,
}

pub(crate) const PUBLISH_AFTER_SECS: u64 = ROTATE_SECS - STANDARD_LEAD_SECS;

fn newest(slots: &[Slot], pair: usize) -> Option<u64> {
    let mut rest = slots;
    let mut found = None;
    while let [first, tail @ ..] = rest {
        if first.pair == pair {
            found = match found {
                Some(best) => Some(u64::max(best, first.signs_from)),
                None => Some(first.signs_from),
            };
        }
        rest = tail;
    }
    found
}

fn successor(slots: &[Slot], pair: usize, after: u64) -> Option<u64> {
    let mut rest = slots;
    let mut found = None;
    while let [first, tail @ ..] = rest {
        if first.pair == pair && first.signs_from > after {
            found = match found {
                Some(best) => Some(u64::min(best, first.signs_from)),
                None => Some(first.signs_from),
            };
        }
        rest = tail;
    }
    found
}

pub(crate) fn publishes(slots: &[Slot], pair: usize, now: u64) -> bool {
    match newest(slots, pair) {
        None => false,
        Some(began) => match began.checked_add(PUBLISH_AFTER_SECS) {
            Some(due) => now >= due,
            None => false,
        },
    }
}

pub(crate) fn leaving(slots: &[Slot], pair: usize, signs_from: u64, kept: bool) -> Option<u64> {
    let took_over = match successor(slots, pair, signs_from) {
        None if kept => return None,
        None => signs_from.checked_add(ROTATE_SECS)?,
        Some(took_over) => took_over,
    };
    took_over.checked_add(RETIRE_AFTER_SECS)
}

#[cfg(test)]
mod tests {
    use super::{PUBLISH_AFTER_SECS, RETIRE_AFTER_SECS, Slot, leaving, publishes};

    const fn slot(pair: usize, signs_from: u64) -> Slot {
        Slot { pair, signs_from }
    }

    #[test]
    fn a_successor_is_due_one_lead_before_the_rotation_and_never_past_the_clock() {
        assert_eq!(PUBLISH_AFTER_SECS, 7_171_200);
        let one = [slot(0, 100)];
        assert!(!publishes(&one, 0, 7_171_299));
        assert!(publishes(&one, 0, 7_171_300));
        assert!(!publishes(&[], 0, u64::MAX));
        assert!(!publishes(&[slot(1, 100)], 0, u64::MAX));
        for two in [
            [slot(0, 100), slot(0, 9_000_000)],
            [slot(0, 9_000_000), slot(0, 100)],
        ] {
            assert!(!publishes(&two, 0, 16_171_199));
            assert!(publishes(&two, 0, 16_171_200));
        }
        let past = [slot(0, u64::MAX - 7_171_199)];
        assert!(!publishes(&past, 0, u64::MAX));
        let edge = [slot(0, u64::MAX - 7_171_200)];
        assert!(publishes(&edge, 0, u64::MAX));
        assert!(!publishes(&edge, 0, u64::MAX - 1));
    }

    #[test]
    fn a_key_without_a_successor_ends_when_one_would_have_made_it_leave() {
        let two = [slot(0, 100), slot(0, 500), slot(1, 900)];
        assert_eq!(leaving(&two, 0, 500, false), Some(7_864_100));
        assert_eq!(leaving(&two, 0, 500, true), None);
        let edge = u64::MAX - 7_863_600;
        assert_eq!(leaving(&[slot(0, edge)], 0, edge, false), Some(u64::MAX));
        assert_eq!(leaving(&[slot(0, edge + 1)], 0, edge + 1, false), None);
    }

    #[test]
    fn a_key_leaves_one_retirement_after_the_key_that_took_over() {
        assert_eq!(RETIRE_AFTER_SECS, 87_600);
        let three = [slot(0, 100), slot(0, 500), slot(0, 300)];
        let with_other = [slot(0, 100), slot(0, 500), slot(0, 300), slot(1, 200)];
        for slots in [three.as_slice(), with_other.as_slice()] {
            for kept in [true, false] {
                assert_eq!(leaving(slots, 0, 100, kept), Some(87_900));
                assert_eq!(leaving(slots, 0, 300, kept), Some(88_100));
            }
            assert_eq!(leaving(slots, 0, 500, true), None);
        }
        assert_eq!(leaving(&[slot(0, 100), slot(0, 100)], 0, 100, true), None);
        let past = |by| [slot(0, 100), slot(0, u64::MAX - by)];
        assert_eq!(leaving(&past(87_599), 0, 100, true), None);
        assert_eq!(leaving(&past(87_600), 0, 100, true), Some(u64::MAX));
    }
}
