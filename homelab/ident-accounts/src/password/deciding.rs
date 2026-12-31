use crate::{THROTTLE_CAP_SECS, THROTTLE_FIRST_SECS, THROTTLE_FREE};

#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub(super) named: bool,
    pub(super) active: bool,
    pub(super) pair: bool,
    pub(super) pepper: bool,
    pub(super) key: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Against {
    Stored,
    Decoy,
    Unpeppered,
}

pub(super) const fn against(facts: &Facts) -> Against {
    match facts {
        Facts {
            named: true,
            active: true,
            pair: true,
            pepper: false,
            ..
        } => Against::Unpeppered,
        Facts {
            named: true,
            active: true,
            pair: true,
            pepper: true,
            key: true,
        } => Against::Stored,
        _ => Against::Decoy,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Tally {
    pub(super) count: u32,
    pub(super) last: u64,
}

/// The version and the tag of an attempt row of `ident-factor`.
const HEAD: [u8; 2] = [1, 0];

impl Tally {
    pub(super) fn read(bytes: &[u8]) -> Option<Self> {
        let (count, last) = bytes.strip_prefix(&HEAD)?.split_first_chunk()?;
        Some(Self {
            count: u32::from_be_bytes(*count),
            last: u64::from_be_bytes(last.try_into().ok()?),
        })
    }

    pub(super) fn bytes(self) -> Vec<u8> {
        [
            &HEAD[..],
            &self.count.to_be_bytes(),
            &self.last.to_be_bytes(),
        ]
        .concat()
    }

    pub(super) fn counted(seen: Option<Self>, now: u64, fault: bool) -> Self {
        match seen {
            None => Self {
                count: 1,
                last: now,
            },
            Some(Self { count, last }) => Self {
                count: count.saturating_add(1),
                last: if fault { now } else { last.max(now) },
            },
        }
    }

    pub(super) fn sustained(self) -> Option<u64> {
        let doublings = self.count.checked_sub(THROTTLE_FREE)?;
        let wait = 2_u64
            .saturating_pow(doublings)
            .saturating_mul(THROTTLE_FIRST_SECS);
        (wait >= THROTTLE_CAP_SECS).then(|| self.last.saturating_add(THROTTLE_CAP_SECS))
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Standing {
    pub(super) active: bool,
    pub(super) set: (u64, u64),
    pub(super) step: bool,
}

pub(super) const fn stands(found: &Standing) -> bool {
    found.active && found.set.0 == found.set.1 && found.step
}

#[cfg(test)]
mod tests {
    use super::{Against, Facts, Standing, Tally, against, stands};

    #[test]
    fn only_a_whole_pair_is_checked_and_a_missing_pepper_is_told_apart_to_the_host() {
        let bits = [false, true];
        for named in bits {
            for active in bits {
                for pair in bits {
                    for pepper in bits {
                        for key in bits {
                            let facts = Facts {
                                named,
                                active,
                                pair,
                                pepper,
                                key,
                            };
                            let usable = [named, active, pair] == [true; 3];
                            let want = match (usable, pepper, key) {
                                (true, false, _) => Against::Unpeppered,
                                (true, true, true) => Against::Stored,
                                _ => Against::Decoy,
                            };
                            assert_eq!(against(&facts), want, "{facts:?}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn a_tally_reads_the_rows_bytes_and_counts_one() {
        let tally = |count, last| Tally { count, last };
        let bytes = [1, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 9];
        assert_eq!(Tally::read(&bytes), Some(tally(3, 9)));
        assert_eq!(tally(3, 9).bytes(), bytes);
        for other in [&bytes[..13], &[1, 1, 0, 0, 0, 3][..], &[]] {
            assert_eq!(Tally::read(other), None);
        }
        for (seen, now, fault, counted) in [
            (None, 7, false, tally(1, 7)),
            (Some(tally(3, 9)), 20, false, tally(4, 20)),
            (Some(tally(3, 30)), 20, false, tally(4, 30)),
            (Some(tally(3, 200_000)), 20, true, tally(4, 20)),
            (Some(tally(u32::MAX, 9)), 20, false, tally(u32::MAX, 20)),
        ] {
            assert_eq!(Tally::counted(seen, now, fault), counted, "{seen:?}");
        }
    }

    #[test]
    fn a_wait_is_sustained_once_the_doubling_reaches_the_cap() {
        for (count, end) in [
            (0, None),
            (4, None),
            (5, None),
            (10, None),
            (11, Some(4_600)),
            (12, Some(4_600)),
            (u32::MAX, Some(4_600)),
        ] {
            assert_eq!(Tally { count, last: 1_000 }.sustained(), end, "{count}");
        }
    }

    #[test]
    fn a_proof_stands_for_the_same_pair_and_its_own_step_only() {
        let on = |active, now, step| {
            stands(&Standing {
                active,
                set: (now, 7),
                step,
            })
        };
        assert!(on(true, 7, true));
        assert!(!on(false, 7, true));
        assert!(!on(true, 8, true));
        assert!(!on(true, 7, false));
    }
}
