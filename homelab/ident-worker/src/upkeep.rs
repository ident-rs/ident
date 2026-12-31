/// A retry that can come later than this after its effect needs a longer time here.
pub(crate) const KEPT_MS: i64 = 86_400_000;

const PERIOD_MS: i64 = 86_400_000;

pub(crate) const STEP: i64 = 1_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Due {
    pub(crate) expiry: i64,
    pub(crate) written: i64,
}

pub(crate) const fn due(now: i64) -> Due {
    Due {
        expiry: now.div_euclid(1_000),
        written: now.saturating_sub(KEPT_MS),
    }
}

pub(crate) const fn first(now: i64) -> i64 {
    now.saturating_add(PERIOD_MS)
}

pub(crate) const fn next(now: i64, rows: i64, ids: i64, left: bool) -> Option<i64> {
    if rows >= STEP || ids >= STEP {
        Some(now)
    } else if left {
        Some(first(now))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{Due, due, first, next};

    const NOW: i64 = 1_800_000_000_999;

    #[test]
    fn a_row_is_due_at_its_expiry_and_an_id_after_a_day() {
        assert_eq!(
            due(NOW),
            Due {
                expiry: 1_800_000_000,
                written: 1_799_913_600_999,
            }
        );
        assert_eq!(due(first(NOW)).written, NOW);
    }

    #[test]
    fn an_alarm_is_set_again_while_something_is_left() {
        assert_eq!(first(NOW), 1_800_086_400_999);
        assert_eq!(next(NOW, 999, 999, false), None);
        assert_eq!(next(NOW, 999, 999, true), Some(1_800_086_400_999));
        assert_eq!(next(NOW, 0, 0, true), Some(1_800_086_400_999));
        for left in [false, true] {
            assert_eq!(next(NOW, 1_000, 0, left), Some(NOW));
            assert_eq!(next(NOW, 0, 1_000, left), Some(NOW));
        }
    }
}
