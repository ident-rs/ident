#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    Current,
    Retiring,
}

pub(crate) const fn ordered(current: u32, retiring: Option<u32>) -> bool {
    match retiring {
        None => current != 0,
        Some(lower) => lower != 0 && lower < current,
    }
}

pub(crate) const fn opens(current: u32, retiring: Option<u32>, wrapped: u32) -> Option<Held> {
    if wrapped == current {
        return Some(Held::Current);
    }
    match retiring {
        Some(lower) if lower == wrapped => Some(Held::Retiring),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{Held, opens, ordered};

    #[test]
    fn a_version_names_the_one_key_that_holds_it() {
        assert_eq!(opens(1, None, 1), Some(Held::Current));
        assert_eq!(opens(1, None, 2), None);
        assert_eq!(opens(1, None, 0), None);
        assert_eq!(opens(2, Some(1), 2), Some(Held::Current));
        assert_eq!(opens(2, Some(1), 1), Some(Held::Retiring));
        assert_eq!(opens(2, Some(1), 3), None);
        assert_eq!(opens(2, Some(1), 0), None);
        assert_eq!(opens(u32::MAX, Some(7), 7), Some(Held::Retiring));
        assert_eq!(opens(u32::MAX, Some(7), 8), None);
    }

    #[test]
    fn the_retiring_version_is_the_lower_and_none_is_zero() {
        assert!(ordered(1, None));
        assert!(ordered(u32::MAX, None));
        assert!(ordered(2, Some(1)));
        assert!(ordered(u32::MAX, Some(1)));
        assert!(!ordered(0, None));
        assert!(!ordered(0, Some(0)));
        assert!(!ordered(0, Some(1)));
        assert!(!ordered(1, Some(0)));
        assert!(!ordered(1, Some(1)));
        assert!(!ordered(1, Some(2)));
    }
}
