use crate::secrets::MAX_KEKS;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    Missing,
    TooMany,
    Malformed,
    PastByte(u32),
    Current(u32),
}

const fn times(versions: &[u32], version: u32) -> usize {
    let mut rest = versions;
    let mut count = 0_usize;
    while let [first, tail @ ..] = rest {
        if *first == version {
            count = count.saturating_add(1);
        }
        rest = tail;
    }
    count
}

const fn above(versions: &[u32], version: u32) -> usize {
    let mut rest = versions;
    let mut count = 0_usize;
    while let [first, tail @ ..] = rest {
        if *first > version {
            count = count.saturating_add(1);
        }
        rest = tail;
    }
    count
}

pub(crate) fn current(versions: &[u32]) -> Held {
    if versions.len() > MAX_KEKS {
        Held::TooMany
    } else {
        highest(versions)
    }
}

pub(crate) fn highest(versions: &[u32]) -> Held {
    let mut greatest = 0_u32;
    let mut malformed = false;
    let mut rest = versions;
    while let [first, tail @ ..] = rest {
        malformed |= *first == 0 || times(versions, *first) != 1;
        if above(versions, *first) == 0 {
            greatest = *first;
        }
        rest = tail;
    }
    if versions.is_empty() {
        Held::Missing
    } else if malformed {
        Held::Malformed
    } else {
        Held::Current(greatest)
    }
}

pub(crate) fn pepper(versions: &[u32]) -> Held {
    match highest(versions) {
        Held::Current(version) if version > 255 => Held::PastByte(version),
        held => held,
    }
}

pub(crate) fn opens(versions: &[u32], wrapped: u32) -> Option<usize> {
    let mut rest = versions;
    let mut index = 0_usize;
    let mut found = None;
    while let [first, tail @ ..] = rest {
        if found.is_none() && *first == wrapped {
            found = Some(index);
        }
        index = index.saturating_add(1);
        rest = tail;
    }
    found
}

#[cfg(test)]
mod tests {
    use super::{Held, MAX_KEKS, current, highest, opens, pepper};

    #[test]
    fn the_highest_version_is_current_within_the_bound() {
        assert_eq!(MAX_KEKS, 2);
        assert_eq!(current(&[]), Held::Missing);
        assert_eq!(current(&[1]), Held::Current(1));
        assert_eq!(current(&[1, 2]), Held::Current(2));
        assert_eq!(current(&[2, 1]), Held::Current(2));
        assert_eq!(current(&[u32::MAX, 1]), Held::Current(u32::MAX));
        assert_eq!(current(&[0]), Held::Malformed);
        assert_eq!(current(&[0, 3]), Held::Malformed);
        assert_eq!(current(&[3, 0]), Held::Malformed);
        assert_eq!(current(&[3, 3]), Held::Malformed);
        assert_eq!(current(&[1, 2, 3]), Held::TooMany);
        assert_eq!(current(&[0, 0, 0]), Held::TooMany);
        assert_eq!(current(&[5, 5, 5]), Held::TooMany);
    }

    #[test]
    fn the_highest_of_any_number_is_current() {
        assert_eq!(highest(&[]), Held::Missing);
        assert_eq!(highest(&[3]), Held::Current(3));
        assert_eq!(highest(&[1, 2, 3, 9]), Held::Current(9));
        assert_eq!(highest(&[9, 3, 2, 1]), Held::Current(9));
        assert_eq!(highest(&[1, 2, 0]), Held::Malformed);
        assert_eq!(highest(&[1, 2, 3, 2]), Held::Malformed);
    }

    #[test]
    fn a_pepper_version_is_one_byte() {
        assert_eq!(pepper(&[]), Held::Missing);
        assert_eq!(pepper(&[1, 2, 255]), Held::Current(255));
        assert_eq!(pepper(&[256]), Held::PastByte(256));
        assert_eq!(pepper(&[300, 1, 256]), Held::PastByte(300));
        assert_eq!(pepper(&[0, 256]), Held::Malformed);
        assert_eq!(pepper(&[256, 256]), Held::Malformed);
    }

    #[test]
    fn a_version_opens_only_its_own() {
        assert_eq!(opens(&[], 1), None);
        assert_eq!(opens(&[1], 1), Some(0));
        assert_eq!(opens(&[1, 2], 2), Some(1));
        assert_eq!(opens(&[2, 1], 2), Some(0));
        assert_eq!(opens(&[1, 2], 3), None);
        assert_eq!(opens(&[1, 2], 0), None);
        assert_eq!(opens(&[2], 1), None);
        assert_eq!(opens(&[4, 4], 4), Some(0));
    }
}
