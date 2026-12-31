use crate::hand::Door;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Held {
    Kept,
    Stale,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Mend {
    Create,
    Replace,
    Delete,
    Absent,
}

pub(crate) fn held(stored: Option<&[u8; 32]>, list: &[u8; 32], empty: bool) -> Held {
    let kept = match stored {
        Some(digest) => digest == list,
        None => empty,
    };
    if kept { Held::Kept } else { Held::Stale }
}

pub(crate) const fn mend(named: bool, stored: bool) -> Mend {
    match (named, stored) {
        (true, false) => Mend::Create,
        (true, true) => Mend::Replace,
        (false, true) => Mend::Delete,
        (false, false) => Mend::Absent,
    }
}

pub(crate) const fn reads(door: Door) -> bool {
    match door {
        Door::Authorize
        | Door::DeviceAuthorization
        | Door::Token
        | Door::Userinfo
        | Door::EndSession => true,
        Door::Public => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_lists_own_digest_or_nothing_for_nothing_is_kept() {
        let (list, other) = ([1; 32], [2; 32]);
        for empty in [true, false] {
            assert_eq!(held(Some(&list), &list, empty), Held::Kept);
            assert_eq!(held(Some(&other), &list, empty), Held::Stale);
        }
        assert_eq!(held(None, &list, true), Held::Kept);
        assert_eq!(held(None, &list, false), Held::Stale);
    }

    #[test]
    fn a_key_the_list_does_not_name_never_keeps_a_row() {
        assert_eq!(mend(true, false), Mend::Create);
        assert_eq!(mend(true, true), Mend::Replace);
        assert_eq!(mend(false, true), Mend::Delete);
        assert_eq!(mend(false, false), Mend::Absent);
    }

    #[test]
    fn only_the_entries_that_read_a_client_wait_for_the_list() {
        for door in [
            Door::Authorize,
            Door::DeviceAuthorization,
            Door::Token,
            Door::Userinfo,
            Door::EndSession,
        ] {
            assert!(reads(door), "{door:?}");
        }
        assert!(!reads(Door::Public));
    }
}
