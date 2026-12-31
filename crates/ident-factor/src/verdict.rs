#[derive(Clone, Copy)]
pub(crate) struct Made {
    pub(crate) memory_kib: u32,
    pub(crate) passes: u32,
    pub(crate) lanes: u32,
    pub(crate) salt: usize,
    pub(crate) tag: usize,
    pub(crate) pepper: Option<u8>,
}

pub(crate) const fn spent(tag_matched: bool, step: Option<u64>) -> Option<u64> {
    if tag_matched { step } else { None }
}

pub(crate) fn renewed(stored: Made, wanted: Made) -> Option<(u32, u32, u32)> {
    let behind = stored.memory_kib < wanted.memory_kib
        || stored.passes < wanted.passes
        || stored.lanes < wanted.lanes
        || stored.salt < wanted.salt
        || stored.tag < wanted.tag
        || stored.pepper != wanted.pepper;
    behind.then(|| {
        (
            stored.memory_kib.max(wanted.memory_kib),
            stored.passes.max(wanted.passes),
            stored.lanes.max(wanted.lanes),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::{Made, renewed, spent};

    const WANTED: Made = Made {
        memory_kib: 20,
        passes: 3,
        lanes: 2,
        salt: 16,
        tag: 32,
        pepper: Some(1),
    };

    #[test]
    fn a_step_is_spent_only_when_both_match() {
        assert_eq!(spent(true, Some(7)), Some(7));
        assert_eq!(spent(false, Some(7)), None);
        assert_eq!(spent(true, None), None);
        assert_eq!(spent(false, None), None);
    }

    #[test]
    fn a_hash_less_in_any_field_or_under_another_pepper_is_made_again() {
        let at = Some((20, 3, 2));
        for (stored, again) in [
            (WANTED, None),
            (
                Made {
                    memory_kib: 21,
                    passes: 4,
                    lanes: 3,
                    salt: 17,
                    tag: 33,
                    ..WANTED
                },
                None,
            ),
            (
                Made {
                    memory_kib: 19,
                    ..WANTED
                },
                at,
            ),
            (
                Made {
                    passes: 2,
                    ..WANTED
                },
                at,
            ),
            (Made { lanes: 1, ..WANTED }, at),
            (Made { salt: 15, ..WANTED }, at),
            (Made { tag: 31, ..WANTED }, at),
            (
                Made {
                    pepper: None,
                    ..WANTED
                },
                at,
            ),
            (
                Made {
                    pepper: Some(0),
                    ..WANTED
                },
                at,
            ),
            (
                Made {
                    pepper: Some(2),
                    ..WANTED
                },
                at,
            ),
            (
                Made {
                    memory_kib: 21,
                    passes: 2,
                    lanes: 3,
                    ..WANTED
                },
                Some((21, 3, 3)),
            ),
        ] {
            assert_eq!(renewed(stored, WANTED), again);
        }
    }
}
