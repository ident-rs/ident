#[derive(Clone, Copy)]
pub(crate) struct Named<'a> {
    pub(crate) kid: &'a [u8],
    pub(crate) alg: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pick {
    Unnamed,
    Unknown,
    Alg,
    Entry(usize),
}

const fn same(left: &[u8], right: &[u8]) -> bool {
    let mut left = left;
    let mut right = right;
    let mut equal = left.len() == right.len();
    while let ([a, a_rest @ ..], [b, b_rest @ ..]) = (left, right) {
        equal = equal && *a == *b;
        left = a_rest;
        right = b_rest;
    }
    equal
}

pub(crate) fn pick(keys: &[Named<'_>], kid: Option<&[u8]>, alg: u8) -> Pick {
    match kid {
        None => Pick::Unnamed,
        Some(asked) => {
            let mut rest = keys;
            let mut counter = 0_usize;
            let mut found = false;
            let mut index = 0_usize;
            let mut tag = 0_u8;
            while let [first, tail @ ..] = rest {
                if !found && same(first.kid, asked) {
                    found = true;
                    index = counter;
                    tag = first.alg;
                }
                counter = counter.saturating_add(1);
                rest = tail;
            }
            if !found {
                Pick::Unknown
            } else if alg == 0 || alg != tag {
                Pick::Alg
            } else {
                Pick::Entry(index)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Named, Pick, pick, same};

    #[test]
    fn a_kid_picks_its_entry_under_its_own_algorithm() {
        let keys = [
            Named { kid: b"ab", alg: 1 },
            Named {
                kid: b"abc",
                alg: 2,
            },
            Named { kid: b"b", alg: 1 },
        ];
        assert_eq!(pick(&keys, Some(b"ab"), 1), Pick::Entry(0));
        assert_eq!(pick(&keys, Some(b"abc"), 2), Pick::Entry(1));
        assert_eq!(pick(&keys, Some(b"b"), 1), Pick::Entry(2));
        assert_eq!(pick(&keys, Some(b"ab"), 2), Pick::Alg);
        assert_eq!(pick(&keys, Some(b"abc"), 1), Pick::Alg);
        assert_eq!(pick(&keys, Some(b"b"), 3), Pick::Alg);
        let zero = [Named { kid: b"z", alg: 0 }];
        assert_eq!(pick(&zero, Some(b"z"), 0), Pick::Alg);
        let twice = [Named { kid: b"k", alg: 1 }, Named { kid: b"k", alg: 2 }];
        assert_eq!(pick(&twice, Some(b"k"), 1), Pick::Entry(0));
        assert_eq!(pick(&twice, Some(b"k"), 2), Pick::Alg);
    }

    #[test]
    fn a_request_without_a_known_kid_picks_nothing() {
        let keys = [
            Named { kid: b"ab", alg: 1 },
            Named {
                kid: b"abc",
                alg: 2,
            },
            Named { kid: b"b", alg: 1 },
        ];
        assert_eq!(pick(&[], None, 1), Pick::Unnamed);
        assert_eq!(pick(&keys, None, 1), Pick::Unnamed);
        assert_eq!(pick(&[], Some(b"ab"), 1), Pick::Unknown);
        let unknown: [&[u8]; 5] = [b"a", b"abcd", b"", b"ac", b"bb"];
        for asked in unknown {
            for alg in [1, 0] {
                assert_eq!(
                    pick(&keys, Some(asked), alg),
                    Pick::Unknown,
                    "{asked:?} {alg}"
                );
            }
        }
        let empty = [Named { kid: b"", alg: 1 }];
        assert_eq!(pick(&empty, Some(b""), 1), Pick::Entry(0));
        assert_eq!(pick(&empty, Some(b"a"), 1), Pick::Unknown);
        assert!(same(b"", b""));
        assert!(!same(b"a", b""));
        assert!(!same(b"", b"a"));
        assert!(!same(b"ab", b"ac"));
        assert!(!same(b"ab", b"abc"));
        assert!(same(b"abc", b"abc"));
    }
}
