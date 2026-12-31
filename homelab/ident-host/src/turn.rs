#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    Keep(Vec<bool>),
    Unknown,
    Twice,
}

pub(crate) fn call(count: usize, remove: &[Option<usize>]) -> Turn {
    let mut flags = vec![true; count];
    let mut unknown = false;
    let mut twice = false;
    let mut rest = remove;
    while let [name, tail @ ..] = rest {
        match name {
            None => unknown = true,
            Some(position) => match flags.get_mut(*position) {
                None => unknown = true,
                Some(flag) if !*flag => twice = true,
                Some(flag) => *flag = false,
            },
        }
        rest = tail;
    }
    if unknown {
        Turn::Unknown
    } else if twice {
        Turn::Twice
    } else {
        Turn::Keep(flags)
    }
}

#[cfg(test)]
mod tests {
    use super::{Turn, call};

    #[test]
    fn each_named_key_leaves_and_every_other_stays() {
        assert_eq!(call(0, &[]), Turn::Keep(vec![]));
        assert_eq!(call(3, &[]), Turn::Keep(vec![true, true, true]));
        assert_eq!(call(3, &[Some(1)]), Turn::Keep(vec![true, false, true]));
        assert_eq!(call(2, &[Some(1), Some(0)]), Turn::Keep(vec![false, false]));
    }

    #[test]
    fn a_name_that_is_no_key_or_is_given_twice_is_refused() {
        assert_eq!(call(2, &[None]), Turn::Unknown);
        assert_eq!(call(2, &[Some(2)]), Turn::Unknown);
        assert_eq!(call(0, &[Some(0)]), Turn::Unknown);
        assert_eq!(call(2, &[Some(1), Some(1)]), Turn::Twice);
        assert_eq!(call(2, &[Some(0), None, Some(0)]), Turn::Unknown);
        assert_eq!(call(2, &[Some(0), Some(0), Some(5)]), Turn::Unknown);
    }
}
