#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub(super) fresh: bool,
    pub(super) passkeys: usize,
    pub(super) pair: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Remove,
    StepUp,
    Missing,
    LastMethod,
}

pub(super) const fn decide(facts: &Facts) -> Verdict {
    match facts.pair {
        _ if !facts.fresh => Verdict::StepUp,
        None => Verdict::Missing,
        Some(true) if facts.passkeys == 0 => Verdict::LastMethod,
        Some(_) => Verdict::Remove,
    }
}

#[cfg(test)]
mod tests {
    use super::{Facts, Verdict, decide};

    const FRESH: bool = true;

    fn on(fresh: bool, passkeys: usize, pair: Option<bool>) -> Verdict {
        decide(&Facts {
            fresh,
            passkeys,
            pair,
        })
    }

    #[test]
    fn a_pair_removal_needs_a_fresh_login() {
        assert_eq!(on(true, 1, Some(true)), Verdict::Remove);
        assert_eq!(on(false, 1, Some(true)), Verdict::StepUp);
        assert_eq!(on(false, 1, None), Verdict::StepUp);
        assert_eq!(on(false, 0, Some(true)), Verdict::StepUp);
    }

    #[test]
    fn an_active_pair_is_never_the_last_method() {
        assert_eq!(on(FRESH, 0, Some(true)), Verdict::LastMethod);
        assert_eq!(on(FRESH, 1, Some(true)), Verdict::Remove);
        assert_eq!(on(FRESH, 2, Some(true)), Verdict::Remove);
        assert_eq!(on(FRESH, usize::MAX, Some(true)), Verdict::Remove);
        assert_eq!(on(FRESH, 0, Some(false)), Verdict::Remove);
        assert_eq!(on(FRESH, 1, Some(false)), Verdict::Remove);
        assert_eq!(on(FRESH, 0, None), Verdict::Missing);
        assert_eq!(on(FRESH, 1, None), Verdict::Missing);
    }
}
