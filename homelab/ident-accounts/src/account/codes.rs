#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Code {
    Unread,
    Gone,
    Held,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Facts<'a> {
    pub(super) fresh: bool,
    pub(super) listed: &'a [Code],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    StepUp,
    ReadFirst,
    Renew,
}

pub(super) fn decide(facts: &Facts<'_>) -> Verdict {
    let mut unread = false;
    for code in facts.listed {
        if *code == Code::Unread {
            unread = true;
        }
    }
    match (facts.fresh, unread) {
        (false, _) => Verdict::StepUp,
        (true, true) => Verdict::ReadFirst,
        (true, false) => Verdict::Renew,
    }
}

#[cfg(test)]
mod tests {
    use super::{Code, Facts, Verdict, decide};

    fn on(fresh: bool, listed: &[Code]) -> Verdict {
        decide(&Facts { fresh, listed })
    }

    #[test]
    fn a_renewal_needs_a_fresh_login() {
        let read = [Code::Held, Code::Gone];
        assert_eq!(on(true, &read), Verdict::Renew);
        assert_eq!(on(false, &read), Verdict::StepUp);
        assert_eq!(on(false, &[Code::Unread]), Verdict::StepUp);
        assert_eq!(on(false, &[]), Verdict::StepUp);
    }

    #[test]
    fn a_renewal_reads_every_listed_code_first() {
        for read in [
            &[][..],
            &[Code::Held],
            &[Code::Gone],
            &[Code::Held, Code::Gone, Code::Held],
        ] {
            assert_eq!(on(true, read), Verdict::Renew, "{read:?}");
        }
        for unread in [
            &[Code::Unread][..],
            &[Code::Unread, Code::Held, Code::Held],
            &[Code::Held, Code::Unread, Code::Gone],
            &[Code::Held, Code::Gone, Code::Unread],
        ] {
            assert_eq!(on(true, unread), Verdict::ReadFirst, "{unread:?}");
        }
    }
}
