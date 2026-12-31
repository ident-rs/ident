#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ask {
    Rename,
    Remove,
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Facts<'a> {
    pub(super) fresh: bool,
    pub(super) listed: &'a [&'a [u8]],
    pub(super) named: &'a [u8],
    pub(super) pair: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Relabel(usize),
    Drop(usize),
    StepUp,
    Missing,
    LastMethod,
}

pub(super) fn decide(ask: Ask, facts: &Facts<'_>) -> Verdict {
    let mut first = None;
    for (at, id) in facts.listed.iter().enumerate() {
        if first.is_none() && *id == facts.named {
            first = Some(at);
        }
    }
    match (ask, first) {
        (Ask::Remove, _) if !facts.fresh => Verdict::StepUp,
        (_, None) => Verdict::Missing,
        (Ask::Rename, Some(at)) => Verdict::Relabel(at),
        (Ask::Remove, Some(at)) => {
            if facts.listed.len() <= 1 && facts.pair != Some(true) {
                Verdict::LastMethod
            } else {
                Verdict::Drop(at)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Ask, Facts, Verdict, decide};

    const FRESH: bool = true;
    const X: &[u8] = b"x-id";
    const Y: &[u8] = b"y-id";

    fn on(ask: Ask, fresh: bool, listed: &[&[u8]], named: &[u8], pair: Option<bool>) -> Verdict {
        decide(
            ask,
            &Facts {
                fresh,
                listed,
                named,
                pair,
            },
        )
    }

    #[test]
    fn a_removal_needs_a_fresh_login() {
        let both: &[&[u8]] = &[X, Y];
        assert_eq!(on(Ask::Remove, true, both, Y, None), Verdict::Drop(1));
        assert_eq!(on(Ask::Remove, false, both, Y, None), Verdict::StepUp);
        assert_eq!(on(Ask::Rename, true, both, Y, None), Verdict::Relabel(1));
        assert_eq!(on(Ask::Rename, false, both, Y, None), Verdict::Relabel(1));
        assert_eq!(on(Ask::Remove, false, both, b"z-id", None), Verdict::StepUp);
        assert_eq!(on(Ask::Remove, false, &[X], X, None), Verdict::StepUp);
    }

    #[test]
    fn the_last_method_is_never_removed() {
        let only: &[&[u8]] = &[X];
        let both: &[&[u8]] = &[X, Y];
        assert_eq!(on(Ask::Remove, FRESH, only, X, None), Verdict::LastMethod);
        assert_eq!(
            on(Ask::Remove, FRESH, only, X, Some(false)),
            Verdict::LastMethod
        );
        assert_eq!(
            on(Ask::Remove, FRESH, only, X, Some(true)),
            Verdict::Drop(0)
        );
        assert_eq!(on(Ask::Remove, FRESH, both, Y, None), Verdict::Drop(1));
        assert_eq!(
            on(Ask::Remove, FRESH, both, Y, Some(false)),
            Verdict::Drop(1)
        );
        assert_eq!(on(Ask::Rename, FRESH, only, X, None), Verdict::Relabel(0));
    }

    #[test]
    fn a_change_names_a_listed_passkey() {
        let none: &[&[u8]] = &[];
        assert_eq!(
            on(Ask::Remove, FRESH, none, X, Some(true)),
            Verdict::Missing
        );
        assert_eq!(
            on(Ask::Rename, FRESH, none, X, Some(true)),
            Verdict::Missing
        );
        let three: &[&[u8]] = &[b"key-one", b"key-two", b"key-3"];
        for (at, id) in three.iter().enumerate() {
            assert_eq!(
                on(Ask::Remove, FRESH, three, id, Some(true)),
                Verdict::Drop(at)
            );
            assert_eq!(
                on(Ask::Rename, FRESH, three, id, Some(true)),
                Verdict::Relabel(at)
            );
        }
        for name in [&b"key"[..], b"key-one ", b""] {
            assert_eq!(
                on(Ask::Remove, FRESH, three, name, Some(true)),
                Verdict::Missing
            );
            assert_eq!(
                on(Ask::Rename, FRESH, three, name, Some(true)),
                Verdict::Missing
            );
        }
        let twice: &[&[u8]] = &[X, Y, X];
        assert_eq!(
            on(Ask::Remove, FRESH, twice, X, Some(true)),
            Verdict::Drop(0)
        );
        assert_eq!(
            on(Ask::Rename, FRESH, twice, X, Some(true)),
            Verdict::Relabel(0)
        );
    }
}
