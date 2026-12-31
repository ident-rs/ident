#[derive(Clone, Copy)]
pub(crate) enum Hint<C> {
    Absent,
    Invalid,
    Of(C),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Known<C> {
    Client(C),
    Nobody,
    Differ,
}

/// OpenID Connect RP-Initiated Logout 1.0, 2 and 4.
pub(crate) fn known<C: PartialEq>(client_id: Option<C>, hint: Hint<C>) -> Known<C> {
    match (hint, client_id) {
        (Hint::Of(client), Some(id)) if id != client => Known::Differ,
        (Hint::Of(client), _) | (Hint::Absent, Some(client)) => Known::Client(client),
        (Hint::Absent, None) | (Hint::Invalid, _) => Known::Nobody,
    }
}

pub(crate) type Login<'a> = (&'a [u8], Option<&'a [u8]>);

pub(crate) fn names(hint: Login<'_>, held: Login<'_>) -> bool {
    match (hint, held) {
        ((sub, Some(sid)), (held_sub, Some(held_sid))) => sub == held_sub && sid == held_sid,
        _ => false,
    }
}

/// OpenID Connect RP-Initiated Logout 1.0, 3.
pub(crate) fn returns(asked: &[u8], registered: &[&[u8]]) -> Option<usize> {
    registered.iter().position(|uri| *uri == asked)
}

#[cfg(test)]
mod tests {
    use super::{names, returns};

    #[test]
    fn a_hint_and_a_login_that_both_have_no_session_do_not_skip_the_question() {
        assert!(!names((b"a", None), (b"a", None)));
    }

    #[test]
    fn a_hint_of_another_subject_with_a_name_as_long_does_not_skip_the_question() {
        const S: Option<&[u8]> = Some(b"s");
        assert!(names((b"a", S), (b"a", S)));
        assert!(!names((b"b", S), (b"a", S)));
    }

    #[test]
    fn a_client_that_registered_no_address_returns_the_browser_nowhere() {
        assert_eq!(returns(b"https://a.example/out", &[]), None);
    }
}
