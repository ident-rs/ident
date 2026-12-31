use crate::{OriginVerdict, ProblemType};

pub(crate) const fn admit(
    verdict: OriginVerdict,
    more: bool,
    media: Option<&[u8]>,
    len: usize,
    max: usize,
) -> Option<ProblemType> {
    match (verdict, more, media) {
        (OriginVerdict::Same, false, Some(b"application/json")) => {
            if len > max {
                Some(ProblemType::TooLarge)
            } else {
                None
            }
        }
        (OriginVerdict::Same, false, _) => Some(ProblemType::MediaType),
        _ => Some(ProblemType::Origin),
    }
}

pub(crate) const fn bodiless(
    verdict: OriginVerdict,
    more: bool,
    len: usize,
) -> Option<ProblemType> {
    match (verdict, more, len) {
        (OriginVerdict::Same, false, 0) => None,
        (OriginVerdict::Same, false, _) => Some(ProblemType::Malformed),
        _ => Some(ProblemType::Origin),
    }
}

pub(crate) const fn retry_after(kind: ProblemType) -> Option<u64> {
    match kind {
        ProblemType::Busy => Some(1),
        _ => None,
    }
}

pub(crate) const fn session_life(auth_time: u64, absolute: u64, now: u64) -> Option<u64> {
    match auth_time.checked_add(absolute) {
        Some(deadline) => match deadline.checked_sub(now) {
            Some(0) | None => None,
            left => left,
        },
        None => None,
    }
}

pub(crate) const fn empty(body: &[u8]) -> bool {
    matches!(body, b"{}")
}

pub(crate) const fn object(body: &[u8]) -> bool {
    matches!(body, [b'{', ..])
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: Option<&[u8]> = Some(b"application/json");

    #[test]
    fn only_one_own_origin_line_of_bounded_json_is_admitted() {
        for n in [0, 9, 10] {
            assert_eq!(admit(OriginVerdict::Same, false, JSON, n, 10), None);
        }
        for n in [11, usize::MAX] {
            assert_eq!(
                admit(OriginVerdict::Same, false, JSON, n, 10),
                Some(ProblemType::TooLarge)
            );
        }
        for verdict in [OriginVerdict::Foreign, OriginVerdict::Absent] {
            for media in [JSON, None, Some(b"text/plain".as_slice())] {
                for n in [0, 11] {
                    assert_eq!(
                        admit(verdict, false, media, n, 10),
                        Some(ProblemType::Origin)
                    );
                }
            }
        }
        for media in [JSON, None, Some(b"text/plain".as_slice())] {
            for n in [0, 11] {
                assert_eq!(
                    admit(OriginVerdict::Same, true, media, n, 10),
                    Some(ProblemType::Origin)
                );
            }
        }
        let others: [Option<&[u8]>; 7] = [
            None,
            Some(b"".as_slice()),
            Some(b"application/json; charset=utf-8".as_slice()),
            Some(b"Application/json".as_slice()),
            Some(b"application/jso".as_slice()),
            Some(b"application/jsonx".as_slice()),
            Some(b"text/plain".as_slice()),
        ];
        for media in others {
            for n in [0, 10, 11] {
                assert_eq!(
                    admit(OriginVerdict::Same, false, media, n, 10),
                    Some(ProblemType::MediaType)
                );
            }
        }
    }

    #[test]
    fn a_delete_is_admitted_without_a_body() {
        assert_eq!(bodiless(OriginVerdict::Same, false, 0), None);
        for len in [1, usize::MAX] {
            assert_eq!(
                bodiless(OriginVerdict::Same, false, len),
                Some(ProblemType::Malformed)
            );
        }
        for (verdict, more) in [
            (OriginVerdict::Foreign, false),
            (OriginVerdict::Absent, false),
            (OriginVerdict::Same, true),
        ] {
            for len in [0, 1] {
                assert_eq!(
                    bodiless(verdict, more, len),
                    Some(ProblemType::Origin),
                    "{verdict:?} {more} {len}"
                );
            }
        }
    }

    #[test]
    fn only_a_busy_problem_says_when_to_retry() {
        assert_eq!(retry_after(ProblemType::Busy), Some(1));
        let others = [
            ProblemType::Anonymous,
            ProblemType::StepUp,
            ProblemType::Forbidden,
            ProblemType::Rejected,
            ProblemType::Cookieless,
            ProblemType::Gone,
            ProblemType::LastMethod,
            ProblemType::LastAdmin,
            ProblemType::Taken,
            ProblemType::Breached,
            ProblemType::Unavailable,
            ProblemType::Missing,
            ProblemType::Full,
            ProblemType::Changed,
            ProblemType::Origin,
            ProblemType::Limited,
            ProblemType::Malformed,
            ProblemType::TooLarge,
            ProblemType::MediaType,
            ProblemType::Method,
            ProblemType::Server,
        ];
        assert_eq!(others.len(), 21);
        for kind in others {
            assert_eq!(retry_after(kind), None, "{kind:?}");
        }
    }

    #[test]
    fn a_session_cookie_lasts_to_the_absolute_deadline_and_never_past_it() {
        assert_eq!(session_life(100, 50, 100), Some(50));
        assert_eq!(session_life(100, 50, 149), Some(1));
        assert_eq!(session_life(100, 50, 150), None);
        assert_eq!(session_life(100, 50, 151), None);
        assert_eq!(session_life(100, 50, 90), Some(60));
        assert_eq!(session_life(u64::MAX, 1, 0), None);
        assert_eq!(session_life(0, 0, 0), None);
    }

    #[test]
    fn only_the_two_bytes_of_an_empty_object_are_an_empty_body() {
        assert!(empty(b"{}"));
        let others: [&[u8]; 12] = [
            b"",
            b"{",
            b"}",
            b"}{",
            b"{ }",
            b"{} ",
            b" {}",
            b"{}\n",
            b"[]",
            b"null",
            b"{}{}",
            b"{\"a\":1}",
        ];
        for body in others {
            assert!(!empty(body), "{body:?}");
        }
    }

    #[test]
    fn only_a_brace_first_starts_an_object() {
        for body in [b"{".as_slice(), b"{}", b"{\"a\":1}", b"{["] {
            assert!(object(body), "{body:?}");
        }
        for body in [
            b"".as_slice(),
            b" {}",
            b"\n{}",
            b"[]",
            b"[{}]",
            b"\"{\"",
            b"}",
        ] {
            assert!(!object(body), "{body:?}");
        }
    }
}
