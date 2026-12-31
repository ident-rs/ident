use crate::cookie::{CookieName, SameSite};

pub(crate) const BROWSER_MAX_AGE: u64 = 34_560_000;

pub(crate) struct Kept {
    pub(crate) valued: bool,
    pub(crate) max_age: u64,
}

const fn token_byte(byte: u8) -> bool {
    matches!(byte, b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.')
}

pub(crate) const fn keep(value: &[u8], max_age: u64) -> Kept {
    let mut rest = value;
    let mut all = true;
    while let [first, tail @ ..] = rest {
        all = all && token_byte(*first);
        rest = tail;
    }
    if max_age > 0 && !value.is_empty() && all {
        Kept {
            valued: true,
            max_age,
        }
    } else {
        Kept {
            valued: false,
            max_age: 0,
        }
    }
}

pub(crate) const fn same_site(name: CookieName) -> SameSite {
    match name {
        CookieName::Enrol => SameSite::Strict,
        CookieName::Session | CookieName::Browser => SameSite::Lax,
    }
}

pub(crate) enum Carry {
    Nothing,
    Cookie,
    Refuse,
}

pub(crate) const fn carry(fresh: bool, no_store: bool) -> Carry {
    match (fresh, no_store) {
        (false, _) => Carry::Nothing,
        (true, true) => Carry::Cookie,
        (true, false) => Carry::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::{BROWSER_MAX_AGE, Carry, carry, keep, same_site};
    use crate::cookie::{CookieName, SameSite};

    #[test]
    fn only_a_tokens_bytes_and_a_life_above_zero_are_kept() {
        let kept = keep(b"Az09-_.", 7);
        assert!(kept.valued);
        assert_eq!(kept.max_age, 7);
        let refused: [&[u8]; 18] = [
            b"",
            b"a;b",
            b"a b",
            b"a=b",
            b"a,b",
            b"a\"b",
            b"a\\b",
            b"a\rb",
            b"a\nb",
            b"a\0b",
            b"a\x7fb",
            "a\u{e9}b".as_bytes(),
            b"a@b",
            b"a[b",
            b"a`b",
            b"a{b",
            b"a/b",
            b"a:b",
        ];
        for value in refused {
            let kept = keep(value, 7);
            assert!(!kept.valued, "{value:?}");
            assert_eq!(kept.max_age, 0, "{value:?}");
        }
        let none = keep(b"abc", 0);
        assert!(!none.valued);
        assert_eq!(none.max_age, 0);
        let one = keep(b"a", 1);
        assert!(one.valued);
        assert_eq!(one.max_age, 1);
        assert_eq!(BROWSER_MAX_AGE, 400 * 86_400);
    }

    #[test]
    fn only_the_enrolment_cookie_is_strict() {
        assert_eq!(same_site(CookieName::Session), SameSite::Lax);
        assert_eq!(same_site(CookieName::Browser), SameSite::Lax);
        assert_eq!(same_site(CookieName::Enrol), SameSite::Strict);
    }

    #[test]
    fn a_fresh_cookie_rides_only_an_answer_no_cache_may_store() {
        assert!(matches!(carry(false, true), Carry::Nothing));
        assert!(matches!(carry(false, false), Carry::Nothing));
        assert!(matches!(carry(true, true), Carry::Cookie));
        assert!(matches!(carry(true, false), Carry::Refuse));
    }
}
