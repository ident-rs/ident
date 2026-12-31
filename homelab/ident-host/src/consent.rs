#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Choice {
    Deny,
    Once,
    Keep,
    Neither,
}

pub(crate) const fn choice(scope: bool, remember: bool) -> Choice {
    match (scope, remember) {
        (false, false) => Choice::Deny,
        (true, false) => Choice::Once,
        (true, true) => Choice::Keep,
        (false, true) => Choice::Neither,
    }
}

pub(crate) const fn until(now: u64, life: u64) -> Option<u64> {
    now.checked_add(life)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stored {
    Nothing,
    Consent,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Withdrawal {
    Delete,
    Missing,
    Refuse,
}

pub(crate) const fn withdraw(stored: Stored) -> Withdrawal {
    match stored {
        Stored::Consent => Withdrawal::Delete,
        Stored::Nothing => Withdrawal::Missing,
        Stored::Other => Withdrawal::Refuse,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Spelt {
    Plain(u8),
    Escaped(u8, u8),
}

const fn digit(half: u8) -> u8 {
    match half {
        0..=9 => b'0' + half,
        _ => b'A' + (half & 0x0f) - 10,
    }
}

/// As RFC 3986 2.3 says.
pub(crate) const fn spell(byte: u8) -> Spelt {
    match byte {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => Spelt::Plain(byte),
        _ => Spelt::Escaped(digit(byte >> 4), digit(byte & 0x0f)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decision_without_a_scope_gives_nothing() {
        assert_eq!(choice(false, false), Choice::Deny);
        assert_eq!(choice(true, false), Choice::Once);
        assert_eq!(choice(true, true), Choice::Keep);
        assert_eq!(choice(false, true), Choice::Neither);
    }

    #[test]
    fn a_kept_consent_ends_one_life_after_now() {
        assert_eq!(until(100, 50), Some(150));
        assert_eq!(until(u64::MAX - 1, 1), Some(u64::MAX));
        assert_eq!(until(u64::MAX, 1), None);
    }

    #[test]
    fn only_a_consent_is_deleted() {
        assert_eq!(withdraw(Stored::Consent), Withdrawal::Delete);
        assert_eq!(withdraw(Stored::Nothing), Withdrawal::Missing);
        assert_eq!(withdraw(Stored::Other), Withdrawal::Refuse);
    }

    #[test]
    fn only_an_unreserved_byte_is_written_as_it_is() {
        let plain = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~";
        for byte in 0..=u8::MAX {
            let want = if plain.contains(&byte) {
                Spelt::Plain(byte)
            } else {
                let text = format!("{byte:02X}").into_bytes();
                match text.as_slice() {
                    &[high, low] => Spelt::Escaped(high, low),
                    _ => Spelt::Plain(byte),
                }
            };
            assert_eq!(spell(byte), want, "{byte}");
        }
        assert_eq!(spell(b'&'), Spelt::Escaped(b'2', b'6'));
        assert_eq!(spell(b'/'), Spelt::Escaped(b'2', b'F'));
    }
}
