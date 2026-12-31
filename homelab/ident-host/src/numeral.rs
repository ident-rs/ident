fn appended(number: u32, digit: u8) -> Option<u32> {
    number.checked_mul(10)?.checked_add(u32::from(digit))
}

pub(crate) fn version(text: &[u8]) -> Option<u32> {
    let mut rest = text;
    let mut number = match text {
        [] | [b'0', ..] => None,
        _ => Some(0_u32),
    };
    while let [first, tail @ ..] = rest {
        number = match number {
            Some(sum) if first.is_ascii_digit() => appended(sum, first.saturating_sub(b'0')),
            _ => None,
        };
        rest = tail;
    }
    number
}

#[cfg(test)]
mod tests {
    use super::version;

    #[test]
    fn a_version_is_a_decimal_from_one_with_no_leading_zero() {
        assert_eq!(version(b"1"), Some(1));
        assert_eq!(version(b"10"), Some(10));
        assert_eq!(version(b"907"), Some(907));
        assert_eq!(version(b"4294967295"), Some(u32::MAX));
        for refused in [
            &b""[..],
            b"0",
            b"01",
            b"00",
            b"4294967296",
            b"42949672950",
            b"99999999999999999999",
            b"+1",
            b"-1",
            b" 1",
            b"1 ",
            b"1_0",
            b"1a",
            b"a1",
            b"1/",
            b"1:",
            b"\xd9\xa1",
        ] {
            assert_eq!(version(refused), None, "{refused:?}");
        }
    }
}
