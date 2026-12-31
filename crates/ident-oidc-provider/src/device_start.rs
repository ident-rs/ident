#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Client,
    Scopes,
}

pub(crate) fn start<S>(
    allowed: bool,
    asked: Option<S>,
    now: u64,
    life: u64,
) -> Result<(S, u64), Refusal> {
    match (allowed, asked) {
        (false, _) => Err(Refusal::Client),
        (true, None) => Err(Refusal::Scopes),
        (true, Some(scopes)) => Ok((scopes, now.saturating_add(life))),
    }
}

pub(crate) const LETTERS: u8 = 20;

const FAIR: u8 = 240;

pub(crate) const fn letter(byte: u8) -> Option<u8> {
    if byte < FAIR {
        Some(byte % LETTERS)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{LETTERS, Refusal, letter, start};
    use crate::device::CODE_ALPHABET;

    #[test]
    fn the_client_is_judged_before_the_scopes_and_the_expiry_is_one_lifetime_on() {
        assert_eq!(start(false, Some('s'), 10, 5), Err(Refusal::Client));
        assert_eq!(start::<char>(false, None, 10, 5), Err(Refusal::Client));
        assert_eq!(start::<char>(true, None, 10, 5), Err(Refusal::Scopes));
        assert_eq!(start(true, Some('s'), 10, 5), Ok(('s', 15)));
        assert_eq!(start(true, Some('s'), u64::MAX, 5), Ok(('s', u64::MAX)));
    }

    #[test]
    fn each_place_in_the_alphabet_has_twelve_bytes_and_the_last_sixteen_have_none() {
        assert_eq!(CODE_ALPHABET.len(), usize::from(LETTERS));
        for place in 0..LETTERS {
            let bytes: Vec<u8> = (0..=u8::MAX)
                .filter(|b| letter(*b) == Some(place))
                .collect();
            let want: Vec<u8> = (0..12).map(|i| place + 20 * i).collect();
            assert_eq!(bytes, want);
        }
        let again: Vec<u8> = (0..=u8::MAX).filter(|b| letter(*b).is_none()).collect();
        assert_eq!(again, (240..=u8::MAX).collect::<Vec<_>>());
    }
}
