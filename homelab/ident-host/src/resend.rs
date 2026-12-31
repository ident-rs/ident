pub(crate) enum Lost {
    Refused,
    Unknown,
}

pub(crate) const RESENDS: u8 = 2;

pub(crate) const fn resend(lost: Lost, left: u8) -> Option<u8> {
    match lost {
        Lost::Refused => None,
        Lost::Unknown => left.checked_sub(1),
    }
}

#[cfg(test)]
mod tests {
    use super::{Lost, RESENDS, resend};

    #[test]
    fn only_an_unknown_outcome_is_sent_again_and_only_while_a_resend_is_left() {
        for left in [0, 1, 2, u8::MAX] {
            assert_eq!(resend(Lost::Refused, left), None, "{left}");
        }
        assert_eq!(resend(Lost::Unknown, 0), None);
        assert_eq!(resend(Lost::Unknown, 1), Some(0));
        assert_eq!(resend(Lost::Unknown, 2), Some(1));
        assert_eq!(resend(Lost::Unknown, u8::MAX), Some(254));
        assert_eq!(RESENDS, 2);
        let mut sends = 1_u8;
        let mut left = RESENDS;
        while let Some(fewer) = resend(Lost::Unknown, left) {
            sends = sends.saturating_add(1);
            left = fewer;
        }
        assert_eq!(sends, 3);
    }
}
