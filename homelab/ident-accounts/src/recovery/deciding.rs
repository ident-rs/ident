#[derive(Clone, Copy, Debug)]
pub(super) struct Facts {
    pub(super) permit: bool,
    pub(super) named: bool,
    pub(super) active: bool,
    pub(super) listed: bool,
    pub(super) stored: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    Open,
    Count,
    Keep,
}

pub(super) const fn decide(facts: &Facts) -> Verdict {
    match facts {
        Facts { permit: false, .. } => Verdict::Keep,
        Facts {
            permit: true,
            named: true,
            active: true,
            listed: true,
            stored: true,
        } => Verdict::Open,
        _ => Verdict::Count,
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Addressee {
    pub(super) holds: bool,
    pub(super) active: bool,
    pub(super) admin: bool,
}

pub(super) const fn mailable(to: &Addressee) -> bool {
    matches!(
        to,
        Addressee {
            holds: true,
            active: true,
            admin: false
        }
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Day {
    pub(crate) day: u32,
    pub(crate) sent: u32,
}

pub(crate) const fn one_more(seen: Option<Day>, today: u32, bound: u32) -> Option<Day> {
    let count = match seen {
        Some(seen) if seen.day >= today => seen,
        _ => Day {
            day: today,
            sent: 0,
        },
    };
    if count.sent >= bound {
        return None;
    }
    Some(Day {
        day: count.day,
        sent: count.sent.saturating_add(1),
    })
}

#[cfg(test)]
mod tests {
    use super::{Addressee, Day, Facts, Verdict, decide, mailable, one_more};

    #[test]
    fn a_code_opens_only_when_nothing_is_missing() {
        for bits in 0..32_u8 {
            let bit = |n: u8| bits & (1 << n) != 0;
            let facts = Facts {
                permit: bit(0),
                named: bit(1),
                active: bit(2),
                listed: bit(3),
                stored: bit(4),
            };
            let verdict = match (bits, bit(0)) {
                (31, _) => Verdict::Open,
                (_, true) => Verdict::Count,
                (_, false) => Verdict::Keep,
            };
            assert_eq!(decide(&facts), verdict, "{facts:?}");
        }
    }

    #[test]
    fn a_mail_goes_to_an_active_member_who_holds_the_address() {
        for bits in 0..8_u8 {
            let to = Addressee {
                holds: bits & 1 != 0,
                active: bits & 2 != 0,
                admin: bits & 4 != 0,
            };
            assert_eq!(mailable(&to), bits == 3, "{to:?}");
        }
    }

    #[test]
    fn a_day_counts_up_to_its_bound() {
        let day = |day, sent| Some(Day { day, sent });
        for (seen, counted) in [
            (None, day(7, 1)),
            (day(7, 1), day(7, 2)),
            (day(7, 2), day(7, 3)),
            (day(7, 3), None),
            (day(7, u32::MAX), None),
            (day(6, 3), day(7, 1)),
            (day(8, 1), day(8, 2)),
            (day(8, 3), None),
        ] {
            assert_eq!(one_more(seen, 7, 3), counted, "{seen:?}");
        }
    }
}
