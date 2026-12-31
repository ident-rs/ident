#[derive(Clone, Copy)]
pub(crate) enum Seat {
    Held,
    Vacant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Roll {
    Whole,
    Moved,
    Broken,
}

pub(crate) fn call(first: u64, again: Option<u64>, seats: &[Seat]) -> Roll {
    let mut vacant = false;
    let mut rest = seats;
    while let [seat, tail @ ..] = rest {
        if matches!(seat, Seat::Vacant) {
            vacant = true;
        }
        rest = tail;
    }
    if again != Some(first) {
        Roll::Moved
    } else if vacant {
        Roll::Broken
    } else {
        Roll::Whole
    }
}

#[cfg(test)]
mod tests {
    use super::{Roll, Seat, call};

    #[test]
    fn only_an_unmoved_head_with_every_seat_held_is_whole() {
        assert_eq!(call(7, Some(7), &[]), Roll::Whole);
        assert_eq!(call(7, Some(7), &[Seat::Held, Seat::Held]), Roll::Whole);
        assert_eq!(call(7, Some(7), &[Seat::Held, Seat::Vacant]), Roll::Broken);
        assert_eq!(call(7, Some(7), &[Seat::Vacant, Seat::Held]), Roll::Broken);
        assert_eq!(call(7, Some(7), &[Seat::Vacant]), Roll::Broken);
    }

    #[test]
    fn a_moved_head_is_moved_whatever_the_seats() {
        let held = [Seat::Held];
        let vacant = [Seat::Vacant];
        let seats: [&[Seat]; 3] = [&[], &held, &vacant];
        for seat in seats {
            assert_eq!(call(7, Some(8), seat), Roll::Moved);
            assert_eq!(call(7, Some(6), seat), Roll::Moved);
            assert_eq!(call(7, None, seat), Roll::Moved);
            assert_eq!(call(0, None, seat), Roll::Moved);
        }
        assert_eq!(call(0, Some(0), &held), Roll::Whole);
    }
}
