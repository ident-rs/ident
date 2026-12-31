#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
    Held,
    Named { held: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cookie {
    Clear,
    Keep,
}

pub(crate) const fn cookie(ended: Ended) -> Cookie {
    match ended {
        Ended::Held | Ended::Named { held: true } => Cookie::Clear,
        Ended::Named { held: false } => Cookie::Keep,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place {
    Endpoint,
    Confirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Said {
    End,
    Ask,
    Refuse,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Next {
    End,
    Ask,
    Refuse,
}

pub(crate) const fn next(place: Place, said: Said) -> Next {
    match (said, place) {
        (Said::End, _) | (Said::Ask, Place::Confirmed) => Next::End,
        (Said::Ask, Place::Endpoint) => Next::Ask,
        (Said::Refuse, _) => Next::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::{Cookie, Ended, Next, Place, Said, cookie, next};

    #[test]
    fn what_must_be_asked_ends_no_session_before_the_yes() {
        assert_eq!(next(Place::Endpoint, Said::Ask), Next::Ask);
        assert_eq!(next(Place::Confirmed, Said::Ask), Next::End);
        for place in [Place::Endpoint, Place::Confirmed] {
            assert_eq!(next(place, Said::End), Next::End);
            assert_eq!(next(place, Said::Refuse), Next::Refuse);
        }
    }

    #[test]
    fn only_the_end_of_the_held_session_clears_its_cookie() {
        assert_eq!(cookie(Ended::Held), Cookie::Clear);
        assert_eq!(cookie(Ended::Named { held: true }), Cookie::Clear);
        assert_eq!(cookie(Ended::Named { held: false }), Cookie::Keep);
    }
}
