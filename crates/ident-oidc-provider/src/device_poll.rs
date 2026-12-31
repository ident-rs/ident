use crate::device::{POLL_INTERVAL_SECS, SLOW_DOWN_SECS};
use crate::device_decide::State;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Pace {
    pub(crate) interval: u64,
    pub(crate) next: u64,
}

impl Pace {
    pub(crate) const fn starting(now: u64) -> Self {
        Self::polled(POLL_INTERVAL_SECS, now)
    }

    const fn polled(interval: u64, now: u64) -> Self {
        Self {
            interval,
            next: now.saturating_add(interval),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer<'a, W> {
    Unknown,
    Expired,
    Denied,
    Pending(Pace),
    SlowDown(Pace),
    Approved(&'a W),
}

/// RFC 8628 3.5.
pub(crate) const fn poll<W>(own: bool, expires: u64, state: &State<W>, now: u64) -> Answer<'_, W> {
    if !own {
        return Answer::Unknown;
    }
    if expires <= now {
        return Answer::Expired;
    }
    match state {
        State::Approved(who) => Answer::Approved(who),
        State::Denied => Answer::Denied,
        State::Pending(pace) if now < pace.next => {
            let interval = pace.interval.saturating_add(SLOW_DOWN_SECS);
            Answer::SlowDown(Pace::polled(interval, now))
        }
        State::Pending(pace) => Answer::Pending(Pace::polled(pace.interval, now)),
    }
}

#[cfg(test)]
mod tests {
    use super::{Answer, Pace, poll};
    use crate::device_decide::State;

    const fn pending(interval: u64, next: u64) -> State<char> {
        State::Pending(Pace { interval, next })
    }

    #[test]
    fn an_interval_and_a_next_poll_stop_at_the_largest_number() {
        let last = Pace {
            interval: u64::MAX,
            next: u64::MAX,
        };
        let state = pending(u64::MAX, 101);
        assert_eq!(poll(true, 900, &state, 100), Answer::SlowDown(last));
    }

    #[test]
    fn a_poll_ten_seconds_early_slows_down_and_one_at_its_time_keeps_a_longer_interval() {
        let pace = |interval, next| Pace { interval, next };
        for (interval, next, want) in [
            (10, 110, Answer::SlowDown(pace(15, 115))),
            (15, 100, Answer::Pending(pace(15, 115))),
        ] {
            assert_eq!(poll(true, 900, &pending(interval, next), 100), want);
        }
    }

    #[test]
    fn another_clients_code_is_unknown_in_every_state_and_a_code_is_good_until_it_expires() {
        for state in [pending(5, 0), State::Approved('a'), State::Denied] {
            assert_eq!(poll(false, 900, &state, 100), Answer::Unknown);
            assert_eq!(poll(false, 100, &state, 100), Answer::Unknown);
        }
        let approved = State::Approved('a');
        assert_eq!(poll(true, 101, &approved, 100), Answer::Approved(&'a'));
        assert_eq!(poll(true, 101, &State::<char>::Denied, 100), Answer::Denied);
    }
}
