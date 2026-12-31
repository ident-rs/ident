use crate::device_approve::MAX_LOGIN_AGE_SECS;
use crate::device_poll::Pace;

pub(crate) const fn fresh(auth_time: u64, now: u64) -> bool {
    auth_time <= now && now.saturating_sub(auth_time) <= MAX_LOGIN_AGE_SECS
}

pub(crate) fn max_age(required: bool, asked: Option<u64>) -> Option<u64> {
    if required {
        Some(asked.map_or(MAX_LOGIN_AGE_SECS, |asked| asked.min(MAX_LOGIN_AGE_SECS)))
    } else {
        asked
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Wait {
    Login { issued: u64 },
    Consent { asked: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    LoggedIn { auth_time: u64 },
    Decided,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Turn {
    Refuse,
    Login,
    Code,
}

pub(crate) const fn turn(wait: Wait, answer: Answer, now: u64) -> Turn {
    match (wait, answer) {
        (Wait::Login { issued }, Answer::LoggedIn { auth_time }) => {
            if fresh(auth_time, now) && auth_time >= issued {
                Turn::Code
            } else {
                Turn::Login
            }
        }
        (Wait::Consent { asked: true }, Answer::Decided) => Turn::Code,
        (Wait::Consent { .. }, _) | (Wait::Login { .. }, Answer::Decided) => Turn::Refuse,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum State<W> {
    Pending(Pace),
    Approved(W),
    Denied,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Act<W> {
    Ask,
    Approve { who: W, within: bool },
    Deny,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refusal {
    Code,
    Scopes,
}

pub(crate) fn decide<W>(state: &State<W>, act: Act<W>) -> Result<Option<State<W>>, Refusal> {
    match (state, act) {
        (State::Approved(_) | State::Denied, _) => Err(Refusal::Code),
        (State::Pending(_), Act::Ask) => Ok(None),
        (State::Pending(_), Act::Approve { within: false, .. }) => Err(Refusal::Scopes),
        (State::Pending(_), Act::Approve { who, within: true }) => Ok(Some(State::Approved(who))),
        (State::Pending(_), Act::Deny) => Ok(Some(State::Denied)),
    }
}

#[cfg(test)]
mod tests {
    use super::{Act, Answer, Refusal, State, Turn, Wait, decide, max_age, turn};

    #[test]
    fn a_registration_bounds_the_max_age_and_never_loosens_it() {
        for (asked, want) in [(0, 0), (299, 299), (300, 300), (301, 300)] {
            assert_eq!(max_age(false, Some(asked)), Some(asked));
            assert_eq!(max_age(true, Some(asked)), Some(want), "{asked}");
        }
    }

    #[test]
    fn a_login_older_than_the_bound_is_asked_again_and_a_login_answers_no_question() {
        let (old, answer) = (
            Wait::Login { issued: 0 },
            Answer::LoggedIn { auth_time: 699 },
        );
        assert_eq!(turn(old, answer, 1_000), Turn::Login);
        let answer = Answer::LoggedIn { auth_time: 1_000 };
        let other = Wait::Consent { asked: false };
        assert_eq!(turn(other, answer, 1_000), Turn::Refuse);
    }

    #[test]
    fn an_authorization_that_is_decided_is_never_decided_again() {
        let approve = |within| Act::Approve { who: 'a', within };
        for act in [approve(true), approve(false), Act::Deny] {
            for state in [State::Approved('b'), State::Denied] {
                assert_eq!(decide(&state, act.clone()), Err(Refusal::Code));
            }
        }
    }
}
