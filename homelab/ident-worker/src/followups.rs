use ident_host::{Counter, OutboxError};

pub const FOLLOWUP_QUEUE: &str = "ident-followups";

pub const FOLLOWUP_RETRIES: u32 = 12;

pub const FOLLOWUP_RETRY_SECS: u32 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    Finished,
    Again,
    Lost,
}

pub(crate) const fn last(attempts: u32) -> bool {
    attempts > FOLLOWUP_RETRIES
}

pub(crate) const fn fate(answer: Result<(), OutboxError>, attempts: u32) -> Fate {
    match answer {
        Ok(()) => Fate::Finished,
        Err(_) if last(attempts) => Fate::Lost,
        Err(_) => Fate::Again,
    }
}

pub(crate) const fn dropped(counter: Counter) -> Option<&'static str> {
    match counter {
        Counter::FollowupExpired
        | Counter::FollowupUnopenable
        | Counter::FollowupUnqueued
        | Counter::FollowupUndecided
        | Counter::MailRefused
        | Counter::NoticeCapped => Some(counter.name()),
        _ => None,
    }
}

pub(crate) fn line(counter: Counter) -> String {
    let entry = match counter {
        Counter::ClientKeyless(at) => Some(("client", at)),
        Counter::ResourceKeyless(at) => Some(("resource server", at)),
        _ => None,
    };
    if let Some((kind, at)) = entry {
        return format!(
            "IDENT_CLIENTS: {kind} {at}, counted from 0, is refused and the others are served: no key of its algorithm signs yet"
        );
    }
    match dropped(counter) {
        Some(name) => format!("a followup is lost: {name}"),
        None => format!("counted: {}", counter.name()),
    }
}

#[cfg(test)]
mod tests {
    use ident_host::{FOLLOWUP_MAX_AGE_SECS, OutboxError};

    use ident_host::Counter;

    use super::{FOLLOWUP_RETRIES, FOLLOWUP_RETRY_SECS, Fate, fate, line};

    #[test]
    fn a_message_is_finished_with_only_by_the_hosts_answer() {
        for attempts in [1, 12, 13, u32::MAX] {
            assert_eq!(fate(Ok(()), attempts), Fate::Finished);
        }
        for attempts in [0, 1, 12] {
            assert_eq!(fate(Err(OutboxError::Unavailable), attempts), Fate::Again);
        }
        for attempts in [13, 14] {
            assert_eq!(fate(Err(OutboxError::Unavailable), attempts), Fate::Lost);
        }
    }

    #[test]
    fn a_refused_entry_is_named_by_its_place_in_the_list() {
        assert_eq!(
            line(Counter::ClientKeyless(1)),
            "IDENT_CLIENTS: client 1, counted from 0, is refused and the others are served: no key of its algorithm signs yet"
        );
        assert_eq!(
            line(Counter::ResourceKeyless(0)),
            "IDENT_CLIENTS: resource server 0, counted from 0, is refused and the others are served: no key of its algorithm signs yet"
        );
    }

    #[test]
    fn the_last_retry_comes_before_a_followup_is_past_its_age() {
        let last = u64::from(FOLLOWUP_RETRIES) * u64::from(FOLLOWUP_RETRY_SECS);
        assert_eq!(last, 3_600);
        assert!(last < FOLLOWUP_MAX_AGE_SECS);
    }
}
