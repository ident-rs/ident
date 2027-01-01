use ident_host::{Counter, OutboxError};

pub const FOLLOWUP_QUEUE: &str = "ident-followups";

/// As often as the platform allows.
pub const FOLLOWUP_RETRIES: u32 = 100;

/// The seconds before a followup comes again after its event broke off:
/// with `FOLLOWUP_RETRIES`, longer than its age limit.
pub const FOLLOWUP_RETRY_SECS: u32 = 900;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fate {
    Finished,
    Again(u32),
    Lost,
}

pub(crate) const fn last(attempts: u32) -> bool {
    attempts > FOLLOWUP_RETRIES
}

pub(crate) const fn fate(
    answer: Result<(), OutboxError>,
    attempts: u32,
    wait: Option<u32>,
) -> Fate {
    match (answer, wait) {
        (Ok(()), _) => Fate::Finished,
        (Err(_), Some(wait)) if !last(attempts) => Fate::Again(wait),
        (Err(_), _) => Fate::Lost,
    }
}

pub(crate) const fn dropped(counter: Counter) -> Option<&'static str> {
    match counter {
        Counter::FollowupExpired
        | Counter::FollowupUnopenable
        | Counter::FollowupUnqueued
        | Counter::FollowupUndecided
        | Counter::MailRefused
        | Counter::LinkEnded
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
    if counter == Counter::GroupUnfollowed {
        return "an account cannot be read: it may keep the old name of a group that was renamed or removed".to_owned();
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
        let failed = Err(OutboxError::Unavailable);
        for attempts in [1, 100, 101, u32::MAX] {
            assert_eq!(fate(Ok(()), attempts, None), Fate::Finished);
            assert_eq!(fate(failed, attempts, None), Fate::Lost);
        }
        for attempts in [0, 1, 100] {
            assert_eq!(fate(failed, attempts, Some(30)), Fate::Again(30));
        }
        for attempts in [101, 102] {
            assert_eq!(fate(failed, attempts, Some(30)), Fate::Lost);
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
    fn a_followup_whose_event_breaks_off_each_time_comes_again_until_it_is_past_its_age() {
        let last = u64::from(FOLLOWUP_RETRIES) * u64::from(FOLLOWUP_RETRY_SECS);
        assert_eq!(last, 90_000);
        assert!(last > FOLLOWUP_MAX_AGE_SECS);
    }
}
