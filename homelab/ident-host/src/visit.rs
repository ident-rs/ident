pub(crate) enum Seen {
    Absent,
    Anonymous,
    Session { claimed: bool },
    Busy,
    Failed,
    Unknown,
}

pub(crate) enum Given {
    Nothing,
    Claim,
    Refuse,
}

pub(crate) const fn give(seen: Seen) -> Given {
    match seen {
        Seen::Absent | Seen::Anonymous => Given::Nothing,
        Seen::Session { claimed: true } => Given::Claim,
        _ => Given::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::{Given, Seen, give};

    #[test]
    fn only_a_claimed_session_gives_a_claim_and_only_no_session_gives_nothing() {
        assert!(matches!(give(Seen::Absent), Given::Nothing));
        assert!(matches!(give(Seen::Anonymous), Given::Nothing));
        assert!(matches!(
            give(Seen::Session { claimed: true }),
            Given::Claim
        ));
        assert!(matches!(
            give(Seen::Session { claimed: false }),
            Given::Refuse
        ));
        assert!(matches!(give(Seen::Busy), Given::Refuse));
        assert!(matches!(give(Seen::Failed), Given::Refuse));
        assert!(matches!(give(Seen::Unknown), Given::Refuse));
    }
}
