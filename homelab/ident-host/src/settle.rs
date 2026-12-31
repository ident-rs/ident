pub(crate) enum Reply {
    Applied([u8; 16]),
    Conflict { unguarded: usize },
    Unreadable,
}

pub(crate) enum Settled {
    Mint,
    Again,
    Foreign,
    Refuse,
}

pub(crate) const fn settle(sent: [u8; 16], reply: Reply) -> Settled {
    match reply {
        Reply::Applied(id) if u128::from_be_bytes(id) == u128::from_be_bytes(sent) => Settled::Mint,
        Reply::Applied(_) => Settled::Foreign,
        Reply::Conflict { unguarded: 0 } => Settled::Again,
        _ => Settled::Refuse,
    }
}

#[cfg(test)]
mod tests {
    use super::{Reply, Settled, settle};

    #[test]
    fn only_the_sent_id_mints_and_another_id_is_foreign() {
        let sent = [7_u8; 16];
        let mut other = sent;
        if let Some(last) = other.last_mut() {
            *last = 8;
        }
        assert!(matches!(settle(sent, Reply::Applied(sent)), Settled::Mint));
        assert!(matches!(
            settle(sent, Reply::Applied(other)),
            Settled::Foreign
        ));
        assert!(matches!(
            settle(sent, Reply::Applied([0; 16])),
            Settled::Foreign
        ));
        assert!(matches!(
            settle(sent, Reply::Conflict { unguarded: 0 }),
            Settled::Again
        ));
        assert!(matches!(
            settle(sent, Reply::Conflict { unguarded: 1 }),
            Settled::Refuse
        ));
        assert!(matches!(settle(sent, Reply::Unreadable), Settled::Refuse));
    }
}
