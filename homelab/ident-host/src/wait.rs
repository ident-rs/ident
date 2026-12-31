pub(crate) enum Read {
    Unnamed,
    Failed,
    Absent,
    Found { stated: bool },
}

pub(crate) enum Told {
    Unknown,
    State,
    Nothing,
}

pub(crate) const fn tell(read: Read) -> Told {
    match read {
        Read::Unnamed | Read::Absent => Told::Unknown,
        Read::Found { stated: true } => Told::State,
        Read::Failed | Read::Found { stated: false } => Told::Nothing,
    }
}

#[cfg(test)]
mod tests {
    use super::{Read, Told, tell};

    #[test]
    fn only_a_subject_that_names_no_account_is_told_unknown() {
        assert!(matches!(tell(Read::Unnamed), Told::Unknown));
        assert!(matches!(tell(Read::Absent), Told::Unknown));
        assert!(matches!(tell(Read::Found { stated: true }), Told::State));
        assert!(matches!(tell(Read::Failed), Told::Nothing));
        assert!(matches!(tell(Read::Found { stated: false }), Told::Nothing));
    }
}
