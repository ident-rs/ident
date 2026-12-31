use ident_accounts::HashReply;
use ident_base::SecretBytes;

pub(crate) fn reply(answer: Option<SecretBytes>) -> HashReply {
    answer.map_or(HashReply::Unavailable, HashReply::decode)
}

#[cfg(test)]
mod tests {
    use ident_accounts::HashReply;
    use ident_base::{Secret, SecretBytes};

    use super::reply;

    #[test]
    fn only_a_whole_reply_is_more_than_unavailable() {
        let tag = HashReply::Tag(Secret::new([7; 32])).encode();
        assert!(matches!(reply(Some(tag)), HashReply::Tag(_)));
        let missing = HashReply::PepperMissing.encode();
        assert!(matches!(reply(Some(missing)), HashReply::PepperMissing));
        assert!(matches!(reply(None), HashReply::Unavailable));
        let unread: [&[u8]; 5] = [&[], &[1, 3], &[1, 1], &[1, 1, 7], &[2, 2]];
        for bytes in unread {
            let answer = Some(SecretBytes::new(bytes.to_vec()));
            assert!(matches!(reply(answer), HashReply::Unavailable), "{bytes:?}");
        }
    }
}
