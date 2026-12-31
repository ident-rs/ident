use ident_oidc_provider::{Key, Record};

pub(crate) fn check(data: &[u8]) {
    if let Ok(record) = Record::decode(data) {
        assert_eq!(record.encode(), data, "a record encodes to its bytes");
    }
    if let Ok(key) = Key::decode(data) {
        assert_eq!(key.encode().to_vec(), data, "a key encodes to its bytes");
    }
}
