#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outer {
    Id,
    RawId,
    Kind,
    Response,
    Results,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Inner {
    ClientData,
    AuthenticatorData,
    Signature,
    UserHandle,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Created {
    ClientData,
    AttestationObject,
    Transports,
    Other,
}

pub(crate) const fn outer(name: &[u8]) -> Outer {
    match name {
        b"id" => Outer::Id,
        b"rawId" => Outer::RawId,
        b"type" => Outer::Kind,
        b"response" => Outer::Response,
        b"clientExtensionResults" => Outer::Results,
        _ => Outer::Other,
    }
}

pub(crate) const fn inner(name: &[u8]) -> Inner {
    match name {
        b"clientDataJSON" => Inner::ClientData,
        b"authenticatorData" => Inner::AuthenticatorData,
        b"signature" => Inner::Signature,
        b"userHandle" => Inner::UserHandle,
        _ => Inner::Other,
    }
}

pub(crate) const fn created(name: &[u8]) -> Created {
    match name {
        b"clientDataJSON" => Created::ClientData,
        b"attestationObject" => Created::AttestationObject,
        b"transports" => Created::Transports,
        _ => Created::Other,
    }
}

pub(crate) const fn text_bound(bytes: usize) -> usize {
    bytes.saturating_mul(4).saturating_add(2) / 3
}

pub(crate) const fn fits(text: usize, bytes: usize) -> bool {
    text <= text_bound(bytes) && text <= ident_base::MAX_B64URL_TEXT
}

pub(crate) const fn public_key(kind: &[u8]) -> bool {
    matches!(kind, b"public-key")
}

pub(crate) const fn same(left: &[u8], right: &[u8]) -> bool {
    let mut equal = left.len() == right.len();
    let (mut left, mut right) = (left, right);
    while let ([a, rest_left @ ..], [b, rest_right @ ..]) = (left, right) {
        equal &= *a == *b;
        left = rest_left;
        right = rest_right;
    }
    equal
}

#[cfg(test)]
mod tests {
    use super::{Created, Inner, Outer, created, fits, inner, outer, public_key, same, text_bound};
    use crate::{
        MAX_ATTESTATION_OBJECT, MAX_AUTHENTICATOR_DATA, MAX_CLIENT_DATA_JSON, MAX_CREDENTIAL_ID,
        MAX_MLDSA_SIGNATURE, MAX_SIGNATURE, MAX_USER_HANDLE,
    };

    #[test]
    fn each_member_is_named_exactly() {
        assert_eq!(outer(b"id"), Outer::Id);
        assert_eq!(outer(b"rawId"), Outer::RawId);
        assert_eq!(outer(b"type"), Outer::Kind);
        assert_eq!(outer(b"response"), Outer::Response);
        assert_eq!(outer(b"clientExtensionResults"), Outer::Results);
        assert_eq!(inner(b"clientDataJSON"), Inner::ClientData);
        assert_eq!(inner(b"authenticatorData"), Inner::AuthenticatorData);
        assert_eq!(inner(b"signature"), Inner::Signature);
        assert_eq!(inner(b"userHandle"), Inner::UserHandle);
        for name in [
            &b""[..],
            b"Id",
            b"rawid",
            b"id ",
            b"types",
            b"authenticatorAttachment",
            b"signature",
        ] {
            assert_eq!(outer(name), Outer::Other, "{name:?}");
        }
        for name in [
            &b""[..],
            b"clientDataJson",
            b"userhandle",
            b"signatures",
            b"id",
        ] {
            assert_eq!(inner(name), Inner::Other, "{name:?}");
        }
    }

    #[test]
    fn each_member_of_a_registration_is_named_exactly() {
        assert_eq!(created(b"clientDataJSON"), Created::ClientData);
        assert_eq!(created(b"attestationObject"), Created::AttestationObject);
        assert_eq!(created(b"transports"), Created::Transports);
        for name in [
            &b""[..],
            b"clientDataJson",
            b"attestationobject",
            b"transport",
            b"authenticatorData",
            b"publicKey",
            b"publicKeyAlgorithm",
            b"signature",
            b"id",
        ] {
            assert_eq!(created(name), Created::Other, "{name:?}");
        }
    }

    #[test]
    fn a_text_is_bounded_by_the_bytes_it_decodes_to() {
        let small = [0, 1, 2, 3, 4].map(text_bound);
        assert_eq!(small, [0, 2, 3, 4, 6]);
        for (bytes, bound) in [
            (MAX_USER_HANDLE, 86),
            (MAX_CREDENTIAL_ID, 1364),
            (MAX_SIGNATURE, 1366),
            (MAX_MLDSA_SIGNATURE, 6170),
            (MAX_CLIENT_DATA_JSON, 21846),
            (MAX_AUTHENTICATOR_DATA, 21846),
        ] {
            assert_eq!(text_bound(bytes), bound, "{bytes}");
            assert!(fits(bound, bytes), "{bytes} at the bound");
            assert!(fits(0, bytes), "{bytes} at zero");
            assert!(!fits(bound + 1, bytes), "{bytes} one past");
        }
        assert_eq!(text_bound(usize::MAX), usize::MAX / 3);
        assert_eq!(text_bound(MAX_ATTESTATION_OBJECT), 87382);
        assert_eq!(text_bound(49_152), 65_536);
        assert!(fits(65_536, MAX_ATTESTATION_OBJECT));
        assert!(!fits(65_537, MAX_ATTESTATION_OBJECT));
    }

    #[test]
    fn only_public_key_is_the_credential_type() {
        assert!(public_key(b"public-key"));
        for kind in [
            &b""[..],
            b"public-key ",
            b"Public-Key",
            b"public_key",
            b"public-ke",
            b"x",
        ] {
            assert!(!public_key(kind), "{kind:?}");
        }
    }

    #[test]
    fn only_the_same_bytes_are_the_same_text() {
        assert!(same(b"", b""));
        assert!(same(b"abc", b"abc"));
        for (left, right) in [
            (&b"abd"[..], &b"abc"[..]),
            (b"bbc", b"abc"),
            (b"ab", b"abc"),
            (b"abc", b"ab"),
            (b"", b"a"),
            (b"a", b""),
            (b"ABC", b"abc"),
        ] {
            assert!(!same(left, right), "{left:?} {right:?}");
        }
    }
}
