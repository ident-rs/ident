/// RFC 9068 3.
pub(crate) fn admits(names: &[&[u8]], registered: bool, grants: &[&[u8]]) -> bool {
    match names {
        [] => true,
        [name] => registered && grants.contains(name),
        _ => false,
    }
}

pub(crate) fn keeps(held: Option<&[u8]>, names: &[&[u8]]) -> bool {
    match (held, names) {
        (None, []) => true,
        (Some(held), [name]) => held == *name,
        _ => false,
    }
}

pub(crate) fn within(scope: &[u8], resource: &[&[u8]], grant: &[&[u8]]) -> bool {
    resource.contains(&scope) && grant.contains(&scope)
}

/// RFC 9068 2.2.3.
pub(crate) fn carries(scope: &[u8], own: &[&[u8]], resource: &[&[u8]], grant: &[&[u8]]) -> bool {
    !own.contains(&scope) && within(scope, resource, grant)
}

#[cfg(test)]
mod tests {
    use super::{admits, keeps};

    #[test]
    fn two_names_are_refused_though_each_is_registered_granted_and_held() {
        const A: &[u8] = b"https://a.example";
        const B: &[u8] = b"https://b.example";
        assert!(admits(&[A], true, &[A, B]));
        assert!(keeps(Some(A), &[A]));
        for names in [&[A, A][..], &[A, B][..]] {
            assert!(!admits(names, true, &[A, B]), "{names:?}");
            assert!(!keeps(Some(A), names), "{names:?}");
        }
    }
}
