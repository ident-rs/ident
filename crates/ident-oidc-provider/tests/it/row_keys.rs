use crate::common;

use common::{Result, a2_pair, es_pair, published, rsa_pair, synthetic};
use ident_oidc_provider::{ErrorKind, KeyPurpose, MAX_KEYS, SigningKeys};

fn kind(keys: Vec<ident_oidc_provider::PublishedKey>) -> core::result::Result<usize, ErrorKind> {
    SigningKeys::new(keys)
        .map(|set| set.kids().count())
        .map_err(|e| e.kind())
}

#[test]
fn several_kids_keep_their_order() -> Result {
    let (a, r, e) = (a2_pair()?, rsa_pair()?, es_pair()?);
    for order in [[&a, &r, &e], [&e, &r, &a], [&r, &e, &a]] {
        let purposes = order.map(|p| {
            if p.kid == a.kid {
                KeyPurpose::AccessToken
            } else {
                KeyPurpose::IdToken
            }
        });
        let keys = SigningKeys::new(
            order
                .iter()
                .zip(purposes)
                .map(|(p, purpose)| published(p, purpose))
                .collect::<Result<_>>()?,
        )?;
        assert_eq!(
            keys.kids().collect::<Vec<_>>(),
            order.map(|p| p.kid.as_str())
        );
    }
    Ok(())
}

#[test]
fn a_repeated_kid_is_duplicate() -> Result {
    let keys = vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
    ];
    assert_eq!(kind(keys), Err(ErrorKind::Duplicate));
    let once = vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
    ];
    assert_eq!(kind(once), Ok(2));
    Ok(())
}

#[test]
fn the_count_is_bounded_at_max_keys() -> Result {
    assert_eq!(MAX_KEYS, 24);
    let many = |count: usize| -> Result<Vec<ident_oidc_provider::PublishedKey>> {
        (0..count)
            .map(|i| {
                let purpose = if i % 2 == 0 {
                    KeyPurpose::IdToken
                } else {
                    KeyPurpose::AccessToken
                };
                synthetic(u8::try_from(i)?, purpose)
            })
            .collect()
    };
    assert_eq!(kind(many(MAX_KEYS)?), Ok(MAX_KEYS));
    assert_eq!(kind(many(MAX_KEYS + 1)?), Err(ErrorKind::TooLarge));
    assert_eq!(kind(Vec::new()), Err(ErrorKind::Missing));
    Ok(())
}
