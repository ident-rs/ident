//! L3 8.4.
use const_oid::ObjectIdentifier;
use der::asn1::{AnyRef, OctetStringRef, UintRef};
use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};

use super::statement::{algorithm, certified, extension, members};
use super::{Statement, Verified};
use crate::cbor::Value;
use crate::error::{Error, ErrorKind};
use crate::policy::KeyEnforcement;
use crate::trust::{AttestationType, Format};

const KEY_DESCRIPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.1.17");

const PURPOSE: TagNumber = TagNumber(1);
const ALL_APPLICATIONS: TagNumber = TagNumber(600);
const ORIGIN: TagNumber = TagNumber(702);
const SIGN: &[u8] = &[2];
const GENERATED: &[u8] = &[2, 1, 0];

pub(super) fn verify(statement: &Statement<'_>) -> Result<Verified, Error> {
    let invalid = Error::new(ErrorKind::AttestationInvalid);
    let attested = statement.auth_data.attested.as_ref().ok_or(invalid)?;
    let Some([alg, Value::Bytes(sig), x5c]) = members(statement.att_stmt, ["alg", "sig", "x5c"])
    else {
        return Err(invalid);
    };
    let alg = algorithm(alg).ok_or(invalid)?;
    let signed = statement.signed();
    certified(
        Format::AndroidKey,
        AttestationType::Basic,
        x5c,
        |leaf, above| {
            let mut held = extension(leaf, KEY_DESCRIPTION);
            let (Some((_, description)), None) = (held.next(), held.next()) else {
                return false;
            };
            leaf.certifies(&attested.public_key)
                && leaf.signed(alg, &signed, sig)
                && above
                    .iter()
                    .all(|cert| extension(cert, KEY_DESCRIPTION).next().is_none())
                && attests(
                    description,
                    &statement.client_data_hash,
                    statement.android_key,
                )
        },
    )
}

fn attests(description: &[u8], challenge: &[u8], enforcement: KeyEnforcement) -> bool {
    let Ok((answered, software, tee)) = read(description) else {
        return false;
    };
    let trusted = match enforcement {
        KeyEnforcement::TrustedEnvironment => &[&tee][..],
        KeyEnforcement::AnyList => &[&tee, &software],
    };
    let mut origins = trusted.iter().filter_map(|list| list.generated).peekable();
    answered == challenge
        && !software.all_applications
        && !tee.all_applications
        && origins.peek().is_some()
        && origins.all(|generated| generated)
        && trusted.iter().any(|list| list.signs == Some(true))
}

#[derive(Default)]
struct List {
    signs: Option<bool>,
    generated: Option<bool>,
    all_applications: bool,
}

fn read(description: &[u8]) -> der::Result<(&[u8], List, List)> {
    let mut reader = SliceReader::new(description)?;
    let read = reader.sequence(|r| {
        for tag in [Tag::Integer, Tag::Enumerated, Tag::Integer, Tag::Enumerated] {
            tag_is(AnyRef::decode(r)?.tag(), tag)?;
        }
        let challenge = <&OctetStringRef>::decode(r)?.as_bytes();
        let _unique_id = <&OctetStringRef>::decode(r)?;
        let lists = (list(r)?, list(r)?);
        r.drain(r.remaining_len())?;
        der::Result::Ok((challenge, lists.0, lists.1))
    })?;
    reader.finish()?;
    Ok(read)
}

fn list<'a>(reader: &mut impl Reader<'a>) -> der::Result<List> {
    let mut list = List::default();
    reader.sequence(|r| {
        while !r.is_finished() {
            let entry = AnyRef::decode(r)?;
            let Tag::ContextSpecific {
                constructed: true,
                number,
            } = entry.tag()
            else {
                return Err(entry.tag().unexpected_error(None).into());
            };
            let before = match number {
                PURPOSE => list.signs.replace(signs(entry.value())?),
                ORIGIN => list.generated.replace(entry.value() == GENERATED),
                ALL_APPLICATIONS => {
                    list.all_applications = true;
                    None
                }
                _ => None,
            };
            if before.is_some() {
                return Err(entry.tag().value_error().into());
            }
        }
        der::Result::Ok(())
    })?;
    Ok(list)
}

fn signs(purposes: &[u8]) -> der::Result<bool> {
    let set = AnyRef::from_der(purposes)?;
    tag_is(set.tag(), Tag::Set)?;
    let mut reader = SliceReader::new(set.value())?;
    let mut signs = false;
    while !reader.is_finished() {
        signs |= UintRef::decode(&mut reader)?.as_bytes() == SIGN;
    }
    Ok(signs)
}

fn tag_is(tag: Tag, want: Tag) -> der::Result<()> {
    if tag == want {
        Ok(())
    } else {
        Err(tag.unexpected_error(Some(want)).into())
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use ident_base::UnixTime;

    use super::{KEY_DESCRIPTION, attests};
    use crate::attestation::chain::{Certificate, LeafDates, Walk, walk};
    use crate::attestation::statement::extension;
    use crate::error::{Error, ErrorKind};
    use crate::policy::KeyEnforcement;

    macro_rules! chain {
        ($level:literal) => {
            [
                &include_bytes!(concat!(
                    "../../../../vectors/android-key-attestation/der/algorithm_EC_SecurityLevel_",
                    $level,
                    "/cert0.der"
                ))[..],
                include_bytes!(concat!(
                    "../../../../vectors/android-key-attestation/der/algorithm_EC_SecurityLevel_",
                    $level,
                    "/cert1.der"
                )),
                include_bytes!(concat!(
                    "../../../../vectors/android-key-attestation/der/algorithm_EC_SecurityLevel_",
                    $level,
                    "/cert2.der"
                )),
                include_bytes!(concat!(
                    "../../../../vectors/android-key-attestation/der/algorithm_EC_SecurityLevel_",
                    $level,
                    "/cert3.der"
                )),
            ]
        };
    }

    #[test]
    fn a_real_keystore_attests_its_key_under_the_google_root() -> Result<(), Error> {
        let broken = Err(ErrorKind::AttestationInvalid);
        for (chain, want) in [
            (chain!("TEE"), Ok(Walk::Anchored(0))),
            (chain!("StrongBox"), broken),
        ] {
            let [leaf, .., root] = chain;
            let leaf = Certificate::parse(leaf)?;
            let held: Vec<_> = extension(&leaf, KEY_DESCRIPTION).collect();
            let [(false, description)] = held.as_slice() else {
                return Err(crate::testing::bad(()));
            };
            let tee = KeyEnforcement::TrustedEnvironment;
            assert!(attests(description, b"abc", tee));
            assert!(!attests(description, b"abd", tee));
            let x5c: Vec<_> = chain.iter().map(|der| der.to_vec()).collect();
            let now = UnixTime::new(1_700_000_000);
            let walked = walk(&x5c, &[root], now, LeafDates::Ignored);
            assert_eq!(walked.map_err(|e| e.kind()), want);
        }
        Ok(())
    }
}
