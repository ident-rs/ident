use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

use ident_base::{Digest, Row, Scope, StoreKey, UnixTime, Version};

use super::{
    Aaguid, AuthenticationCeremony, Credential, CredentialId, Key, Record, RegistrationCeremony,
};
use crate::cose::{CoseAlgorithm, CoseKey};
use crate::error::{Error, ErrorKind};
use crate::extensions::{
    AppId, LargeBlobOp, LargeBlobRequest, PrfEval, PrfRequest, RegistrationExtensions,
};
use crate::options::{
    Attachment, AuthenticationOptions, Conveyance, Hint, Mediation, RegistrationOptions,
    Requirement, ResidentKey, Timeout, Transport, UserHandle,
};
use crate::testing::bad;
use crate::trust::{Attestation, AttestationType, Format, Trust};
use crate::verify::{Backup, BackupState, UserVerification};
use crate::{MAX_CREDENTIAL_ID, MAX_RECORD};

fn digest(n: u8) -> Digest {
    Digest::from_bytes([n; 32])
}

fn user() -> Result<UserHandle, Error> {
    UserHandle::from_stored(b"user")
}

fn registration() -> Result<Record, Error> {
    let options = RegistrationOptions {
        user_verification: Requirement::Required,
        resident_key: ResidentKey::Preferred,
        timeout: Timeout::from_secs(90)?,
        algorithms: vec![CoseAlgorithm::EdDsa, CoseAlgorithm::Es256],
        attachment: Some(Attachment::CrossPlatform),
        conveyance: Conveyance::Enterprise,
        formats: vec![Format::Tpm, Format::Apple],
        hints: vec![Hint::Hybrid, Hint::SecurityKey],
        mediation: Mediation::Conditional,
        extensions: RegistrationExtensions {
            cred_props: true,
            prf: Some(PrfRequest::Eval(PrfEval {
                first: vec![1, 2],
                second: Some(vec![3]),
            })),
            large_blob: Some(LargeBlobRequest::Required),
            app_id_exclude: Some(AppId("https://a.example/app".into())),
        },
    };
    Ok(Record::Registration(RegistrationCeremony {
        challenge: digest(1),
        browser: digest(2),
        deadline: UnixTime::new(u64::MAX - 3),
        user: user()?,
        options,
    }))
}

fn authentication() -> Result<Record, Error> {
    let mut options =
        AuthenticationOptions::new(Requirement::Discouraged, Timeout::from_secs(600)?);
    options.hints = vec![Hint::ClientDevice];
    options.extensions.app_id = Some(AppId("https://a.example".into()));
    options.extensions.prf = Some(PrfEval {
        first: vec![9],
        second: None,
    });
    options.extensions.prf_by_credential = vec![(
        CredentialId::from_bytes(b"c1")?,
        PrfEval {
            first: vec![4],
            second: Some(vec![5]),
        },
    )];
    options.extensions.large_blob = Some(LargeBlobOp::Write(vec![7; 3]));
    Ok(Record::Authentication(AuthenticationCeremony {
        challenge: digest(3),
        browser: digest(4),
        deadline: UnixTime::new(1_700_000_000),
        user: Some(user()?),
        allowed: vec![digest(5), digest(6)],
        options,
    }))
}

fn credential(public_key: CoseKey) -> Result<Record, Error> {
    Ok(Record::Credential(Credential {
        id: CredentialId::from_bytes(b"credential")?,
        public_key,
        sign_count: 0x0102_0304,
        uv_initialized: UserVerification::PresenceOnly,
        transports: vec![Transport::Usb, Transport::Internal],
        backup: Backup::MultiDevice(BackupState::BackedUp),
        user: user()?,
        aaguid: Aaguid::from_bytes([6; 16]),
        attestation: Attestation {
            format: Format::Packed,
            kind: AttestationType::AttCa,
            trust: Trust::Anchored,
            chain: vec![digest(7), digest(8)],
            anchor: Some(digest(9)),
        },
    }))
}

fn keys() -> Vec<CoseKey> {
    vec![
        CoseKey::Es256 {
            x: [1; 32],
            y: [2; 32],
        },
        CoseKey::Es384 {
            x: [3; 48],
            y: [4; 48],
        },
        CoseKey::EdDsa([5; 32]),
        CoseKey::Rs256 {
            n: vec![6; 256],
            e: vec![1, 0, 1],
        },
        CoseKey::MlDsa44(Box::new([7; 1_312])),
        CoseKey::MlDsa65(Box::new([8; 1_952])),
        CoseKey::MlDsa87(Box::new([9; 2_592])),
    ]
}

fn all() -> Result<Vec<Record>, Error> {
    let credentials = keys()
        .into_iter()
        .map(credential)
        .collect::<Result<Vec<_>, _>>()?;
    Ok([vec![registration()?, authentication()?], credentials].concat())
}

#[test]
fn every_record_reads_back_equal() -> Result<(), Error> {
    for record in all()? {
        assert_eq!(Record::decode(&record.encode()?), Ok(record));
    }
    let mut plain = authentication()?;
    if let Record::Authentication(c) = &mut plain {
        c.user = None;
        c.allowed = vec![];
        c.options = AuthenticationOptions::new(Requirement::Preferred, Timeout::from_secs(1)?);
        c.options.extensions.large_blob = Some(LargeBlobOp::Read);
    }
    assert_eq!(Record::decode(&plain.encode()?), Ok(plain));
    let mut single = credential(CoseKey::EdDsa([5; 32]))?;
    if let Record::Credential(c) = &mut single {
        c.backup = Backup::MultiDevice(BackupState::NotBackedUp);
        c.attestation.anchor = None;
        c.uv_initialized = UserVerification::Verified;
    }
    assert_eq!(Record::decode(&single.encode()?), Ok(single.clone()));
    if let Record::Credential(c) = &mut single {
        c.backup = Backup::SingleDevice;
    }
    assert_eq!(Record::decode(&single.encode()?), Ok(single));
    let mut conditional = registration()?;
    if let Record::Registration(c) = &mut conditional {
        c.options.extensions.prf = Some(PrfRequest::Enable);
        c.options.extensions.large_blob = Some(LargeBlobRequest::Preferred);
        c.options.attachment = Some(Attachment::Platform);
        c.options.mediation = Mediation::Optional;
    }
    assert_eq!(Record::decode(&conditional.encode()?), Ok(conditional));
    Ok(())
}

#[test]
fn a_damaged_row_is_corrupt() -> Result<(), Error> {
    for record in all()? {
        let bytes = record.encode()?;
        for len in 0..bytes.len() {
            assert_eq!(
                Record::decode(bytes.get(..len).unwrap_or(&[]))
                    .err()
                    .map(|e| e.kind()),
                Some(ErrorKind::Corrupt),
                "{len} of {}",
                bytes.len()
            );
        }
        assert_eq!(
            Record::decode(&[bytes.as_slice(), &[0]].concat())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Corrupt)
        );
        for at in 0..bytes.len() {
            let mut damaged = bytes.clone();
            if let Some(b) = damaged.get_mut(at) {
                *b ^= 0xff;
            }
            assert_ne!(Record::decode(&damaged), Ok(record.clone()), "byte {at}");
        }
        assert_eq!(
            Record::decode(&[&[2][..], bytes.get(1..).unwrap_or(&[])].concat())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Corrupt),
            "version"
        );
        assert_eq!(
            Record::decode(&[&bytes[..1], &[3], bytes.get(2..).unwrap_or(&[])].concat())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Corrupt),
            "kind"
        );
    }
    let long = vec![1; MAX_RECORD + 1];
    assert_eq!(
        Record::decode(&long).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        Record::decode(&long[..MAX_RECORD]).err().map(|e| e.kind()),
        Some(ErrorKind::Corrupt)
    );
    Ok(())
}

#[test]
fn keys_are_global() -> Result<(), Error> {
    assert_eq!(Key::Ceremony(digest(1)).scope(), Scope::Global);
    assert_eq!(
        Key::Credential(CredentialId::from_bytes(b"c")?).scope(),
        Scope::Global
    );
    Ok(())
}

#[test]
fn a_backup_holds_the_credentials_and_no_ceremony() -> Result<(), Error> {
    assert!(Key::Credential(CredentialId::from_bytes(b"c")?).lasting());
    assert!(!Key::Ceremony(digest(1)).lasting());
    Ok(())
}

#[test]
fn ids_and_aaguids_are_bounded() -> Result<(), Error> {
    assert_eq!(
        CredentialId::from_bytes(&[]).err().map(|e| e.kind()),
        Some(ErrorKind::Malformed)
    );
    assert_eq!(
        CredentialId::from_bytes(&[1]).map(|i| i.as_bytes().to_vec()),
        Ok(vec![1])
    );
    assert_eq!(
        CredentialId::from_bytes(&[0; MAX_CREDENTIAL_ID]).map(|i| i.as_bytes().to_vec()),
        Ok(vec![0; MAX_CREDENTIAL_ID])
    );
    assert_eq!(
        CredentialId::from_bytes(&[0; MAX_CREDENTIAL_ID + 1])
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(Aaguid::from_bytes([4; 16]).as_bytes(), &[4; 16]);
    Ok(())
}

#[test]
fn rows_narrow_to_their_kind_and_keep_their_version() -> Result<(), Error> {
    let row = |r: Record| Row::new(r, Version::new(7));
    let ceremony = row(registration()?);
    assert_eq!(
        RegistrationCeremony::from_row(&ceremony, |r| Some(r)).map(|r| r.version()),
        Ok(Version::new(7))
    );
    assert_eq!(
        AuthenticationCeremony::from_row(&row(authentication()?), |r| Some(r)).map(|r| r.version()),
        Ok(Version::new(7))
    );
    assert_eq!(
        Credential::from_row(&row(credential(keys().remove(0))?), |r| Some(r)).map(|r| r.version()),
        Ok(Version::new(7))
    );
    let wrapped = Row::new((1, credential(keys().remove(0))?), Version::new(3));
    assert_eq!(
        Credential::from_row(&wrapped, |(_, r)| Some(r))
            .map(|r| (Record::Credential(r.record().clone()), r.version())),
        Ok((credential(keys().remove(0))?, Version::new(3)))
    );
    assert_eq!(
        Credential::from_row(&wrapped, |_| None)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Corrupt)
    );
    assert_eq!(
        Credential::from_row(&ceremony, |r| Some(r))
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Corrupt)
    );
    assert_eq!(
        RegistrationCeremony::from_row(&row(authentication()?), |r| Some(r))
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Corrupt)
    );
    assert_eq!(
        AuthenticationCeremony::from_row(&ceremony, |r| Some(r))
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::Corrupt)
    );
    Ok(())
}

#[test]
fn credential_fields_are_readable() -> Result<(), Error> {
    let Record::Credential(c) = credential(keys().remove(0))? else {
        return Err(bad(()));
    };
    assert_eq!(
        (c.id().as_bytes(), c.user().as_bytes(), c.sign_count()),
        (&b"credential"[..], &b"user"[..], 0x0102_0304)
    );
    assert_eq!(
        (c.algorithm(), c.backup(), c.uv_initialized()),
        (
            CoseAlgorithm::Es256,
            Backup::MultiDevice(BackupState::BackedUp),
            UserVerification::PresenceOnly
        )
    );
    assert_eq!(
        (c.transports(), c.aaguid(), c.attestation().format),
        (
            &[Transport::Usb, Transport::Internal][..],
            Aaguid::from_bytes([6; 16]),
            Format::Packed
        )
    );
    assert_eq!(
        (c.descriptor().id().as_bytes(), c.descriptor().transports()),
        (
            &b"credential"[..],
            &[Transport::Usb, Transport::Internal][..]
        )
    );
    Ok(())
}

fn registration_with(
    algorithms: Vec<CoseAlgorithm>,
    formats: Vec<Format>,
    hints: Vec<Hint>,
) -> Result<Record, Error> {
    let mut record = registration()?;
    if let Record::Registration(c) = &mut record {
        c.options.algorithms = algorithms;
        c.options.formats = formats;
        c.options.hints = hints;
    }
    Ok(record)
}

#[test]
fn a_list_past_one_byte_is_too_large_not_a_different_row() -> Result<(), Error> {
    let too_large = |r: Record| r.encode().err().map(|e| e.kind());
    for (algorithms, formats, hints) in [
        (vec![CoseAlgorithm::Es256; 256], vec![], vec![]),
        (vec![], vec![Format::None; 261], vec![]),
        (vec![], vec![], vec![Hint::Hybrid; 256]),
    ] {
        assert_eq!(
            too_large(registration_with(algorithms, formats, hints)?),
            Some(ErrorKind::TooLarge)
        );
    }
    let longest = registration_with(
        vec![CoseAlgorithm::Es256; 255],
        vec![Format::None; 255],
        vec![Hint::Hybrid; 255],
    )?;
    assert_eq!(Record::decode(&longest.encode()?), Ok(longest));
    Ok(())
}

#[test]
fn the_setters_dedupe_to_their_table() -> Result<(), Error> {
    let mut options = RegistrationOptions::new(
        Requirement::Required,
        ResidentKey::Preferred,
        Timeout::from_secs(90)?,
    );
    let mut request = AuthenticationOptions::new(Requirement::Required, Timeout::from_secs(90)?);
    for i in 0..300 {
        options = options
            .algorithm(super::ALGORITHMS[i % 7])
            .attestation_format(super::FORMATS[i % 6])
            .hint(super::HINTS[i % 3]);
        request = request.hint(super::HINTS[i % 3]);
    }
    assert_eq!(options.algorithms, super::ALGORITHMS);
    assert_eq!(options.formats, super::FORMATS);
    assert_eq!(options.hints, super::HINTS);
    assert_eq!(request.hints, super::HINTS);
    Ok(())
}

#[test]
fn a_non_canonical_cred_props_byte_is_corrupt() -> Result<(), Error> {
    let (mut on, mut off) = (registration()?, registration()?);
    for (record, flag) in [(&mut on, true), (&mut off, false)] {
        if let Record::Registration(c) = record {
            c.options.extensions.cred_props = flag;
        }
    }
    let (on_record, off_record) = (on.clone(), off.clone());
    let (on, off) = (on.encode()?, off.encode()?);
    let flag = on
        .iter()
        .zip(&off)
        .position(|(a, b)| a != b)
        .ok_or_else(|| bad(()))?;
    for (byte, expected) in [(0, off_record), (1, on_record)] {
        let mut row = on.clone();
        row[flag] = byte;
        assert_eq!(Record::decode(&row), Ok(expected));
    }
    let mut row = on.clone();
    row[flag] = 2;
    assert_eq!(
        Record::decode(&row).err().map(|e| e.kind()),
        Some(ErrorKind::Corrupt)
    );
    Ok(())
}

#[test]
fn every_table_matches_the_committed_listing() {
    use super::{
        ALGORITHMS, ATTACHMENTS, BACKUPS, CONVEYANCES, FORMATS, HINTS, KINDS, LARGE_BLOBS,
        MEDIATIONS, REQUIREMENTS, RESIDENT_KEYS, TRANSPORTS, TRUSTS, VERIFICATIONS,
    };
    let mut shown = alloc::string::String::new();
    macro_rules! list {
        ($($table:ident),+) => {$(
            for (i, v) in $table.iter().enumerate() {
                shown.push_str(&alloc::format!("{} {i} {v:?}\n", stringify!($table)));
            }
        )+};
    }
    list!(
        REQUIREMENTS,
        RESIDENT_KEYS,
        ATTACHMENTS,
        CONVEYANCES,
        HINTS,
        MEDIATIONS,
        TRANSPORTS,
        ALGORITHMS,
        FORMATS,
        KINDS,
        TRUSTS,
        LARGE_BLOBS,
        VERIFICATIONS,
        BACKUPS
    );
    assert_eq!(shown, include_str!("../../tests/golden/tags.txt"));
}

#[test]
fn an_mldsa_key_is_stored_as_its_tag_and_its_octets() -> Result<(), Error> {
    let es256 = credential(keys().remove(0))?.encode()?;
    let at = 2 + 4 + b"credential".len();
    let (head, tail) = (es256.get(..at), es256.get(at + 1 + 64..));
    let (head, tail) = (head.unwrap_or_default(), tail.unwrap_or_default());
    for (key, stored) in keys().into_iter().skip(4).zip([
        [&[4][..], &[7; 1_312]].concat(),
        [&[5][..], &[8; 1_952]].concat(),
        [&[6][..], &[9; 2_592]].concat(),
    ]) {
        assert_eq!(
            credential(key)?.encode(),
            Ok([head, &stored, tail].concat())
        );
    }
    Ok(())
}

#[test]
fn the_widest_credential_row_fits_the_record_bound() -> Result<(), Error> {
    let credential = Credential {
        id: CredentialId::from_bytes(&[7; MAX_CREDENTIAL_ID])?,
        public_key: CoseKey::MlDsa87(Box::new([1; 2_592])),
        sign_count: u32::MAX,
        uv_initialized: UserVerification::Verified,
        transports: super::TRANSPORTS.to_vec(),
        backup: Backup::MultiDevice(BackupState::BackedUp),
        user: UserHandle::from_stored(&[3; crate::MAX_USER_HANDLE])?,
        aaguid: Aaguid::from_bytes([1; 16]),
        attestation: Attestation {
            format: Format::Packed,
            kind: AttestationType::Basic,
            trust: Trust::Anchored,
            chain: vec![digest(2); crate::MAX_X5C],
            anchor: Some(digest(3)),
        },
    };
    let row = Record::Credential(credential).encode()?;
    assert_eq!(row.len(), 4_012);
    assert!(row.len() <= MAX_RECORD);
    Ok(())
}

mod identity {
    use alloc::boxed::Box;
    use alloc::vec::Vec;

    use proptest::prelude::*;
    use proptest::test_runner::{RngSeed, TestError, TestRunner};

    use super::super::{
        ALGORITHMS, ATTACHMENTS, AuthenticationCeremony, CONVEYANCES, FORMATS, HINTS, KINDS,
        MEDIATIONS, REQUIREMENTS, RESIDENT_KEYS, TRANSPORTS, TRUSTS, VERIFICATIONS,
    };
    use super::super::{Aaguid, Credential, CredentialId, Record, RegistrationCeremony};
    use super::{digest, user};
    use crate::cose::CoseKey;
    use crate::error::ErrorKind;
    use crate::extensions::{AppId, LargeBlobOp, LargeBlobRequest, PrfEval, PrfRequest};
    use crate::options::UserHandle;
    use crate::options::{AuthenticationOptions, RegistrationOptions, Timeout};
    use crate::trust::Attestation;
    use crate::verify::{Backup, BackupState};
    use ident_base::UnixTime;

    fn pick<T: Clone + core::fmt::Debug + 'static>(
        table: &'static [T],
        max: usize,
    ) -> impl Strategy<Value = Vec<T>> {
        prop::collection::vec(prop::sample::select(table), 0..max)
    }

    fn eval() -> impl Strategy<Value = PrfEval> {
        (
            prop::collection::vec(any::<u8>(), 0..8),
            prop::option::of(prop::collection::vec(any::<u8>(), 0..8)),
        )
            .prop_map(|(first, second)| PrfEval { first, second })
    }

    fn registration(handle: UserHandle) -> impl Strategy<Value = Record> {
        (
            (pick(ALGORITHMS, 300), pick(FORMATS, 300), pick(HINTS, 300)),
            (
                prop::sample::select(REQUIREMENTS),
                prop::sample::select(RESIDENT_KEYS),
                prop::option::of(prop::sample::select(ATTACHMENTS)),
                prop::sample::select(CONVEYANCES),
                prop::sample::select(MEDIATIONS),
            ),
            (
                any::<bool>(),
                prop::option::of(prop_oneof![
                    Just(PrfRequest::Enable),
                    eval().prop_map(PrfRequest::Eval)
                ]),
                prop::option::of(prop_oneof![
                    Just(LargeBlobRequest::Required),
                    Just(LargeBlobRequest::Preferred)
                ]),
                prop::option::of("[a-z]{0,8}"),
            ),
        )
            .prop_map(
                move |(
                    (algorithms, formats, hints),
                    (requirement, resident, attachment, conveyance, mediation),
                    (cp, prf, lb, app),
                )| {
                    let mut options = RegistrationOptions::new(
                        requirement,
                        resident,
                        Timeout::from_secs(30).unwrap_or(Timeout(30)),
                    );
                    options.attachment = attachment;
                    options.conveyance = conveyance;
                    options.algorithms = algorithms;
                    options.formats = formats;
                    options.hints = hints;
                    options.mediation = mediation;
                    options.extensions.cred_props = cp;
                    options.extensions.prf = prf;
                    options.extensions.large_blob = lb;
                    options.extensions.app_id_exclude = app.map(AppId);
                    Record::Registration(RegistrationCeremony {
                        challenge: digest(1),
                        browser: digest(2),
                        deadline: UnixTime::new(7),
                        user: handle.clone(),
                        options,
                    })
                },
            )
    }

    fn authentication() -> impl Strategy<Value = Record> {
        (
            pick(HINTS, 300),
            prop::sample::select(REQUIREMENTS),
            prop::collection::vec(any::<u8>(), 0..300),
            prop::collection::vec(any::<u16>(), 0..300),
            prop::option::of(eval()),
            prop::option::of(prop_oneof![
                Just(LargeBlobOp::Read),
                prop::collection::vec(any::<u8>(), 0..4).prop_map(LargeBlobOp::Write)
            ]),
        )
            .prop_map(
                |(hints, requirement, allowed, by_credential, prf, large_blob)| {
                    let mut options = AuthenticationOptions::new(
                        requirement,
                        Timeout::from_secs(30).unwrap_or(Timeout(30)),
                    );
                    options.hints = hints;
                    options.extensions.prf = prf;
                    options.extensions.large_blob = large_blob;
                    options.extensions.prf_by_credential = by_credential
                        .iter()
                        .filter_map(|b| CredentialId::from_bytes(&b.to_be_bytes()).ok())
                        .map(|id| {
                            (
                                id,
                                PrfEval {
                                    first: Vec::new(),
                                    second: None,
                                },
                            )
                        })
                        .collect();
                    Record::Authentication(AuthenticationCeremony {
                        challenge: digest(3),
                        browser: digest(4),
                        deadline: UnixTime::new(9),
                        user: None,
                        allowed: allowed.iter().map(|b| digest(*b)).collect(),
                        options,
                    })
                },
            )
    }

    fn credential(handle: UserHandle, id: CredentialId) -> impl Strategy<Value = Record> {
        (
            pick(TRANSPORTS, 300),
            prop::collection::vec(any::<u8>(), 0..300),
            any::<u32>(),
            0..3_u8,
            (
                prop::sample::select(FORMATS),
                prop::sample::select(KINDS),
                prop::sample::select(TRUSTS),
            ),
            prop::sample::select(VERIFICATIONS),
        )
            .prop_map(
                move |(transports, chain, sign_count, backup, (format, kind, trust), uv)| {
                    Record::Credential(Credential {
                        id: id.clone(),
                        public_key: CoseKey::EdDsa([8; 32]),
                        sign_count,
                        uv_initialized: uv,
                        transports,
                        backup: match backup {
                            0 => Backup::SingleDevice,
                            1 => Backup::MultiDevice(BackupState::NotBackedUp),
                            _ => Backup::MultiDevice(BackupState::BackedUp),
                        },
                        user: handle.clone(),
                        aaguid: Aaguid::from_bytes([1; 16]),
                        attestation: Attestation {
                            format,
                            kind,
                            trust,
                            chain: chain.iter().map(|b| digest(*b)).collect(),
                            anchor: None,
                        },
                    })
                },
            )
    }

    fn widest(record: &Record) -> usize {
        match record {
            Record::Registration(c) => c
                .options
                .algorithms
                .len()
                .max(c.options.formats.len())
                .max(c.options.hints.len()),
            Record::Authentication(c) => c
                .allowed
                .len()
                .max(c.options.hints.len())
                .max(c.options.extensions.prf_by_credential.len()),
            Record::Credential(c) => c.transports.len().max(c.attestation.chain.len()),
        }
    }

    #[test]
    fn record_round_trip() -> Result<(), Box<TestError<Record>>> {
        let id = CredentialId::from_bytes(b"id").map_err(|e| fail(e.kind()))?;
        let handle = user().map_err(|e| fail(e.kind()))?;
        let config = ProptestConfig {
            cases: 512,
            rng_seed: RngSeed::Fixed(0x5eed_0002),
            failure_persistence: None,
            ..ProptestConfig::default()
        };
        let rows = prop_oneof![
            registration(handle.clone()),
            authentication(),
            credential(handle, id)
        ];
        TestRunner::new(config)
            .run(&rows, |record| {
                let over_list = widest(&record) > 255;
                let unbounded = record.encode_unbounded();
                prop_assert_eq!(
                    unbounded.as_ref().err().map(|e| e.kind()),
                    over_list.then_some(ErrorKind::TooLarge)
                );
                let too_big = over_list || unbounded.is_ok_and(|b| b.len() > crate::MAX_RECORD);
                match record.encode() {
                    Ok(bytes) => {
                        prop_assert!(!too_big);
                        prop_assert_eq!(Record::decode(&bytes), Ok(record));
                    }
                    Err(e) => {
                        prop_assert!(too_big);
                        prop_assert_eq!(e.kind(), ErrorKind::TooLarge);
                    }
                }
                Ok(())
            })
            .map_err(Box::new)
    }

    fn fail(kind: ErrorKind) -> Box<TestError<Record>> {
        Box::new(TestError::Abort(alloc::format!("setup: {kind:?}").into()))
    }
}
