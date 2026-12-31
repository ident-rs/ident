use std::collections::{BTreeMap, BTreeSet};

use ident_base::{Codec, Digest};

use super::{
    AuditRow, BrowserEntry, BrowsersRow, Candidate, CodesRow, DeviceLinkRow, EnrolmentRow, Hold,
    Identity, Key, LinkRow, LooseRow, MAX_LOOSE, MAX_WITHDRAWN, Made, MailGateRow, PairRow,
    PasskeyEntry, Record, Row, SessionEntry, SessionRow, Stand, ToldRow, UntoldRow, corrupt, tag,
};
use crate::account::EmailProof;
use crate::audit::{AdminAction, ApplicationAction, AuditEvent};
use crate::enrol::Cause;
use crate::error::{Error, ErrorKind};
use crate::names::{
    AccountId, BrowserName, CredentialLabel, Email, FullName, Group, Groups, Relying, Role,
    SessionId, Standing, Username,
};
use crate::session::{Method, Opener};
use crate::{
    DUE_PAGE, MAX_BROWSERS, MAX_GROUPS, MAX_KEY, MAX_PASSKEYS, MAX_RECORD, MAX_SESSIONS,
    RECOVERY_CODES, ROSTER_PAGE,
};

use crate::rig::ok;

type Check = Result<(), String>;
type Build = fn(usize) -> Result<Row, String>;

const KEYS: &str = include_str!("../../tests/golden/keys.txt");
const RECORDS: &str = include_str!("../../tests/golden/records.txt");

fn golden(text: &'static str) -> BTreeMap<&'static str, Vec<u8>> {
    text.lines()
        .filter_map(|line| {
            let (name, hex) = line.split_once(' ')?;
            Some((name, ident_testkit::unhex(hex)))
        })
        .collect()
}

fn acct(n: u8) -> AccountId {
    AccountId::from_bytes([n; 16])
}

fn dig(n: u8) -> Digest {
    Digest::from_bytes([n; 32])
}

fn sid(n: u8) -> SessionId {
    SessionId::from_bytes([n; 16])
}

fn cred(bytes: &[u8]) -> Result<ident_webauthn_rp::CredentialId, String> {
    ok(ident_webauthn_rp::CredentialId::from_bytes(bytes))
}

fn keys() -> Result<Vec<(&'static str, Key)>, String> {
    Ok(vec![
        ("identity", Key::Identity(acct(1))),
        ("session", Key::Session(acct(1), dig(3))),
        ("sessions", Key::Sessions(acct(1))),
        ("enrolment", Key::Enrolment(acct(1), dig(4))),
        ("link", Key::Link(acct(1), dig(5))),
        ("admin_link", Key::AdminLink(acct(1))),
        ("device_link", Key::DeviceLink(acct(1))),
        ("passkeys_of", Key::PasskeysOf(acct(1))),
        ("pair", Key::Pair(acct(1))),
        ("codes", Key::Codes(acct(1))),
        (
            "factor_attempts",
            Key::Factor(acct(1), ident_factor::Key::Attempts),
        ),
        (
            "factor_totp_step",
            Key::Factor(acct(1), ident_factor::Key::TotpStep),
        ),
        (
            "factor_recovery",
            Key::Factor(acct(1), ident_factor::Key::Recovery(dig(6))),
        ),
        ("mail_gate", Key::MailGate(acct(1))),
        ("audit_head", Key::AuditHead(acct(1))),
        ("audit", Key::Audit(acct(1), 0x0102_0304_0506_0708)),
        (
            "passkey_ceremony",
            Key::Passkey(ident_webauthn_rp::Key::Ceremony(dig(7))),
        ),
        (
            "passkey_credential",
            Key::Passkey(ident_webauthn_rp::Key::Credential(cred(&[
                0xaa, 0xbb, 0xcc,
            ])?)),
        ),
        ("email", Key::Email(dig(8))),
        ("username", Key::Username(dig(9))),
        ("founded", Key::Founded),
        ("roster", Key::Roster(7)),
        ("mail_day", Key::MailDay(20_000)),
        ("loose", Key::Loose(acct(1))),
        ("withdrawn", Key::Withdrawn),
        ("notice_day", Key::NoticeDay(20_000)),
        ("browsers", Key::Browsers(acct(1))),
        ("due", Key::Due(7)),
        ("told", Key::Told(acct(1))),
        ("untold", Key::Untold(acct(1))),
    ])
}

#[test]
fn a_backup_leaves_out_what_must_not_come_back() -> Result<(), String> {
    let all = keys()?;
    let left = all.iter().filter(|(_, key)| !key.lasting());
    let left: Vec<_> = left.map(|(name, _)| *name).collect();
    let want = [
        "session",
        "sessions",
        "enrolment",
        "link",
        "admin_link",
        "device_link",
        "mail_gate",
        "passkey_ceremony",
        "mail_day",
        "notice_day",
        "browsers",
    ];
    assert_eq!(left, want);
    Ok(())
}

fn webauthn(name: &str) -> Result<ident_webauthn_rp::Record, String> {
    let bytes = golden(RECORDS).remove(name).ok_or("no golden")?;
    ok(ident_webauthn_rp::Record::decode(
        bytes.get(2..).ok_or("short")?,
    ))
}

fn factor_row(bytes: &[u8]) -> Result<Row, String> {
    ok(ident_factor::Record::decode(bytes)).map(Row::Factor)
}

fn records() -> Result<Vec<(&'static str, Row)>, String> {
    let name = |t: &str| ok(Username::parse(t));
    Ok(vec![
        (
            "identity",
            Row::Identity(Identity {
                username: name("ada")?,
                email: ok(Email::parse("ada@example.org"))?,
                name: ok(FullName::parse("Ada L"))?,
                groups: ok(Groups::new(vec![
                    ok(Group::parse("staff"))?,
                    ok(Group::parse("admins"))?,
                ]))?,
                role: Role::Admin,
                standing: Stand::new(Standing::Active).ending(Some(9)),
                epoch: 5,
                email_proof: EmailProof::Verified,
            }),
        ),
        (
            "session",
            Row::Session(SessionRow {
                id: sid(2),
                method: Method::PasswordTotp,
                created: 100,
                auth_time: 200,
                last_seen: 300,
                epoch: 5,
                made: None,
            }),
        ),
        (
            "sessions",
            Row::Sessions(vec![
                SessionEntry {
                    id: sid(2),
                    secret: dig(3),
                    last_seen: 300,
                },
                SessionEntry {
                    id: sid(4),
                    secret: dig(5),
                    last_seen: 400,
                },
            ]),
        ),
        (
            "enrolment",
            Row::Enrolment(EnrolmentRow {
                browser: dig(1),
                cause: Cause::Invite,
                epoch: 5,
                opened: 1000,
                opener: Some(dig(2)),
                rest: Vec::new(),
                candidate: None,
            }),
        ),
        (
            "enrolment_without_link",
            Row::Enrolment(EnrolmentRow {
                browser: dig(1),
                cause: Cause::Setup,
                epoch: 5,
                opened: 1000,
                opener: None,
                rest: Vec::new(),
                candidate: None,
            }),
        ),
        (
            "enrolment_by_code",
            Row::Enrolment(EnrolmentRow {
                browser: dig(1),
                cause: Cause::RecoveryCode,
                epoch: 5,
                opened: 1000,
                opener: None,
                rest: vec![dig(2), dig(3)],
                candidate: None,
            }),
        ),
        (
            "enrolment_with_candidate",
            Row::Enrolment(EnrolmentRow {
                browser: dig(1),
                cause: Cause::Setup,
                epoch: 5,
                opened: 1000,
                opener: None,
                rest: Vec::new(),
                candidate: Some(Candidate {
                    hash: format!(
                        "$argon2id$v=19$m=19456,t=2,p=1${}${}",
                        "A".repeat(22),
                        "A".repeat(43)
                    ),
                    seal_version: 2,
                    sealed: vec![8; 48],
                }),
            }),
        ),
        (
            "link",
            Row::Link(LinkRow {
                cause: Cause::AdminLink,
                epoch: 5,
                issued: 1000,
                mailed: false,
            }),
        ),
        ("admin_link", Row::AdminLink(dig(5))),
        (
            "device_link",
            Row::DeviceLink(DeviceLinkRow {
                link: dig(5),
                session: sid(2),
            }),
        ),
        (
            "passkeys_of",
            Row::PasskeysOf(vec![PasskeyEntry {
                id: cred(&[0xaa, 0xbb, 0xcc])?,
                label: ok(CredentialLabel::parse("Laptop"))?,
                added: 77,
            }]),
        ),
        (
            "pair",
            Row::Pair(PairRow {
                hash: format!(
                    "$argon2id$v=19$m=19456,t=2,p=1${}${}",
                    "A".repeat(22),
                    "A".repeat(43)
                ),
                seal_version: 1,
                sealed: vec![7; 48],
                active: true,
                set: 99,
            }),
        ),
        (
            "codes",
            Row::Codes(CodesRow {
                digests: vec![dig(1), dig(2)],
                made: None,
            }),
        ),
        (
            "codes_made",
            Row::Codes(CodesRow {
                digests: vec![dig(1), dig(2)],
                made: Some(500),
            }),
        ),
        (
            "factor_attempts",
            factor_row(&[1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2])?,
        ),
        (
            "factor_totp_step",
            factor_row(&[1, 1, 0, 0, 0, 0, 0, 0, 0, 9])?,
        ),
        (
            "factor_recovery",
            factor_row(&[&[1, 2][..], &[6; 32][..]].concat())?,
        ),
        (
            "mail_gate",
            Row::MailGate(MailGateRow {
                day: 20_000,
                sent: 2,
            }),
        ),
        ("audit_head", Row::AuditHead(42)),
        (
            "audit",
            Row::Audit(AuditRow {
                at: 500,
                event: AuditEvent::Acted {
                    target: acct(3),
                    action: AdminAction::Deleted,
                },
                actor: Some(acct(1)),
                session: Some(sid(2)),
                client: Some(ok(Relying::parse("rp-1"))?),
            }),
        ),
        (
            "audit_logged_in",
            Row::Audit(AuditRow {
                at: 501,
                event: AuditEvent::LoggedIn,
                actor: None,
                session: None,
                client: None,
            }),
        ),
        (
            "passkey_credential",
            Row::Passkey(webauthn("passkey_credential")?),
        ),
        (
            "passkey_authentication",
            Row::Passkey(webauthn("passkey_authentication")?),
        ),
        ("email", Row::Email(acct(1))),
        ("username", Row::Username(Some(acct(1)))),
        ("username_retired", Row::Username(None)),
        ("founded", Row::Founded(acct(1))),
        (
            "roster",
            Row::Roster(vec![(acct(1), name("ada")?), (acct(5), name("grace")?)]),
        ),
        ("mail_day", Row::MailDay(3)),
        (
            "loose",
            Row::Loose(LooseRow {
                hold: Hold::Moved,
                username: dig(6),
                emails: vec![dig(7)],
            }),
        ),
        ("withdrawn", Row::Withdrawn(vec![(acct(1), 5)])),
        ("due", Row::Due(vec![(acct(1), 5), (acct(2), 6)])),
        (
            "told",
            Row::Told(ToldRow {
                end: 100,
                come: Some(5),
            }),
        ),
        (
            "told_near",
            Row::Told(ToldRow {
                end: 100,
                come: None,
            }),
        ),
        (
            "untold",
            Row::Untold(UntoldRow {
                all: false,
                groups: true,
                sessions: vec![sid(3), sid(4)],
            }),
        ),
        (
            "browsers",
            Row::Browsers(BrowsersRow {
                epoch: 5,
                day: 20_000,
                mailed: 2,
                known: vec![
                    BrowserEntry {
                        browser: dig(8),
                        sessions: Vec::new(),
                    },
                    BrowserEntry {
                        browser: dig(9),
                        sessions: vec![sid(2), sid(3)],
                    },
                ],
            }),
        ),
        (
            "session_by_passkey",
            Row::Session(SessionRow {
                id: sid(2),
                method: Method::Passkey,
                created: 100,
                auth_time: 200,
                last_seen: 300,
                epoch: 5,
                made: Some(Made {
                    opener: Opener::Passkey(cred(&[0xaa, 0xbb, 0xcc])?),
                    browser: Some(ok(BrowserName::parse("Firefox"))?),
                }),
            }),
        ),
        (
            "session_by_pair",
            Row::Session(SessionRow {
                id: sid(2),
                method: Method::PasswordTotp,
                created: 100,
                auth_time: 200,
                last_seen: 300,
                epoch: 5,
                made: Some(Made {
                    opener: Opener::Pair,
                    browser: None,
                }),
            }),
        ),
        (
            "link_mailed",
            Row::Link(LinkRow {
                cause: Cause::Invite,
                epoch: 5,
                issued: 1_000,
                mailed: true,
            }),
        ),
        (
            "loose_moving",
            Row::Loose(LooseRow {
                hold: Hold::Moving,
                username: dig(6),
                emails: vec![dig(7)],
            }),
        ),
    ])
}

#[test]
fn keys_encode_to_the_golden_bytes() -> Check {
    let golden = golden(KEYS);
    let keys = keys()?;
    let named: BTreeSet<_> = keys.iter().map(|(n, _)| *n).collect();
    assert_eq!(named, golden.keys().copied().collect::<BTreeSet<_>>());
    for (name, key) in keys {
        let bytes = golden.get(name).ok_or("no golden")?;
        assert_eq!(&key.encode(), bytes, "{name}");
        assert_eq!(Key::decode(bytes), Ok(key.clone()), "{name}");
        assert_eq!(&<Key as Codec>::encode(&key), bytes, "{name}");
        assert_eq!(<Key as Codec>::decode(bytes), Some(key), "{name}");
    }
    Ok(())
}

#[test]
fn records_encode_to_the_golden_bytes() -> Check {
    let golden = golden(RECORDS);
    let rows = records()?;
    let named: BTreeSet<_> = rows.iter().map(|(n, _)| *n).collect();
    assert_eq!(named, golden.keys().copied().collect::<BTreeSet<_>>());
    for (name, row) in rows {
        let record = Record(row);
        let bytes = golden.get(name).ok_or("no golden")?;
        assert_eq!(&record.encode(), bytes, "{name}");
        assert_eq!(Record::decode(bytes), Ok(record.clone()), "{name}");
        assert_eq!(&<Record as Codec>::encode(&record), bytes, "{name}");
        assert_eq!(<Record as Codec>::decode(bytes), Some(record), "{name}");
    }
    Ok(())
}

#[test]
fn every_key_kind_is_in_the_goldens_once() -> Check {
    let tags: BTreeSet<u8> = keys()?
        .iter()
        .filter_map(|(_, k)| k.encode().first().copied())
        .collect();
    let mut want: BTreeSet<u8> = (tag::IDENTITY..=tag::DEVICE_LINK).collect();
    assert_eq!(tags, want);
    want.remove(&tag::NOTICE_DAY);
    let rows: BTreeSet<u8> = records()?.iter().map(|(_, r)| r.tag()).collect();
    assert_eq!(rows, want);
    Ok(())
}

#[test]
fn every_key_variant_at_its_field_bounds_is_within_max_key() -> Check {
    let longest = [0x5a; ident_webauthn_rp::MAX_CREDENTIAL_ID];
    let at_bound = vec![
        Key::Identity(acct(255)),
        Key::Session(acct(255), dig(255)),
        Key::Sessions(acct(255)),
        Key::Enrolment(acct(255), dig(255)),
        Key::Link(acct(255), dig(255)),
        Key::AdminLink(acct(255)),
        Key::DeviceLink(acct(255)),
        Key::PasskeysOf(acct(255)),
        Key::Pair(acct(255)),
        Key::Codes(acct(255)),
        Key::Factor(acct(255), ident_factor::Key::Recovery(dig(255))),
        Key::MailGate(acct(255)),
        Key::AuditHead(acct(255)),
        Key::Audit(acct(255), u64::MAX),
        Key::Passkey(ident_webauthn_rp::Key::Ceremony(dig(255))),
        Key::Passkey(ident_webauthn_rp::Key::Credential(cred(&longest)?)),
        Key::Email(dig(255)),
        Key::Username(dig(255)),
        Key::Founded,
        Key::Roster(u32::MAX),
        Key::MailDay(u32::MAX),
        Key::Loose(acct(255)),
        Key::Withdrawn,
        Key::NoticeDay(u32::MAX),
        Key::Browsers(acct(255)),
        Key::Due(u32::MAX),
        Key::Told(acct(255)),
        Key::Untold(acct(255)),
    ];
    let kinds: BTreeSet<u8> = at_bound
        .iter()
        .filter_map(|k| k.encode().first().copied())
        .collect();
    assert_eq!(kinds.len(), usize::from(tag::DEVICE_LINK));
    let lengths: Vec<usize> = at_bound.iter().map(|k| k.encode().len()).collect();
    assert!(lengths.iter().all(|n| *n <= MAX_KEY), "{lengths:?}");
    assert_eq!(lengths.iter().max(), Some(&1_027));
    for key in at_bound {
        assert_eq!(Key::decode(&key.encode()), Ok(key));
    }
    assert_eq!(
        ident_webauthn_rp::CredentialId::from_bytes(&[1; ident_webauthn_rp::MAX_CREDENTIAL_ID + 1])
            .map_err(|e| e.kind()),
        Err(ident_webauthn_rp::ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn a_key_past_max_key_is_too_large_before_it_is_read() {
    assert_eq!(
        Key::decode(&vec![tag::FOUNDED; MAX_KEY + 1]),
        Err(Error::new(ErrorKind::TooLarge))
    );
    assert_eq!(Key::decode(&vec![0; MAX_KEY]), Err(corrupt()));
}

#[test]
fn a_key_decode_refuses_what_encode_never_writes() -> Check {
    let account = [1u8; 16];
    let cases: Vec<(&str, Vec<u8>)> = vec![
        ("empty", vec![]),
        ("unknown tag", vec![0]),
        ("tag past the last", vec![tag::BROWSERS + 1]),
        (
            "short account",
            [&[tag::IDENTITY][..], &account[..15]].concat(),
        ),
        (
            "trailing byte",
            [&[tag::IDENTITY][..], &account[..], &[0]].concat(),
        ),
        ("founded with a field", vec![tag::FOUNDED, 0]),
        (
            "short digest",
            [&[tag::SESSION][..], &account[..], &[3; 31]].concat(),
        ),
        (
            "unknown factor key",
            [&[tag::FACTOR][..], &account[..], &[3]].concat(),
        ),
        (
            "factor key without its digest",
            [&[tag::FACTOR][..], &account[..], &[2]].concat(),
        ),
        ("unknown passkey key", vec![tag::PASSKEY, 2]),
        ("empty credential id", vec![tag::PASSKEY, 1, 0, 0]),
        ("credential id past its bound", {
            let mut k = vec![tag::PASSKEY, 1, 0x04, 0x00];
            k.extend([9; 1_024]);
            k
        }),
        (
            "credential id short of its length",
            vec![tag::PASSKEY, 1, 0, 3, 1, 2],
        ),
    ];
    for (name, bytes) in cases {
        assert_eq!(Key::decode(&bytes), Err(corrupt()), "{name}");
    }
    Ok(())
}

fn bounded() -> Result<Vec<(&'static str, Row)>, String> {
    let local = "a".repeat(64);
    let host = format!("{}.{}.{}", "b".repeat(63), "c".repeat(63), "d".repeat(61));
    let groups: Vec<Group> = (0..MAX_GROUPS)
        .map(|n| ok(Group::parse(&format!("g{n:031}"))))
        .collect::<Result<_, _>>()?;
    let long_name = ok(Username::parse(&"u".repeat(32)))?;
    let entries = |n: usize| -> Vec<SessionEntry> {
        (0..n)
            .map(|i| SessionEntry {
                id: sid(255),
                secret: dig(255),
                last_seen: u64::MAX - u64::try_from(i).unwrap_or(0),
            })
            .collect()
    };
    let passkeys = (0..MAX_PASSKEYS)
        .map(|_| {
            Ok(PasskeyEntry {
                id: cred(&[0x5a; 900])?,
                label: ok(CredentialLabel::parse(&"l".repeat(64)))?,
                added: u64::MAX,
            })
        })
        .collect::<Result<_, String>>()?;
    Ok(vec![
        (
            "identity",
            Row::Identity(Identity {
                username: long_name.clone(),
                email: ok(Email::parse(&format!("{local}@{host}")))?,
                name: ok(FullName::parse(&"\u{1F600}".repeat(64)))?,
                groups: ok(Groups::new(groups))?,
                role: Role::Admin,
                standing: Stand::new(Standing::Disabled).ending(Some(u64::MAX)),
                epoch: u64::MAX,
                email_proof: EmailProof::Unverified,
            }),
        ),
        (
            "session",
            Row::Session(SessionRow {
                id: sid(255),
                method: Method::PasswordTotp,
                created: u64::MAX,
                auth_time: u64::MAX,
                last_seen: u64::MAX,
                epoch: u64::MAX,
                made: Some(Made {
                    opener: Opener::Passkey(cred(&[0x5a; ident_webauthn_rp::MAX_CREDENTIAL_ID])?),
                    browser: Some(ok(BrowserName::parse(&"b".repeat(32)))?),
                }),
            }),
        ),
        ("sessions", Row::Sessions(entries(MAX_SESSIONS))),
        (
            "enrolment",
            Row::Enrolment(EnrolmentRow {
                browser: dig(255),
                cause: Cause::Session,
                epoch: u64::MAX,
                opened: u64::MAX,
                opener: Some(dig(255)),
                rest: Vec::new(),
                candidate: None,
            }),
        ),
        (
            "enrolment_with_candidate",
            Row::Enrolment(EnrolmentRow {
                browser: dig(255),
                cause: Cause::RecoveryCode,
                epoch: u64::MAX,
                opened: u64::MAX,
                opener: Some(dig(255)),
                rest: vec![dig(255); usize::from(RECOVERY_CODES)],
                candidate: Some(Candidate {
                    hash: "p".repeat(256),
                    seal_version: u32::MAX,
                    sealed: vec![255; 128],
                }),
            }),
        ),
        (
            "link",
            Row::Link(LinkRow {
                cause: Cause::EmailLink,
                epoch: u64::MAX,
                issued: u64::MAX,
                mailed: false,
            }),
        ),
        ("admin_link", Row::AdminLink(dig(255))),
        (
            "device_link",
            Row::DeviceLink(DeviceLinkRow {
                link: dig(255),
                session: sid(255),
            }),
        ),
        ("passkeys_of", Row::PasskeysOf(passkeys)),
        (
            "pair",
            Row::Pair(PairRow {
                hash: "p".repeat(256),
                seal_version: u32::MAX,
                sealed: vec![255; 128],
                active: true,
                set: u64::MAX,
            }),
        ),
        (
            "codes",
            Row::Codes(CodesRow {
                digests: vec![dig(255); usize::from(RECOVERY_CODES)],
                made: Some(u64::MAX),
            }),
        ),
        (
            "factor",
            factor_row(&[&[1, 2][..], &[255; 32][..]].concat())?,
        ),
        (
            "mail_gate",
            Row::MailGate(MailGateRow {
                day: u32::MAX,
                sent: u32::MAX,
            }),
        ),
        ("audit_head", Row::AuditHead(u64::MAX)),
        (
            "audit",
            Row::Audit(AuditRow {
                at: u64::MAX,
                event: AuditEvent::Acted {
                    target: acct(255),
                    action: AdminAction::SessionsRevoked,
                },
                actor: Some(acct(255)),
                session: Some(sid(255)),
                client: Some(ok(Relying::parse(&"~".repeat(255)))?),
            }),
        ),
        ("passkey", Row::Passkey(webauthn("passkey_credential")?)),
        ("email", Row::Email(acct(255))),
        ("username", Row::Username(Some(acct(255)))),
        ("founded", Row::Founded(acct(255))),
        (
            "roster",
            Row::Roster(
                (0..ROSTER_PAGE)
                    .map(|_| (acct(255), long_name.clone()))
                    .collect(),
            ),
        ),
        ("mail_day", Row::MailDay(u32::MAX)),
        (
            "loose",
            Row::Loose(LooseRow {
                hold: Hold::Deleted,
                username: dig(255),
                emails: vec![dig(255); MAX_LOOSE],
            }),
        ),
        (
            "withdrawn",
            Row::Withdrawn(vec![(acct(255), u64::MAX); MAX_WITHDRAWN]),
        ),
        ("due", Row::Due(vec![(acct(255), u64::MAX); DUE_PAGE])),
        (
            "told",
            Row::Told(ToldRow {
                end: u64::MAX,
                come: Some(u64::MAX),
            }),
        ),
        (
            "untold",
            Row::Untold(UntoldRow {
                all: true,
                groups: true,
                sessions: vec![sid(255); MAX_SESSIONS],
            }),
        ),
        (
            "browsers",
            Row::Browsers(BrowsersRow {
                epoch: u64::MAX,
                day: u32::MAX,
                mailed: u32::MAX,
                known: vec![
                    BrowserEntry {
                        browser: dig(255),
                        sessions: vec![sid(255)],
                    };
                    MAX_BROWSERS
                ],
            }),
        ),
    ])
}

#[test]
fn every_record_kind_at_its_field_bounds_is_within_max_record() -> Check {
    let rows = bounded()?;
    for (name, row) in &rows {
        let bytes = Record(row.clone()).encode();
        assert!(bytes.len() <= MAX_RECORD, "{name}: {}", bytes.len());
        if !["pair", "enrolment_with_candidate"].contains(name) {
            assert_eq!(Record::decode(&bytes), Ok(Record(row.clone())), "{name}");
        }
    }
    let size = |name: &str| {
        rows.iter()
            .find(|(n, _)| *n == name)
            .map(|(_, r)| Record(r.clone()).encode().len())
    };
    assert_eq!(size("identity"), Some(3_835));
    assert_eq!(size("session"), Some(1_112));
    assert_eq!(size("sessions"), Some(1_795));
    assert_eq!(size("roster"), Some(3_203));
    const { assert!(ident_webauthn_rp::MAX_RECORD + 2 <= MAX_RECORD) };
    Ok(())
}

fn identity_row(role: Role, standing: Standing, email_proof: EmailProof) -> Result<Row, String> {
    Ok(Row::Identity(Identity {
        username: ok(Username::parse("ada"))?,
        email: ok(Email::parse("ada@example.org"))?,
        name: ok(FullName::parse("Ada"))?,
        groups: ok(Groups::new(vec![]))?,
        role,
        standing: Stand::new(standing),
        epoch: 1,
        email_proof,
    }))
}

fn audit_row(event: AuditEvent) -> Row {
    Row::Audit(AuditRow {
        at: 1,
        event,
        actor: None,
        session: None,
        client: None,
    })
}

fn assert_byte(row: Row, at: usize, byte: u8) {
    let bytes = Record(row.clone()).encode();
    assert_eq!(bytes.get(at), Some(&byte), "{row:?}");
    assert_eq!(Record::decode(&bytes), Ok(Record(row)));
    let mut other = bytes;
    if let Some(b) = other.get_mut(at) {
        *b = 200;
    }
    assert_eq!(Record::decode(&other), Err(corrupt()));
}

#[test]
fn every_enumerated_field_is_its_own_byte() -> Result<(), String> {
    let causes = [
        (Cause::Setup, 0),
        (Cause::Invite, 1),
        (Cause::RecoveryCode, 2),
        (Cause::AdminLink, 3),
        (Cause::EmailLink, 4),
        (Cause::Session, 5),
        (Cause::Device, 6),
    ];
    for (cause, byte) in causes {
        assert_byte(
            Row::Link(LinkRow {
                cause,
                epoch: 1,
                issued: 2,
                mailed: false,
            }),
            2,
            byte,
        );
        let enrolment = EnrolmentRow {
            browser: dig(1),
            cause,
            epoch: 1,
            opened: 2,
            opener: None,
            rest: Vec::new(),
            candidate: None,
        };
        assert_byte(Row::Enrolment(enrolment), 34, byte);
    }
    for (method, byte) in [(Method::Passkey, 0), (Method::PasswordTotp, 1)] {
        let session = SessionRow {
            id: sid(1),
            method,
            created: 1,
            auth_time: 2,
            last_seen: 3,
            epoch: 4,
            made: None,
        };
        assert_byte(Row::Session(session), 18, byte);
    }
    let end = Record(identity_row(
        Role::Member,
        Standing::Pending,
        EmailProof::Verified,
    )?)
    .encode()
    .len();
    for (role, byte) in [(Role::Member, 0), (Role::Admin, 1)] {
        assert_byte(
            identity_row(role, Standing::Active, EmailProof::Verified)?,
            end - 12,
            byte,
        );
    }
    let standings = [
        (Standing::Pending, 0),
        (Standing::Active, 1),
        (Standing::Disabled, 2),
    ];
    for (standing, byte) in standings {
        assert_byte(
            identity_row(Role::Member, standing, EmailProof::Verified)?,
            end - 11,
            byte,
        );
    }
    for (proof, byte) in [
        (EmailProof::Verified, 0),
        (EmailProof::Unverified, 1),
        (EmailProof::Vouched, 2),
    ] {
        assert_byte(
            identity_row(Role::Member, Standing::Active, proof)?,
            end - 1,
            byte,
        );
    }
    Ok(())
}

#[test]
fn every_audit_event_and_admin_action_is_its_own_byte() {
    let events = [
        (AuditEvent::LoggedIn, 0),
        (AuditEvent::LoginRefused, 1),
        (AuditEvent::SteppedUp, 2),
        (AuditEvent::LoggedOut, 3),
        (AuditEvent::SessionRevoked, 4),
        (AuditEvent::SessionsRevoked, 5),
        (AuditEvent::Invited, 6),
        (AuditEvent::Founded, 7),
        (AuditEvent::PasskeyAdded, 8),
        (AuditEvent::PasskeyRenamed, 9),
        (AuditEvent::PasskeyRemoved, 10),
        (AuditEvent::PairSet, 11),
        (AuditEvent::PairRemoved, 12),
        (AuditEvent::CodesRenewed, 13),
        (AuditEvent::RecoveryCodeUsed, 14),
        (AuditEvent::RecoveryMailed, 15),
        (AuditEvent::AdminLinkIssued, 16),
        (AuditEvent::Recovered, 17),
        (AuditEvent::EmailChanged, 18),
        (AuditEvent::GroupsChanged, 19),
        (AuditEvent::Disabled, 20),
        (AuditEvent::Enabled, 21),
        (AuditEvent::Deleted, 22),
        (AuditEvent::Witnessed, 23),
        (AuditEvent::EndChanged, 25),
        (AuditEvent::ServicesChanged, 26),
        (AuditEvent::NameChanged, 27),
        (AuditEvent::EmailVouched, 28),
        (AuditEvent::Application(ApplicationAction::Added), 31),
        (AuditEvent::Application(ApplicationAction::Changed), 32),
        (
            AuditEvent::Application(ApplicationAction::SecretRenewed),
            33,
        ),
        (AuditEvent::Application(ApplicationAction::Removed), 34),
        (AuditEvent::DeviceLinkIssued, 35),
    ];
    for (event, byte) in events {
        assert_byte(audit_row(event), 10, byte);
    }
    let actions = [
        (AdminAction::Invited, 0),
        (AdminAction::AdminLinkIssued, 1),
        (AdminAction::Disabled, 2),
        (AdminAction::Enabled, 3),
        (AdminAction::Deleted, 4),
        (AdminAction::GroupsChanged, 5),
        (AdminAction::EmailChanged, 6),
        (AdminAction::SessionsRevoked, 7),
        (AdminAction::EndChanged, 8),
        (AdminAction::NameChanged, 9),
        (AdminAction::EmailVouched, 10),
    ];
    for (action, byte) in actions {
        assert_byte(
            audit_row(AuditEvent::Acted {
                target: acct(9),
                action,
            }),
            27,
            byte,
        );
    }
    let acted = AuditEvent::Acted {
        target: acct(9),
        action: AdminAction::Invited,
    };
    assert_byte(audit_row(acted), 10, 24);
}

#[test]
fn a_link_keeps_its_cause_and_only_an_invites_was_mailed() {
    for (cause, byte) in [
        (Cause::Setup, 0x80),
        (Cause::Invite, 0x81),
        (Cause::RecoveryCode, 0x82),
        (Cause::AdminLink, 0x83),
        (Cause::EmailLink, 0x84),
        (Cause::Session, 0x85),
        (Cause::Device, 0x86),
    ] {
        let link = Record(Row::Link(LinkRow {
            cause,
            epoch: 5,
            issued: 1_000,
            mailed: true,
        }));
        let bytes = link.encode();
        assert_eq!(bytes.get(2), Some(&byte), "{cause:?}");
        let read = if cause == Cause::Invite {
            Ok(link)
        } else {
            Err(corrupt())
        };
        assert_eq!(Record::decode(&bytes), read, "{cause:?}");
    }
}

#[test]
fn a_session_says_what_its_login_wrote_or_nothing() -> Check {
    let row = |method, made| {
        Record(Row::Session(SessionRow {
            id: sid(1),
            method,
            created: 1,
            auth_time: 2,
            last_seen: 3,
            epoch: 4,
            made,
        }))
    };
    let old = [
        &[super::RECORD_VERSION, tag::SESSION][..],
        &[1; 16],
        &[1],
        &[0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2],
        &[0, 0, 0, 0, 0, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 4],
    ]
    .concat();
    assert_eq!(Record::decode(&old), Ok(row(Method::PasswordTotp, None)));
    let firefox = ok(BrowserName::parse("Firefox on Windows"))?;
    for (method, opener, browser) in [
        (Method::Passkey, Opener::Passkey(cred(&[1])?), Some(firefox)),
        (Method::Passkey, Opener::Pair, None),
    ] {
        let bytes = row(method, Some(Made { opener, browser })).encode();
        let back = ok(Record::decode(&bytes))?;
        assert_eq!(back.encode(), bytes);
        assert_eq!(bytes.get(18), Some(&0x80));
        for short in 0..bytes.len() {
            let cut = bytes.get(..short).unwrap_or_default();
            assert_eq!(Record::decode(cut), Err(corrupt()), "{short}");
        }
    }
    Ok(())
}

#[test]
fn a_passkey_list_of_longest_ids_does_not_fit_max_record() -> Check {
    let entry = || -> Result<PasskeyEntry, String> {
        Ok(PasskeyEntry {
            id: cred(&[0x5a; ident_webauthn_rp::MAX_CREDENTIAL_ID])?,
            label: ok(CredentialLabel::parse("l"))?,
            added: 0,
        })
    };
    let full = (0..MAX_PASSKEYS)
        .map(|_| entry())
        .collect::<Result<Vec<_>, _>>()?;
    let bytes = Record(Row::PasskeysOf(full)).encode();
    assert_eq!(bytes.len(), 2 + 1 + MAX_PASSKEYS * (2 + 1_023 + 2 + 1 + 8));
    assert_eq!(Record::decode(&bytes), Err(Error::new(ErrorKind::TooLarge)));
    Ok(())
}

#[test]
fn a_list_at_its_bound_decodes_and_one_more_is_corrupt() -> Check {
    let lists: Vec<(&str, usize, Build)> = vec![
        ("sessions", MAX_SESSIONS, |n| {
            Ok(Row::Sessions(vec![
                SessionEntry {
                    id: sid(1),
                    secret: dig(1),
                    last_seen: 1
                };
                n
            ]))
        }),
        ("passkeys_of", MAX_PASSKEYS, |n| {
            let entry = PasskeyEntry {
                id: cred(&[1])?,
                label: ok(CredentialLabel::parse("l"))?,
                added: 1,
            };
            Ok(Row::PasskeysOf(vec![entry; n]))
        }),
        ("codes", usize::from(RECOVERY_CODES), |n| {
            Ok(Row::Codes(CodesRow {
                digests: vec![dig(1); n],
                made: None,
            }))
        }),
        ("loose", MAX_LOOSE, |n| {
            Ok(Row::Loose(LooseRow {
                hold: Hold::Invited,
                username: dig(1),
                emails: vec![dig(2); n],
            }))
        }),
        ("withdrawn", MAX_WITHDRAWN, |n| {
            Ok(Row::Withdrawn(vec![(acct(1), 1); n]))
        }),
        ("due", DUE_PAGE, |n| Ok(Row::Due(vec![(acct(1), 1); n]))),
        ("roster", ROSTER_PAGE, |n| {
            Ok(Row::Roster(vec![(acct(1), ok(Username::parse("u"))?); n]))
        }),
    ];
    for (name, max, build) in lists {
        let at = Record(build(max)?);
        assert_eq!(Record::decode(&at.encode()), Ok(at), "{name}");
        let over = Record(build(max + 1)?).encode();
        assert_eq!(Record::decode(&over), Err(corrupt()), "{name}");
    }
    Ok(())
}
