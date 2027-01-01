use crate::common::{GOLDEN, Result, golden};
use ident_base::{Digest, UnixTime};
use ident_oidc_provider::{ErrorKind, Key, MAX_RECORD, Record};

#[path = "property/record_decode.rs"]
mod record_decode;

const A: [u8; 32] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
];
const B: [u8; 32] = [
    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
    0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe, 0xbf,
];

const KINDS: [(&str, &str); 36] = [
    ("tombstone", "Tombstone"),
    ("client-public", "Client"),
    ("client-confidential", "Client"),
    ("client-resources", "Client"),
    ("client-groups", "Client"),
    ("client-nobody", "Client"),
    ("client-whole", "Client"),
    ("client-amr", "Client"),
    ("code", "Code"),
    ("code-bare", "Code"),
    ("code-spent", "CodeSpent"),
    ("code-spent-bare", "CodeSpent"),
    ("code-spent-refused", "CodeSpent"),
    ("refresh", "Refresh"),
    ("ticket-login-required", "Ticket"),
    ("ticket-login", "Ticket"),
    ("ticket-consent", "Ticket"),
    ("ticket-device-login", "Ticket"),
    ("ticket-device-consent", "Ticket"),
    ("consent", "Consent"),
    ("consent-32-scopes", "Consent"),
    ("access", "Access"),
    ("access-no-groups", "Access"),
    ("resource", "Resource"),
    ("client-machine", "Client"),
    ("client-machine-four", "Client"),
    ("assertion", "Assertion"),
    ("device", "Device"),
    ("device-bare", "Device"),
    ("device-approved", "Device"),
    ("device-approved-session", "Device"),
    ("device-denied", "Device"),
    ("device-resource", "Device"),
    ("user-code", "UserCode"),
    ("reached", "Reached"),
    ("reached-mark", "Reached"),
];

const BAD: [&str; 112] = [
    "bad-client-amr-unknown",
    "bad-client-amr-plain",
    "bad-client-amr-machine",
    "bad-secret-method",
    "bad-client-admission",
    "bad-client-groups-none",
    "bad-client-groups-thirty-three",
    "bad-client-name-empty",
    "bad-client-name-long",
    "bad-backchannel-address",
    "bad-backchannel-long",
    "bad-backchannel-flag",
    "bad-uris-past-their-bytes-backchannel",
    "bad-role-claim-registered",
    "bad-role-claim-empty",
    "bad-role-group-twice",
    "bad-role-claim-long",
    "bad-client-short-no-group",
    "bad-client-short-one-group",
    "bad-client-short-two-groups",
    "bad-client-short-three-groups",
    "bad-machine-admits",
    "bad-machine-name",
    "bad-machine-backchannel",
    "bad-machine-role-claim",
    "bad-machine-incarnation",
    "bad-incarnation-flag",
    "bad-client-groups-duplicate",
    "bad-client-groups-unsorted",
    "bad-machine-group",
    "bad-nine-logout-uris",
    "bad-logout-uri-script",
    "bad-uris-past-their-bytes",
    "bad-machine-logout-uri",
    "bad-offline-flag",
    "bad-option-flag",
    "bad-pkce-tag",
    "bad-refresh-tag",
    "bad-device-grant-tag",
    "bad-fresh-login-tag",
    "bad-consent-tag",
    "bad-alg-tag",
    "bad-alg-tag-zero",
    "bad-public-ifsent",
    "bad-public-preauthorized",
    "bad-no-uris",
    "bad-nine-uris",
    "bad-uri-fragment",
    "bad-uri-relative",
    "bad-uri-script",
    "bad-uri-http-remote",
    "bad-scopes-unsorted",
    "bad-scopes-repeated",
    "bad-scopes-none",
    "bad-scopes-thirty-three",
    "bad-scope-quote",
    "bad-access-scopes-none",
    "bad-access-sub-empty",
    "bad-session-amr-empty",
    "bad-session-amr-duplicate",
    "bad-session-amr-unknown",
    "bad-session-sid-empty",
    "bad-session-acr-relative",
    "bad-access-groups-duplicate",
    "bad-access-groups-unsorted",
    "bad-access-email-uppercase-domain",
    "bad-sub-empty",
    "bad-sub-nonascii",
    "bad-text-not-utf8",
    "bad-stage-tag",
    "bad-client-id-empty",
    "bad-opaque-control",
    "bad-text-length-past-end",
    "bad-grants-three",
    "bad-grant-twice",
    "bad-grant-uri-http",
    "bad-grant-scopes-none",
    "bad-client-binding",
    "bad-resource-binding",
    "bad-code-resource-http",
    "bad-resource-alg-tag",
    "bad-resource-scopes-none",
    "bad-machine-secret",
    "bad-machine-ifsent",
    "bad-machine-refresh",
    "bad-machine-device",
    "bad-device-scopes-none",
    "bad-device-offline-flag",
    "bad-machine-fresh-login",
    "bad-device-state-tag",
    "bad-device-pace-short",
    "bad-device-session-flag",
    "bad-device-resource-http",
    "bad-device-client-id-empty",
    "bad-device-sub-empty",
    "bad-machine-preauthorized",
    "bad-machine-uri",
    "bad-machine-alg",
    "bad-keys-five",
    "bad-key-twice",
    "bad-kid-twice",
    "bad-kid-empty",
    "bad-key-alg-tag",
    "bad-key-alg-other",
    "bad-key-off-curve",
    "bad-key-short",
    "bad-reached-none",
    "bad-reached-client-twice",
    "bad-reached-session-twice",
    "bad-reached-flag",
    "bad-reached-clients-past-bound",
    "bad-reached-sessions-past-bound",
];

fn record_kind(bytes: &[u8]) -> Option<ErrorKind> {
    Record::decode(bytes).err().map(|e| e.kind())
}

fn key_kind(bytes: &[u8]) -> Option<ErrorKind> {
    Key::decode(bytes).err().map(|e| e.kind())
}

#[test]
fn each_key_kind_has_its_golden_bytes() -> Result {
    let a = Digest::from_bytes(A);
    for (name, key) in [
        ("key-client", Key::Client(a)),
        ("key-code", Key::Code(a)),
        ("key-refresh", Key::Refresh(a)),
        ("key-ticket", Key::Ticket(a)),
        ("key-consent", Key::Consent(a)),
        ("key-access", Key::Access(a)),
        ("key-resource", Key::Resource(a)),
        ("key-assertion", Key::Assertion(a)),
        ("key-device", Key::Device(a)),
        ("key-user-code", Key::UserCode(a)),
        ("key-reached", Key::Reached(a)),
    ] {
        let bytes = golden(name)?;
        assert_eq!(key.encode().to_vec(), bytes, "{name}");
        assert_eq!(Key::decode(&bytes)?, key, "{name}");
    }
    Ok(())
}

#[test]
fn a_tombstone_has_its_golden_bytes_and_fields() -> Result {
    let bytes = golden("tombstone")?;
    let Record::Tombstone(t) = Record::decode(&bytes)? else {
        return Err("not a tombstone".into());
    };
    assert_eq!(t.client(), &Digest::from_bytes(A));
    assert_eq!(t.successor(), &Digest::from_bytes(B));
    assert_eq!(t.expires(), 1_700_000_000);
    assert_eq!(Record::Tombstone(t).encode(), bytes);
    Ok(())
}

#[test]
fn an_unknown_version_is_refused() -> Result {
    let good = golden("tombstone")?;
    for version in [0, 2, 0xff] {
        let mut bytes = good.clone();
        bytes[0] = version;
        assert_eq!(
            record_kind(&bytes),
            Some(ErrorKind::Malformed),
            "version {version}"
        );
    }
    assert_eq!(record_kind(&good), None);
    Ok(())
}

#[test]
fn an_unknown_record_tag_is_refused() -> Result {
    let good = golden("tombstone")?;
    for tag in [0, 15, 12, 0x63, 0xff] {
        let mut bytes = good.clone();
        bytes[1] = tag;
        assert_eq!(record_kind(&bytes), Some(ErrorKind::Malformed), "tag {tag}");
    }
    Ok(())
}

#[test]
fn a_record_past_max_record_is_too_large_before_it_is_read() -> Result {
    assert_eq!(MAX_RECORD, 32_768);
    let mut bytes = golden("tombstone")?;
    bytes.resize(MAX_RECORD, 0);
    assert_eq!(record_kind(&bytes), Some(ErrorKind::Malformed));
    bytes.push(0);
    assert_eq!(record_kind(&bytes), Some(ErrorKind::TooLarge));
    Ok(())
}

#[test]
fn an_unknown_key_tag_or_length_is_refused() -> Result {
    let good = golden("key-code")?;
    for tag in [0, 12, 0xff] {
        let mut bytes = good.clone();
        bytes[0] = tag;
        assert_eq!(key_kind(&bytes), Some(ErrorKind::Malformed), "tag {tag}");
    }
    let mut long = good.clone();
    long.push(0);
    for bytes in [&good[..32], &long[..], &[][..]] {
        assert_eq!(
            key_kind(bytes),
            Some(ErrorKind::Malformed),
            "{} bytes",
            bytes.len()
        );
    }
    assert_eq!(key_kind(&good), None);
    Ok(())
}

#[test]
fn each_record_kind_has_its_golden_bytes() -> Result {
    for (name, kind) in KINDS {
        let bytes = golden(name)?;
        let record = Record::decode(&bytes)?;
        let variant = format!("{record:?}");
        assert!(
            variant.starts_with(&format!("{kind}(")),
            "{name} decodes as {variant:.30}"
        );
        assert_eq!(record.encode(), bytes, "{name}");
    }
    Ok(())
}

#[test]
fn every_record_golden_is_refused_short_and_long() -> Result {
    for (name, _) in KINDS {
        let good = golden(name)?;
        for len in 0..good.len() {
            assert_eq!(
                record_kind(&good[..len]),
                Some(ErrorKind::Malformed),
                "{name} at {len} bytes"
            );
        }
        let mut long = good.clone();
        long.push(0);
        assert_eq!(
            record_kind(&long),
            Some(ErrorKind::Malformed),
            "{name} long"
        );
    }
    Ok(())
}

#[test]
fn each_bad_record_is_malformed() -> Result {
    for name in BAD {
        assert_eq!(
            record_kind(&golden(name)?),
            Some(ErrorKind::Malformed),
            "{name}"
        );
    }
    let bad_lines = GOLDEN.lines().filter(|l| l.starts_with("bad-")).count();
    assert_eq!(bad_lines, BAD.len());
    Ok(())
}

#[test]
fn a_subject_past_255_bytes_is_too_large() -> Result {
    assert_eq!(
        record_kind(&golden("large-sub")?),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn each_record_goes_when_it_says_and_a_client_and_a_resource_never() -> Result {
    for (name, expires) in [
        ("assertion", Some(1_700_000_600)),
        ("device", Some(1_700_002_400)),
        ("device-approved", Some(1_700_002_400)),
        ("device-denied", Some(1_700_002_400)),
        ("user-code", Some(1_700_000_600)),
        ("tombstone", Some(1_700_000_000)),
        ("resource", None),
        ("client-public", None),
        ("client-confidential", None),
        ("client-machine", None),
        ("code", Some(1_700_000_600)),
        ("code-bare", Some(1_700_000_600)),
        ("code-spent", Some(1_700_000_600)),
        ("code-spent-bare", Some(1_700_000_600)),
        ("refresh", Some(1_700_000_600)),
        ("ticket-login-required", Some(1_700_000_600)),
        ("ticket-login", Some(1_700_000_600)),
        ("ticket-consent", Some(1_700_000_600)),
        ("consent", Some(1_700_000_600)),
        ("access", Some(1_700_000_600)),
        // a year of 31,536,000 seconds after the last of its three times
        ("reached", Some(1_731_536_000)),
        // a day of 86,400 seconds after 1_699_999_000
        ("reached-mark", Some(1_700_085_400)),
    ] {
        let record = Record::decode(&golden(name)?)?;
        assert_eq!(record.expiry().map(UnixTime::secs), expires, "{name}");
    }
    Ok(())
}

#[test]
fn a_backup_holds_no_row_that_is_spent_or_revoked() {
    let a = Digest::from_bytes(A);
    for (key, held) in [
        (Key::Client(a), true),
        (Key::Consent(a), true),
        (Key::Resource(a), true),
        (Key::Reached(a), true),
        (Key::Code(a), false),
        (Key::Refresh(a), false),
        (Key::Ticket(a), false),
        (Key::Access(a), false),
        (Key::Assertion(a), false),
        (Key::Device(a), false),
        (Key::UserCode(a), false),
    ] {
        assert_eq!(key.lasting(), held, "{key:?}");
    }
}

#[test]
fn a_golden_and_a_changed_byte_of_it_decode_canonically() -> Result {
    let (mut lines, mut accepted) = (0, 0);
    for line in GOLDEN
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let name = line
            .split_once(' ')
            .ok_or("a golden line is a name and hex")?
            .0;
        let bytes = golden(name)?;
        record_decode::check(&bytes);
        for at in (0..bytes.len()).step_by(5) {
            let mut changed = bytes.clone();
            *changed.get_mut(at).ok_or("a position of the copy")? ^= 1;
            record_decode::check(&changed);
            accepted += usize::from(
                Record::decode(&changed).ok().is_some() || Key::decode(&changed).ok().is_some(),
            );
        }
        lines += 1;
    }
    assert_eq!(lines, 167);
    assert_ne!(
        accepted, 0,
        "some changed record decodes, so the property compares it"
    );
    Ok(())
}
