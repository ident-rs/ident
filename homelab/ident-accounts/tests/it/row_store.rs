use ident_accounts::{AccountId, Domain, Key};
use ident_base::{Digest, Scope, StoreKey};

const ACCOUNT: &str = "AQEBAQEBAQEBAQEBAQEBAQ";

fn account() -> Result<AccountId, ident_accounts::Error> {
    AccountId::parse(ACCOUNT)
}

fn digest(n: u8) -> Digest {
    Digest::from_bytes([n; 32])
}

fn credential(bytes: &[u8]) -> Result<ident_webauthn_rp::CredentialId, ident_webauthn_rp::Error> {
    ident_webauthn_rp::CredentialId::from_bytes(bytes)
}

type Table = Vec<(&'static str, Key, Domain, Scope)>;

fn table() -> Result<Table, Box<dyn std::error::Error>> {
    let a = account()?;
    let inside = |k: Key| (k, Domain::Account(a.clone()), Scope::Subject);
    let rows = vec![
        ("identity", inside(Key::Identity(a.clone()))),
        ("session", inside(Key::Session(a.clone(), digest(3)))),
        ("sessions", inside(Key::Sessions(a.clone()))),
        ("enrolment", inside(Key::Enrolment(a.clone(), digest(4)))),
        ("link", inside(Key::Link(a.clone(), digest(5)))),
        ("admin_link", inside(Key::AdminLink(a.clone()))),
        ("device_link", inside(Key::DeviceLink(a.clone()))),
        ("passkeys_of", inside(Key::PasskeysOf(a.clone()))),
        ("pair", inside(Key::Pair(a.clone()))),
        ("codes", inside(Key::Codes(a.clone()))),
        (
            "factor_attempts",
            inside(Key::Factor(a.clone(), ident_factor::Key::Attempts)),
        ),
        (
            "factor_totp_step",
            inside(Key::Factor(a.clone(), ident_factor::Key::TotpStep)),
        ),
        (
            "factor_recovery",
            inside(Key::Factor(
                a.clone(),
                ident_factor::Key::Recovery(digest(6)),
            )),
        ),
        ("mail_gate", inside(Key::MailGate(a.clone()))),
        ("loose", inside(Key::Loose(a.clone()))),
        ("audit_head", inside(Key::AuditHead(a.clone()))),
        (
            "audit",
            inside(Key::Audit(a.clone(), 0x0102_0304_0506_0708)),
        ),
        (
            "passkey_ceremony",
            (
                Key::Passkey(ident_webauthn_rp::Key::Ceremony(digest(7))),
                Domain::Passkeys,
                Scope::Global,
            ),
        ),
        (
            "passkey_credential",
            (
                Key::Passkey(ident_webauthn_rp::Key::Credential(credential(&[
                    0xaa, 0xbb, 0xcc,
                ])?)),
                Domain::Passkeys,
                Scope::Global,
            ),
        ),
        (
            "email",
            (Key::Email(digest(8)), Domain::Directory, Scope::Global),
        ),
        (
            "username",
            (Key::Username(digest(9)), Domain::Directory, Scope::Global),
        ),
        ("founded", (Key::Founded, Domain::Directory, Scope::Global)),
        ("roster", (Key::Roster(7), Domain::Directory, Scope::Global)),
        (
            "mail_day",
            (Key::MailDay(20_000), Domain::Provider, Scope::Global),
        ),
        (
            "notice_day",
            (Key::NoticeDay(20_000), Domain::Provider, Scope::Global),
        ),
        (
            "withdrawn",
            (Key::Withdrawn, Domain::Directory, Scope::Global),
        ),
        ("due", (Key::Due(7), Domain::Directory, Scope::Global)),
        ("told", inside(Key::Told(a.clone()))),
        ("untold", inside(Key::Untold(a.clone()))),
    ];
    Ok(rows
        .into_iter()
        .map(|(n, (k, d, s))| (n, k, d, s))
        .collect())
}

#[test]
fn every_key_kind_has_its_one_domain() -> Result<(), Box<dyn std::error::Error>> {
    let table = table()?;
    assert_eq!(table.len(), 29);
    for (name, key, domain, scope) in table {
        assert_eq!(key.domain(), domain, "{name}");
        assert_eq!(key.scope(), scope, "{name}");
    }
    Ok(())
}

#[test]
fn the_account_domain_names_the_account_of_the_key() -> Result<(), Box<dyn std::error::Error>> {
    let other = AccountId::parse("AgICAgICAgICAgICAgICAg")?;
    assert_eq!(
        Key::Identity(other.clone()).domain(),
        Domain::Account(other.clone())
    );
    assert_ne!(Key::Identity(other).domain(), Domain::Account(account()?));
    Ok(())
}
