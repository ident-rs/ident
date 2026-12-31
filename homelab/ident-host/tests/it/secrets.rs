use crate::common;

use common::passkey::{Assertion, Authenticator, enrolled, founder, run, started};
use common::setup::setup_of;
use common::{Check, Mem, T0, address, at, block_on, ok};
use ident_accounts::{BrowserToken, Core, Refusal, ServiceName, SetupToken};
use ident_base::{Digest, Secret};
use ident_host::{SecretKind, SecretSource, SecretsError, core_config, parse_name};
use ident_testkit::seeded;

#[test]
fn names_parse_exactly() {
    for (name, want) in [
        ("IDENT_KEK_1", (SecretKind::Kek, 1)),
        ("IDENT_KEK_20", (SecretKind::Kek, 20)),
        ("IDENT_KEK_4294967295", (SecretKind::Kek, u32::MAX)),
        ("IDENT_PEPPER_1", (SecretKind::Pepper, 1)),
        ("IDENT_PEPPER_307", (SecretKind::Pepper, 307)),
    ] {
        assert_eq!(parse_name(name), Some(want), "{name}");
        assert!(name.starts_with(want.0.prefix()), "{name}");
    }
    for name in [
        "",
        "IDENT_KEK_",
        "IDENT_KEK_0",
        "IDENT_KEK_01",
        "IDENT_KEK_4294967296",
        "IDENT_KEK_+1",
        "IDENT_KEK_1 ",
        "IDENT_KEK_one",
        "IDENT_KEK_1_2",
        "IDENT_KEK1",
        "IDENT_KEK",
        "IDENT_PEPPER_",
        "IDENT_PEPPER_0",
        "IDENT_PEPPER_02",
        "ident_kek_1",
        " IDENT_KEK_1",
        "XIDENT_KEK_1",
        "IDENT_SETUP_DIGEST",
    ] {
        assert_eq!(parse_name(name), None, "{name:?}");
    }
    assert_eq!(SecretKind::Kek.prefix(), "IDENT_KEK_");
    assert_eq!(SecretKind::Pepper.prefix(), "IDENT_PEPPER_");
}

#[test]
fn more_than_two_keks_serve_nothing() {
    let (kek, pepper) = (SecretKind::Kek, SecretKind::Pepper);
    for (kind, versions, want) in [
        (kek, &[1][..], Ok(1)),
        (kek, &[4, 7], Ok(7)),
        (kek, &[7, 4], Ok(7)),
        (kek, &[], Err(SecretsError::Missing)),
        (kek, &[1, 2, 3], Err(SecretsError::TooMany)),
        (kek, &[0, 0, 0], Err(SecretsError::TooMany)),
        (kek, &[0, 1], Err(SecretsError::Malformed)),
        (kek, &[2, 2], Err(SecretsError::Malformed)),
        (pepper, &[1, 2, 3], Ok(3)),
        (pepper, &[9, 2, 3, 1], Ok(9)),
        (pepper, &[], Err(SecretsError::Missing)),
        (pepper, &[0, 1, 2], Err(SecretsError::Malformed)),
        (pepper, &[1, 2, 1], Err(SecretsError::Malformed)),
    ] {
        assert_eq!(kind.current(versions), want, "{kind:?} {versions:?}");
    }
}

struct Vault {
    keks: &'static [u32],
    pepper: u32,
    setup: Result<Option<Digest>, SecretsError>,
}

impl SecretSource for Vault {
    fn versions(&self, kind: SecretKind) -> Result<Vec<u32>, SecretsError> {
        Ok(match kind {
            SecretKind::Kek => self.keks.to_vec(),
            _ => vec![self.pepper],
        })
    }

    async fn seal(&self, _: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(Some(Secret::new([1; 32])))
    }

    async fn queue(&self, _: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(None)
    }

    async fn backup(&self, _: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(None)
    }

    async fn operator(&self, _: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(None)
    }

    fn setup_digest(&self) -> Result<Option<Digest>, SecretsError> {
        self.setup
    }
}

fn made(vault: &Vault) -> Result<Result<Core, SecretsError>, String> {
    let service = ok(ServiceName::parse("Example"))?;
    Ok(block_on(core_config(
        vault,
        &address("https://example.org")?,
        service,
    ))?
    .map(Core::new))
}

#[test]
fn a_pepper_version_past_one_byte_is_refused() -> Check {
    for (name, want) in [
        ("IDENT_PEPPER_1", None),
        ("IDENT_PEPPER_255", None),
        ("IDENT_PEPPER_256", Some(SecretsError::PepperVersion(256))),
        (
            "IDENT_PEPPER_4294967295",
            Some(SecretsError::PepperVersion(u32::MAX)),
        ),
    ] {
        let (kind, pepper) = parse_name(name).ok_or(name)?;
        assert_eq!(kind, SecretKind::Pepper, "{name}");
        let vault = Vault {
            keks: &[1],
            pepper,
            setup: Ok(None),
        };
        assert_eq!(made(&vault)?.err(), want, "{name}");
    }
    let pepper = SecretKind::Pepper;
    assert_eq!(
        pepper.current(&[1, 256, 2]),
        Err(SecretsError::PepperVersion(256))
    );
    assert_eq!(pepper.current(&[0, 256]), Err(SecretsError::Malformed));
    assert_eq!(SecretKind::Kek.current(&[255, 256]), Ok(256));
    Ok(())
}

#[test]
fn no_setup_digest_founds_nothing() -> Check {
    let token = SetupToken::generate(&mut seeded(3));
    let other = SetupToken::generate(&mut seeded(4));
    for (setup, status, calls) in [
        (None, 410, 0),
        (Some(other.digest()), 410, 0),
        (Some(token.digest()), 200, 4),
    ] {
        let vault = Vault {
            keks: &[1],
            pepper: 1,
            setup: Ok(setup),
        };
        let mem = Mem::new();
        let core = ok(made(&vault)?)?;
        let got = setup_of(&mem, &core, &token)?;
        assert_eq!(got.status().as_u16(), status, "{setup:?}");
        assert_eq!(mem.calls().len(), calls, "{setup:?}");
    }
    for (keks, setup, want) in [
        (
            &[1][..],
            Err(SecretsError::Malformed),
            SecretsError::Malformed,
        ),
        (&[], Ok(Some(token.digest())), SecretsError::Missing),
    ] {
        let vault = Vault {
            keks,
            pepper: 1,
            setup,
        };
        assert_eq!(made(&vault)?.err(), Some(want));
    }
    Ok(())
}

#[test]
fn a_passkey_login_whose_client_data_names_another_origin_is_refused() -> Check {
    let token = SetupToken::generate(&mut seeded(3));
    let vault = Vault {
        keks: &[1],
        pepper: 1,
        setup: Ok(Some(token.digest())),
    };
    let core = ok(made(&vault)?)?;
    let browser = BrowserToken::generate(&mut seeded(7));
    for (origin, want) in [
        ("https://example.org", None),
        ("https://example.org.evil.example", Some(Refusal::Rejected)),
    ] {
        let mem = Mem::new();
        let setup = core.setup(&token, founder("ada")?, &browser, at(T0));
        let opened = ok(run(&mem, setup, &mut seeded(5))?)?;
        let device = Authenticator::new();
        let account = enrolled(&mem, &core, opened.token(), &browser, &device, T0)??;
        let challenge = started(&mem, &core, &browser, 2, T0)?;
        let mut page = ident_testkit::Authenticator::new(
            "example.org",
            origin,
            b"virtual-credential",
            &[3; 32],
        );
        let signed = page.get(&challenge, true);
        let assertion = Assertion {
            id: page.id().to_vec(),
            json: signed.client_data,
            data: signed.authenticator_data,
            signature: signed.signature,
            handle: account.as_bytes().to_vec(),
        };
        let login = core.login_passkey(assertion.response()?, &browser, None, at(T0));
        let got = run(&mem, login, &mut seeded(105))?;
        assert_eq!(got.err(), want, "{origin}");
    }
    Ok(())
}
