use core::future::Future;

use ident_accounts::{Config, KeyVersion, PepperVersion, Secrets, ServiceName};
use ident_base::{Digest, Secret};

use crate::Address;
use crate::kek::{self, Held};
use crate::numeral;

pub const KEK_PREFIX: &str = "IDENT_KEK_";

pub const PEPPER_PREFIX: &str = "IDENT_PEPPER_";

pub const PEPPERS: &str = "IDENT_PEPPERS";

pub const SETUP_DIGEST: &str = "IDENT_SETUP_DIGEST";

pub const RESTORE_KEY: &str = "IDENT_RESTORE_KEY";

pub const RESTORE_NOTE_KEY: &str = "IDENT_RESTORE_NOTE_KEY";

pub const MAX_KEKS: usize = 2;

pub const WRAP_INFO: &[u8] = b"ident/v1/wrap";

pub const SEAL_INFO: &[u8] = b"ident/v1/seal";

pub const QUEUE_INFO: &[u8] = b"ident/v1/queue";

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecretKind {
    Kek,
    Pepper,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SecretsError {
    Missing,
    TooMany,
    Malformed,
    PepperVersion(u32),
    Runtime,
}

impl SecretKind {
    pub const fn prefix(self) -> &'static str {
        match self {
            Self::Kek => KEK_PREFIX,
            Self::Pepper => PEPPER_PREFIX,
        }
    }

    pub fn current(self, versions: &[u32]) -> Result<u32, SecretsError> {
        let held = match self {
            Self::Kek => kek::current(versions),
            Self::Pepper => kek::pepper(versions),
        };
        match held {
            Held::Missing => Err(SecretsError::Missing),
            Held::TooMany => Err(SecretsError::TooMany),
            Held::Malformed => Err(SecretsError::Malformed),
            Held::PastByte(version) => Err(SecretsError::PepperVersion(version)),
            Held::Current(version) => Ok(version),
        }
    }
}

pub fn parse_name(name: &str) -> Option<(SecretKind, u32)> {
    let (kind, version) = if let Some(version) = name.strip_prefix(KEK_PREFIX) {
        (SecretKind::Kek, version)
    } else {
        (SecretKind::Pepper, name.strip_prefix(PEPPER_PREFIX)?)
    };
    Some((kind, numeral::version(version.as_bytes())?))
}

/// A name or a value that does not read is an error, never passed over.
pub trait SecretSource {
    fn versions(&self, kind: SecretKind) -> Result<Vec<u32>, SecretsError>;
    /// The key under `SEAL_INFO`.
    fn seal(&self, version: u32) -> impl Future<Output = Result<Option<Secret<32>>, SecretsError>>;
    /// The key under `QUEUE_INFO`.
    fn queue(&self, version: u32)
    -> impl Future<Output = Result<Option<Secret<32>>, SecretsError>>;
    /// The key under `BACKUP_INFO`.
    fn backup(
        &self,
        version: u32,
    ) -> impl Future<Output = Result<Option<Secret<32>>, SecretsError>>;
    /// The key under `OPERATOR_INFO`, or for the version `DEPLOY_KEY` the one that a deploy set.
    fn operator(
        &self,
        version: u32,
    ) -> impl Future<Output = Result<Option<Secret<32>>, SecretsError>>;
    fn setup_digest(&self) -> Result<Option<Digest>, SecretsError>;
}

pub async fn core_secrets(source: &impl SecretSource) -> Result<Secrets, SecretsError> {
    let keks = source.versions(SecretKind::Kek)?;
    let peppers = source.versions(SecretKind::Pepper)?;
    let kek = SecretKind::Kek.current(&keks)?;
    let newest = SecretKind::Pepper.current(&peppers)?;
    let seal = sealing(source, kek).await?;
    let mut held = Secrets::new(KeyVersion::new(kek), seal, PepperVersion::new(newest));
    for version in keks {
        if version != kek {
            let seal = sealing(source, version).await?;
            held = held
                .retiring_seal(KeyVersion::new(version), seal)
                .map_err(|_| SecretsError::Malformed)?;
        }
    }
    for version in peppers {
        if version != newest {
            held = held
                .older_pepper(PepperVersion::new(version))
                .map_err(|_| SecretsError::Malformed)?;
        }
    }
    Ok(held)
}

pub async fn core_config(
    source: &impl SecretSource,
    address: &Address,
    service: ServiceName,
) -> Result<Config, SecretsError> {
    let secrets = core_secrets(source).await?;
    let setup = source.setup_digest()?;
    let (rp, origin) = address.relying_party();
    Ok(Config::new(rp, origin, service, secrets, setup))
}

async fn sealing(source: &impl SecretSource, version: u32) -> Result<Secret<32>, SecretsError> {
    source.seal(version).await?.ok_or(SecretsError::Missing)
}
