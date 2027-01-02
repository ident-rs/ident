use core::fmt;
use core::future::Future;

use ident_accounts::{AccountId, Core, RosterPage};
use ident_base::{Codec, Listed, Slot, StoreKey, UnixTime, b64url_decode, b64url_encode};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use crate::{
    Address, AgeError, AgeRecipient, AgeSealer, BackupMac, Object, ProviderKey, RingKey, RowRpc,
    SecretKind, SecretSource, SecretsError, Shell, operate, rows, rpc,
};

pub const BACKUP_PREFIX: &str = "nightly/";

pub const LATEST_BACKUP: &str = "latest.json";

/// The bytes of a part, the least that R2 takes.
pub const BACKUP_PART: usize = 5_242_880;

pub const BACKUP_DAYS: u64 = 30;

const DAY: u64 = 86_400;
const HELD_SECS: u64 = 10_800;
pub(crate) const TITLE: &[u8] = b"backup/1\n";
/// What the MAC of the note begins with, as no backup does.
const NOTE: &[u8] = b"latest/1\n";
pub(crate) const END: u8 = 0;
pub(crate) const DIRECTORY: u8 = 1;
pub(crate) const PASSKEYS: u8 = 2;
pub(crate) const PROVIDER: u8 = 3;
pub(crate) const ACCOUNT: u8 = 4;
pub(crate) const ROW: u8 = 5;

/// The object storage failed, or nobody knows whether it did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StorageError;

/// Nothing of an upload is to be read before `complete`.
pub trait BackupStore {
    type Upload;
    fn get(&self, name: &str) -> impl Future<Output = Result<Option<Vec<u8>>, StorageError>>;
    fn put(&self, name: &str, bytes: &[u8]) -> impl Future<Output = Result<(), StorageError>>;
    fn begin(&self, name: &str) -> impl Future<Output = Result<Self::Upload, StorageError>>;
    fn part(
        &self,
        upload: &mut Self::Upload,
        bytes: Vec<u8>,
    ) -> impl Future<Output = Result<(), StorageError>>;
    fn complete(&self, upload: &Self::Upload) -> impl Future<Output = Result<(), StorageError>>;
    fn abort(&self, upload: Self::Upload) -> impl Future<Output = ()>;
    fn names(&self, prefix: &str) -> impl Future<Output = Result<Vec<String>, StorageError>>;
    fn delete(&self, name: &str) -> impl Future<Output = Result<(), StorageError>>;
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LatestBackup {
    pub address: String,
    pub recipient: String,
    pub name: String,
    pub time: u64,
    pub bytes: u64,
    pub sha256: String,
    pub kek: u32,
    pub mac: String,
}

impl LatestBackup {
    pub(crate) async fn of(
        note: Option<&[u8]>,
        recipient: &str,
        secrets: &impl SecretSource,
    ) -> Result<Option<Self>, BackupError> {
        let latest = note.and_then(|note| serde_json::from_slice::<Self>(note).ok());
        let Some(latest) = latest.filter(|latest| latest.recipient == recipient) else {
            return Ok(None);
        };
        if latest.kek != SecretKind::Kek.current(&secrets.versions(SecretKind::Kek)?)? {
            return Ok(None);
        }
        let (Some(mac), Some(tag)) = (
            latest.begun(secrets).await?,
            b64url_decode(&latest.mac).ok(),
        ) else {
            return Ok(None);
        };
        Ok(mac.verify(&tag).then_some(latest))
    }

    async fn begun(&self, secrets: &impl SecretSource) -> Result<Option<BackupMac>, BackupError> {
        let Some(key) = secrets.backup(self.kek).await? else {
            return Ok(None);
        };
        let bare = Self {
            mac: String::new(),
            ..self.clone()
        };
        let mut mac = BackupMac::new(&key).ok_or(SecretsError::Runtime)?;
        mac.update(NOTE);
        mac.update(&serde_json::to_vec(&bare).map_err(|_| BackupError::Length)?);
        Ok(Some(mac))
    }
}

pub const BACKUP_OVERDUE_SECS: u64 = 97_200;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LastBackup {
    Off,
    At(Option<UnixTime>),
    Unknown,
}

impl LastBackup {
    pub async fn read(note: Option<&[u8]>, recipient: &str, secrets: &impl SecretSource) -> Self {
        let latest = LatestBackup::of(note, recipient, secrets).await;
        latest.map_or(Self::Unknown, |latest| {
            Self::At(latest.map(|latest| UnixTime::new(latest.time)))
        })
    }

    pub(crate) fn overdue(self, now: UnixTime) -> bool {
        let Self::At(last) = self else {
            return false;
        };
        last.is_none_or(|at| now.secs().saturating_sub(at.secs()) > BACKUP_OVERDUE_SECS)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Backup {
    Held,
    Made {
        accounts: u64,
        rows: u64,
        bytes: u64,
        tidied: Result<(), StorageError>,
    },
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackupError {
    Secrets(SecretsError),
    Seal(AgeError),
    Roster,
    Account,
    Directory,
    Passkeys,
    Provider,
    Moved,
    Length,
    Storage,
}

impl From<StorageError> for BackupError {
    fn from(_: StorageError) -> Self {
        Self::Storage
    }
}

impl From<AgeError> for BackupError {
    fn from(error: AgeError) -> Self {
        Self::Seal(error)
    }
}

impl From<SecretsError> for BackupError {
    fn from(error: SecretsError) -> Self {
        Self::Secrets(error)
    }
}

pub struct Day(pub UnixTime);

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let day = self.0.secs() / DAY + 719_468;
        let (era, day) = (day / 146_097, day % 146_097);
        let year = (day - day / 1_460 + day / 36_524 - day / 146_096) / 365;
        let day = day - (365 * year + year / 4 - year / 100);
        let month = (5 * day + 2) / 153;
        let date = day - (153 * month + 2) / 5 + 1;
        let (month, next) = if month < 10 {
            (month + 3, 0)
        } else {
            (month - 9, 1)
        };
        let year = 400 * era + year + next;
        write!(f, "{year:04}-{month:02}-{date:02}")
    }
}

pub fn backup_stamp(when: UnixTime, asked: bool) -> String {
    let day = Day(when);
    if !asked {
        return day.to_string();
    }
    let secs = when.secs() % DAY;
    let (hour, minute, second) = (secs / 3_600, secs / 60 % 60, secs % 60);
    format!("{day}-{hour:02}{minute:02}{second:02}")
}

fn name(when: UnixTime, asked: bool) -> String {
    format!("{BACKUP_PREFIX}{}.age", backup_stamp(when, asked))
}

fn past(held: &str, now: UnixTime) -> bool {
    let first = UnixTime::new(now.secs().saturating_sub(BACKUP_DAYS * DAY));
    let alike = |(a, b): (u8, u8)| a == b || a.is_ascii_digit() && b.is_ascii_digit();
    [false, true].into_iter().any(|asked| {
        let first = name(first, asked);
        held.len() == first.len() && held.bytes().zip(first.bytes()).all(alike) && *held < *first
    })
}

#[derive(Debug)]
pub struct BackupPlace<'a, B> {
    pub store: &'a B,
    pub recipient: &'a str,
    pub address: &'a Address,
    pub commit: &'a str,
}

impl<B> Clone for BackupPlace<'_, B> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<B> Copy for BackupPlace<'_, B> {}

pub async fn run_backup<S: Shell<Rpc: RowRpc>, B: BackupStore>(
    shell: &S,
    place: BackupPlace<'_, B>,
    now: UnixTime,
) -> Result<Backup, BackupError> {
    let latest = place.store.get(LATEST_BACKUP).await?;
    let latest = LatestBackup::of(latest.as_deref(), place.recipient, shell.secrets()).await?;
    if latest.is_some_and(|latest| latest.time.abs_diff(now.secs()) < HELD_SECS) {
        return Ok(Backup::Held);
    }
    let (made, _) = make(shell, place, false, now).await?;
    Ok(Backup::Made {
        accounts: made.accounts,
        rows: made.rows,
        bytes: made.bytes,
        tidied: tidied(place.store, now).await,
    })
}

pub(crate) async fn make<S: Shell<Rpc: RowRpc>, B: BackupStore>(
    shell: &S,
    place: BackupPlace<'_, B>,
    asked: bool,
    now: UnixTime,
) -> Result<(Made, LatestBackup), BackupError> {
    let BackupPlace {
        store,
        recipient,
        address,
        ..
    } = place;
    let to = AgeRecipient::parse(recipient)?;
    let name = name(now, asked);
    let mut upload = store.begin(&name).await?;
    let made = match written(shell, place, &mut upload, &to, now).await {
        Ok(made) => store
            .complete(&upload)
            .await
            .map(|()| made)
            .map_err(Into::into),
        Err(error) => Err(error),
    };
    let made = match made {
        Ok(made) => made,
        Err(error) => {
            store.abort(upload).await;
            return Err(error);
        }
    };
    let keks = shell.secrets().versions(SecretKind::Kek)?;
    let mut latest = LatestBackup {
        address: address.issuer().as_str().to_owned(),
        recipient: recipient.to_owned(),
        name,
        time: now.secs(),
        bytes: made.bytes,
        sha256: made.sum.iter().map(|byte| format!("{byte:02x}")).collect(),
        kek: SecretKind::Kek.current(&keks)?,
        mac: String::new(),
    };
    let mac = latest.begun(shell.secrets()).await?;
    latest.mac = b64url_encode(&mac.ok_or(SecretsError::Missing)?.finish());
    let text = serde_json::to_vec(&latest).map_err(|_| BackupError::Length)?;
    store.put(LATEST_BACKUP, &text).await?;
    Ok((made, latest))
}

async fn tidied<B: BackupStore>(store: &B, now: UnixTime) -> Result<(), StorageError> {
    let held = store.names(BACKUP_PREFIX).await?;
    for name in held.iter().filter(|name| past(name, now)) {
        store.delete(name).await?;
    }
    Ok(())
}

pub(crate) struct Made {
    accounts: u64,
    rows: u64,
    bytes: u64,
    sum: [u8; 32],
}

async fn written<S: Shell<Rpc: RowRpc>, B: BackupStore>(
    shell: &S,
    place: BackupPlace<'_, B>,
    upload: &mut B::Upload,
    to: &AgeRecipient,
    now: UnixTime,
) -> Result<Made, BackupError> {
    let grouped = versions(shell, &GROUPS, now).await?;
    let accounts = listed(shell, now).await?;
    let mut file = File::begin(shell, place, upload, to, now).await?;
    let rpc = shell.rpc();
    let core = ident_accounts::Key::lasting;
    file.object(rpc, &Object::Directory, core, now).await?;
    for account in &accounts {
        let object = Object::Account(account.clone());
        file.object(rpc, &object, core, now).await?;
    }
    file.object(rpc, &Object::Passkeys, core, now).await?;
    let before = versions(shell, &HEADS, now).await?;
    let provider = Object::Provider;
    file.object(rpc, &provider, ProviderKey::lasting, now)
        .await?;
    if versions(shell, &HEADS, now).await? != before
        || versions(shell, &GROUPS, now).await? != grouped
    {
        return Err(BackupError::Moved);
    }
    let accounts = u64::try_from(accounts.len()).map_err(|_| BackupError::Length)?;
    file.end(accounts).await
}

async fn listed<S: Shell>(shell: &S, now: UnixTime) -> Result<Vec<AccountId>, BackupError> {
    let (mut entropy, mut accounts) = (shell.entropy(), Vec::new());
    let mut next = Some(RosterPage::first());
    while let Some(page) = next {
        let read = operate(shell, Core::roster(page, now), now, &mut entropy).await;
        let Ok(Ok(roster)) = read else {
            return Err(BackupError::Roster);
        };
        accounts.extend(roster.entries().map(|(account, _)| account.clone()));
        next = roster.next();
    }
    Ok(accounts)
}

const HEADS: [ProviderKey; 4] = [
    ProviderKey::Ring(RingKey::Head),
    ProviderKey::Listed,
    ProviderKey::Services,
    ProviderKey::Applications,
];

/// The accounts are read before the provider, so a concurrent group rename or pending purge must stop the backup.
const GROUPS: [ProviderKey; 3] = [
    ProviderKey::Groups,
    ProviderKey::Regroup,
    ProviderKey::Purges,
];

async fn versions<S: Shell>(
    shell: &S,
    keys: &[ProviderKey],
    now: UnixTime,
) -> Result<Vec<Option<u64>>, BackupError> {
    let rows = rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, keys, now)
        .await
        .map_err(|_| BackupError::Provider)?;
    let version = |key| match rows.get(key) {
        Some(Slot::Row(row)) => Ok(Some(row.version().get())),
        Some(Slot::Absent) => Ok(None),
        _ => Err(BackupError::Provider),
    };
    keys.iter().map(version).collect()
}

struct File<'a, B: BackupStore> {
    sealer: AgeSealer,
    mac: BackupMac,
    parts: Parts<'a, B>,
    rows: u64,
}

struct Parts<'a, B: BackupStore> {
    store: &'a B,
    upload: &'a mut B::Upload,
    out: Vec<u8>,
    sum: Sha256,
    bytes: u64,
}

impl<B: BackupStore> Parts<'_, B> {
    async fn send(&mut self) -> Result<(), BackupError> {
        while self.out.len() > BACKUP_PART {
            let rest = self.out.split_off(BACKUP_PART);
            let part = core::mem::replace(&mut self.out, rest);
            self.part(part).await?;
        }
        Ok(())
    }

    async fn part(&mut self, part: Vec<u8>) -> Result<(), BackupError> {
        self.sum.update(&part);
        self.bytes += u64::try_from(part.len()).map_err(|_| BackupError::Length)?;
        Ok(self.store.part(self.upload, part).await?)
    }
}

impl<'a, B: BackupStore> File<'a, B> {
    async fn begin<S: Shell>(
        shell: &S,
        place: BackupPlace<'a, B>,
        upload: &'a mut B::Upload,
        to: &AgeRecipient,
        now: UnixTime,
    ) -> Result<Self, BackupError> {
        let secrets = shell.secrets();
        let keks = secrets.versions(SecretKind::Kek)?;
        let peppers = secrets.versions(SecretKind::Pepper)?;
        let current = SecretKind::Kek.current(&keks)?;
        let key = secrets.backup(current).await?;
        let key = key.ok_or(SecretsError::Missing)?;
        let mac = BackupMac::new(&key).ok_or(SecretsError::Runtime)?;
        let mut out = Vec::new();
        let sealer = AgeSealer::new(to, &mut shell.entropy(), &mut out)?;
        let mut file = Self {
            sealer,
            mac,
            parts: Parts {
                store: place.store,
                upload,
                out,
                sum: Sha256::new(),
                bytes: 0,
            },
            rows: 0,
        };
        file.plain(TITLE)?;
        let (rp, _) = place.address.relying_party();
        for text in [place.commit, place.address.issuer().as_str(), rp.as_str()] {
            file.short(text.as_bytes())?;
        }
        file.plain(&now.secs().to_be_bytes())?;
        for versions in [keks, peppers] {
            let count = u8::try_from(versions.len()).map_err(|_| BackupError::Length)?;
            file.plain(&[count])?;
            for version in versions {
                file.plain(&version.to_be_bytes())?;
            }
        }
        Ok(file)
    }

    fn plain(&mut self, bytes: &[u8]) -> Result<(), BackupError> {
        self.mac.update(bytes);
        Ok(self.sealer.write(bytes, &mut self.parts.out)?)
    }

    fn short(&mut self, bytes: &[u8]) -> Result<(), BackupError> {
        let length = u16::try_from(bytes.len()).map_err(|_| BackupError::Length)?;
        self.plain(&length.to_be_bytes())?;
        self.plain(bytes)
    }

    fn row<K: Codec>(&mut self, listed: &Listed<K>) -> Result<(), BackupError> {
        self.plain(&[ROW])?;
        self.short(&listed.key().encode())?;
        self.plain(&listed.row().version().get().to_be_bytes())?;
        match listed.expiry() {
            None => self.plain(&[0])?,
            Some(at) => {
                self.plain(&[1])?;
                self.plain(&at.secs().to_be_bytes())?;
            }
        }
        let record = listed.row().record();
        let length = u32::try_from(record.len()).map_err(|_| BackupError::Length)?;
        self.plain(&length.to_be_bytes())?;
        self.plain(record)?;
        self.rows += 1;
        Ok(())
    }

    async fn object<L: RowRpc, K: StoreKey + Codec + Clone>(
        &mut self,
        rpc: &L,
        object: &Object,
        lasts: fn(&K) -> bool,
        now: UnixTime,
    ) -> Result<(), BackupError> {
        let lost = match object {
            Object::Account(account) => {
                self.plain(&[ACCOUNT])?;
                self.plain(account.as_bytes())?;
                BackupError::Account
            }
            Object::Directory => {
                self.plain(&[DIRECTORY])?;
                BackupError::Directory
            }
            Object::Passkeys => {
                self.plain(&[PASSKEYS])?;
                BackupError::Passkeys
            }
            Object::Provider => {
                self.plain(&[PROVIDER])?;
                BackupError::Provider
            }
        };
        let mut after = None;
        loop {
            let page = rows::<L, K>(rpc, object, after, now)
                .await
                .map_err(|_| lost)?;
            for row in page.rows().iter().filter(|row| lasts(row.key())) {
                self.row(row)?;
            }
            self.parts.send().await?;
            match page.next() {
                Some(last) => after = Some(last.clone()),
                None => return Ok(()),
            }
        }
    }

    async fn end(mut self, accounts: u64) -> Result<Made, BackupError> {
        let rows = self.rows;
        self.plain(&[END])?;
        self.plain(&accounts.to_be_bytes())?;
        self.plain(&rows.to_be_bytes())?;
        let mut parts = self.parts;
        self.sealer.write(&self.mac.finish(), &mut parts.out)?;
        self.sealer.finish(&mut parts.out)?;
        parts.send().await?;
        let last = core::mem::take(&mut parts.out);
        parts.part(last).await?;
        Ok(Made {
            accounts,
            rows,
            bytes: parts.bytes,
            sum: parts.sum.finalize().into(),
        })
    }
}
