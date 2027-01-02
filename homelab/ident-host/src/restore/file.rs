use std::collections::{BTreeMap, BTreeSet};

use ident_accounts::{AccountId, CopiedAdmin, CopyError, Domain, StoreCopy};
use ident_base::{Codec as _, Secret, UnixTime};
use ident_oidc_provider::{Key, Record};
use sha2::{Digest as _, Sha256};

use crate::backup::{ACCOUNT, DIRECTORY, END, PASSKEYS, PROVIDER, ROW, TITLE};
use crate::{
    Address, BackupMac, ProviderKey, RingEntry, RingKey, SecretKind, applications, audit,
    backup_key, client, followup, groups, ring, services, untold,
};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FileError {
    Layout,
    Version(SecretKind, u32),
    Tag,
    Address,
    Row,
    Copy(CopyError),
}

impl From<CopyError> for FileError {
    fn from(error: CopyError) -> Self {
        match error {
            CopyError::Row => Self::Row,
            other => Self::Copy(other),
        }
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(super) struct Line {
    pub(super) key: Vec<u8>,
    pub(super) expiry: Option<UnixTime>,
    pub(super) record: Vec<u8>,
}

pub struct BackupFile {
    commit: String,
    time: UnixTime,
    pub(super) kek: u32,
    pub(super) sum: [u8; 32],
    pub(super) copy: StoreCopy,
    pub(super) provider: Vec<Line>,
    keks: BTreeSet<u32>,
    peppers: BTreeSet<u32>,
}

impl BackupFile {
    /// If a record gets another meaning and keeps its bytes, refuse the older backups here: no test would fail.
    pub fn read(
        clear: &[u8],
        address: &Address,
        keks: &BTreeMap<u32, Secret<32>>,
        peppers: &BTreeSet<u32>,
    ) -> Result<Self, FileError> {
        let head = Head::read(&mut Cut(clear))?;
        let kek = head.keks.last().ok_or(FileError::Layout)?;
        let key = keks.get(kek).and_then(backup_key);
        let key = key.ok_or(FileError::Version(SecretKind::Kek, *kek))?;
        let (told, tag) = clear.split_last_chunk::<32>().ok_or(FileError::Tag)?;
        let mut mac = BackupMac::new(&key).ok_or(FileError::Tag)?;
        mac.update(told);
        if !mac.verify(tag) {
            return Err(FileError::Tag);
        }
        let (rp, _) = address.relying_party();
        if head.issuer != address.issuer().as_str() || head.rp != rp.as_str() {
            return Err(FileError::Address);
        }
        let mut cut = Cut(told);
        let head = Head::read(&mut cut)?;
        let (copy, provider) = rows(&mut cut)?;
        let (mut wanted, mut wanted_peppers) = (
            BTreeSet::from_iter(head.keks.iter().copied()),
            BTreeSet::from_iter(head.peppers.iter().copied()),
        );
        let (named, named_peppers) = copy.versions();
        wanted.extend(named.iter().map(|one| one.get()));
        wanted_peppers.extend(named_peppers.iter().map(|one| one.get()));
        let made = derived(&provider);
        for line in &provider {
            wanted.extend(kind(line, &made).ok_or(FileError::Row)?);
        }
        if !counted(&provider) {
            return Err(FileError::Row);
        }
        if let Some(lost) = wanted.iter().find(|one| !keks.contains_key(one)) {
            return Err(FileError::Version(SecretKind::Kek, *lost));
        }
        if let Some(lost) = wanted_peppers.difference(peppers).next() {
            return Err(FileError::Version(SecretKind::Pepper, *lost));
        }
        Ok(Self {
            commit: head.commit.to_owned(),
            time: head.time,
            kek: *kek,
            sum: Sha256::digest(clear).into(),
            copy,
            provider,
            keks: wanted,
            peppers: wanted_peppers,
        })
    }

    pub fn commit(&self) -> &str {
        &self.commit
    }

    /// The commit that a file names, unproven: anybody can have written it.
    pub fn named_commit(clear: &[u8]) -> Option<&str> {
        let commit = Head::read(&mut Cut(clear)).ok()?.commit;
        let digits = commit.strip_suffix("-changed").unwrap_or(commit);
        let hex = digits.len() == 40 && digits.bytes().all(|b| b.is_ascii_hexdigit());
        hex.then_some(commit)
    }

    pub const fn keks(&self) -> &BTreeSet<u32> {
        &self.keks
    }

    pub const fn peppers(&self) -> &BTreeSet<u32> {
        &self.peppers
    }

    pub const fn kek(&self) -> u32 {
        self.kek
    }

    pub const fn time(&self) -> UnixTime {
        self.time
    }

    pub fn administrators(&self, now: UnixTime) -> Vec<CopiedAdmin> {
        self.copy.administrators(now)
    }
}

pub(super) struct Cut<'a>(pub(super) &'a [u8]);

impl<'a> Cut<'a> {
    pub(super) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(count)?;
        self.0 = tail;
        Some(head)
    }

    pub(super) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    pub(super) fn byte(&mut self) -> Option<u8> {
        self.array().map(|[byte]| byte)
    }

    pub(super) fn number(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn time(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn short(&mut self) -> Option<&'a [u8]> {
        let length = self.array().map(u16::from_be_bytes)?;
        self.take(usize::from(length))
    }

    fn text(&mut self) -> Option<&'a str> {
        core::str::from_utf8(self.short()?).ok()
    }

    fn versions(&mut self) -> Option<Vec<u32>> {
        let count = self.byte()?;
        let versions: Vec<u32> = (0..count).map(|_| self.number()).collect::<Option<_>>()?;
        versions.is_sorted_by(|a, b| a < b).then_some(versions)
    }

    pub(super) fn line(&mut self, between: usize) -> Option<Line> {
        let key = self.short()?.to_vec();
        self.take(between)?;
        let expiry = match self.byte()? {
            0 => None,
            1 => Some(UnixTime::new(self.time()?)),
            _ => return None,
        };
        let length = usize::try_from(self.number()?).ok()?;
        let record = self.take(length)?.to_vec();
        Some(Line {
            key,
            expiry,
            record,
        })
    }
}

struct Head<'a> {
    commit: &'a str,
    issuer: &'a str,
    rp: &'a str,
    time: UnixTime,
    keks: Vec<u32>,
    peppers: Vec<u32>,
}

impl<'a> Head<'a> {
    fn read(cut: &mut Cut<'a>) -> Result<Self, FileError> {
        Self::parts(cut).ok_or(FileError::Layout)
    }

    fn parts(cut: &mut Cut<'a>) -> Option<Self> {
        (cut.take(TITLE.len())? == TITLE).then_some(())?;
        Some(Self {
            commit: cut.text()?,
            issuer: cut.text()?,
            rp: cut.text()?,
            time: UnixTime::new(cut.time()?),
            keks: cut.versions()?,
            peppers: cut.versions()?,
        })
    }
}

fn rows(cut: &mut Cut<'_>) -> Result<(StoreCopy, Vec<Line>), FileError> {
    let (mut copy, mut provider) = (StoreCopy::new(), Vec::new());
    let (mut accounts, mut rows) = (0_u64, 0_u64);
    let mut keys = BTreeSet::new();
    let mut at: Option<Domain> = None;
    loop {
        match cut.byte().ok_or(FileError::Layout)? {
            DIRECTORY => at = Some(Domain::Directory),
            PASSKEYS => at = Some(Domain::Passkeys),
            PROVIDER => at = Some(Domain::Provider),
            ACCOUNT => {
                let id: [u8; 16] = cut.array().ok_or(FileError::Layout)?;
                let account = account(&id).ok_or(FileError::Layout)?;
                copy.account(&account)?;
                accounts += 1;
                at = Some(Domain::Account(account));
            }
            ROW => {
                let line = cut.line(8).ok_or(FileError::Layout)?;
                rows += 1;
                match at.as_ref().ok_or(FileError::Layout)? {
                    Domain::Provider => {
                        if !keys.insert(line.key.clone()) {
                            return Err(CopyError::Twice.into());
                        }
                        provider.push(line);
                    }
                    domain => copy.row(domain, &line.key, line.expiry, &line.record)?,
                }
            }
            END => break,
            _ => return Err(FileError::Layout),
        }
    }
    let counts = (cut.time(), cut.time());
    if counts != (Some(accounts), Some(rows)) || !cut.0.is_empty() {
        return Err(FileError::Layout);
    }
    Ok((copy, provider))
}

pub(super) fn account(id: &[u8; 16]) -> Option<AccountId> {
    AccountId::parse(&ident_base::b64url_encode(id)).ok()
}

fn derived(provider: &[Line]) -> BTreeSet<Vec<u8>> {
    let mut made = BTreeSet::new();
    for line in provider {
        let keys = match ProviderKey::decode(&line.key) {
            Some(ProviderKey::Listed) => client::listed(&line.record).unwrap_or_default(),
            Some(ProviderKey::Applications) => applications::listed_clients(&line.record),
            _ => continue,
        };
        made.extend(
            keys.into_iter()
                .map(|key| ProviderKey::Provider(key).encode()),
        );
    }
    made
}

/// Whether the head of the log is above every entry, so that the next number is free.
fn counted(provider: &[Line]) -> bool {
    let (mut next, mut entries) = (None, None);
    for line in provider {
        match ProviderKey::decode(&line.key) {
            Some(ProviderKey::Log(number)) => entries = entries.max(Some(number)),
            Some(ProviderKey::LogHead) => {
                next = audit::Head::read(&line.record).map(|head| head.next());
            }
            _ => {}
        }
    }
    entries.is_none_or(|last| next.is_some_and(|next| next > last))
}

fn kind(line: &Line, made: &BTreeSet<Vec<u8>>) -> Option<Option<u32>> {
    let key = ProviderKey::decode(&line.key).filter(|key| key.encode() == line.key)?;
    let bytes = line.record.as_slice();
    let whole = key.lasting()
        && match key {
            ProviderKey::Core(_)
            | ProviderKey::Restore
            | ProviderKey::Command(_)
            | ProviderKey::Message(_)
            | ProviderKey::Turned => false,
            ProviderKey::Provider(Key::Client(_) | Key::Resource(_))
                if made.contains(&line.key) =>
            {
                true
            }
            ProviderKey::Provider(key) => {
                let record = Record::decode(bytes).ok()?;
                let own = matches!(
                    (key, &record),
                    (Key::Client(_), Record::Client(_))
                        | (Key::Resource(_), Record::Resource(_))
                        | (Key::Consent(_), Record::Consent(_))
                        | (Key::Reached(_), Record::Reached(_))
                );
                own && record.encode() == bytes
            }
            ProviderKey::Ring(RingKey::Head) => ring::is_head(bytes),
            ProviderKey::Ring(RingKey::Entry(_)) => {
                let entry = RingEntry::decode(bytes).ok()?;
                let same = entry.encode().ok()? == bytes;
                return same.then_some(Some(entry.kek().get()));
            }
            ProviderKey::Listed => client::listed(bytes).is_some(),
            ProviderKey::Services => services::is_index(bytes),
            ProviderKey::Service(_) => services::is_service(bytes),
            ProviderKey::Logo(_) => services::is_logo_row(bytes),
            ProviderKey::Picture(..) => services::is_part(bytes),
            ProviderKey::Applications => applications::is_index(bytes),
            ProviderKey::Application(_) => applications::is_application(bytes),
            ProviderKey::Untold => untold::is_row(bytes),
            ProviderKey::Groups => groups::is_names(bytes),
            ProviderKey::Regroup => groups::is_moving(bytes),
            ProviderKey::Hidden => services::is_hidden(bytes),
            ProviderKey::Purges => followup::is_purges(bytes),
            ProviderKey::Log(_) => audit::is_entry(bytes),
            ProviderKey::LogHead => audit::Head::read(bytes).is_some(),
        };
    whole.then_some(None)
}
