use std::collections::{BTreeMap, BTreeSet};

use ident_base::{Digest, UnixTime};
use ident_factor::Phc;
use ident_webauthn_rp::{CredentialId, Key as Webauthned, Record as Webauthn};

use crate::account::{EmailProof, supporting};
use crate::config::{KeyVersion, PepperVersion};
use crate::names::{AccountId, Role, Standing, Username};
use crate::store::{
    BrowsersRow, Domain, Identity, Key, PairRow, PasskeyEntry, Record, Row, email_digest,
    username_digest,
};
use crate::{DUE_PAGE, LAST_DAY_NOTICE_SECS};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CopyError {
    /// A row that this code does not write so, or that no backup holds.
    Row,
    Twice,
    Unlisted,
    /// A count can not rise any more.
    Spent,
    /// No row says that the deployment was founded, so a setup link could found it again.
    Unfounded,
    /// Nobody was chosen, or somebody who is no admin able to sign in.
    Chosen,
}

#[derive(Default)]
pub struct StoreCopy {
    rows: BTreeMap<Key, Held>,
    accounts: Vec<AccountId>,
}

struct Held {
    expiry: Option<UnixTime>,
    row: Row,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopiedAdmin {
    account: AccountId,
    username: Username,
    standing: Standing,
}

impl CopiedAdmin {
    pub const fn account(&self) -> &AccountId {
        &self.account
    }

    pub const fn username(&self) -> &Username {
        &self.username
    }

    /// The standing if chosen; only an `Active` one can be.
    pub const fn standing(&self) -> Standing {
        self.standing
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoredRow {
    key: Key,
    expiry: Option<UnixTime>,
    record: Record,
}

impl RestoredRow {
    pub const fn key(&self) -> &Key {
        &self.key
    }

    pub const fn expiry(&self) -> Option<UnixTime> {
        self.expiry
    }

    pub const fn record(&self) -> &Record {
        &self.record
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Restored {
    rows: Vec<RestoredRow>,
    accounts: Vec<AccountId>,
    every: Vec<AccountId>,
    without_address: Vec<Username>,
    without_passkeys: Vec<(Username, usize)>,
    unfinished: usize,
}

impl Restored {
    /// The rows, those of one domain in one run.
    pub fn rows(&self) -> &[RestoredRow] {
        &self.rows
    }

    pub fn accounts(&self) -> &[AccountId] {
        &self.accounts
    }

    /// Every account of the copy; the host tells the applications of each that all logins ended.
    pub fn every_account(&self) -> &[AccountId] {
        &self.every
    }

    /// Who lost their address to an account that was read later.
    pub fn without_address(&self) -> &[Username] {
        &self.without_address
    }

    /// Whose passkeys were not in the copy, and how many.
    pub fn without_passkeys(&self) -> &[(Username, usize)] {
        &self.without_passkeys
    }

    /// How many accounts had no `Identity`.
    pub const fn unfinished(&self) -> usize {
        self.unfinished
    }
}

impl StoreCopy {
    pub fn new() -> Self {
        Self::default()
    }

    /// The next account, before the first of its rows.
    pub fn account(&mut self, account: &AccountId) -> Result<(), CopyError> {
        if self.accounts.contains(account) {
            return Err(CopyError::Twice);
        }
        self.accounts.push(account.clone());
        Ok(())
    }

    /// The next row, as its bytes were stored.
    pub fn row(
        &mut self,
        domain: &Domain,
        key: &[u8],
        expiry: Option<UnixTime>,
        record: &[u8],
    ) -> Result<(), CopyError> {
        let read = Key::decode(key).map_err(|_| CopyError::Row)?;
        let held = Record::decode(record).map_err(|_| CopyError::Row)?;
        let same = read.encode() == key && held.encode() == record;
        let kind = Some(&held.row().tag()) == key.first();
        if !same || !kind || !read.lasting() || read.domain() != *domain {
            return Err(CopyError::Row);
        }
        let row = held.into_row();
        match self.rows.insert(read, Held { expiry, row }) {
            None => Ok(()),
            Some(_) => Err(CopyError::Twice),
        }
    }

    pub fn administrators(&self, now: UnixTime) -> Vec<CopiedAdmin> {
        let people = self.accounts.iter().filter_map(|account| {
            let person = self.identity(account)?;
            (person.role == Role::Admin).then(|| CopiedAdmin {
                account: account.clone(),
                username: person.username.clone(),
                standing: self.chosen(account, person).at(now),
            })
        });
        people.collect()
    }

    /// The versions that a password with its code still needs.
    pub fn versions(&self) -> (BTreeSet<KeyVersion>, BTreeSet<PepperVersion>) {
        let pairs = self.rows.values().filter_map(|held| match &held.row {
            Row::Pair(pair) => Some(pair),
            _ => None,
        });
        let (mut keys, mut peppers) = (BTreeSet::new(), BTreeSet::new());
        for pair in pairs {
            keys.insert(KeyVersion::new(pair.seal_version));
            let pepper = Phc::parse(&pair.hash).ok().and_then(|phc| phc.pepper());
            peppers.extend(pepper.map(|id| PepperVersion::new(u32::from(id.byte()))));
        }
        (keys, peppers)
    }

    fn identity(&self, account: &AccountId) -> Option<&Identity> {
        match self.rows.get(&Key::Identity(account.clone()))?.row {
            Row::Identity(ref identity) => Some(identity),
            _ => None,
        }
    }

    fn chosen(&self, account: &AccountId, person: &Identity) -> crate::store::Stand {
        if matches!(person.standing.kept(), Standing::Disabled) {
            return person.standing;
        }
        let pair = match self.rows.get(&Key::Pair(account.clone())) {
            Some(Held {
                row: Row::Pair(pair),
                ..
            }) => Some(pair),
            _ => None::<&PairRow>,
        };
        let kept = supporting(&self.passkeys(account).0, pair);
        person.standing.turned(kept)
    }

    fn passkeys(&self, account: &AccountId) -> (Vec<PasskeyEntry>, usize) {
        let Some(Held {
            row: Row::PasskeysOf(listed),
            ..
        }) = self.rows.get(&Key::PasskeysOf(account.clone()))
        else {
            return (Vec::new(), 0);
        };
        let mut left = listed.clone();
        left.retain(|entry| self.holds(&entry.id, account));
        let gone = listed.len() - left.len();
        (left, gone)
    }

    fn holds(&self, id: &CredentialId, account: &AccountId) -> bool {
        let key = Key::Passkey(Webauthned::Credential(id.clone()));
        matches!(
            self.rows.get(&key),
            Some(Held { row: Row::Passkey(Webauthn::Credential(credential)), .. })
                if credential.user().as_bytes() == account.as_bytes()
        )
    }

    /// The rows to store, of which only the `chosen` admins can sign in.
    pub fn restored(
        mut self,
        chosen: &BTreeSet<AccountId>,
        now: UnixTime,
    ) -> Result<Restored, CopyError> {
        let able = self.administrators(now);
        let able = |id: &AccountId| {
            able.iter()
                .any(|one| one.account == *id && one.standing == Standing::Active)
        };
        if chosen.is_empty() || !chosen.iter().all(able) {
            return Err(CopyError::Chosen);
        }
        if !self.rows.contains_key(&Key::Founded) {
            return Err(CopyError::Unfounded);
        }
        let people: Vec<(AccountId, Identity)> = self
            .accounts
            .iter()
            .filter_map(|account| Some((account.clone(), self.identity(account)?.clone())))
            .collect();
        let unfinished = self.accounts.len() - people.len();
        let without_passkeys = self.settled(&people, chosen)?;
        let without_address = self.claims(&people)?;
        self.ends(&people, now)?;
        self.rows
            .retain(|_, held| held.expiry.is_none_or(|expiry| expiry > now));
        let mut rows: Vec<RestoredRow> = Vec::with_capacity(self.rows.len());
        let mut of_accounts: BTreeMap<AccountId, Vec<RestoredRow>> = BTreeMap::new();
        for (key, Held { expiry, row }) in self.rows {
            let domain = key.domain();
            let record = Record::from_row(row);
            let row = RestoredRow {
                key,
                expiry,
                record,
            };
            match domain {
                Domain::Account(account) => of_accounts.entry(account).or_default().push(row),
                _ => rows.push(row),
            }
        }
        rows.sort_by_key(|row| row.key.domain() == Domain::Passkeys);
        rows.extend(of_accounts.into_values().flatten());
        Ok(Restored {
            rows,
            accounts: people.into_iter().map(|(account, _)| account).collect(),
            every: self.accounts,
            without_address,
            without_passkeys,
            unfinished,
        })
    }

    fn settled(
        &mut self,
        people: &[(AccountId, Identity)],
        chosen: &BTreeSet<AccountId>,
    ) -> Result<Vec<(Username, usize)>, CopyError> {
        let known: BTreeSet<&AccountId> = people.iter().map(|(account, _)| account).collect();
        self.rows.retain(|key, _| match key.domain() {
            Domain::Account(account) => {
                known.contains(&account) && !matches!(key, Key::Loose(_) | Key::Untold(_))
            }
            _ => true,
        });
        let mut fewer = Vec::new();
        for (account, person) in people {
            let (left, gone) = self.passkeys(account);
            let mut standing = self.chosen(account, person);
            if !chosen.contains(account) && standing.kept() != Standing::Disabled {
                standing = standing.turned(Standing::Held);
            }
            let epoch = person.epoch.checked_add(1).ok_or(CopyError::Spent)?;
            self.put(
                Key::Identity(account.clone()),
                Row::Identity(Identity {
                    standing,
                    epoch,
                    ..person.clone()
                }),
            );
            self.put(
                Key::Browsers(account.clone()),
                Row::Browsers(BrowsersRow {
                    epoch,
                    day: 0,
                    mailed: 0,
                    known: Vec::new(),
                }),
            );
            if gone > 0 {
                fewer.push((person.username.clone(), gone));
                self.put(Key::PasskeysOf(account.clone()), Row::PasskeysOf(left));
            }
            let log = Key::Audit(account.clone(), 0)..=Key::Audit(account.clone(), u64::MAX);
            let last = self.rows.range(log).next_back().map(|(key, _)| key.clone());
            if let Some(Key::Audit(_, last)) = last {
                let next = last.checked_add(1).ok_or(CopyError::Spent)?;
                let head = Key::AuditHead(account.clone());
                let held = self.rows.get(&head).map(|held| &held.row);
                if !matches!(held, Some(Row::AuditHead(at)) if *at >= next) {
                    self.put(head, Row::AuditHead(next));
                }
            }
        }
        let listed: BTreeSet<CredentialId> = people
            .iter()
            .flat_map(|(account, _)| self.passkeys(account).0)
            .map(|entry| entry.id)
            .collect();
        self.rows.retain(|key, _| match key {
            Key::Passkey(Webauthned::Credential(id)) => listed.contains(id),
            _ => true,
        });
        Ok(fewer)
    }

    fn ends(&mut self, people: &[(AccountId, Identity)], now: UnixTime) -> Result<(), CopyError> {
        let lists = self.rows.values().filter_map(|held| match &held.row {
            Row::Due(entries) => Some(entries),
            _ => None,
        });
        let listed: BTreeSet<AccountId> = lists.flatten().map(|(id, _)| id.clone()).collect();
        let mut page = 0;
        for (account, person) in people {
            let end = person.standing.end().filter(|end| *end > now.secs());
            let Some(end) = end.filter(|_| !listed.contains(account)) else {
                continue;
            };
            let entry = (account.clone(), end.saturating_sub(LAST_DAY_NOTICE_SECS));
            loop {
                let key = Key::Due(page);
                match self.rows.get_mut(&key).map(|held| &mut held.row) {
                    Some(Row::Due(entries)) if entries.len() < DUE_PAGE => entries.push(entry),
                    None => self.put(key, Row::Due(vec![entry])),
                    Some(_) => {
                        page = page.checked_add(1).ok_or(CopyError::Spent)?;
                        continue;
                    }
                }
                break;
            }
        }
        Ok(())
    }

    fn claims(&mut self, people: &[(AccountId, Identity)]) -> Result<Vec<Username>, CopyError> {
        let known: BTreeSet<&AccountId> = people.iter().map(|(account, _)| account).collect();
        let mut listed = BTreeSet::new();
        self.rows.retain(|key, _| !matches!(key, Key::Email(_)));
        for held in self.rows.values_mut() {
            match &mut held.row {
                Row::Username(owner) => *owner = None,
                Row::Roster(entries) => {
                    entries.retain(|(account, _)| known.contains(account));
                    for (account, _) in entries {
                        if !listed.insert(account.clone()) {
                            return Err(CopyError::Twice);
                        }
                    }
                }
                _ => {}
            }
        }
        let mut names = BTreeSet::new();
        let mut addresses: BTreeMap<Digest, &(AccountId, Identity)> = BTreeMap::new();
        let mut moved = Vec::new();
        for one in people {
            let (account, person) = one;
            if !listed.contains(account) {
                return Err(CopyError::Unlisted);
            }
            let name = username_digest(&person.username);
            if !names.insert(name) {
                return Err(CopyError::Twice);
            }
            self.put(Key::Username(name), Row::Username(Some(account.clone())));
            let address = email_digest(&person.email);
            self.put(Key::Email(address), Row::Email(account.clone()));
            if let Some((other, lost)) = addresses.insert(address, one) {
                moved.push(lost.username.clone());
                if let Some(Held {
                    row: Row::Identity(row),
                    ..
                }) = self.rows.get_mut(&Key::Identity(other.clone()))
                {
                    row.email_proof = EmailProof::Unverified;
                }
            }
        }
        Ok(moved)
    }

    fn put(&mut self, key: Key, row: Row) {
        self.rows.insert(key, Held { expiry: None, row });
    }
}

#[cfg(test)]
mod tests;
