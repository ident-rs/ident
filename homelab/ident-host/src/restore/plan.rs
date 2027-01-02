use core::fmt;
use std::collections::BTreeSet;

use ident_accounts::{AccountId, CopyError, Domain, Restored};
use ident_base::{Codec as _, Entropy, Secret, UnixTime, b64url_decode, b64url_encode};
use zeroize::Zeroizing;

use super::file::{BackupFile, Cut, Line, account};
use crate::backup::{ACCOUNT, DIRECTORY, PASSKEYS, PROVIDER, ROW};
use crate::{BackupMac, Object, ProviderKey, SignIn, backup_key, followup, sealed};

pub const RESTORE_PREFIX: &str = "restore/";

/// What the associated data of a piece begins with, as no backup and no note does.
const TITLE: &[u8] = b"restore/1\n";
const NO_VERSION: u32 = 0;
const TELL: u8 = 6;
const MADE: u8 = 7;
const PIECE: usize = 4_194_304;
pub(super) const ROWS: usize = 64;

/// The same for the same file and choice of administrators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreId([u8; 16]);

impl RestoreId {
    pub fn parse(text: &str) -> Option<Self> {
        b64url_decode(text).ok()?.try_into().ok().map(Self)
    }

    pub(super) const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub(super) const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub fn prefix(&self) -> String {
        format!("{RESTORE_PREFIX}{self}/")
    }

    pub(super) fn piece(&self, number: u32) -> String {
        format!("{}{number}", self.prefix())
    }

    pub fn note(&self) -> String {
        format!("{}state", self.prefix())
    }

    pub(super) fn label(name: &str) -> Vec<u8> {
        [TITLE, name.as_bytes()].concat()
    }
}

impl fmt::Display for RestoreId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&b64url_encode(&self.0))
    }
}

pub(super) enum Batch {
    Rows(Object, Vec<Line>),
    Tell(AccountId, SignIn),
    /// The end, with the time of the backup.
    Made(UnixTime),
}

pub struct RestorePlan {
    id: RestoreId,
    pieces: Vec<Vec<u8>>,
    restored: Restored,
}

impl RestorePlan {
    pub const fn id(&self) -> &RestoreId {
        &self.id
    }

    pub fn pieces(&self) -> impl Iterator<Item = (String, &[u8])> {
        let named = |(at, piece)| (self.id.piece(at), Vec::as_slice(piece));
        (0..).zip(&self.pieces).map(named)
    }

    pub const fn restored(&self) -> &Restored {
        &self.restored
    }
}

impl BackupFile {
    /// `key` is new for each try, and `kek` is that of the file's tag.
    pub fn plan(
        self,
        chosen: &BTreeSet<AccountId>,
        kek: &Secret<32>,
        key: &Secret<32>,
        e: &mut impl Entropy,
    ) -> Option<Result<RestorePlan, CopyError>> {
        let mut mac = BackupMac::new(&backup_key(kek)?)?;
        mac.update(TITLE);
        mac.update(&self.sum);
        for account in chosen {
            mac.update(account.as_bytes());
        }
        let id = RestoreId(*mac.finish().first_chunk()?);
        let made = self.time();
        let restored = match self.copy.restored(chosen, made) {
            Ok(restored) => restored,
            Err(error) => return Some(Err(error)),
        };
        let clear = pieces(&restored, chosen, self.provider, made)?;
        let count = u32::try_from(clear.len()).ok()?;
        let sealed = (0..).zip(clear).map(|(at, piece)| {
            let plain = Zeroizing::new([&count.to_be_bytes()[..], &piece].concat());
            let mut nonce = [0; 12];
            e.fill(&mut nonce);
            let label = RestoreId::label(&id.piece(at));
            sealed::seal(key, &label, (NO_VERSION, 0), nonce, &plain)
        });
        Some(Ok(RestorePlan {
            id,
            pieces: sealed.collect::<Option<_>>()?,
            restored,
        }))
    }
}

fn pieces(
    restored: &Restored,
    chosen: &BTreeSet<AccountId>,
    provider: Vec<Line>,
    made: UnixTime,
) -> Option<Vec<Zeroizing<Vec<u8>>>> {
    let mut objects: Vec<(Domain, Vec<Line>)> = Vec::new();
    for row in restored.rows() {
        let line = Line {
            key: row.key().encode(),
            expiry: row.expiry(),
            record: row.record().encode(),
        };
        let domain = row.key().domain();
        match objects.last_mut() {
            Some((last, lines)) if *last == domain => lines.push(line),
            _ => objects.push((domain, vec![line])),
        }
    }
    let live: BTreeSet<&AccountId> = restored.every_account().iter().collect();
    let purges_key = ProviderKey::Purges.encode();
    let provider: Vec<Line> = provider
        .into_iter()
        .filter_map(|mut line| {
            if line.key != purges_key {
                return Some(line);
            }
            line.record = followup::strip_purges(&line.record, &live)?;
            Some(line)
        })
        .collect();
    if !provider.is_empty() {
        objects.push((Domain::Provider, provider));
    }
    let mut full = Vec::new();
    let mut piece = Zeroizing::new(Vec::new());
    for (domain, lines) in &objects {
        for batch in lines.chunks(ROWS) {
            put_object(&mut piece, domain)?;
            piece.push(u8::try_from(batch.len()).ok()?);
            for line in batch {
                put_line(&mut piece, line)?;
            }
            if piece.len() >= PIECE {
                full.push(core::mem::take(&mut piece));
            }
        }
    }
    full.push(core::mem::take(&mut piece));
    for account in restored.every_account() {
        piece.push(TELL);
        piece.extend_from_slice(account.as_bytes());
        piece.push(u8::from(chosen.contains(account)));
    }
    piece.push(MADE);
    piece.extend_from_slice(&made.secs().to_be_bytes());
    full.push(piece);
    full.retain(|piece| !piece.is_empty());
    Some(full)
}

fn put_object(out: &mut Vec<u8>, domain: &Domain) -> Option<()> {
    match domain {
        Domain::Directory => out.push(DIRECTORY),
        Domain::Passkeys => out.push(PASSKEYS),
        Domain::Provider => out.push(PROVIDER),
        Domain::Account(account) => {
            out.push(ACCOUNT);
            out.extend_from_slice(account.as_bytes());
        }
        _ => return None,
    }
    Some(())
}

fn put_line(out: &mut Vec<u8>, line: &Line) -> Option<()> {
    out.push(ROW);
    out.extend_from_slice(&u16::try_from(line.key.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&line.key);
    match line.expiry {
        None => out.push(0),
        Some(at) => {
            out.push(1);
            out.extend_from_slice(&at.secs().to_be_bytes());
        }
    }
    out.extend_from_slice(&u32::try_from(line.record.len()).ok()?.to_be_bytes());
    out.extend_from_slice(&line.record);
    Some(())
}

pub(super) fn batches(clear: &[u8]) -> Option<(u32, Vec<Batch>)> {
    let mut cut = Cut(clear);
    let count = cut.number()?;
    let mut all = Vec::new();
    while let Some(mark) = cut.byte() {
        let object = match mark {
            DIRECTORY => Object::Directory,
            PASSKEYS => Object::Passkeys,
            PROVIDER => Object::Provider,
            ACCOUNT => Object::Account(account(&cut.array()?)?),
            TELL => {
                let account = account(&cut.array()?)?;
                let after = match cut.byte()? {
                    0 => SignIn::Shut,
                    1 => SignIn::Open,
                    _ => return None,
                };
                all.push(Batch::Tell(account, after));
                continue;
            }
            MADE => {
                let made = u64::from_be_bytes(cut.array()?);
                all.push(Batch::Made(UnixTime::new(made)));
                continue;
            }
            _ => return None,
        };
        let rows = (0..cut.byte()?).map(|_| {
            (cut.byte()? == ROW).then_some(())?;
            cut.line(0)
        });
        all.push(Batch::Rows(object, rows.collect::<Option<_>>()?));
    }
    Some((count, all))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreStage {
    Under {
        done: u32,
        /// All pieces, or 0 before the first run.
        of: u32,
    },
    Done {
        untold: u32,
    },
    Occupied,
    Piece,
    Unanswered,
    /// Another row is there, so the deployment is to be made anew.
    Differs,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreNote {
    pub stage: RestoreStage,
    pub at: UnixTime,
}

impl RestoreNote {
    fn write(self) -> Vec<u8> {
        let (tag, one, two) = match self.stage {
            RestoreStage::Under { done, of } => (0, done, of),
            RestoreStage::Done { untold } => (1, untold, 0),
            RestoreStage::Occupied => (2, 0, 0),
            RestoreStage::Piece => (3, 0, 0),
            RestoreStage::Differs => (4, 0, 0),
            RestoreStage::Unanswered => (5, 0, 0),
        };
        [&[tag][..], &u32::to_be_bytes(one), &u32::to_be_bytes(two)].concat()
    }

    pub fn seal(self, id: &RestoreId, key: &Secret<32>, nonce: [u8; 12]) -> Option<Vec<u8>> {
        let label = RestoreId::label(&id.note());
        sealed::seal(
            key,
            &label,
            (NO_VERSION, self.at.secs()),
            nonce,
            &self.write(),
        )
    }

    pub fn open(sealed: &[u8], id: &RestoreId, key: &Secret<32>) -> Option<Self> {
        let parts = sealed::parts(sealed)?;
        let clear = sealed::open(key, &RestoreId::label(&id.note()), &parts)?;
        let mut cut = Cut(&clear);
        let (tag, one, two) = (cut.byte()?, cut.number()?, cut.number()?);
        let stage = match tag {
            0 => RestoreStage::Under { done: one, of: two },
            1 => RestoreStage::Done { untold: one },
            2 => RestoreStage::Occupied,
            3 => RestoreStage::Piece,
            4 => RestoreStage::Differs,
            5 => RestoreStage::Unanswered,
            _ => return None,
        };
        cut.0.is_empty().then_some(Self {
            stage,
            at: UnixTime::new(parts.at()),
        })
    }
}
