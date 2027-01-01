use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::cmp::Ordering;

use crate::effect::Op;
use crate::store::Stored;
use crate::{
    Conflict, Effect, EffectId, Error, ErrorKind, Failure, MAX_EFFECT_SIZE, Row, Rows, StoreKey,
    UnixTime, Version,
};

mod list;

pub use list::{After, Listed, MAX_PAGE_BYTES, Page, page_answer};

pub const WIRE_VERSION: u8 = 1;

pub const MAX_KEY_BYTES: usize = 2_048;

pub const MAX_RECORD_BYTES: usize = 32_768;

/// The most rows that one load asks for, and that one answer holds.
pub const MAX_LOAD_KEYS: usize = 128;

/// The Workers RPC limit is 32 MiB.
pub const MAX_FRAME_BYTES: usize =
    28 + MAX_EFFECT_SIZE / 2 * (2 + MAX_KEY_BYTES + 1 + 8 + 9 + 4 + MAX_RECORD_BYTES);

pub trait Codec: Sized {
    /// The bytes; equal values give equal bytes.
    fn encode(&self) -> Vec<u8>;
    /// The value, or `None` for bytes `encode` never writes.
    fn decode(bytes: &[u8]) -> Option<Self>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Load<K> {
    keys: Vec<K>,
    now: UnixTime,
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outcome<K> {
    /// The effect was applied, now or before.
    Applied(EffectId),
    Conflict(Conflict<K>),
}

pub(crate) const KIND_LOAD: u8 = 1;
pub(crate) const KIND_APPLY: u8 = 2;
pub(crate) const KIND_ROWS: u8 = 3;
pub(crate) const KIND_OUTCOME: u8 = 4;
pub(crate) const KIND_PURGE: u8 = 5;
pub(crate) const KIND_PURGED: u8 = 6;

const fn too_large() -> Error {
    Error::new(ErrorKind::TooLarge)
}

const fn malformed() -> Error {
    Error::new(ErrorKind::Malformed)
}

pub(crate) fn start(kind: u8) -> Vec<u8> {
    alloc::vec![WIRE_VERSION, kind]
}

fn put_count(out: &mut Vec<u8>, n: usize, most: usize) -> Result<(), Error> {
    let n = u16::try_from(n)
        .ok()
        .filter(|n| usize::from(*n) <= most)
        .ok_or(too_large())?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

fn put_key<K: Codec>(out: &mut Vec<u8>, key: &K) -> Result<(), Error> {
    let bytes = key.encode();
    let n = u16::try_from(bytes.len())
        .ok()
        .filter(|n| usize::from(*n) <= MAX_KEY_BYTES)
        .ok_or(too_large())?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(())
}

fn put_record<R: Codec>(out: &mut Vec<u8>, record: &R) -> Result<(), Error> {
    let bytes = record.encode();
    let n = u32::try_from(bytes.len())
        .ok()
        .filter(|n| usize::try_from(*n).is_ok_and(|n| n <= MAX_RECORD_BYTES))
        .ok_or(too_large())?;
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&bytes);
    Ok(())
}

fn put_expiry(out: &mut Vec<u8>, expiry: Option<UnixTime>) {
    match expiry {
        None => out.push(0),
        Some(at) => {
            out.push(1);
            out.extend_from_slice(&at.secs().to_be_bytes());
        }
    }
}

fn put_op<R: Codec>(out: &mut Vec<u8>, op: &Op<R>) -> Result<(), Error> {
    match op {
        Op::Create(record, expiry) => {
            out.push(1);
            put_expiry(out, *expiry);
            put_record(out, record)?;
        }
        Op::Update(seen, record, expiry) => {
            out.push(2);
            out.extend_from_slice(&seen.get().to_be_bytes());
            put_expiry(out, *expiry);
            put_record(out, record)?;
        }
        Op::Consume => out.push(3),
        Op::Delete(seen) => {
            out.push(4);
            out.extend_from_slice(&seen.get().to_be_bytes());
        }
        Op::Expect(seen) => {
            out.push(5);
            out.extend_from_slice(&seen.get().to_be_bytes());
        }
        Op::ExpectAbsent => out.push(6),
    }
    Ok(())
}

fn canonical<C: Codec>(bytes: &[u8]) -> Option<C> {
    C::decode(bytes).filter(|value| value.encode() == bytes)
}

fn ascending<K: Ord>(before: Option<&K>, key: &K) -> Result<(), Error> {
    match before.map(|before| before.cmp(key)) {
        Some(Ordering::Equal) => Err(Error::new(ErrorKind::Overlap)),
        Some(Ordering::Greater) => Err(malformed()),
        Some(Ordering::Less) | None => Ok(()),
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn open(frame: &'a [u8], kind: u8) -> Result<Self, Error> {
        if frame.len() > MAX_FRAME_BYTES {
            return Err(too_large());
        }
        let mut reader = Self(frame);
        if reader.u8()? != WIRE_VERSION || reader.u8()? != kind {
            return Err(malformed());
        }
        Ok(reader)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(malformed())?;
        self.0 = tail;
        Ok(head)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| malformed())
    }

    fn u8(&mut self) -> Result<u8, Error> {
        self.array().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Result<u16, Error> {
        self.array().map(u16::from_be_bytes)
    }

    fn u64(&mut self) -> Result<u64, Error> {
        self.array().map(u64::from_be_bytes)
    }

    fn finish(self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(malformed())
        }
    }

    fn count(&mut self, most: usize) -> Result<usize, Error> {
        let n = usize::from(self.u16()?);
        if n > most {
            return Err(too_large());
        }
        Ok(n)
    }

    fn nonempty_count(&mut self, most: usize) -> Result<usize, Error> {
        match self.count(most)? {
            0 => Err(Error::new(ErrorKind::Empty)),
            n => Ok(n),
        }
    }

    fn key_bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = usize::from(self.u16()?);
        if n > MAX_KEY_BYTES {
            return Err(too_large());
        }
        self.take(n)
    }

    fn key<K: Codec + Ord>(&mut self, before: Option<&K>) -> Result<K, Error> {
        let key = canonical::<K>(self.key_bytes()?).ok_or(malformed())?;
        ascending(before, &key)?;
        Ok(key)
    }

    fn record_bytes(&mut self) -> Result<&'a [u8], Error> {
        let n = u32::from_be_bytes(self.array()?);
        match usize::try_from(n) {
            Ok(n) if n <= MAX_RECORD_BYTES => self.take(n),
            _ => Err(too_large()),
        }
    }

    fn version(&mut self) -> Result<Version, Error> {
        self.u64().map(Version::new)
    }

    fn expiry(&mut self) -> Result<Option<UnixTime>, Error> {
        match self.u8()? {
            0 => Ok(None),
            1 => self.u64().map(|secs| Some(UnixTime::new(secs))),
            _ => Err(malformed()),
        }
    }

    fn op<R: Codec>(&mut self) -> Result<Op<R>, Error> {
        Ok(match self.u8()? {
            1 => {
                let expiry = self.expiry()?;
                let record = canonical(self.record_bytes()?).ok_or(malformed())?;
                Op::Create(record, expiry)
            }
            2 => {
                let seen = self.version()?;
                let expiry = self.expiry()?;
                let record = canonical(self.record_bytes()?).ok_or(malformed())?;
                Op::Update(seen, record, expiry)
            }
            3 => Op::Consume,
            4 => Op::Delete(self.version()?),
            5 => Op::Expect(self.version()?),
            6 => Op::ExpectAbsent,
            _ => return Err(malformed()),
        })
    }
}

pub(crate) fn header_only(frame: &[u8], kind: u8) -> Result<(), Error> {
    Reader::open(frame, kind)?.finish()
}

impl<K: StoreKey + Codec> Load<K> {
    pub fn new(keys: &[K], now: UnixTime) -> Result<Self, Error> {
        let mut keys = keys.to_vec();
        keys.sort();
        keys.dedup();
        if keys.is_empty() {
            return Err(Error::new(ErrorKind::Empty));
        }
        if keys.len() > MAX_LOAD_KEYS {
            return Err(too_large());
        }
        Ok(Self { keys, now })
    }

    pub fn keys(&self) -> &[K] {
        &self.keys
    }

    pub const fn now(&self) -> UnixTime {
        self.now
    }

    pub fn to_frame(&self) -> Result<Vec<u8>, Error> {
        let mut out = start(KIND_LOAD);
        out.extend_from_slice(&self.now.secs().to_be_bytes());
        put_count(&mut out, self.keys.len(), MAX_LOAD_KEYS)?;
        for key in &self.keys {
            put_key(&mut out, key)?;
        }
        Ok(out)
    }

    pub(crate) fn from_frame(frame: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::open(frame, KIND_LOAD)?;
        let now = UnixTime::new(reader.u64()?);
        let n = reader.nonempty_count(MAX_LOAD_KEYS)?;
        let mut keys: Vec<K> = Vec::with_capacity(n);
        for _ in 0..n {
            let key = reader.key(keys.last())?;
            keys.push(key);
        }
        reader.finish()?;
        Ok(Self { keys, now })
    }
}

impl<K: StoreKey + Codec, R: Codec> Effect<K, R> {
    pub fn to_frame(&self, now: UnixTime) -> Result<Vec<u8>, Error> {
        let mut out = start(KIND_APPLY);
        out.extend_from_slice(&now.secs().to_be_bytes());
        out.extend_from_slice(&self.id.0);
        put_count(&mut out, self.ops.len(), MAX_EFFECT_SIZE)?;
        for (key, op) in &self.ops {
            put_key(&mut out, key)?;
            put_op(&mut out, op)?;
        }
        Ok(out)
    }

    /// Crate-private, so that no caller holds an effect whose id it chose.
    pub(crate) fn from_frame(frame: &[u8]) -> Result<(Self, UnixTime), Error> {
        let mut reader = Reader::open(frame, KIND_APPLY)?;
        let now = UnixTime::new(reader.u64()?);
        let id = EffectId(reader.array()?);
        let n = reader.nonempty_count(MAX_EFFECT_SIZE)?;
        let mut ops: BTreeMap<K, Op<R>> = BTreeMap::new();
        let mut size = 0;
        for _ in 0..n {
            let key = reader.key(ops.last_key_value().map(|(key, _)| key))?;
            let op = reader.op()?;
            size += op.size();
            if size > MAX_EFFECT_SIZE {
                return Err(too_large());
            }
            ops.insert(key, op);
        }
        reader.finish()?;
        Ok((Self { id, ops }, now))
    }
}

impl<K: StoreKey + Codec, R: Codec> Rows<K, R> {
    pub fn to_frame(&self) -> Result<Vec<u8>, Error> {
        let mut out = start(KIND_ROWS);
        put_count(&mut out, self.slots.len(), MAX_LOAD_KEYS)?;
        for (key, slot) in &self.slots {
            put_key(&mut out, key)?;
            match slot {
                Stored::Absent => out.push(0),
                Stored::Row(row) => {
                    out.push(1);
                    out.extend_from_slice(&row.version().get().to_be_bytes());
                    put_record(&mut out, row.record())?;
                }
                Stored::Corrupt(_) => out.push(2),
            }
        }
        Ok(out)
    }

    pub fn from_frame(frame: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::open(frame, KIND_ROWS)?;
        let n = reader.count(MAX_LOAD_KEYS)?;
        let mut rows = Self::new();
        for _ in 0..n {
            let key: K = reader.key(rows.slots.last_key_value().map(|(key, _)| key))?;
            match reader.u8()? {
                0 => rows.insert(key, None),
                1 => {
                    let seen = reader.version()?;
                    match canonical(reader.record_bytes()?) {
                        Some(record) => rows.insert(key, Some(Row::new(record, seen))),
                        None => rows.corrupt_at(key, seen),
                    }
                }
                2 => rows.corrupt(key),
                _ => return Err(malformed()),
            };
        }
        reader.finish()?;
        Ok(rows)
    }
}

impl<K: Ord, R> Rows<K, R> {
    pub fn keys(&self) -> impl Iterator<Item = &K> {
        self.slots.keys()
    }
}

impl<K: StoreKey + Codec> Outcome<K> {
    pub fn to_frame(&self) -> Result<Vec<u8>, Error> {
        let mut out = start(KIND_OUTCOME);
        match self {
            Self::Applied(id) => {
                out.push(1);
                out.extend_from_slice(&id.0);
            }
            Self::Conflict(conflict) => {
                out.push(2);
                put_count(&mut out, conflict.failures.len(), MAX_EFFECT_SIZE)?;
                let mut failures: Vec<&(K, Failure)> = conflict.failures.iter().collect();
                failures.sort_by(|a, b| a.0.cmp(&b.0));
                for (key, failure) in &failures {
                    put_key(&mut out, key)?;
                    out.push(match failure {
                        Failure::Missing => 1,
                        Failure::Changed => 2,
                        Failure::Present => 3,
                    });
                }
                if failures
                    .windows(2)
                    .any(|pair| matches!(pair, [a, b] if a.0 == b.0))
                {
                    return Err(Error::new(ErrorKind::Overlap));
                }
            }
        }
        Ok(out)
    }

    pub fn from_frame(frame: &[u8]) -> Result<Self, Error> {
        let mut reader = Reader::open(frame, KIND_OUTCOME)?;
        let outcome = match reader.u8()? {
            1 => Self::Applied(EffectId(reader.array()?)),
            2 => {
                let n = reader.nonempty_count(MAX_EFFECT_SIZE)?;
                let mut failures: Vec<(K, Failure)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let key = reader.key(failures.last().map(|(key, _)| key))?;
                    let failure = match reader.u8()? {
                        1 => Failure::Missing,
                        2 => Failure::Changed,
                        3 => Failure::Present,
                        _ => return Err(malformed()),
                    };
                    failures.push((key, failure));
                }
                Self::Conflict(Conflict { failures })
            }
            _ => return Err(malformed()),
        };
        reader.finish()?;
        Ok(outcome)
    }
}

impl Codec for Vec<u8> {
    fn encode(&self) -> Vec<u8> {
        self.clone()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(bytes.to_vec())
    }
}

pub const PURGE_FRAME: [u8; 2] = [WIRE_VERSION, KIND_PURGE];

pub const PURGED_FRAME: [u8; 2] = [WIRE_VERSION, KIND_PURGED];

pub fn rows_answer<K: StoreKey + Codec, R: Codec>(
    load: &Load<K>,
    reply: &[u8],
) -> Result<Rows<K, R>, Error> {
    let rows = Rows::<K, R>::from_frame(reply)?;
    if rows.keys().eq(load.keys()) {
        Ok(rows)
    } else {
        Err(malformed())
    }
}

/// What `reply` says became of `effect`; only `Ok(Ok(()))` permits a [`crate::Receipt`].
pub fn outcome_answer<K: StoreKey + Codec, R>(
    effect: &Effect<K, R>,
    reply: &[u8],
) -> Result<Result<(), Conflict<K>>, Error> {
    match Outcome::<K>::from_frame(reply)? {
        Outcome::Applied(id) if id == effect.id() => Ok(Ok(())),
        Outcome::Applied(_) => Err(Error::new(ErrorKind::WrongReceipt)),
        Outcome::Conflict(conflict) => {
            let guarded = |key: &K| effect.guards().any(|guard| *guard.key() == key);
            if conflict.failures().iter().all(|(key, _)| guarded(key)) {
                Ok(Err(conflict))
            } else {
                Err(malformed())
            }
        }
    }
}

pub fn purged_answer(reply: &[u8]) -> Result<(), Error> {
    if reply == PURGED_FRAME {
        Ok(())
    } else {
        Err(malformed())
    }
}

#[cfg(test)]
mod tests;
