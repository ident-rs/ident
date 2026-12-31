use std::collections::BTreeSet;

use ident_base::{
    Codec, Conflict, Effect, List, Listed, MAX_EFFECT_SIZE, Page, Purge, Receipt, Row, Rows, Store,
    StoreKey, UnixTime, Version,
};

use crate::js::{self, DurableObjectState, DurableObjectStorage, SqlStorage, Value};
use crate::upkeep;

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fault {
    Storage(String),
    Shape,
    Unguarded,
    ReusedId,
    /// A time or version above 2^53 - 1.
    Range,
}

const LEFT: &str = "SELECT 1 WHERE EXISTS (SELECT 1 FROM ident_applied) OR EXISTS (SELECT 1 FROM ident_row WHERE expiry IS NOT NULL)";
const HELD: &str = "SELECT 1 FROM pragma_table_info('ident_row') LIMIT 1";
const SCHEMA: [&str; 4] = [
    "CREATE TABLE IF NOT EXISTS ident_row (key BLOB PRIMARY KEY, record BLOB NOT NULL, version INTEGER NOT NULL, expiry INTEGER) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS ident_applied (id BLOB PRIMARY KEY, keys BLOB NOT NULL, written INTEGER NOT NULL) WITHOUT ROWID",
    "CREATE TABLE IF NOT EXISTS ident_version (one INTEGER PRIMARY KEY CHECK (one = 1), last INTEGER NOT NULL)",
    "INSERT OR IGNORE INTO ident_version VALUES (1, 0)",
];

pub struct ObjectStore {
    sql: SqlStorage,
    storage: DurableObjectStorage,
    tables: bool,
    alarmed: bool,
}

impl ObjectStore {
    pub fn open(state: &DurableObjectState, alarmed: bool) -> Result<Self, Fault> {
        let storage = state.storage();
        let sql = storage.sql();
        let tables = !exec(&sql, HELD, &[])?.is_empty();
        Ok(Self {
            sql,
            storage,
            tables,
            alarmed,
        })
    }
}

impl<K: StoreKey + Codec, R: Codec> Store<K, R> for ObjectStore {
    type Error = Fault;

    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, R>, Fault> {
        let now = int(now.secs())?;
        let mut rows = Rows::new();
        for key in keys {
            let found = held(
                &self.sql,
                self.tables,
                "SELECT record, version FROM ident_row WHERE key = ? AND (expiry IS NULL OR expiry > ?)",
                &[Value::Blob(key.encode()), Value::Integer(now)],
            )?;
            match first(&found) {
                None => rows.insert(key.clone(), None),
                Some([Value::Blob(record), Value::Integer(version)]) => {
                    let version = Version::new(u64::try_from(*version).map_err(|_| Fault::Shape)?);
                    match R::decode(record) {
                        Some(record) => rows.insert(key.clone(), Some(Row::new(record, version))),
                        None => rows.corrupt_at(key.clone(), version),
                    }
                }
                Some(_) => return Err(Fault::Shape),
            };
        }
        Ok(rows)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, R>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, Fault> {
        let (mut tables, mut alarmed) = (self.tables, self.alarmed);
        let result = within(&self.storage, || {
            let result = apply_in(&self.sql, self.tables, effect, now)?;
            if let Ok((_, wrote)) = &result {
                tables = true;
                if *wrote && !alarmed {
                    js::set_alarm(&self.storage, upkeep::first(clock())).map_err(storage_fault)?;
                    alarmed = true;
                }
            }
            Ok(result.map(|(receipt, _)| receipt))
        })?;
        (self.tables, self.alarmed) = (tables, alarmed);
        Ok(result)
    }
}

impl<K: StoreKey + Codec, R: Codec> Purge<K, R> for ObjectStore {
    fn purge(&mut self) -> Result<(), Fault> {
        if !self.tables {
            return Ok(());
        }
        within(&self.storage, || {
            exec(&self.sql, "DELETE FROM ident_row", &[]).map(drop)
        })
    }
}

impl<K: StoreKey + Codec> List<K> for ObjectStore {
    fn list(&mut self, after: Option<&K>, now: UnixTime) -> Result<Page<K>, Fault> {
        let limit = i64::try_from(MAX_EFFECT_SIZE + 1).map_err(|_| Fault::Range)?;
        let mut bound = vec![Value::Integer(int(now.secs())?)];
        let query = match after {
            None => {
                "SELECT key, record, version, expiry FROM ident_row WHERE (expiry IS NULL OR expiry > ?) ORDER BY key LIMIT ?"
            }
            Some(key) => {
                bound.push(Value::Blob(key.encode()));
                "SELECT key, record, version, expiry FROM ident_row WHERE (expiry IS NULL OR expiry > ?) AND key > ? ORDER BY key LIMIT ?"
            }
        };
        bound.push(Value::Integer(limit));
        let mut page = Page::new();
        for row in held(&self.sql, self.tables, query, &bound)? {
            let Ok(
                [
                    Value::Blob(key),
                    Value::Blob(record),
                    Value::Integer(version),
                    expiry,
                ],
            ) = <[Value; 4]>::try_from(row)
            else {
                return Err(Fault::Shape);
            };
            let whole = |i| u64::try_from(i).map_err(|_| Fault::Shape);
            let expiry = match expiry {
                Value::Null => None,
                Value::Integer(at) => Some(UnixTime::new(whole(at)?)),
                _ => return Err(Fault::Shape),
            };
            // a row left out in silence would be missing from a backup
            let key = K::decode(&key).ok_or(Fault::Shape)?;
            let row = Row::new(record, Version::new(whole(version)?));
            if !page.push(Listed::new(key, row, expiry)) {
                break;
            }
        }
        Ok(page)
    }
}

fn within<T>(
    storage: &DurableObjectStorage,
    mut body: impl FnMut() -> Result<T, Fault>,
) -> Result<T, Fault> {
    let mut outcome = None;
    let committed = js::transaction(storage, || {
        let result = body();
        let verdict = match result {
            Ok(_) => Ok(()),
            Err(_) => Err(js::Error::new("ident: rollback")),
        };
        outcome = Some(result);
        verdict
    });
    match (committed, outcome) {
        (Ok(()), Some(result)) | (Err(_), Some(result @ Err(_))) => result,
        (Err(e), _) => Err(storage_fault(e)),
        (Ok(()), None) => Err(Fault::Storage("transactionSync skipped its body".into())),
    }
}

pub(crate) fn upkeep(state: &DurableObjectState) -> Result<(), Fault> {
    let store = ObjectStore::open(state, false)?;
    if !store.tables {
        return Ok(());
    }
    within(&store.storage, || {
        let now = clock();
        let due = upkeep::due(now);
        let delete = |statement, until| {
            let bound = [Value::Integer(until), Value::Integer(upkeep::STEP)];
            let gone = exec(&store.sql, statement, &bound)?;
            i64::try_from(gone.len()).map_err(|_| Fault::Range)
        };
        let rows = delete(
            "DELETE FROM ident_row WHERE key IN (SELECT key FROM ident_row WHERE expiry <= ? LIMIT ?) RETURNING 1",
            due.expiry,
        )?;
        let ids = delete(
            "DELETE FROM ident_applied WHERE id IN (SELECT id FROM ident_applied WHERE written <= ? LIMIT ?) RETURNING 1",
            due.written,
        )?;
        let left = !exec(&store.sql, LEFT, &[])?.is_empty();
        match upkeep::next(now, rows, ids, left) {
            Some(at) => js::set_alarm(&store.storage, at).map_err(storage_fault),
            None => Ok(()),
        }
    })
}

fn clock() -> i64 {
    i64::try_from(js::num::millis()).unwrap_or(i64::MAX)
}

fn apply_in<K: StoreKey + Codec, R: Codec>(
    sql: &SqlStorage,
    tables: bool,
    effect: &Effect<K, R>,
    now: UnixTime,
) -> Result<Result<(Receipt, bool), Conflict<K>>, Fault> {
    let guarded: BTreeSet<&K> = effect.guards().map(|g| *g.key()).collect();
    let id = effect.id().as_bytes().to_vec();
    let keys = fingerprint(guarded.iter().copied())?;
    let cursor = held(
        sql,
        tables,
        "SELECT keys FROM ident_applied WHERE id = ?",
        &[Value::Blob(id.clone())],
    )?;
    match first(&cursor) {
        None => {}
        Some([Value::Blob(stored)]) if *stored == keys => return Ok(Ok((mint(effect), false))),
        Some([Value::Blob(_)]) => return Err(Fault::ReusedId),
        Some(_) => return Err(Fault::Shape),
    }
    if effect.puts().any(|(k, _, _)| !guarded.contains(k))
        || effect.deletes().any(|k| !guarded.contains(k))
    {
        return Err(Fault::Unguarded);
    }
    let at = int(now.secs())?;
    let mut fault = None;
    let checked = effect.check(|k| match live(sql, tables, k, at) {
        Ok(version) => version,
        Err(f) => {
            fault.get_or_insert(f);
            None
        }
    });
    if let Some(f) = fault {
        return Err(f);
    }
    if let Err(conflict) = checked {
        return Ok(Err(conflict));
    }
    if !tables {
        for statement in SCHEMA {
            exec(sql, statement, &[])?;
        }
    }
    for key in effect.deletes() {
        exec(
            sql,
            "DELETE FROM ident_row WHERE key = ?",
            &[Value::Blob(key.encode())],
        )?;
    }
    for (key, record, expiry) in effect.puts() {
        let cursor = exec(
            sql,
            "UPDATE ident_version SET last = last + 1 WHERE one = 1 RETURNING last",
            &[],
        )?;
        let version = match first(&cursor) {
            Some([Value::Integer(v)]) => *v,
            _ => return Err(Fault::Shape),
        };
        let expiry = match expiry {
            Some(t) => Value::Integer(int(t.secs())?),
            None => Value::Null,
        };
        exec(
            sql,
            "INSERT OR REPLACE INTO ident_row (key, record, version, expiry) VALUES (?, ?, ?, ?)",
            &[
                Value::Blob(key.encode()),
                Value::Blob(record.encode()),
                Value::Integer(version),
                expiry,
            ],
        )?;
    }
    exec(
        sql,
        "INSERT INTO ident_applied (id, keys, written) VALUES (?, ?, ?)",
        &[Value::Blob(id), Value::Blob(keys), Value::Integer(clock())],
    )?;
    Ok(Ok((mint(effect), true)))
}

fn live<K: Codec>(
    sql: &SqlStorage,
    tables: bool,
    key: &K,
    at: i64,
) -> Result<Option<Version>, Fault> {
    let cursor = held(
        sql,
        tables,
        "SELECT version FROM ident_row WHERE key = ? AND (expiry IS NULL OR expiry > ?)",
        &[Value::Blob(key.encode()), Value::Integer(at)],
    )?;
    match first(&cursor) {
        None => Ok(None),
        Some([Value::Integer(v)]) => u64::try_from(*v)
            .map(|v| Some(Version::new(v)))
            .map_err(|_| Fault::Shape),
        Some(_) => Err(Fault::Shape),
    }
}

fn fingerprint<'a, K: Codec + 'a>(keys: impl Iterator<Item = &'a K>) -> Result<Vec<u8>, Fault> {
    let mut out = Vec::new();
    for key in keys {
        let bytes = key.encode();
        let len = u64::try_from(bytes.len()).map_err(|_| Fault::Range)?;
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&bytes);
    }
    Ok(out)
}

fn exec(sql: &SqlStorage, query: &str, bindings: &[Value]) -> Result<Vec<Vec<Value>>, Fault> {
    js::query(sql, query, bindings).map_err(storage_fault)
}

fn held(
    sql: &SqlStorage,
    tables: bool,
    query: &str,
    bindings: &[Value],
) -> Result<Vec<Vec<Value>>, Fault> {
    if tables {
        exec(sql, query, bindings)
    } else {
        Ok(Vec::new())
    }
}

fn first(rows: &[Vec<Value>]) -> Option<&[Value]> {
    rows.first().map(Vec::as_slice)
}

fn int(secs: u64) -> Result<i64, Fault> {
    i64::try_from(secs)
        .ok()
        .filter(|i| *i <= js::num::MAX_SAFE)
        .ok_or(Fault::Range)
}

fn storage_fault(e: js::Error) -> Fault {
    Fault::Storage(e.to_string())
}

#[expect(
    clippy::disallowed_methods,
    reason = "the object store mints the receipt of the effect its transaction committed"
)]
fn mint<K: StoreKey, R>(effect: &Effect<K, R>) -> Receipt {
    effect.host_applied()
}
