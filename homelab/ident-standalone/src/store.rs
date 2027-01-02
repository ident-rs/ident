use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use ident_base::{
    Codec, Conflict, Effect, List, Listed, Page, Purge, Receipt, Row, Rows, Store, StoreKey,
    UnixTime, Version, b64url_decode, b64url_encode,
};
use serde::{Deserialize, Serialize};

const FORMAT_VERSION: u32 = 1;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug)]
pub enum FileStoreError {
    Io(io::Error),
    Codec(serde_json::Error),
    Corrupt(&'static str),
    Unguarded,
    ReusedId,
}

impl fmt::Display for FileStoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "file store I/O error: {e}"),
            Self::Codec(e) => write!(f, "file store serialization error: {e}"),
            Self::Corrupt(why) => write!(f, "file store corrupt: {why}"),
            Self::Unguarded => f.write_str("effect mutates an unguarded key"),
            Self::ReusedId => f.write_str("effect id reused with different guarded keys"),
        }
    }
}

impl std::error::Error for FileStoreError {}

impl From<io::Error> for FileStoreError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<serde_json::Error> for FileStoreError {
    fn from(e: serde_json::Error) -> Self {
        Self::Codec(e)
    }
}

#[derive(Clone, Debug)]
struct Stored {
    record: Vec<u8>,
    version: Version,
    expiry: Option<UnixTime>,
}

impl Stored {
    fn live(&self, now: UnixTime) -> bool {
        self.expiry.is_none_or(|t| now < t)
    }
}

#[derive(Clone, Debug)]
struct State<K> {
    rows: BTreeMap<K, Stored>,
    applied: BTreeMap<[u8; 16], BTreeSet<K>>,
    counter: u64,
}

impl<K> Default for State<K> {
    fn default() -> Self {
        Self {
            rows: BTreeMap::new(),
            applied: BTreeMap::new(),
            counter: 0,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct DiskSnapshot {
    format: u32,
    counter: u64,
    rows: Vec<DiskRow>,
    applied: Vec<DiskApplied>,
}

#[derive(Serialize, Deserialize)]
struct DiskRow {
    key: String,
    record: String,
    version: u64,
    expiry: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct DiskApplied {
    effect_id: String,
    keys: Vec<String>,
}

fn encode_snapshot<K: Codec>(state: &State<K>) -> Result<Vec<u8>, serde_json::Error> {
    let rows = state
        .rows
        .iter()
        .map(|(k, s)| DiskRow {
            key: b64url_encode(&k.encode()),
            record: b64url_encode(&s.record),
            version: s.version.get(),
            expiry: s.expiry.map(UnixTime::secs),
        })
        .collect();
    let applied = state
        .applied
        .iter()
        .map(|(id, keys)| DiskApplied {
            effect_id: b64url_encode(id),
            keys: keys.iter().map(|k| b64url_encode(&k.encode())).collect(),
        })
        .collect();
    serde_json::to_vec(&DiskSnapshot {
        format: FORMAT_VERSION,
        counter: state.counter,
        rows,
        applied,
    })
}

fn decode_snapshot<K: StoreKey + Codec>(bytes: &[u8]) -> Result<State<K>, FileStoreError> {
    let disk: DiskSnapshot = serde_json::from_slice(bytes)?;
    if disk.format != FORMAT_VERSION {
        return Err(FileStoreError::Corrupt("unsupported format version"));
    }
    let mut rows = BTreeMap::new();
    for entry in disk.rows {
        let key_bytes =
            b64url_decode(&entry.key).map_err(|_| FileStoreError::Corrupt("bad row key"))?;
        let key = K::decode(&key_bytes).ok_or(FileStoreError::Corrupt("invalid row key"))?;
        let record =
            b64url_decode(&entry.record).map_err(|_| FileStoreError::Corrupt("bad row record"))?;
        if entry.version > disk.counter {
            return Err(FileStoreError::Corrupt("row version exceeds counter"));
        }
        let stored = Stored {
            record,
            version: Version::new(entry.version),
            expiry: entry.expiry.map(UnixTime::new),
        };
        if rows.insert(key, stored).is_some() {
            return Err(FileStoreError::Corrupt("duplicate row key"));
        }
    }
    let mut applied = BTreeMap::new();
    for entry in disk.applied {
        let id_bytes = b64url_decode(&entry.effect_id)
            .map_err(|_| FileStoreError::Corrupt("bad effect id"))?;
        let effect_id: [u8; 16] = id_bytes
            .try_into()
            .map_err(|_| FileStoreError::Corrupt("wrong effect id length"))?;
        let mut keys = BTreeSet::new();
        for key_text in entry.keys {
            let key_bytes =
                b64url_decode(&key_text).map_err(|_| FileStoreError::Corrupt("bad applied key"))?;
            let key =
                K::decode(&key_bytes).ok_or(FileStoreError::Corrupt("invalid applied key"))?;
            keys.insert(key);
        }
        if applied.insert(effect_id, keys).is_some() {
            return Err(FileStoreError::Corrupt("duplicate effect id"));
        }
    }
    Ok(State {
        rows,
        applied,
        counter: disk.counter,
    })
}

fn open_new_private(path: &Path) -> io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    open_with_options(&opts, path)
}

#[expect(
    clippy::disallowed_methods,
    reason = "this host is a shell: it is where durable store files are written"
)]
fn open_with_options(opts: &OpenOptions, path: &Path) -> io::Result<File> {
    opts.open(path)
}

#[expect(
    clippy::disallowed_methods,
    reason = "this host is a shell: it is where durable store files are written"
)]
fn sync_parent(parent: &Path) -> io::Result<()> {
    let dir = File::open(parent)?;
    dir.sync_all()
}

/// Writes `bytes` to `path` via a temp file in the same directory, `sync_all`, and atomic rename.
///
/// Returns `(renamed, io_result)`: if `renamed` is `true`, the new file is already visible at
/// `path` (only the trailing parent-directory fsync may have failed).
#[expect(
    clippy::disallowed_methods,
    reason = "this host is a shell: it is where durable store files are written"
)]
pub(crate) fn write_atomic(path: &Path, bytes: &[u8]) -> (bool, io::Result<()>) {
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if let Err(e) = fs::create_dir_all(parent) {
        return (false, Err(e));
    }
    let name = match path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n,
        None => {
            return (
                false,
                Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "store path has no UTF-8 file name",
                )),
            );
        }
    };
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!("{name}.tmp.{}.{seq}", std::process::id()));
    let mut file = match open_new_private(&tmp) {
        Ok(f) => f,
        Err(e) => return (false, Err(e)),
    };
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return (false, Err(e));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return (false, Err(e));
    }
    (true, sync_parent(parent))
}

#[derive(Debug)]
pub struct FileStore<K, R = Vec<u8>> {
    path: PathBuf,
    state: State<K>,
    _record: PhantomData<R>,
}

impl<K: StoreKey + Codec> FileStore<K, Vec<u8>> {
    #[expect(
        clippy::disallowed_methods,
        reason = "this host is a shell: it is where durable store files are loaded"
    )]
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, FileStoreError> {
        let path = path.into();
        let state = match fs::read(&path) {
            Ok(bytes) => decode_snapshot(&bytes)?,
            Err(e) if e.kind() == ErrorKind::NotFound => State::default(),
            Err(e) => return Err(FileStoreError::Io(e)),
        };
        Ok(Self {
            path,
            state,
            _record: PhantomData,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn version(&self, key: &K, now: UnixTime) -> Option<Version> {
        self.state
            .rows
            .get(key)
            .filter(|s| s.live(now))
            .map(|s| s.version)
    }

    fn commit(&mut self, next: State<K>) -> Result<(), FileStoreError> {
        let encoded = encode_snapshot(&next)?;
        let (renamed, res) = write_atomic(&self.path, &encoded);
        if renamed {
            self.state = next;
        }
        res?;
        Ok(())
    }
}

impl<K: StoreKey + Codec> Store<K, Vec<u8>> for FileStore<K, Vec<u8>> {
    type Error = FileStoreError;

    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, Vec<u8>>, FileStoreError> {
        let mut rows = Rows::new();
        for key in keys {
            let row = self
                .state
                .rows
                .get(key)
                .filter(|s| s.live(now))
                .map(|s| Row::new(s.record.clone(), s.version));
            rows.insert(key.clone(), row);
        }
        Ok(rows)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, Vec<u8>>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, FileStoreError> {
        let guarded: BTreeSet<&K> = effect.guards().map(|g| *g.key()).collect();
        if let Some(keys) = self.state.applied.get(effect.id().as_bytes()) {
            return if keys.iter().eq(guarded.iter().copied()) {
                Ok(Ok(mint(effect)))
            } else {
                Err(FileStoreError::ReusedId)
            };
        }
        if effect.puts().any(|(k, _, _)| !guarded.contains(k))
            || effect.deletes().any(|k| !guarded.contains(k))
        {
            return Err(FileStoreError::Unguarded);
        }
        if let Err(conflict) = effect.check(|k| self.version(k, now)) {
            return Ok(Err(conflict));
        }
        let mut next = self.state.clone();
        for key in effect.deletes() {
            next.rows.remove(key);
        }
        for (key, record, expiry) in effect.puts() {
            next.counter = next
                .counter
                .checked_add(1)
                .ok_or(FileStoreError::Corrupt("version counter exhausted"))?;
            next.rows.insert(
                key.clone(),
                Stored {
                    record: record.clone(),
                    version: Version::new(next.counter),
                    expiry,
                },
            );
        }
        let keys = guarded.into_iter().cloned().collect();
        next.applied.insert(*effect.id().as_bytes(), keys);
        self.commit(next)?;
        Ok(Ok(mint(effect)))
    }
}

impl<K: StoreKey + Codec> Purge<K, Vec<u8>> for FileStore<K, Vec<u8>> {
    fn purge(&mut self) -> Result<(), FileStoreError> {
        let mut next = self.state.clone();
        next.rows.clear();
        self.commit(next)
    }
}

impl<K: StoreKey + Codec> List<K> for FileStore<K, Vec<u8>> {
    fn list(&mut self, after: Option<&K>, now: UnixTime) -> Result<Page<K>, FileStoreError> {
        let after = after.map(Codec::encode);
        let live = self
            .state
            .rows
            .iter()
            .filter(|(_, stored)| stored.live(now));
        let rows: BTreeMap<Vec<u8>, _> = live.map(|row| (row.0.encode(), row)).collect();
        let mut page = Page::new();
        for (bytes, (key, stored)) in rows {
            if after.as_ref().is_some_and(|after| bytes <= *after) {
                continue;
            }
            let row = Row::new(stored.record.clone(), stored.version);
            if !page.push(Listed::new(key.clone(), row, stored.expiry)) {
                break;
            }
        }
        Ok(page)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the file store's one receipt mint, after atomic rename"
)]
fn mint<K: StoreKey, R>(effect: &Effect<K, R>) -> Receipt {
    effect.host_applied()
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    use ident_base::{
        Codec, Effect, Entropy, Purge, Scope, Slot, Store, StoreKey, UnixTime, b64url_encode,
    };
    use ident_testkit::{list_conformance, seeded, store_conformance};

    use super::{FileStore, FileStoreError};
    use crate::entropy::source;

    #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
    struct TestKey(u8);

    impl StoreKey for TestKey {
        fn scope(&self) -> Scope {
            Scope::Global
        }
    }

    impl Codec for TestKey {
        fn encode(&self) -> Vec<u8> {
            vec![self.0]
        }

        fn decode(bytes: &[u8]) -> Option<Self> {
            match bytes {
                [b] => Some(Self(*b)),
                _ => None,
            }
        }
    }

    struct TempDir(PathBuf);

    impl TempDir {
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture creates an isolated temp directory"
        )]
        fn new() -> Self {
            let mut id = [0u8; 16];
            source().fill(&mut id);
            let path =
                std::env::temp_dir().join(format!("ident-standalone-{}", b64url_encode(&id)));
            let _ = fs::create_dir_all(&path);
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        #[expect(
            clippy::disallowed_methods,
            reason = "test fixture cleans up its temp directory"
        )]
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn passes_store_and_list_conformance() {
        let dir = TempDir::new();
        let mut seq = 0u64;
        store_conformance(
            || {
                seq = seq.saturating_add(1);
                let path = dir.path().join(format!("store-{seq}.json"));
                match FileStore::open(path) {
                    Ok(store) => store,
                    Err(e) => {
                        let _ = e;
                        std::process::abort();
                    }
                }
            },
            TestKey,
            |n| vec![n; usize::from(n)],
        );
        list_conformance(
            || {
                seq = seq.saturating_add(1);
                let path = dir.path().join(format!("list-{seq}.json"));
                match FileStore::open(path) {
                    Ok(store) => store,
                    Err(e) => {
                        let _ = e;
                        std::process::abort();
                    }
                }
            },
            TestKey,
        );
    }

    #[test]
    fn rows_versions_expiry_and_applied_ids_survive_reopen()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new();
        let path = dir.path().join("state.json");
        let mut rng = seeded(11);
        let t0 = UnixTime::new(1_000);

        let create_a = Effect::created(&mut rng, TestKey(1), b"alpha".to_vec(), None);
        let create_b = Effect::created(
            &mut rng,
            TestKey(2),
            b"beta".to_vec(),
            Some(UnixTime::new(1_010)),
        );
        let v1;
        {
            let mut store: FileStore<TestKey> = FileStore::open(&path)?;
            let receipt_a = store
                .apply(&create_a, t0)?
                .map_err(|_| "unexpected conflict creating a")?;
            assert_eq!(receipt_a.effect_id(), create_a.id());
            let receipt_b = store
                .apply(&create_b, t0)?
                .map_err(|_| "unexpected conflict creating b")?;
            assert_eq!(receipt_b.effect_id(), create_b.id());
            let rows = store.load(&[TestKey(1)], t0)?;
            v1 = match rows.get(&TestKey(1)) {
                Some(Slot::Row(r)) => r.version(),
                other => return Err(format!("expected row, got {other:?}").into()),
            };
        }

        // Reopen from disk and confirm row, version, expiry, and idempotent reapply all survived.
        {
            let mut store: FileStore<TestKey> = FileStore::open(&path)?;
            let rows = store.load(&[TestKey(1), TestKey(2)], t0)?;
            match rows.get(&TestKey(1)) {
                Some(Slot::Row(r)) => {
                    assert_eq!(r.record().as_slice(), b"alpha");
                    assert_eq!(r.version(), v1);
                }
                other => return Err(format!("expected persisted row 1, got {other:?}").into()),
            }
            assert!(matches!(rows.get(&TestKey(2)), Some(Slot::Row(_))));

            // Expired after deadline.
            let later = store.load(&[TestKey(2)], UnixTime::new(1_010))?;
            assert!(matches!(later.get(&TestKey(2)), Some(Slot::Absent)));

            // Reapplying the same EffectId with the same guards is idempotent.
            let receipt = store
                .apply(&create_a, t0)?
                .map_err(|_| "unexpected conflict")?;
            assert_eq!(receipt.effect_id(), create_a.id());

            // Purge drops rows but preserves applied ids and monotonic version counter.
            store.purge()?;
        }

        {
            let mut store: FileStore<TestKey> = FileStore::open(&path)?;
            let rows = store.load(&[TestKey(1)], t0)?;
            assert!(matches!(rows.get(&TestKey(1)), Some(Slot::Absent)));
            // Previously applied id still answers idempotently after purge + restart.
            let receipt = store
                .apply(&create_a, t0)?
                .map_err(|_| "unexpected conflict")?;
            assert_eq!(receipt.effect_id(), create_a.id());
            // New create gets a strictly higher version than before purge.
            let recreate = Effect::created(&mut rng, TestKey(1), b"gamma".to_vec(), None);
            let receipt_c = store
                .apply(&recreate, t0)?
                .map_err(|_| "unexpected conflict recreating a")?;
            assert_eq!(receipt_c.effect_id(), recreate.id());
            let rows = store.load(&[TestKey(1)], t0)?;
            match rows.get(&TestKey(1)) {
                Some(Slot::Row(r)) => assert!(r.version() > v1),
                other => return Err(format!("expected recreated row, got {other:?}").into()),
            }
        }
        Ok(())
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test writes corrupt bytes directly to verify fail-closed reload"
    )]
    fn corrupt_file_refuses_to_open() {
        let dir = TempDir::new();
        let path = dir.path().join("corrupt.json");
        assert!(matches!(fs::write(&path, b"{not valid json"), Ok(())));
        assert!(matches!(
            FileStore::<TestKey>::open(&path),
            Err(FileStoreError::Codec(_))
        ));
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "test creates a stale temp file to verify recovery ignores uncommitted writes"
    )]
    fn stale_temp_file_is_ignored_on_open() -> Result<(), Box<dyn std::error::Error>> {
        let dir = TempDir::new();
        let path = dir.path().join("state.json");
        let stale = dir.path().join("state.json.tmp.999.0");
        fs::write(&stale, b"garbage")?;
        let mut store: FileStore<TestKey> = FileStore::open(&path)?;
        let rows = store.load(&[TestKey(1)], UnixTime::new(1))?;
        assert!(matches!(rows.get(&TestKey(1)), Some(Slot::Absent)));
        Ok(())
    }
}
