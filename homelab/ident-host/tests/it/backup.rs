use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::{Command, Stdio};

use crate::common;

use common::member::Member;
use common::{Check, Mem, Script, T0, address, at, block_on, ok};
use ident_base::{Effect, Store as _};
use ident_host::{
    Address, AgeError, BACKUP_DAYS, BACKUP_PART, Backup, BackupError, BackupPlace, BackupStore,
    Day, LATEST_BACKUP, LastBackup, LatestBackup, Object, ProviderKey, RpcError, SecretsError,
    StorageError, run_backup,
};
use ident_testkit::form::base64;
use ident_testkit::vectors::Vector;
use ident_testkit::{MemStore, seeded, vector};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

const HYBRID: Vector = vector!("cctv-age/hybrid.json");
const DAY: u64 = 86_400;
/// 2026-12-27T07:41:00Z.
const NIGHT: u64 = 1_798_357_260;
const NAME: &str = "nightly/2026-12-27.age";
const ISSUER: &str = "https://example.org";
const COMMIT: &str = "8d3ef72c0b8e4c1f9a5d6e7f80912a3b4c5d6e7f";

#[derive(Default)]
pub(crate) struct Shelf {
    pub(crate) held: RefCell<BTreeMap<String, Vec<u8>>>,
    parts: RefCell<Vec<usize>>,
    dropped: RefCell<Vec<String>>,
    pub(crate) fails: Cell<Option<&'static str>>,
}

pub(crate) struct Upload(String, Vec<u8>);

impl Shelf {
    fn answer(&self, call: &'static str) -> Result<(), StorageError> {
        if self.fails.get() == Some(call) {
            Err(StorageError)
        } else {
            Ok(())
        }
    }

    pub(crate) fn names(&self) -> Vec<String> {
        self.held.borrow().keys().cloned().collect()
    }

    pub(crate) fn file(&self, name: &str) -> Result<Vec<u8>, String> {
        Ok(self.held.borrow().get(name).ok_or("no file")?.clone())
    }

    pub(crate) fn latest(&self) -> Result<LatestBackup, String> {
        ok(serde_json::from_slice(&self.file(LATEST_BACKUP)?))
    }
}

impl BackupStore for Shelf {
    type Upload = Upload;

    async fn get(&self, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
        self.answer("get")?;
        Ok(self.held.borrow().get(name).cloned())
    }

    async fn put(&self, name: &str, bytes: &[u8]) -> Result<(), StorageError> {
        self.answer("put")?;
        self.held
            .borrow_mut()
            .insert(name.to_owned(), bytes.to_vec());
        Ok(())
    }

    async fn begin(&self, name: &str) -> Result<Upload, StorageError> {
        self.answer("begin")?;
        self.parts.take();
        Ok(Upload(name.to_owned(), Vec::new()))
    }

    async fn part(&self, upload: &mut Upload, bytes: Vec<u8>) -> Result<(), StorageError> {
        self.answer("part")?;
        self.parts.borrow_mut().push(bytes.len());
        upload.1.extend_from_slice(&bytes);
        Ok(())
    }

    async fn complete(&self, upload: &Upload) -> Result<(), StorageError> {
        self.answer("complete")?;
        let Upload(name, bytes) = upload;
        self.held.borrow_mut().insert(name.clone(), bytes.clone());
        Ok(())
    }

    async fn abort(&self, upload: Upload) {
        self.dropped.borrow_mut().push(upload.0);
    }

    async fn names(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        self.answer("names")?;
        let held = self.held.borrow();
        let found = held.keys().filter(|name| name.starts_with(prefix));
        Ok(found.cloned().collect())
    }

    async fn delete(&self, name: &str) -> Result<(), StorageError> {
        self.answer("delete")?;
        self.held.borrow_mut().remove(name);
        Ok(())
    }
}

#[derive(Debug, Deserialize)]
struct Opened {
    commit: String,
    address: String,
    rp: String,
    time: u64,
    keks: Vec<u32>,
    peppers: Vec<u32>,
    objects: Vec<Part>,
}

#[derive(Debug, Deserialize)]
struct Part {
    name: String,
    rows: Vec<Line>,
}

#[derive(Debug, Deserialize)]
struct Line {
    key: String,
    version: u64,
    expiry: Option<u64>,
    record: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn opened(file: &[u8]) -> Result<Opened, String> {
    ok(serde_json::from_slice(&node("open", file)?))
}

pub(crate) fn node(what: &str, file: &[u8]) -> Result<Vec<u8>, String> {
    let script = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/backup.mjs");
    let given = format!(
        r#"{{"file":"{}","identity":"{}","keks":{{"1":"{}","2":"{}"}}}}"#,
        base64(file),
        HYBRID.string("hybrid", "identity"),
        base64(&[0x11; 32]),
        base64(&[0x22; 32]),
    );
    let mut child = ok(Command::new("node")
        .args([script, what])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn())?;
    let mut stdin = child.stdin.take().ok_or("no stdin")?;
    ok(stdin.write_all(given.as_bytes()))?;
    drop(stdin);
    let out = ok(child.wait_with_output())?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).into_owned());
    }
    Ok(out.stdout)
}

pub(crate) fn recipient() -> String {
    HYBRID.string("hybrid", "recipient")
}

pub(crate) fn made(
    mem: &Mem,
    shelf: &Shelf,
    now: u64,
) -> Result<Result<Backup, BackupError>, String> {
    let (address, recipient) = (address(ISSUER)?, recipient());
    mem.forget();
    let place = place(shelf, &recipient, &address);
    block_on(run_backup(mem, place, at(now)))
}

pub(crate) const fn place<'a>(
    store: &'a Shelf,
    recipient: &'a str,
    address: &'a Address,
) -> BackupPlace<'a, Shelf> {
    BackupPlace {
        store,
        recipient,
        address,
        commit: COMMIT,
    }
}

fn put(mem: &Mem, seed: u64, key: ProviderKey, bytes: usize) -> Check {
    let effect = Effect::created(&mut seeded(seed), key, vec![0xA5; bytes], None);
    ok(ok(mem.store.borrow_mut().apply(&effect, at(T0)))?).map(|_| ())
}

fn member() -> Result<Member, String> {
    let member = Member::new()?;
    member.mem().post.hold(&[1, 2]);
    Ok(member)
}

fn core_rows(mem: &Mem, object: &Object, left: &[u8]) -> BTreeMap<String, String> {
    let rows = mem.core_contents(object).into_iter();
    rows.map(|(key, record)| (key.encode(), record))
        .filter(|(key, _)| !left.contains(key.first().unwrap_or(&0)))
        .map(|(key, record)| (hex(&key), hex(&record)))
        .collect()
}

fn lines(part: &Part) -> BTreeMap<String, String> {
    let rows = part.rows.iter();
    rows.map(|row| (row.key.clone(), row.record.clone()))
        .collect()
}

#[test]
fn a_backup_holds_the_lasting_rows_of_every_object() -> Check {
    let member = member()?;
    let (mem, shelf) = (member.mem(), Shelf::default());
    let code = ident_oidc_provider::Key::Code(common::digest("a code"));
    for (seed, key) in (900..).zip([
        ProviderKey::Provider(code),
        ProviderKey::Core(ident_accounts::Key::MailDay(20_000)),
        ProviderKey::Listed,
        ProviderKey::Services,
        ProviderKey::Service([1; 16]),
        ProviderKey::Logo([1; 16]),
        ProviderKey::Picture([1; 16], [2; 16], 0),
        ProviderKey::Applications,
        ProviderKey::Application(common::digest("an application")),
        ProviderKey::Untold,
        ProviderKey::Message(3),
        ProviderKey::Log(7),
        ProviderKey::LogHead,
    ]) {
        put(mem, seed, key, 9)?;
    }
    let now = T0 + 5;
    let answer = made(mem, &shelf, now)?;
    let latest = shelf.latest()?;
    let file = shelf.file(&latest.name)?;
    let found = opened(&file)?;

    assert_eq!(found.commit, COMMIT);
    assert_eq!(latest.address, ISSUER);
    assert_eq!(latest.recipient, recipient());
    assert_eq!(latest.time, now);
    assert_eq!(usize::try_from(latest.bytes), Ok(file.len()));
    assert_eq!(latest.sha256, hex(&Sha256::digest(&file)));
    assert_eq!(
        (found.address.as_str(), found.rp.as_str()),
        (ISSUER, "example.org")
    );
    assert_eq!(
        (found.time, found.keks, found.peppers),
        (now, vec![1, 2], vec![1, 2])
    );

    let founder = member.site.first.context().account().clone();
    let people = [founder, member.account.clone()];
    let names: Vec<_> = found.objects.iter().map(|part| part.name.clone()).collect();
    let [ada, bob] = people.each_ref().map(|account| hex(account.as_bytes()));
    assert_eq!(
        names,
        [
            "directory".into(),
            ada,
            bob,
            "passkeys".into(),
            "provider".into()
        ]
    );
    let mut read: Vec<Object> = mem.calls().into_iter().map(|(object, _)| object).collect();
    read.dedup();
    let [ada, bob] = people.map(Object::Account);
    assert_eq!(
        read,
        [
            Object::Provider,
            Object::Directory,
            ada.clone(),
            bob.clone(),
            Object::Passkeys,
            Object::Provider
        ]
    );

    let left = [0x02, 0x03, 0x04, 0x05, 0x0a, 0x15, 0x17];
    let mut rows = 0_usize;
    for (part, object) in found.objects.iter().zip(read.iter().skip(1)) {
        rows += part.rows.len();
        if *object != Object::Provider {
            assert_eq!(lines(part), core_rows(mem, object, &left), "{object:?}");
            assert!(!part.rows.is_empty(), "{object:?}");
        }
    }
    let provider = found.objects.last().ok_or("no provider")?;
    let tags: Vec<_> = provider
        .rows
        .iter()
        .map(|row| row.key.get(..4).unwrap_or(&row.key))
        .collect();
    assert_eq!(
        tags,
        [
            "0201", "04", "05", "0601", "0701", "0801", "09", "0a7b", "0b", "0d69", "0d69"
        ]
    );
    let (tidied, rows) = (Ok(()), ok(u64::try_from(rows))?);
    let bytes = latest.bytes;
    assert_eq!(
        answer,
        Ok(Backup::Made {
            accounts: 2,
            rows,
            bytes,
            tidied
        })
    );

    let all = || found.objects.iter().flat_map(|part| &part.rows);
    assert!(all().any(|row| row.expiry.is_some_and(|end| end > now + 300 * DAY)));
    assert!(all().any(|row| row.version > 1));
    Ok(())
}

#[test]
fn a_long_backup_goes_in_parts_of_one_length() -> Check {
    let member = member()?;
    let (mem, shelf) = (member.mem(), Shelf::default());
    for part in 0..200_u8 {
        put(
            mem,
            900 + u64::from(part),
            ProviderKey::Picture([1; 16], [part; 16], 0),
            32_000,
        )?;
    }
    assert!(matches!(made(mem, &shelf, NIGHT)?, Ok(Backup::Made { .. })));
    let file = shelf.file(NAME)?;
    let last = file.len() - 5_242_880;
    assert_eq!(BACKUP_PART, 5_242_880);
    assert_eq!(*shelf.parts.borrow(), [5_242_880, last]);
    let provider = opened(&file)?.objects.pop().ok_or("no provider")?;
    assert_eq!(provider.rows.len(), 201);
    Ok(())
}

#[test]
fn a_run_that_fails_leaves_no_backup() -> Check {
    let member = member()?;
    let mem = member.mem();
    let shelf = Shelf::default();
    ok(made(mem, &shelf, NIGHT - DAY)?)?;
    let calls = mem.calls();
    let before = shelf.held.borrow().clone();
    for (nth, (object, _)) in calls.iter().enumerate() {
        mem.script(nth, Script::Fail(RpcError::Frame));
        let want = match (nth, object) {
            (1, _) => BackupError::Roster,
            (_, Object::Directory) => BackupError::Directory,
            (_, Object::Passkeys) => BackupError::Passkeys,
            (_, Object::Provider) => BackupError::Provider,
            _ => BackupError::Account,
        };
        assert_eq!(made(mem, &shelf, NIGHT)?, Err(want), "{nth}");
        mem.stuck.borrow_mut().clear();
        assert_eq!(*shelf.held.borrow(), before);
    }
    assert_eq!(shelf.dropped.take(), vec![NAME; calls.len()]);

    for call in ["get", "begin", "part", "complete"] {
        shelf.fails.set(Some(call));
        assert_eq!(
            made(mem, &shelf, NIGHT)?,
            Err(BackupError::Storage),
            "{call}"
        );
        assert_eq!(*shelf.held.borrow(), before);
    }
    assert_eq!(shelf.dropped.take(), [NAME, NAME]);

    shelf.fails.set(Some("put"));
    assert_eq!(made(mem, &shelf, NIGHT)?, Err(BackupError::Storage));
    assert_eq!(shelf.latest()?.name, "nightly/2026-12-26.age");
    shelf.fails.set(None);
    assert!(matches!(made(mem, &shelf, NIGHT)?, Ok(Backup::Made { .. })));
    assert_eq!(shelf.latest()?.name, NAME);

    mem.post.hold(&[]);
    let missing = BackupError::Secrets(SecretsError::Missing);
    assert_eq!(made(mem, &shelf, NIGHT + DAY)?, Err(missing));
    let address = address(ISSUER)?;
    let run = block_on(run_backup(
        mem,
        place(&shelf, "age1pq1", &address),
        at(NIGHT),
    ))?;
    assert_eq!(run, Err(BackupError::Seal(AgeError::Recipient)));
    Ok(())
}

#[test]
fn a_change_of_the_provider_under_the_walk_fails_the_run() -> Check {
    let member = member()?;
    let (mem, shelf) = (member.mem(), Shelf::default());
    ok(made(mem, &shelf, NIGHT)?)?;
    let last = mem.calls().len() - 2;
    for (seed, key) in [
        (900, ProviderKey::Listed),
        (901, ProviderKey::Services),
        (902, ProviderKey::Ring(ident_host::RingKey::Head)),
        (903, ProviderKey::Applications),
        (904, ProviderKey::Groups),
        (905, ProviderKey::Regroup),
        (906, ProviderKey::Purges),
    ] {
        let hook = move |store: &mut MemStore<ProviderKey, Vec<u8>>| {
            let effect = Effect::created(&mut seeded(seed), key, vec![1], None);
            ok(ok(store.apply(&effect, at(T0)))?).map(|_| ())
        };
        mem.script(last, Script::Hook(Box::new(hook)));
        assert_eq!(made(mem, &shelf, NIGHT + DAY)?, Err(BackupError::Moved));
    }
    assert!(matches!(
        made(mem, &shelf, NIGHT + DAY)?,
        Ok(Backup::Made { .. })
    ));
    Ok(())
}

#[test]
fn an_entry_made_during_a_backup_does_not_spoil_it() -> Check {
    let member = member()?;
    let (mem, shelf) = (member.mem(), Shelf::default());
    ok(made(mem, &shelf, NIGHT)?)?;
    let calls = mem.calls().len();
    let mut landed = 0;
    for nth in 1..calls {
        let hook = move |store: &mut MemStore<ProviderKey, Vec<u8>>| {
            for (seed, key) in [(900, ProviderKey::Log(0)), (901, ProviderKey::LogHead)] {
                let effect = Effect::created(&mut seeded(seed), key, vec![1], None);
                ok(ok(store.apply(&effect, at(T0)))?)?;
            }
            Ok(())
        };
        let member = self::member()?;
        let mem = member.mem();
        mem.forget();
        mem.script(nth, Script::Hook(Box::new(hook)));
        let got = made(mem, &Shelf::default(), NIGHT)?;
        let provider = mem
            .store
            .borrow()
            .contents(at(NIGHT))
            .contains_key(&ProviderKey::LogHead);
        if provider {
            assert!(matches!(got, Ok(Backup::Made { .. })), "{nth}: {got:?}");
            landed += 1;
        }
    }
    assert!(landed > 1, "{landed}");
    Ok(())
}

#[test]
fn a_listed_account_without_rows_stops_nothing() -> Check {
    let member = member()?;
    let (mem, shelf) = (member.mem(), Shelf::default());
    mem.with_core(&Object::Account(member.account.clone()), |store| {
        *store = MemStore::new();
    });
    assert!(matches!(
        made(mem, &shelf, NIGHT)?,
        Ok(Backup::Made { accounts: 2, .. })
    ));
    let found = opened(&shelf.file(NAME)?)?;
    let bob = found.objects.get(2).ok_or("no bob")?;
    assert_eq!(bob.name, hex(member.account.as_bytes()));
    assert!(bob.rows.is_empty());
    Ok(())
}

#[test]
fn a_night_has_one_backup_and_old_ones_go_after_a_new_one() -> Check {
    let member = member()?;
    let (mem, shelf) = (member.mem(), Shelf::default());
    assert_eq!(BACKUP_DAYS, 30);
    let kept = [
        "nightly/2026-11-27.age",
        "nightly/2026-11-2x.age",
        "nightly/2026-11-27-084100.age",
        "nightly/notes",
    ];
    let old = [
        "nightly/2025-12-31.age",
        "nightly/2026-11-26.age",
        "nightly/2026-11-26-235959.age",
    ];
    for name in old.iter().chain(&kept) {
        ok(block_on(shelf.put(name, b"old"))?)?;
    }
    shelf.fails.set(Some("complete"));
    assert_eq!(made(mem, &shelf, NIGHT)?, Err(BackupError::Storage));
    assert_eq!(shelf.names().len(), 7);
    shelf.fails.set(Some("delete"));
    let run = ok(made(mem, &shelf, NIGHT)?)?;
    assert!(matches!(
        run,
        Backup::Made {
            tidied: Err(StorageError),
            ..
        }
    ));
    assert_eq!(shelf.latest()?.name, NAME);

    shelf.fails.set(None);
    assert_eq!(made(mem, &shelf, NIGHT + 3_600)?, Ok(Backup::Held));
    assert_eq!(mem.calls(), []);
    let note = shelf.file(LATEST_BACKUP)?;
    let read = |note, to: &str| block_on(LastBackup::read(note, to, mem));
    assert_eq!(
        read(Some(note.as_slice()), &recipient())?,
        LastBackup::At(Some(at(NIGHT)))
    );
    for (note, to) in [
        (None, recipient()),
        (Some(b"{".as_slice()), recipient()),
        (Some(&note), "age1pq1other".to_owned()),
    ] {
        assert_eq!(read(note, &to)?, LastBackup::At(None));
    }
    let true_one = shelf.latest()?;
    for other in [
        LatestBackup {
            recipient: "age1pq1other".to_owned(),
            ..true_one.clone()
        },
        LatestBackup {
            time: NIGHT - DAY,
            ..true_one.clone()
        },
        LatestBackup {
            mac: String::new(),
            ..true_one.clone()
        },
        LatestBackup {
            kek: 9,
            ..true_one.clone()
        },
    ] {
        let note = ok(serde_json::to_vec(&other))?;
        let last = block_on(LastBackup::read(Some(&note), &recipient(), mem))?;
        assert_eq!(last, LastBackup::At(None));
        ok(block_on(shelf.put(LATEST_BACKUP, &note))?)?;
        assert!(matches!(
            made(mem, &shelf, NIGHT + 3_600)?,
            Ok(Backup::Made { .. })
        ));
    }
    let before = shelf.file(LATEST_BACKUP)?;
    mem.post.hold(&[2, 3]);
    assert_eq!(read(Some(&before), &recipient())?, LastBackup::At(None));
    let again = made(mem, &shelf, NIGHT + 3_600)?;
    assert!(matches!(again, Ok(Backup::Made { .. })));
    assert_eq!(shelf.latest()?.kek, 3);
    assert_eq!(made(mem, &shelf, NIGHT + 3_600)?, Ok(Backup::Held));
    let mut want = [LATEST_BACKUP, NAME, kept[0], kept[1], kept[2], kept[3]];
    want.sort_unstable();
    assert_eq!(shelf.names(), want);
    Ok(())
}

#[test]
fn a_day_is_named_as_the_calendar_names_it() {
    for (secs, day) in [
        (0, "1970-01-01"),
        (951_782_400, "2000-02-29"),
        (951_868_799, "2000-02-29"),
        (951_868_800, "2000-03-01"),
        (1_735_689_599, "2024-12-31"),
        (1_735_689_600, "2025-01-01"),
        (NIGHT, "2026-12-27"),
        (4_107_542_399, "2100-02-28"),
        (4_107_542_400, "2100-03-01"),
    ] {
        assert_eq!(Day(at(secs)).to_string(), day);
    }
}
