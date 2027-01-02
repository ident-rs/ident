use std::collections::{BTreeMap, BTreeSet};

use crate::applications::{Home, PASSKEY_ONLY};
use crate::backup::{Shelf, made, node};
use crate::common;
use crate::logouts::{OUTSIDE, deployment, reached};
use crate::token::Site;

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use common::member::joined;
use common::passkey::login;
use common::{Check, Mem, Script, address, at, block_on, lent, ok};
use hkdf::Hkdf;
use ident_accounts::{AccountId, BrowserToken, Key, Standing};
use ident_base::{Effect, Secret, Slot, Store as _};
use ident_host::{
    BackupFile, BackupMac, FileError, Object, ProviderKey, RESTORE_LEASE_SECS, RestoreError,
    RestoreId, RestoreKeys, RestoreNote, RestorePlan, RestoreStage, RpcError, SecretKind,
    SecretsError, backup_key, is_restored, run_restore,
};
use ident_testkit::seeded;
use sha2::Sha256;

const ID: &str = "https://example.org";
const DAY: u64 = 86_400;
const PIECES: [u8; 32] = [0x55; 32];
const NOTE: [u8; 32] = [0x66; 32];
const LATER: [u8; 32] = [0x77; 32];

fn keks() -> BTreeMap<u32, Secret<32>> {
    [(1, 0x11), (2, 0x22)]
        .map(|(version, byte)| (version, Secret::new([byte; 32])))
        .into()
}

fn clear(mem: &Mem) -> Result<Vec<u8>, String> {
    mem.post.hold(&[1, 2]);
    let shelf = Shelf::default();
    ok(made(mem, &shelf, mem.now.get())?)?;
    node("clear", &shelf.file(&shelf.latest()?.name)?)
}

fn read(clear: &[u8]) -> Result<Result<BackupFile, FileError>, String> {
    let peppers = BTreeSet::from([1, 2]);
    Ok(BackupFile::read(clear, &address(ID)?, &keks(), &peppers))
}

pub(crate) fn restorable(mem: &Mem) -> Check {
    ok(read(&clear(mem)?)?).map(|_| ())
}

/// A new deployment made out of a backup of this one, where `chosen` can sign in.
pub(crate) fn restored(mem: &Mem, chosen: &AccountId) -> Result<Mem, String> {
    let plan = planned(&clear(mem)?, chosen)?;
    let new = New::after(mem.now.get(), &plan);
    assert_eq!(new.run()?, Ok(DONE));
    Ok(new.mem)
}

fn planned(clear: &[u8], chosen: &AccountId) -> Result<RestorePlan, String> {
    let chosen = BTreeSet::from([chosen.clone()]);
    let (kek, key) = (Secret::new([0x22; 32]), Secret::new(PIECES));
    let plan = ok(read(clear)?)?.plan(&chosen, &kek, &key, &mut seeded(3));
    ok(plan.ok_or("no key")?)
}

struct Old {
    site: Site,
    bob: AccountId,
    clear: Vec<u8>,
}

impl Old {
    fn new() -> Result<Self, String> {
        let site = reached(OUTSIDE, false)?;
        let (bob, _, _) = joined(&site.rig, site.live.token())?;
        let clear = clear(&site.rig.mem)?;
        Ok(Self { site, bob, clear })
    }

    fn plan(&self) -> Result<RestorePlan, String> {
        self.planned(&self.clear)
    }

    fn planned(&self, clear: &[u8]) -> Result<RestorePlan, String> {
        planned(clear, &self.site.account)
    }
}

struct New {
    mem: Mem,
    shelf: Shelf,
    id: RestoreId,
    keys: RestoreKeys,
}

impl New {
    fn of(old: &Old, plan: &RestorePlan) -> Self {
        Self::after(old.site.rig.mem.now.get(), plan)
    }

    fn after(made: u64, plan: &RestorePlan) -> Self {
        let (mem, shelf) = (Mem::new(), Shelf::default());
        mem.fresh.set(true);
        mem.post.open(&[1, 2]);
        mem.now.set(made + DAY);
        for (name, piece) in plan.pieces() {
            shelf.held.borrow_mut().insert(name, piece.to_vec());
        }
        Self {
            mem,
            shelf,
            id: *plan.id(),
            keys: RestoreKeys {
                pieces: Some(Secret::new(PIECES)),
                note: Secret::new(NOTE),
            },
        }
    }

    fn run(&self) -> Result<Result<RestoreStage, RestoreError>, String> {
        let custody = common::custody::held(&[(1, 7)])?;
        let shell = lent(&self.mem, &custody);
        let deployment = deployment()?;
        block_on(run_restore(
            &shell,
            &deployment,
            &self.shelf,
            &self.id,
            &self.keys,
        ))
    }

    fn is_restored(&self) -> Result<Result<bool, RestoreError>, String> {
        block_on(is_restored(&self.mem, &self.id))
    }

    fn note(&self) -> Result<RestoreStage, String> {
        let sealed = self.shelf.file(&self.id.note())?;
        let note = RestoreNote::open(&sealed, &self.id, &self.keys.note).ok_or("no note")?;
        assert_eq!(note.at, self.mem.clock());
        Ok(note.stage)
    }

    fn rows(&self) -> BTreeMap<(String, Vec<u8>), Vec<u8>> {
        let mut all = BTreeMap::new();
        for (object, store) in self.mem.core_objects.borrow().iter() {
            for (key, record) in store.contents(self.mem.clock()) {
                all.insert((format!("{object:?}"), key.encode()), record);
            }
        }
        let provider = self.mem.store.borrow().contents(self.mem.clock());
        for (key, record) in provider {
            if key != ProviderKey::Restore {
                let key = ident_base::Codec::encode(&key);
                all.insert(("provider".to_owned(), key), record);
            }
        }
        all
    }
}

const DONE: RestoreStage = RestoreStage::Done { untold: 0 };

#[test]
fn a_new_deployment_restores_itself_and_its_admin_signs_in() -> Check {
    let old = Old::new()?;
    let file = ok(read(&old.clear)?)?;
    let admins = file.administrators(old.site.rig.mem.clock());
    let named: Vec<_> = admins
        .iter()
        .map(|one| (one.username().as_str(), one.standing()))
        .collect();
    assert_eq!(named, [("ada", Standing::Active)]);
    let plan = old.plan()?;
    let new = New::of(&old, &plan);
    assert_eq!(new.is_restored()?, Ok(false));
    assert_eq!(new.run()?, Ok(DONE));
    assert_eq!((new.note()?, new.is_restored()?), (DONE, Ok(true)));
    let left: Vec<_> = new.shelf.held.borrow().keys().cloned().collect();
    assert_eq!(left, [new.id.note()]);
    assert_eq!(new.mem.post.notices.borrow().len(), 1);

    let (core, account) = (&old.site.rig.core, &old.site.account);
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = old.site.device.borrow_mut();
    let now = new.mem.now.get();
    login(&new.mem, core, &browser, &mut device, account, 90, now)?;
    let step = core.visit(old.site.live.token(), new.mem.clock());
    let visit = common::passkey::run(&new.mem, step, &mut seeded(8))?;
    assert!(
        matches!(visit, ident_accounts::Visit::Anonymous),
        "{visit:?}"
    );
    let ada = new.mem.core_contents(&Object::Account(account.clone()));
    let bob = new.mem.core_contents(&Object::Account(old.bob.clone()));
    let standing = |rows: &BTreeMap<Key, Vec<u8>>, id: &AccountId| {
        let row = rows.get(&Key::Identity(id.clone())).cloned();
        row.and_then(|row| row.get(row.len() - 11).copied())
    };
    assert_eq!(standing(&ada, account), Some(1));
    assert_eq!(standing(&bob, &old.bob), Some(3));
    Ok(())
}

#[test]
fn a_restored_application_still_takes_a_passkey_only() -> Check {
    let home = Home::new()?;
    home.add("app", PASSKEY_ONLY)?;
    let (bob, _, _) = joined(&home.site.rig, home.site.live.token())?;
    let clear = clear(&home.site.rig.mem)?;
    let id = common::digest("app");
    let keys = [
        ProviderKey::Application(id),
        ProviderKey::Provider(ident_oidc_provider::Key::Client(id)),
    ];
    let had = keys.each_ref().map(|key| home.row(key));
    assert!(had.iter().all(Option::is_some));
    let site = home.site;
    let old = Old { site, bob, clear };
    let new = New::of(&old, &old.plan()?);
    assert_eq!(new.run()?, Ok(DONE));
    let mut rows = new.mem.store.borrow().contents(new.mem.clock());
    assert_eq!(keys.map(|key| rows.remove(&key)), had);
    Ok(())
}

#[test]
fn a_run_that_breaks_off_anywhere_ends_as_one_that_did_not() -> Check {
    let old = Old::new()?;
    let plan = old.plan()?;
    let whole = New::of(&old, &plan);
    assert_eq!(whole.run()?, Ok(DONE));
    let (calls, want) = (whole.mem.calls().len(), whole.rows());
    assert!(calls > 15, "{calls}");
    for nth in 0..calls {
        for lose in [false, true] {
            let new = New::of(&old, &plan);
            new.mem.script(
                nth,
                if lose {
                    Script::Lose
                } else {
                    Script::Once(RpcError::Store)
                },
            );
            let mut said = new.run()?;
            for _ in 0..3 {
                if said == Ok(DONE) {
                    break;
                }
                let secs = new.mem.now.get() + RESTORE_LEASE_SECS;
                new.mem.now.set(secs);
                said = new.run()?;
            }
            assert_eq!(said, Ok(DONE), "{nth} {lose}");
            assert_eq!((new.note()?, new.is_restored()?), (DONE, Ok(true)));
            assert_eq!(new.rows(), want, "{nth} {lose}");
        }
    }
    for call in ["get", "put", "names", "delete"] {
        let new = New::of(&old, &plan);
        new.shelf.fails.set(Some(call));
        assert_eq!(new.run()?, Err(RestoreError::Storage), "{call}");
        assert_eq!(new.is_restored()?, Ok(false), "{call}");
        new.shelf.fails.set(None);
        assert_eq!(new.run()?, Ok(DONE), "{call}");
        assert_eq!(new.rows(), want, "{call}");
    }
    Ok(())
}

#[test]
fn a_restore_that_stops_anywhere_leaves_one_entry_of_it() -> Check {
    let old = Old::new()?;
    let plan = old.plan()?;
    let whole = New::of(&old, &plan);
    assert_eq!(whole.run()?, Ok(DONE));
    let made = old.site.rig.mem.now.get();
    let want = format!(r#"[{{"what":"backup","at":{made}}}]"#);
    for nth in 0..whole.mem.calls().len() {
        for script in [Script::Fail, |_| Script::Lose] {
            let new = New::of(&old, &plan);
            new.mem.script(nth, script(RpcError::Store));
            new.mem.script(nth + 1, Script::Fail(RpcError::Store));
            for _ in 0..4 {
                if matches!(new.run()?, Ok(RestoreStage::Done { .. })) {
                    break;
                }
                new.mem.stuck.borrow_mut().clear();
                let later = new.mem.now.get() + RESTORE_LEASE_SECS;
                new.mem.now.set(later);
            }
            assert_eq!(new.is_restored()?, Ok(true), "{nth}");
            let log = common::log::log(&new.mem)?;
            let restored: Vec<_> = log.iter().filter(|one| one.act == "restored").collect();
            let [one] = restored.as_slice() else {
                return Err(format!("{nth}: {} entries", restored.len()));
            };
            assert_eq!((one.who.kind.as_str(), one.how()), ("operator", "done"));
            assert_eq!(common::log::changes(&new.mem)?, want, "{nth}");
        }
    }
    Ok(())
}

#[test]
fn a_second_run_stores_nothing_beside_the_first() -> Check {
    let old = Old::new()?;
    let new = New::of(&old, &old.plan()?);
    let applies = |(_, (_, kind)): &(usize, (Object, &str))| *kind == "apply";
    let probe = New::of(&old, &old.plan()?);
    ok(probe.run()?)?;
    let calls: Vec<_> = probe.mem.calls().into_iter().enumerate().collect();
    let last = calls
        .iter()
        .rfind(|call| applies(call))
        .ok_or("no apply")?
        .0;
    new.mem.script(last, Script::Fail(RpcError::Store));
    assert_eq!(new.run()?, Err(RestoreError::Object));
    let (before, frames) = (new.rows(), new.mem.calls().len());
    assert_eq!(new.run()?, Err(RestoreError::Busy));
    assert_eq!(new.mem.calls().len(), frames + 1);
    assert_eq!(new.rows(), before);
    assert_eq!(new.is_restored()?, Ok(false));
    new.mem.now.set(new.mem.now.get() + RESTORE_LEASE_SECS);
    new.mem.stuck.borrow_mut().clear();
    assert_eq!(new.run()?, Ok(DONE));
    Ok(())
}

#[test]
fn a_note_says_that_a_run_broke_off_and_done_stays() -> Check {
    let old = Old::new()?;
    let plan = old.plan()?;
    let whole = New::of(&old, &plan);
    assert_eq!(whole.run()?, Ok(DONE));
    let calls = whole.mem.calls().len();
    let fails = |new: &New, from: usize| {
        for nth in from..from + 40 {
            new.mem.script(nth, Script::Fail(RpcError::Store));
        }
    };
    fails(&whole, calls);
    assert_eq!(whole.run()?, Err(RestoreError::Object));
    assert_eq!(whole.note()?, DONE);
    let new = New::of(&old, &plan);
    fails(&new, calls / 2);
    assert_eq!(new.run()?, Err(RestoreError::Object));
    assert_eq!(new.note()?, RestoreStage::Unanswered);
    for from in [calls - 2, calls - 1] {
        let new = New::of(&old, &plan);
        fails(&new, from);
        assert_eq!(new.run()?, Err(RestoreError::Object), "{from}");
        assert_eq!(new.note()?, DONE, "{from}");
    }
    Ok(())
}

#[test]
fn a_deployment_that_is_in_use_is_left_as_it_is() -> Check {
    let old = Old::new()?;
    let plan = old.plan()?;
    let now = old.site.rig.mem.now.get();
    let put = |new: &New, key: Key| {
        let record = vec![0xA5; 9];
        let effect = Effect::created(&mut seeded(1), key.clone(), record, None);
        let object = match key {
            Key::Founded => Object::Directory,
            _ => Object::Passkeys,
        };
        let applied = new
            .mem
            .with_core(&object, |store| ok(store.apply(&effect, at(now))));
        ok(applied?).map(|_| ())
    };
    let credential = [&[13, 1, 0, 1][..], &[7]].concat();
    for used in 0..3 {
        let new = New::of(&old, &plan);
        match used {
            0 => put(&new, Key::Founded)?,
            1 => put(&new, ok(Key::decode(&credential))?)?,
            _ => {
                let key = ProviderKey::Services;
                let effect = Effect::created(&mut seeded(1), key, vec![1, 0], None);
                ok(ok(new.mem.store.borrow_mut().apply(&effect, at(now)))?)?;
            }
        }
        let before = new.rows();
        assert_eq!(new.run()?, Ok(RestoreStage::Occupied), "{used}");
        assert_eq!(new.note()?, RestoreStage::Occupied);
        assert_eq!((new.rows(), new.is_restored()?), (before, Ok(false)));
        assert!(new.mem.calls().iter().all(|(_, kind)| *kind != "apply"));
    }
    let mut new = New::of(&old, &plan);
    assert_eq!(new.run()?, Ok(DONE));
    new.id = RestoreId::parse("AAAAAAAAAAAAAAAAAAAAAA").ok_or("no id")?;
    assert_eq!(new.run()?, Ok(RestoreStage::Occupied));
    assert_eq!(new.is_restored()?, Ok(false));
    Ok(())
}

#[test]
fn a_row_that_is_another_or_a_piece_that_is_not_right_stops_the_run() -> Check {
    let old = Old::new()?;
    let plan = old.plan()?;
    let new = New::of(&old, &plan);
    let effect = Effect::created(
        &mut seeded(1),
        Key::Identity(old.bob.clone()),
        vec![0xA5; 9],
        None,
    );
    let object = Object::Account(old.bob.clone());
    let now = at(old.site.rig.mem.now.get());
    ok(ok(new
        .mem
        .with_core(&object, |store| store.apply(&effect, now)))?)?;
    assert_eq!(new.run()?, Ok(RestoreStage::Differs));
    assert_eq!(new.note()?, RestoreStage::Differs);
    assert_eq!(new.is_restored()?, Ok(false));

    let names: Vec<String> = plan.pieces().map(|(name, _)| name).collect();
    let [rows, tells] = names.as_slice() else {
        return Err(format!("{names:?}"));
    };
    for case in 0..3 {
        let new = New::of(&old, &plan);
        {
            let mut held = new.shelf.held.borrow_mut();
            let second = held.get(tells).cloned().ok_or("no piece")?;
            match case {
                0 => drop(held.remove(rows)),
                1 => drop(held.insert(rows.clone(), second)),
                _ => {
                    let piece = held.get_mut(rows).ok_or("no piece")?;
                    *piece.last_mut().ok_or("no byte")? ^= 1;
                }
            }
        }
        assert_eq!(new.run()?, Ok(RestoreStage::Piece), "{case}");
        assert_eq!(new.rows(), BTreeMap::new(), "{case}");
        for (name, piece) in plan.pieces() {
            new.shelf.held.borrow_mut().insert(name, piece.to_vec());
        }
        assert_eq!(new.run()?, Ok(DONE), "{case}");
    }
    Ok(())
}

fn sealed(key: &[u8; 32], name: &str, version: u32, clear: &[u8]) -> Result<Vec<u8>, String> {
    let head = [&version.to_be_bytes()[..], &[0; 8]].concat();
    let aad = [b"restore/1\n", name.as_bytes(), &head].concat();
    let body = ok(Aes256Gcm::new_from_slice(key))?.encrypt(
        &[7; 12].into(),
        Payload {
            msg: clear,
            aad: &aad,
        },
    );
    Ok([&head[..], &[7; 12], &ok(body)?].concat())
}

#[test]
fn no_key_encryption_key_seals_a_piece_or_opens_the_note() -> Check {
    let old = Old::new()?;
    let plan = old.plan()?;
    let services = row(&[5], &[1, 0])?;
    let short = [services.get(..4).ok_or("short")?, &services[12..]].concat();
    let clear = [&[0, 0, 0, 2, 3, 1][..], &short].concat();
    let name = plan.pieces().next().ok_or("no piece")?.0;
    let derived = |kek: u8| {
        let mut key = [0; 32];
        let held = Hkdf::<Sha256>::new(None, &[kek; 32]);
        ok(held.expand(b"restore/v1/seal", &mut key)).map(|()| key)
    };
    let stored = |key: &[u8; 32], version| {
        let new = New::of(&old, &plan);
        let piece = sealed(key, &name, version, &clear)?;
        new.shelf.held.borrow_mut().insert(name.clone(), piece);
        let said = ok(new.run()?)?;
        Ok::<_, String>((said, new.rows().len(), new))
    };
    let (said, rows, _) = stored(&PIECES, 0)?;
    assert!(
        matches!(said, RestoreStage::Done { .. }) && rows > 0,
        "{said:?} {rows}"
    );
    let all = [[0x11; 32], [0x22; 32], derived(0x11)?, derived(0x22)?, NOTE];
    for key in &all {
        for version in 0..3 {
            let (said, rows, new) = stored(key, version)?;
            assert_eq!((said, rows), (RestoreStage::Piece, 0), "{version}");
            let note = new.shelf.file(&new.id.note())?;
            let opens = |key| RestoreNote::open(&note, &new.id, &Secret::new(key)).is_some();
            assert!(opens(NOTE));
            assert!(
                ![[0x11; 32], [0x22; 32], derived(0x22)?, PIECES]
                    .map(opens)
                    .contains(&true)
            );
        }
    }
    Ok(())
}

#[test]
fn a_restore_goes_on_under_a_new_key_for_its_note() -> Check {
    let old = Old::new()?;
    let plan = old.plan()?;
    let whole = New::of(&old, &plan);
    assert_eq!(whole.run()?, Ok(DONE));
    let calls = whole.mem.calls().len();
    for from in [calls / 2, calls] {
        let mut new = New::of(&old, &plan);
        for nth in from..from + 40 {
            new.mem.script(nth, Script::Fail(RpcError::Store));
        }
        assert_eq!(new.run()?.ok(), (from == calls).then_some(DONE));
        new.mem.stuck.borrow_mut().clear();
        new.mem.scripts.borrow_mut().clear();
        new.keys.note = Secret::new(LATER);
        assert_eq!(new.note().err().as_deref(), Some("no note"), "{from}");
        if from < calls {
            new.mem.now.set(new.mem.now.get() + RESTORE_LEASE_SECS);
        }
        assert_eq!(new.run()?, Ok(DONE), "{from}");
        assert_eq!((new.note()?, new.is_restored()?), (DONE, Ok(true)));
        assert!(new.rows().keys().eq(whole.rows().keys()), "{from}");
    }
    let missing = RestoreError::Secrets(SecretsError::Missing);
    let mut new = New::of(&old, &plan);
    new.keys.pieces = None;
    assert_eq!(new.run()?, Err(missing));
    assert_eq!(new.rows(), BTreeMap::new());
    new.keys.pieces = Some(Secret::new(PIECES));
    assert_eq!(new.run()?, Ok(DONE));
    new.keys.pieces = None;
    assert_eq!(new.run()?, Ok(DONE));
    Ok(())
}

#[test]
fn who_can_not_be_told_of_does_not_keep_everyone_out() -> Check {
    let old = Old::new()?;
    let new = New::of(&old, &old.plan()?);
    new.mem.post.takes.set(false);
    assert_eq!(new.run()?, Ok(RestoreStage::Done { untold: 1 }));
    assert_eq!(new.is_restored()?, Ok(true));
    Ok(())
}

#[test]
fn the_same_file_and_choice_are_the_same_restore() -> Check {
    let old = Old::new()?;
    let id = |clear: &[u8], chosen: &[&AccountId]| {
        let file = ok(read(clear)?)?;
        let chosen = chosen.iter().copied().cloned().collect();
        let (kek, key) = (Secret::new([0x22; 32]), Secret::new(PIECES));
        let plan = file.plan(&chosen, &kek, &key, &mut seeded(9));
        ok(plan.ok_or("no key")?).map(|plan| *plan.id())
    };
    let one = id(&old.clear, &[&old.site.account])?;
    assert_eq!(one, *old.plan()?.id());
    assert_eq!(RestoreId::parse(&one.to_string()), Some(one));
    let other = clear(&old.site.rig.mem)?;
    assert_eq!(other, old.clear);
    old.site.rig.mem.now.set(old.site.rig.mem.now.get() + 1);
    let later = clear(&old.site.rig.mem)?;
    assert_ne!(id(&later, &[&old.site.account])?, one);
    Ok(())
}

fn tagged(mut clear: Vec<u8>) -> Result<Vec<u8>, String> {
    clear.truncate(clear.len() - 32);
    let key = backup_key(&Secret::new([0x22; 32])).ok_or("no key")?;
    let mut mac = BackupMac::new(&key).ok_or("no mac")?;
    mac.update(&clear);
    clear.extend_from_slice(&mac.finish());
    Ok(clear)
}

fn ended(clear: &[u8], accounts: i64, rows: i64, more: &[u8]) -> Result<Vec<u8>, String> {
    let (body, end) = clear.split_at(clear.len() - 32 - 17);
    let number = |at: usize, by: i64| {
        let bytes: [u8; 8] = ok(end.get(at..at + 8).ok_or("short")?.try_into())?;
        Ok::<_, String>(
            u64::from_be_bytes(bytes)
                .wrapping_add_signed(by)
                .to_be_bytes(),
        )
    };
    let end = [&[0][..], &number(1, accounts)?, &number(9, rows)?, &[0; 32]].concat();
    tagged([body, more, &end].concat())
}

fn row(key: &[u8], record: &[u8]) -> Result<Vec<u8>, String> {
    let (short, long) = (
        ok(u16::try_from(key.len()))?.to_be_bytes(),
        ok(u32::try_from(record.len()))?.to_be_bytes(),
    );
    Ok([
        &[5][..],
        &short,
        key,
        &[0, 0, 0, 0, 0, 0, 0, 1, 0],
        &long,
        record,
    ]
    .concat())
}

#[test]
fn a_file_that_is_not_whole_or_not_ours_is_refused() -> Check {
    let old = Old::new()?;
    let clear = &old.clear;
    let said = |bytes: &[u8]| Ok::<_, String>(read(bytes)?.err());
    assert_eq!(said(clear)?, None);
    assert_eq!(&ended(clear, 0, 0, &[])?, clear);
    for cut in [0, 8, 40, clear.len() / 2, clear.len() - 1] {
        assert!(said(clear.get(..cut).ok_or("short")?)?.is_some(), "{cut}");
    }
    for at in (0..clear.len()).step_by(97) {
        let mut bent = clear.clone();
        *bent.get_mut(at).ok_or("short")? ^= 1;
        assert!(said(&bent)?.is_some(), "{at}");
    }
    assert_eq!(said(&[&clear[..], &[0]].concat())?, Some(FileError::Tag));
    let (peppers, first) = (BTreeSet::from([1, 2]), BTreeSet::from([1]));
    let with = |own: &str, keks, peppers| {
        Ok::<_, String>(BackupFile::read(clear, &address(own)?, &keks, peppers).err())
    };
    let mut wrong = keks();
    wrong.insert(2, Secret::new([0x23; 32]));
    assert_eq!(with(ID, wrong, &peppers)?, Some(FileError::Tag));
    let mut fewer = keks();
    fewer.remove(&2);
    let lost = Some(FileError::Version(SecretKind::Kek, 2));
    assert_eq!(with(ID, fewer, &peppers)?, lost);
    let mut fewer = keks();
    fewer.remove(&1);
    let lost = Some(FileError::Version(SecretKind::Kek, 1));
    assert_eq!(with(ID, fewer, &peppers)?, lost);
    let lost = Some(FileError::Version(SecretKind::Pepper, 2));
    assert_eq!(with(ID, keks(), &first)?, lost);
    let other = with("https://id.example.org", keks(), &peppers)?;
    assert_eq!(other, Some(FileError::Address));
    let layout = Some(FileError::Layout);
    let mut newer = clear.clone();
    *newer.get_mut(7).ok_or("short")? = b'2';
    assert_eq!(said(&tagged(newer)?)?, layout);
    assert_eq!(said(&ended(clear, 1, 0, &[])?)?, layout);
    assert_eq!(said(&ended(clear, 0, 1, &[])?)?, layout);
    assert_eq!(said(&ended(clear, 0, 0, &[9])?)?, layout);
    Ok(())
}

#[test]
fn a_row_that_no_codec_writes_so_is_refused() -> Check {
    let old = Old::new()?;
    let said = |key: &[u8], record: &[u8]| {
        let file = ended(&old.clear, 0, 1, &row(key, record)?)?;
        Ok::<_, String>(read(&file)?.err())
    };
    let named = |clear: &[u8]| BackupFile::named_commit(clear).map(str::to_owned);
    let commit = "8d3ef72c0b8e4c1f9a5d6e7f80912a3b4c5d6e7f";
    assert_eq!(named(&old.clear).as_deref(), Some(commit));
    let mut strange = old.clear.clone();
    *strange.get_mut(11).ok_or("short")? = 0x1B;
    assert_eq!(named(&strange), None);
    assert_eq!(said(&[5], &[1, 0])?, None);
    let id = |tag: u8, length: usize| [&[tag][..], &vec![7; length]].concat();
    let client = |kind: u8| [&[2, kind][..], &[7; 32]].concat();
    for key in [
        vec![4],
        vec![5],
        vec![9],
        vec![11],
        id(6, 16),
        id(7, 16),
        id(8, 33),
        id(10, 32),
        client(1),
        client(5),
        client(7),
        client(11),
    ] {
        assert_eq!(said(&key, &[9, 9])?, Some(FileError::Row), "{key:?}");
    }
    for key in [client(2), [&[1, 18][..], &[0, 0, 0, 1]].concat(), vec![12]] {
        assert_eq!(said(&key, &[1, 0])?, Some(FileError::Row), "{key:?}");
    }
    Ok(())
}

#[test]
fn a_run_that_finds_a_long_piece_stored_goes_past_it() -> Check {
    let old = Old::new()?;
    let mut more = Vec::new();
    for n in 0..35_840_u32 {
        let key = [&[8][..], &[7; 29], &n.to_be_bytes()].concat();
        more.extend(row(&key, &[1, 1])?);
    }
    let plan = old.planned(&ended(&old.clear, 0, 35_840, &more)?)?;
    assert_eq!(plan.pieces().count(), 2);
    let new = New::of(&old, &plan);
    let row = || {
        let store = new.mem.store.borrow();
        let row = store
            .contents(new.mem.clock())
            .remove(&ProviderKey::Restore);
        row.ok_or("no row")
    };
    let batch = |row: &[u8]| row.get(22..26).map(<[u8]>::to_vec);
    for call in 560..600 {
        new.mem.script(call, Script::Fail(RpcError::Store));
    }
    assert_eq!(new.run()?, Err(RestoreError::Object));
    assert_eq!(batch(&row()?), Some(500_u32.to_be_bytes().to_vec()));
    let mut begun = row()?;
    begun.splice(18..26, [0; 8]);
    begun.splice(34..42, [0; 8]);
    {
        let mut store = new.mem.store.borrow_mut();
        let seen = ok(store.load(&[ProviderKey::Restore], new.mem.clock()))?;
        let Some(Slot::Row(seen)) = seen.get(&ProviderKey::Restore) else {
            return Err("no row".to_owned());
        };
        let effect = Effect::updated(&mut seeded(5), ProviderKey::Restore, seen, begun, None);
        ok(ok(store.apply(&effect, new.mem.clock()))?)?;
    }
    new.mem.stuck.borrow_mut().clear();
    new.mem.scripts.borrow_mut().clear();
    let before = new.mem.calls().len();
    assert_eq!(new.run()?, Ok(RestoreStage::Under { done: 0, of: 2 }));
    let calls = new.mem.calls().len() - before;
    assert!((800..=900).contains(&calls), "{calls}");
    assert_eq!(batch(&row()?), Some(400_u32.to_be_bytes().to_vec()));
    assert_eq!(new.run()?, Ok(DONE));
    Ok(())
}

#[test]
fn an_account_that_is_not_stored_is_told_of_too() -> Check {
    let old = Old::new()?;
    let run = |clear: &[u8]| {
        let new = New::of(&old, &old.planned(clear)?);
        assert_eq!(new.run()?, Ok(DONE));
        let calls = new.mem.calls();
        let asked = calls.iter().filter(|(at, _)| *at == Object::Provider);
        let gone = Object::Account(ok(AccountId::parse("BwcHBwcHBwcHBwcHBwcHBw"))?);
        Ok::<_, String>((asked.count(), new.mem.core_contents(&gone).len()))
    };
    let gone = [&[4][..], &[7; 16]].concat();
    let (before, _) = run(&old.clear)?;
    let (after, rows) = run(&ended(&old.clear, 1, 0, &gone)?)?;
    assert!(after > before, "{before} {after}");
    assert_eq!(rows, 0);
    Ok(())
}

#[test]
fn a_restore_never_purges_a_restored_account_and_keeps_unrestored_purges() -> Check {
    use ident_base::Codec as _;
    use ident_host::run_sweep;

    let old = Old::new()?;
    let gone = ok(AccountId::parse("BwcHBwcHBwcHBwcHBwcHBw"))?;
    let mut ids = [old.site.account.clone(), gone.clone()];
    ids.sort();
    let mut record = vec![1];
    for id in &ids {
        record.extend_from_slice(id.as_bytes());
    }
    let key = ProviderKey::Purges.encode();
    let more = [&[3][..], &row(&key, &record)?].concat();
    let clear = ended(&old.clear, 0, 1, &more)?;
    let new = New::of(&old, &old.planned(&clear)?);
    assert_eq!(new.run()?, Ok(DONE));

    let ada = Object::Account(old.site.account.clone());
    assert!(!new.mem.core_contents(&ada).is_empty());

    let stored = new.mem.store.borrow().contents(new.mem.clock());
    let mut expected = vec![1];
    expected.extend_from_slice(gone.as_bytes());
    assert_eq!(stored.get(&ProviderKey::Purges), Some(&expected));

    let swept = ok(block_on(run_sweep(
        &new.mem,
        Some(&deployment()?),
        new.mem.clock(),
    ))?)?;
    assert_eq!(swept.purged, 1, "{swept:?}");
    assert!(!new.mem.core_contents(&ada).is_empty());
    assert!(
        !new.mem
            .store
            .borrow()
            .contents(new.mem.clock())
            .contains_key(&ProviderKey::Purges)
    );
    Ok(())
}
