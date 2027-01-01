//! `tests/golden/restore.txt` is of a backup made in workerd: its key-encryption key, its clear bytes, and the id of its restore with ada chosen.

use super::writing::OTHERS;
use super::{
    Asked, BTreeMap, BTreeSet, FOLDER, Fake, HASHER, KEK, KEYS, Keys, LOGOUT_QUEUE, MAIN, PEPPER,
    QUEUES, Stop, Variables, binds, founded, old_line, run, sealed, sent, written,
};
use crate::deploy::restore::{made_by, parse, restore};
use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use ident_base::b64url_decode;
use ident_host::RestoreStage;

const RECORD: &str = include_str!("../../../tests/golden/restore.txt");
const FLAGS: &str = "--from backup.age --address id.example.org --near enam --yes";
const VARIABLE: &str = "IDENT_RESTORE";
const PIECES_KEY: &str = "IDENT_RESTORE_KEY";
const NOTE_KEY: &str = "IDENT_RESTORE_NOTE_KEY";

type Check = Result<(), String>;

fn part(at: usize) -> &'static str {
    RECORD.lines().nth(at).unwrap_or_default()
}

fn bytes(at: usize) -> Vec<u8> {
    b64url_decode(part(at)).unwrap_or_default()
}

const PIECE: RestoreStage = RestoreStage::Piece;
const DONE: RestoreStage = RestoreStage::Done { untold: 0 };

pub(super) fn lost(host: &str, files: u32) -> Fake {
    let mut machine = Fake::new();
    machine.paper = old_line();
    machine.backup = sealed(&machine.paper, &bytes(1));
    machine.now = 1_798_500_000;
    let folder = format!("h/ident-backup/{host}");
    let recipient = machine.recipient();
    let mut put = |path: String, text: &str| machine.files.insert(path, text.to_owned());
    put("backup.age".to_owned(), "sealed");
    put(format!("{folder}/recipient.txt"), &recipient);
    let peppers = [(1, "a".repeat(43)), (2, "b".repeat(43))];
    for file in 1..=files {
        let upto = |all: &[(u32, String); 2]| -> BTreeMap<u32, String> {
            all.iter()
                .filter(|(version, _)| *version <= file)
                .cloned()
                .collect()
        };
        let keys = Keys {
            peppers: upto(&peppers),
            keks: [(1, part(0).to_owned())].into(),
            recipient: machine.recipient(),
            ..Keys::default()
        };
        let text = written(&keys, host, "2026-12-27", &machine.paper);
        machine.seal(&format!("{folder}/keys-{file}.age"), &text);
    }
    machine.answers = vec!["ada"];
    machine
}

fn replaced(dates: &[&str]) -> Fake {
    let host = "id.example.org";
    let mut machine = lost(host, 1);
    for (at, date) in (1..).zip(dates) {
        let keys = Keys {
            peppers: [(1, "a".repeat(43))].into(),
            keks: [(1, part(0).to_owned()), (2, "c".repeat(43))].into(),
            recipient: machine.recipient(),
            ..Keys::default()
        };
        let text = written(&keys, host, date, &machine.paper);
        machine.seal(&format!("{FOLDER}/keys-{}.age", at + 1), &text);
    }
    machine
}

pub(super) fn restored(machine: &mut Fake, flags: &str) -> Check {
    machine.changes.clear();
    machine.said.clear();
    let (asked, from): (Asked, String) =
        parse(flags.split_whitespace().map(str::to_owned)).map_err(|e| e.clone())?;
    restore(machine, "t", &asked, &from)
}

fn ordinary(machine: &Fake) -> bool {
    let main = machine.workers.get(MAIN).cloned().unwrap_or_default();
    let hasher = machine.workers.get(HASHER).cloned().unwrap_or_default();
    let names = |all: &Variables| all.keys().cloned().collect::<Vec<_>>();
    let crons = main.crons == ["17 * * * *", "41 7,8,9 * * *"];
    names(&main.secrets) == [KEK]
        && names(&hasher.secrets) == [PEPPER]
        && main.variables.get("IDENT_PEPPERS").map(String::as_str) == Some("1")
        && !main.variables.contains_key(VARIABLE)
        && crons
        && binds(machine, "BACKUPS", "r2_bucket")
        && machine.domains.values().eq([MAIN])
        && machine.readers.len() == 3
        && machine.objects.is_empty()
        && machine.queues == QUEUES
}

#[test]
fn a_restore_makes_a_deployment_that_restores_itself_and_then_an_ordinary_one() -> Check {
    let mut machine = lost("id.example.org", 2);
    machine.notes = vec![None, Some(PIECE), Some(DONE)];
    let before = machine.files.clone();
    restored(&mut machine, FLAGS)?;
    let id = part(2);
    assert_eq!(
        machine.changes,
        [
            "PUT workers/scripts/ident-hasher",
            "POST workers/scripts/ident-hasher/subdomain",
            "POST queues ident-followups",
            "POST queues logout-notices",
            "POST queues operator-commands",
            "POST queues operator-answers",
            "POST r2/buckets sign-in-backups",
            &format!("PUT r2/buckets/sign-in-backups/objects/restore/{id}/0"),
            &format!("PUT r2/buckets/sign-in-backups/objects/restore/{id}/1"),
            "PUT workers/scripts/ident",
            "POST workers/scripts/ident/subdomain",
            "PUT workers/domains id.example.org",
            "POST queues/id-ident-followups/consumers",
            "POST queues/id-logout-notices/consumers",
            "POST queues/id-operator-commands/consumers",
            "PUT workers/scripts/ident/schedules",
            "PATCH workers/scripts/ident/secrets-bulk",
            "PUT workers/scripts/ident/schedules",
            "PUT workers/scripts/ident",
            "POST workers/scripts/ident/subdomain",
            &format!("DELETE r2/buckets/sign-in-backups/objects/restore/{id}/0"),
            &format!("DELETE r2/buckets/sign-in-backups/objects/restore/{id}/1"),
            &format!("DELETE r2/buckets/sign-in-backups/objects/restore/{id}/state"),
        ]
    );
    assert!(ordinary(&machine), "{}", machine.said);
    let [first, last] = machine.mains()[..] else {
        return Err("not two uploads".to_owned());
    };
    assert!(first.contains(id) && !last.contains(id), "{first}");
    let every = ["* * * * *".to_owned()];
    assert!(machine.schedules.iter().any(|all| all.ends_with(&every)));

    for word in [
        "ada",
        "carol   has nothing to sign in with",
        "One is enough. Everybody else is held, the other administrators too,",
        "Type one username, or several",
        "2026-12-28 at 04:",
        "3, as they were on",
        "Commit 8d3ef72c0b8e4c1f9a5d6e7f80912a3b4c5d6e7f wrote it",
        "renew the applications' secrets",
        "a signing key that was replaced since, also when it had leaked",
        "first `ident cloudflare rotate kek`, until it says that the deployment uses the new key, and only then `ident cloudflare replace-key --leaked`",
        "a part was not in the bucket",
        "opens their account. How: homelab/RECOVERY.md, \"Open the held accounts\".",
        "To be certain, stop, restore with that version and then update. How: homelab/RECOVERY.md, \"With the version that wrote the backup\".",
        "ada can sign in now.",
    ] {
        assert!(machine.said.contains(word), "{word}: {}", machine.said);
    }
    let shown = format!("{}{}", machine.said, machine.arguments);
    for hidden in [
        "bob",
        "@example.org",
        part(0),
        machine.paper.as_str(),
        "/setup#",
    ] {
        assert!(!shown.contains(hidden), "{hidden}: {shown}");
    }
    let made: Vec<_> = machine
        .files
        .iter()
        .filter(|(path, text)| before.get(*path) != Some(text))
        .map(|(path, _)| path.as_str())
        .collect();
    assert!(made.is_empty() && machine.passing.is_empty(), "{made:?}");
    Ok(())
}

#[test]
fn a_deploy_after_a_restore_shows_no_setup_link() -> Check {
    let mut machine = founded()?;
    assert!(machine.link_opens(), "{}", machine.said);
    // backed up, and then taken away
    let ready = lost("id.example.org", 2);
    machine.workers.clear();
    machine.queues.clear();
    machine.files.extend(ready.files);
    (machine.paper, machine.backup) = (ready.paper, ready.backup);
    (machine.now, machine.answers) = (ready.now, ready.answers);
    // the first try is given up on, and the second goes on with it
    let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
    assert!(why.contains("for 45 minutes"), "{why}");
    machine.notes = vec![Some(DONE)];
    restored(&mut machine, FLAGS)?;
    assert!(ordinary(&machine), "{}", machine.said);

    run(&mut machine, "--passwords on --yes")?;
    assert_eq!(machine.changes.len(), 8, "{:?}", machine.changes);
    assert!(!machine.said.contains("/setup#"), "{}", machine.said);
    assert!(!machine.said.contains("--new-link"), "{}", machine.said);
    let word = " It was restored from a backup, with its administrators";
    assert!(machine.said.contains(word), "{}", machine.said);
    Ok(())
}

#[test]
fn a_restore_that_stopped_anywhere_is_finished_by_the_same_command() -> Check {
    let mut whole = lost("id.example.org", 2);
    whole.notes = vec![Some(DONE)];
    restored(&mut whole, FLAGS)?;
    let steps = whole.changes.len();
    for stop in (0..steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = lost("id.example.org", 2);
        machine.stop = Some(stop);
        machine.notes = vec![Some(DONE)];
        let stopped = restored(&mut machine, FLAGS);
        assert!(machine.passing.is_empty(), "{stop:?}");
        machine.stop = None;
        if stopped.err().is_some() {
            assert!(
                machine.changes.len() <= 20,
                "{stop:?} {:?}",
                machine.changes
            );
            machine.answers = vec!["ada"];
            machine.notes = vec![Some(DONE)];
            restored(&mut machine, FLAGS)?;
        } else if matches!(stop, Stop::After(18) | Stop::Before(19) | Stop::After(19)) {
            assert!(machine.said.contains("ada can sign in now."));
        } else {
            assert!(
                machine.said.contains("Not all that the restore had"),
                "{stop:?}"
            );
            machine.objects.clear();
        }
        assert!(ordinary(&machine), "{stop:?}: {}", machine.said);
    }
    Ok(())
}

#[test]
fn what_cannot_be_restored_changes_nothing() -> Check {
    let host = "id.example.org";
    let mut cases = Vec::new();
    let mut add = |flags: &'static str, word: &'static str, machine: Fake| {
        cases.push((flags, word, machine));
    };
    let mut in_use = founded()?;
    in_use.backup = sealed(&in_use.paper, &bytes(1));
    in_use.files.insert("backup.age".to_owned(), String::new());
    add(FLAGS, "goes only into a new deployment", in_use);
    let changed = |change: fn(&mut Fake)| {
        let mut machine = lost(host, 2);
        change(&mut machine);
        machine
    };
    let bent = |machine: &mut Fake| {
        let mut clear = bytes(1);
        let middle = clear.len() / 2;
        if let Some(byte) = clear.get_mut(middle) {
            *byte ^= 1;
        }
        machine.backup = sealed(&machine.paper, &clear);
    };
    add(FLAGS, "is cut, was changed", changed(bent));
    let cut = |machine: &mut Fake| {
        let mut clear = bytes(1);
        clear.pop();
        machine.backup = sealed(&machine.paper, &clear);
    };
    add(FLAGS, "is cut, was changed", changed(cut));
    let short = |machine: &mut Fake| machine.backup.truncate(machine.backup.len() - 1);
    add(FLAGS, "cut or damaged", changed(short));
    let of_another = |machine: &mut Fake| {
        let line = founded().map(|other| other.paper).unwrap_or_default();
        machine.backup = sealed(&line, &bytes(1));
    };
    add(FLAGS, "sealed for another line", changed(of_another));
    let no_line =
        |machine: &mut Fake| machine.slips = vec![|_| "wrong".to_owned(), |_| String::new()];
    add(FLAGS, "Without the line", changed(no_line));
    add(FLAGS, "no R2", changed(|machine| machine.no_r2 = true));
    add(
        FLAGS,
        "at a terminal",
        changed(|machine| machine.alone = true),
    );
    add(
        FLAGS,
        "Stopped",
        changed(|machine| machine.answers = vec!["carol", ""]),
    );
    let no_file = |machine: &mut Fake| drop(machine.files.remove("backup.age"));
    add(FLAGS, "There is no file", changed(no_file));
    let no_keys = |machine: &mut Fake| machine.files.retain(|path, _| !path.starts_with(FOLDER));
    add(FLAGS, "no keys file", changed(no_keys));
    let asks = "--from backup.age --address id.example.org --near enam";
    add(
        asks,
        "--yes answers",
        changed(|machine| machine.answers = vec!["ada", "n"]),
    );
    let other_keys = |machine: &mut Fake| {
        let keys = Keys {
            peppers: [(2, "b".repeat(43))].into(),
            keks: [(1, part(0).to_owned())].into(),
            recipient: machine.recipient(),
            ..Keys::default()
        };
        let text = written(&keys, "id.example.org", "2026-12-28", &machine.paper);
        machine.seal(KEYS, &text);
        machine.files.remove(&format!("{FOLDER}/keys-2.age"));
    };
    add(FLAGS, "needs IDENT_PEPPER_1", changed(other_keys));
    let shop = |machine: &mut Fake| {
        let held = ("id.example.org".to_owned(), "shop".to_owned());
        machine.domains.extend([held]);
    };
    add(FLAGS, "another Worker of your account, shop", changed(shop));
    let elsewhere = "--from backup.age --address id.example.net --near enam --yes";
    add(elsewhere, "at another address", lost("id.example.net", 2));
    for (flags, word, mut machine) in cases {
        let kept = |machine: &Fake| (machine.workers.clone(), machine.queues.clone());
        let before = kept(&machine);
        machine.built = 0;
        let why = restored(&mut machine, flags).err().unwrap_or_default();
        assert!(why.contains(word), "{word}: {why}");
        assert!(why.contains("Nothing was changed"), "{why}");
        assert!(machine.changes.is_empty() && machine.built == 0, "{word}");
        assert_eq!(kept(&machine), before, "{word}");
    }
    for flags in ["", "--from", "--from a --new-link", "--from a --dry-run"] {
        let why = restored(&mut lost(host, 2), flags).err();
        assert!(why.is_some(), "{flags}");
    }
    Ok(())
}

#[test]
fn a_restore_takes_the_domain_of_another_worker_when_asked_to() -> Check {
    let host = "id.example.org";
    let mut machine = lost(host, 2);
    machine.domains.insert(host.to_owned(), "shop".to_owned());
    machine.notes = vec![Some(DONE)];
    restored(&mut machine, &format!("{FLAGS} --replace-address"))?;
    assert!(ordinary(&machine), "{}", machine.said);
    Ok(())
}

fn opened(machine: &Fake) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let key = machine.secret(MAIN, PIECES_KEY).ok_or("no key")?;
    let key = b64url_decode(key).map_err(|e| format!("{e:?}"))?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let sealed = machine.objects.iter();
    let sealed = sealed.filter(|(name, _)| !name.ends_with("/state"));
    let opened = sealed.map(|(name, sealed)| {
        let (head, rest) = sealed.split_first_chunk::<12>()?;
        let (nonce, msg) = rest.split_first_chunk::<12>()?;
        let aad = &[b"restore/1\n", name.as_bytes(), head].concat();
        let clear = cipher
            .decrypt(&(*nonce).into(), Payload { msg, aad })
            .ok()?;
        Some((name.clone(), clear))
    });
    let opened: Option<_> = opened.collect();
    opened.ok_or_else(|| "a piece does not open".to_owned())
}

#[test]
fn a_restore_given_again_has_pieces_that_its_worker_opens() -> Check {
    let mut keys = BTreeSet::from([part(0).to_owned()]);
    // at the second piece, and before and after the upload of the Worker that has their key
    for stop in [Stop::Before(8), Stop::Before(9), Stop::After(9)] {
        let mut machine = lost("id.example.org", 2);
        machine.stop = Some(stop);
        let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
        assert!(why.contains("is to be deleted"), "{why}");
        machine.stop = None;
        machine.answers = vec!["ada"];
        let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
        assert!(why.contains("for 45 minutes"), "{why}");
        let held = |machine: &Fake, name| machine.secret(MAIN, name).cloned().ok_or("no key");
        let (key, note) = (held(&machine, PIECES_KEY)?, held(&machine, NOTE_KEY)?);
        let pieces = opened(&machine)?;
        assert_eq!(pieces.len(), 2, "{stop:?}");

        machine.slips = vec![|_| "wrong".to_owned()];
        let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
        assert!(why.contains("for 45 minutes"), "{why}");
        assert_eq!(machine.slips.len(), 1);
        assert_eq!(held(&machine, PIECES_KEY)?, key, "{stop:?}");
        assert_eq!(opened(&machine)?, pieces, "{stop:?}");
        let later = held(&machine, NOTE_KEY)?;
        for key in [key, note, later] {
            assert!(!machine.arguments.contains(&key) && !machine.said.contains(&key));
            assert!(keys.insert(key), "a key was used twice");
        }
    }
    Ok(())
}

#[test]
fn a_deployment_that_refuses_the_restore_leaves_nothing_in_the_bucket() -> Check {
    let mut machine = lost("id.example.org", 2);
    machine.notes = vec![Some(RestoreStage::Occupied)];
    let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
    assert!(why.contains("it is not empty"), "{why}");
    assert!(
        machine.objects.is_empty() && !why.contains("Not all"),
        "{why}"
    );

    let mut machine = lost("id.example.org", 2);
    machine.notes = vec![Some(RestoreStage::Occupied)];
    machine.stop = Some(Stop::Before(16));
    let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
    assert!(why.contains("begins with restore/"), "{why}");
    Ok(())
}

#[test]
fn a_restore_that_is_silent_is_left_and_followed_again() -> Check {
    let mut machine = lost("id.example.org", 2);
    machine.queues = vec![LOGOUT_QUEUE.to_owned()];
    let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
    assert!(why.contains("for 45 minutes"), "{why}");
    assert!(why.contains("Close the window"), "{why}");
    let hint = "Nothing new for 20 minutes";
    assert_eq!(machine.said.matches(hint).count(), 1, "{}", machine.said);
    let purged = "POST queues/id-logout-notices/purge".to_owned();
    assert!(machine.changes.contains(&purged), "{:?}", machine.changes);

    let before = machine.workers.clone();
    let why = run(&mut machine, "--yes").err().unwrap_or_default();
    assert!(why.contains("A restore into this deployment is not over"));
    assert!(machine.changes.is_empty() && machine.workers == before);

    let mut other = lost("id.example.org", 2);
    other.workers.clone_from(&before);
    other
        .files
        .insert(format!("{FOLDER}/recipient.txt"), "age1pq7".to_owned());
    let why = restored(&mut other, FLAGS).err().unwrap_or_default();
    assert!(why.contains("is not that of the deployment"), "{why}");

    machine.queues = QUEUES.map(str::to_owned).to_vec();
    machine.notes = vec![Some(DONE)];
    restored(&mut machine, FLAGS)?;
    assert!(ordinary(&machine), "{}", machine.said);
    assert!(machine.files.contains_key(KEYS));
    Ok(())
}

#[test]
fn a_queue_that_something_else_reads_stops_a_restore_before_any_change() {
    for [queue, reader, named] in OTHERS {
        let mut machine = lost("id.example.org", 2);
        machine.queues = QUEUES.map(str::to_owned).to_vec();
        machine.readers.insert(queue.to_owned(), reader.to_owned());
        let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
        assert!(why.contains(named), "{why}");
        assert!(why.contains("Nothing was changed"), "{why}");
        assert_eq!(machine.changes, [""; 0]);
    }
}

#[test]
fn a_restore_that_has_not_begun_says_each_minute_that_it_waits() -> Check {
    let mut machine = lost("id.example.org", 2);
    // three minutes without a note, then five in which nothing new is said
    machine.notes = vec![None; 12];
    machine.notes.extend([Some(PIECE); 20]);
    machine.notes.push(Some(DONE));
    restored(&mut machine, FLAGS)?;
    let waits = machine.said.lines().filter_map(|line| {
        let gone = line.strip_prefix("Waiting for Cloudflare to start the restore: ")?;
        gone.strip_suffix(" min so far, and up to 15 are normal.")
    });
    assert_eq!(waits.collect::<Vec<_>>(), ["1", "2", "3"]);
    Ok(())
}

#[test]
fn a_note_that_says_done_ends_nothing_while_the_deployment_does_not_serve() -> Check {
    for health in ["", "<html>ready</html>"] {
        let mut machine = lost("id.example.org", 2);
        machine.notes = vec![Some(DONE)];
        machine.health = Some(health);
        let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
        assert!(why.contains("does not lead to the deployment yet"), "{why}");
        assert!(why.contains("in a browser"), "{why}");
        assert!(why.contains("keep the deployment"), "{why}");
        assert!(
            why.contains("homelab/RECOVERY.md, \"When it goes wrong\""),
            "{why}"
        );
        assert!(!why.contains("take the deployment away"), "{why}");
        let main = machine.workers.get(MAIN).cloned().unwrap_or_default();
        assert!(main.variables.contains_key(VARIABLE));
        assert!(!machine.objects.is_empty());
        let word = "says that everything is stored. This";
        assert_eq!(machine.said.matches(word).count(), 1, "{}", machine.said);
        machine.health = Some("not ready\n");
        restored(&mut machine, FLAGS)?;
        assert!(ordinary(&machine), "{}", machine.said);
    }
    Ok(())
}

#[test]
fn a_restore_that_another_run_has_ended_is_not_begun_again() -> Check {
    let begun = || {
        let mut machine = lost("id.example.org", 2);
        restored(&mut machine, FLAGS).err().ok_or("it ended")?;
        Ok::<_, String>(machine)
    };
    let mut machine = begun()?;
    machine.ended_at_build = true;
    restored(&mut machine, FLAGS)?;
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    let word = "Another run of this command has ended the restore";
    assert!(machine.said.contains(word), "{}", machine.said);
    let left = "Not all that the restore had";
    assert!(!machine.said.contains(left), "{}", machine.said);

    let mut machine = begun()?;
    machine.ended_at_build = true;
    machine.broken = (usize::MAX, "/objects/", super::requests::NO_RIGHT);
    restored(&mut machine, FLAGS)?;
    assert!(machine.said.contains(left), "{}", machine.said);

    let mut machine = begun()?;
    machine.ended_at = Some(machine.now + 100);
    let from = machine.now;
    restored(&mut machine, FLAGS)?;
    assert!(machine.now - from < 300, "{}", machine.now - from);
    let puts = "PUT workers/scripts/ident/secrets IDENT_RESTORE_NOTE_KEY";
    assert_eq!(machine.changes.first().map(String::as_str), Some(puts));
    assert_eq!(machine.mains().len(), 2);
    assert!(machine.said.contains(word), "{}", machine.said);

    let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
    let word = "the restore is done, and https://id.example.org serves";
    assert!(why.contains(word), "{why}");
    Ok(())
}

#[test]
fn a_note_that_cannot_be_read_is_not_taken_for_silence() {
    let mut machine = lost("id.example.org", 2);
    machine.broken = (usize::MAX, "/state", super::requests::NO_RIGHT);
    let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
    assert_eq!(machine.said.matches("(code 10000)").count(), 1);
    assert!(why.contains("does not know how far"), "{why}");
    assert!(!why.contains("serves nobody"), "{why}");
}

#[test]
fn a_commit_that_cannot_be_checked_out_is_not_named_as_one() {
    let digits = "8d3ef72c0b8e4c1f9a5d6e7f80912a3b4c5d6e7f";
    let changed = format!("{digits}-changed");
    for own in [None, Some(digits), Some(changed.as_str())] {
        let said = made_by(&changed, own);
        assert!(!said.contains("-changed"), "{said}");
        assert!(said.contains("changes that are in no commit"), "{said}");
    }
    let said = made_by(digits, Some(digits));
    assert_eq!(said, "The version that wrote it is this one.");
}

#[test]
fn it_says_what_a_password_needs_that_no_backup_holds() -> Check {
    let mut machine = lost("id.example.org", 2);
    machine.answers = vec!["ada", "y"];
    machine.notes = vec![Some(DONE)];
    let asks = "--from backup.age --address id.example.org --near enam";
    restored(&mut machine, asks)?;
    let word = "No page offers a password, the sign-in page included";
    let (before, after) = machine.said.split_once("Go on?").unwrap_or_default();
    assert!(before.contains(word) && after.contains(word), "{after}");
    assert!(after.contains("Close the window"), "{after}");

    let mut machine = lost("id.example.org", 2);
    machine.answers = vec!["ada", "y"];
    machine.notes = vec![Some(DONE)];
    restored(&mut machine, &format!("{asks} --passwords on"))?;
    assert!(!machine.said.contains(word), "{}", machine.said);
    let mains = machine.mains();
    let url = r#""text":"https://api.pwnedpasswords.com/range/""#;
    assert!(mains.len() == 2 && mains.iter().all(|main| main.contains(url)));
    Ok(())
}

#[test]
fn no_message_of_the_deployment_before_reaches_the_restored_one() -> Check {
    let mut machine = lost("id.example.org", 2);
    // written out, so that a queue missing from the list of all is seen here
    let left = [
        "ident-followups",
        "logout-notices",
        "operator-commands",
        "operator-answers",
    ];
    machine.queues = left.map(str::to_owned).to_vec();
    machine.notes = vec![Some(DONE)];
    restored(&mut machine, FLAGS)?;
    let at = |call: &str| machine.changes.iter().position(|one| one == call);
    let main = at("PUT workers/scripts/ident").ok_or("no main Worker")?;
    for queue in left {
        let purged = at(&format!("POST queues/id-{queue}/purge"));
        assert!(purged.is_some_and(|purged| purged < main), "{queue}");
    }
    assert!(
        machine
            .said
            .contains("Messages that still wait in the queues")
    );
    for (queues, word) in [(vec![left[3].to_owned()], true), (Vec::new(), false)] {
        let mut machine = lost("id.example.org", 2);
        machine.queues = queues;
        machine.notes = vec![Some(DONE)];
        restored(&mut machine, FLAGS)?;
        let said = machine
            .said
            .contains("Messages that still wait in the queues");
        assert_eq!(said, word);
    }
    Ok(())
}

/// The backup is of 2026-12-28 at 04:53 UTC.
#[test]
fn a_backup_under_a_replaced_key_needs_a_yes_of_its_own_and_none_is_from_after_it() -> Check {
    let asks = "Type yes to go on";
    let mut machine = replaced(&["2026-12-28 04:53 UTC"]);
    machine.answers = vec!["yes", "ada"];
    machine.notes = vec![Some(DONE)];
    restored(&mut machine, FLAGS)?;
    assert!(ordinary(&machine), "{}", machine.said);
    let (before, _) = machine.said.split_once(asks).ok_or("not asked")?;
    for word in [
        "a key that was replaced",
        "key-encryption key 2 is from 2026-12-28 04:53 UTC",
        "says that it was made on 2026-12-28 04:53 UTC",
    ] {
        assert!(before.contains(word), "{word}: {before}");
    }
    assert!(!before.contains("The backup is whole"), "{before}");

    let later = &["2027-01-05 09:00 UTC"][..];
    for (dates, answers, word) in [
        (later, vec!["ada"], "--yes does not answer"),
        (later, vec!["y", "ada"], "--yes does not answer"),
        (later, vec![], "--yes does not answer"),
        (
            &["2026-12-28 04:52 UTC"],
            vec!["yes", "ada"],
            "is not restored",
        ),
        (
            &["2026-12-28 04:52 UTC", "2027-01-05 09:00 UTC"],
            vec!["yes", "ada"],
            "is not restored",
        ),
    ] {
        let mut machine = replaced(dates);
        machine.answers = answers;
        machine.notes = vec![Some(DONE)];
        let why = restored(&mut machine, FLAGS).err().unwrap_or_default();
        assert!(why.contains(word), "{dates:?}: {why}");
        assert!(why.contains("Nothing was changed"), "{why}");
        assert!(machine.changes.is_empty() && machine.built == 0);
        assert_eq!(machine.said.contains(asks), dates == later);
    }

    let mut machine = lost("id.example.org", 2);
    machine.notes = vec![Some(DONE)];
    restored(&mut machine, FLAGS)?;
    assert!(machine.said.contains("The backup is whole"));
    assert!(!machine.said.contains(asks), "{}", machine.said);
    Ok(())
}

#[test]
fn a_restore_takes_the_lifetimes_that_no_backup_holds() -> Check {
    let mut machine = lost("id.example.org", 2);
    machine.answers = vec!["ada", "y"];
    machine.notes = vec![Some(DONE)];
    let flags = "--from backup.age --address id.example.org --near enam --refresh-secs 7776000";
    restored(&mut machine, flags)?;
    for word in [
        "Region        enam, Eastern North America\n",
        "Lifetimes     --refresh-secs 7776000; any other the default, as no flag gives it\n",
    ] {
        assert!(machine.said.contains(word), "{word}: {}", machine.said);
    }
    let mains = machine.mains();
    let secs = r#"{"type":"plain_text","name":"IDENT_REFRESH_SECS","text":"7776000"}"#;
    assert!(mains.len() == 2 && mains.iter().all(|main| main.contains(secs)));
    Ok(())
}

#[test]
fn a_restore_takes_its_settings_from_the_file() -> Check {
    let mut machine = lost("id.example.org", 2);
    machine.answers = vec!["ada"];
    machine.notes = vec![Some(DONE)];
    let text = r#"{"address":"id.example.org","name":"Hearth","cloudflare":{"near":"enam"}}"#;
    machine
        .files
        .insert("ident.json".to_owned(), text.to_owned());
    restored(
        &mut machine,
        "--from backup.age --settings ident.json --yes",
    )?;
    assert!(ordinary(&machine), "{}", machine.said);
    let name = sent(&machine).variables.remove("IDENT_SERVICE_NAME");
    assert_eq!(name.as_deref(), Some("Hearth"));
    Ok(())
}
