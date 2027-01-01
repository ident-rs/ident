use ident_host::LatestBackup;

use super::stating::typed;
use super::writing::OTHERS;
use super::{
    COPY, FOLDER, Fake, HASHER, KEYS, MAIN, PEPPER, Stop, backed_up, founded, hashed, run,
};

type Check = Result<(), String>;
/// A change, and a word of the refusal that it brings.
type Case = (fn(&mut Fake), &'static str);

const ALL: [&str; 11] = [
    "DELETE workers/domains/of-id.example.org",
    "DELETE queues/id-ident-followups/consumers/of-ident-followups",
    "DELETE queues/id-logout-notices/consumers/of-logout-notices",
    "DELETE queues/id-operator-commands/consumers/of-operator-commands",
    "DELETE queues/id-operator-answers/consumers/pull",
    "DELETE workers/scripts/ident?force=true",
    "DELETE queues/id-ident-followups",
    "DELETE queues/id-logout-notices",
    "DELETE queues/id-operator-commands",
    "DELETE queues/id-operator-answers",
    "DELETE workers/scripts/ident-hasher",
];

/// With the last backup in the folder, made by `backup --now`.
fn kept() -> Result<Fake, String> {
    let mut machine = backed_up()?;
    typed(&mut machine, "cloudflare backup")?;
    assert!(machine.files.contains_key(COPY));
    machine.running.pulls = true;
    machine.said.clear();
    machine.changes.clear();
    Ok(machine)
}

fn note(machine: &mut Fake, change: fn(&mut LatestBackup)) {
    let held = machine.objects.get("latest.json");
    let held = held.and_then(|held| serde_json::from_slice(held).ok());
    if let Some(mut latest) = held {
        change(&mut latest);
        let text = serde_json::to_vec(&latest).unwrap_or_default();
        machine.objects.insert("latest.json".to_owned(), text);
    }
}

fn leave(machine: &mut Fake, flags: &str, answer: &'static str) -> Check {
    machine.changes.clear();
    machine.said.clear();
    machine.answers = vec![answer];
    typed(machine, &format!("cloudflare take-away {flags}"))
}

fn empty(machine: &Fake) -> bool {
    let none = machine.workers.is_empty() && machine.queues.is_empty();
    let unread = machine.readers.is_empty() && !machine.running.pulls;
    none && unread && machine.domains.is_empty()
}

fn stays(machine: &mut Fake, flags: &str, answer: &'static str) -> String {
    let before = (machine.workers.clone(), machine.files.clone());
    let why = leave(machine, flags, answer).err().unwrap_or_default();
    assert!(why.contains("Nothing was changed"), "{flags}: {why}");
    assert_eq!(machine.changes, [""; 0], "{flags}");
    assert_eq!((machine.workers.clone(), machine.files.clone()), before);
    why
}

#[test]
fn a_deployment_is_taken_away_from_its_domain_on_and_its_backups_stay() -> Check {
    let mut machine = kept()?;
    machine.now = 1_798_357_260 + 3 * 86_400;
    let (files, objects) = (machine.files.clone(), machine.objects.clone());
    leave(&mut machine, "", "ID.example.org")?;
    assert_eq!(machine.changes, ALL);
    assert!(empty(&machine) && machine.bucket);
    assert_eq!((&machine.files, &machine.objects), (&files, &objects));
    for word in [
        "the Worker ident, with every account",
        "the queue operator-answers",
        "3 days old, in your folder",
        "Done: nothing of the deployment at https://id.example.org is left",
    ] {
        assert!(machine.said.contains(word), "{word}: {}", machine.said);
    }
    leave(&mut machine, "--address id.example.org", "")?;
    assert!(machine.said.contains("has nothing of a deployment"));
    assert!(machine.changes.is_empty());
    Ok(())
}

#[test]
fn nothing_is_taken_away_unless_the_address_is_typed() -> Check {
    for answer in ["", "y", "yes", "id.example.com", "example.org"] {
        let why = stays(&mut kept()?, "--without-backup", answer);
        assert!(why.contains("That is not id.example.org"), "{why}");
    }
    let mut machine = kept()?;
    let why = stays(&mut machine, "--address new.example.org", "new.example.org");
    assert!(why.contains("is at https://id.example.org"), "{why}");
    let text = r#"{"address":"new.example.org","cloudflare":{"account":"a1"}}"#;
    let file = ("ident.json".to_owned(), text.to_owned());
    machine.files.extend([file]);
    let why = stays(&mut machine, "--settings ident.json", "new.example.org");
    assert!(why.contains("not at https://new.example.org"), "{why}");
    leave(
        &mut machine,
        "--settings ident.json --address id.example.org",
        "id.example.org",
    )?;
    assert!(empty(&machine));
    Ok(())
}

#[test]
fn a_deployment_whose_last_backup_is_not_in_the_folder_stays() -> Check {
    let cases: [Case; 11] = [
        (
            |machine| drop(machine.files.remove(COPY)),
            "not in your folder",
        ),
        (
            |machine| drop(machine.files.insert(COPY.to_owned(), "cut".to_owned())),
            "is not the backup of that name",
        ),
        (
            |machine| note(machine, |latest| latest.sha256 = hashed("other")),
            "is not the backup of that name",
        ),
        (
            |machine| {
                note(machine, |latest| {
                    latest.address = "https://id.example.com".to_owned()
                })
            },
            "is of id.example.com",
        ),
        (
            |machine| {
                note(machine, |latest| {
                    latest.recipient = "age1pq1other".to_owned()
                })
            },
            "is not the folder of the keys files",
        ),
        (|machine| machine.objects.clear(), "names no backup"),
        (|machine| machine.alone = true, "at a terminal"),
        (
            |machine| drop(machine.files.remove(KEYS)),
            "without its keys file",
        ),
        (
            |machine| machine.bucket = false,
            "no bucket sign-in-backups",
        ),
        (
            |machine| machine.files.retain(|path, _| !path.starts_with(FOLDER)),
            "is not the folder of the keys files",
        ),
        (
            |machine| {
                drop(
                    machine
                        .files
                        .insert(format!("{FOLDER}/recipient.txt"), "age1pq1other".to_owned()),
                )
            },
            "is not the folder of the keys files",
        ),
    ];
    for (change, word) in cases {
        let mut machine = kept()?;
        change(&mut machine);
        let why = stays(&mut machine, "", "id.example.org");
        for word in [word, "ident cloudflare backup --now", "--without-backup"] {
            assert!(why.contains(word), "{word}: {why}");
        }
        assert!(machine.said.is_empty(), "{}", machine.said);
        leave(&mut machine, "--without-backup", "id.example.org")?;
        assert!(empty(&machine), "{word}");
    }
    Ok(())
}

#[test]
fn a_deployment_stays_when_the_keys_files_do_not_open_or_lack_a_key() -> Check {
    fn gives(machine: &mut Fake, worker: &str, name: &str) {
        let worker = machine.workers.get_mut(worker);
        let given = worker.map(|one| one.secrets.insert(name.to_owned(), "second".to_owned()));
        assert_eq!(given, Some(None));
    }
    let lacks = "is in none of the keys files";
    let cases: [Case; 5] = [
        (|machine| gives(machine, MAIN, "IDENT_KEK_2"), lacks),
        (|machine| gives(machine, HASHER, "IDENT_PEPPER_2"), lacks),
        (|machine| note(machine, |latest| latest.kek = 2), lacks),
        (
            |machine| {
                let hasher = machine.workers.entry(HASHER.to_owned()).or_default();
                hasher.marks = ["PEPPER_1_MARK_0".to_owned()].into();
            },
            "another computer made it",
        ),
        (
            |machine| {
                machine.files.insert(KEYS.to_owned(), "cut".to_owned());
                machine.slips = vec![str::to_owned, |_| String::new()];
            },
            "Stopped",
        ),
    ];
    for (change, word) in cases {
        let mut machine = kept()?;
        change(&mut machine);
        let why = stays(&mut machine, "", "id.example.org");
        assert!(why.contains(word), "{word}: {why}");
        assert!(why.contains("--without-backup"), "{why}");
        assert!(!machine.said.contains("This deletes"), "{}", machine.said);
        leave(&mut machine, "--without-backup", "id.example.org")?;
        assert!(empty(&machine), "{word}");
    }
    Ok(())
}

#[test]
fn a_take_away_that_stopped_anywhere_is_finished_as_it_says() -> Check {
    for stop in (0..ALL.len()).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = kept()?;
        machine.stop = Some(stop);
        let why = leave(&mut machine, "", "id.example.org");
        let why = why.err().unwrap_or_default();
        for word in [
            "Run the same command again",
            "with --address id.example.org:",
        ] {
            assert!(why.contains(word), "{stop:?}: {why}");
        }
        machine.stop = None;
        leave(&mut machine, "--address id.example.org", "id.example.org")?;
        assert!(empty(&machine), "{stop:?}: {:?}", machine.changes);
    }
    Ok(())
}

#[test]
fn what_a_first_deploy_left_half_made_is_taken_away_without_a_backup() -> Check {
    let mut machine = founded()?;
    machine.workers.remove(MAIN);
    machine.domains.clear();
    machine.readers.clear();
    let text = r#"{"address":"","cloudflare":{}}"#;
    let file = ("ident.json".to_owned(), text.to_owned());
    machine.files.extend([file]);
    for flags in ["", "--address https://", "--settings ident.json"] {
        for answer in ["id.example.org", ""] {
            let why = stays(&mut machine, flags, answer);
            assert!(why.contains("--address is needed"), "{flags}: {why}");
        }
    }
    leave(&mut machine, "--address id.example.org", "id.example.org")?;
    assert!(empty(&machine), "{:?}", machine.changes);
    assert!(machine.said.contains("The accounts are gone already"));
    Ok(())
}

#[test]
fn a_domain_and_a_queue_of_another_worker_are_left_to_it() -> Check {
    let mut machine = kept()?;
    let host = "id.example.org".to_owned();
    machine.domains.insert(host, "shop".to_owned());
    machine.queues.push("orders".to_owned());
    leave(&mut machine, "", "id.example.org")?;
    assert_eq!(machine.changes, ALL[1..]);
    assert_eq!(machine.domains.len(), 1);
    assert_eq!(machine.queues, ["orders"]);
    assert!(!machine.said.contains("the domain id.example.org"));

    let mut machine = founded()?;
    if let Some(hasher) = machine.workers.get_mut(HASHER) {
        hasher.secrets.remove(PEPPER);
    }
    leave(&mut machine, "--without-backup", "id.example.org")?;
    assert!(machine.workers.keys().eq([HASHER]));
    Ok(())
}

#[test]
fn a_queue_that_something_else_reads_stops_a_take_away_before_any_change() -> Check {
    for [queue, reader, named] in OTHERS {
        let mut machine = kept()?;
        machine.readers.insert(queue.to_owned(), reader.to_owned());
        let why = stays(&mut machine, "", "id.example.org");
        assert!(why.contains(named), "{why}");
    }
    Ok(())
}

#[test]
fn a_deployment_that_was_taken_away_is_made_again_with_its_keys() -> Check {
    let mut machine = kept()?;
    let before = machine.workers.get(HASHER).cloned();
    leave(&mut machine, "", "id.example.org")?;
    run(&mut machine, super::FIRST)?;
    let keys = |worker: Option<&super::Worker>| worker.map(|one| one.secrets.clone());
    assert_eq!(keys(machine.workers.get(HASHER)), keys(before.as_ref()));
    assert!(machine.link_opens(), "{}", machine.said);
    Ok(())
}

fn given_up() -> Result<Fake, String> {
    let mut machine = founded()?;
    if let Some(main) = machine.workers.get_mut(MAIN) {
        let id = "a".repeat(22);
        main.variables.insert("IDENT_RESTORE".to_owned(), id);
    }
    Ok(machine)
}

#[test]
fn a_restore_that_was_given_up_is_taken_away_and_what_it_left_is_named() -> Check {
    let mut machine = given_up()?;
    let why = stays(&mut machine, "", "id.example.org");
    assert!(
        why.contains("still have the backup that you gave it"),
        "{why}"
    );
    assert!(!why.contains("backup --now` makes"), "{why}");
    machine.stop = Some(Stop::After(4));
    let why = leave(&mut machine, "--without-backup", "id.example.org").err();
    assert!(!machine.workers.contains_key(MAIN));
    assert!(why.is_some_and(|why| why.contains("left under restore/")));

    let mut machine = given_up()?;
    leave(&mut machine, "--without-backup", "id.example.org")?;
    assert!(empty(&machine));
    assert!(
        machine.said.contains("left under restore/"),
        "{}",
        machine.said
    );
    Ok(())
}
