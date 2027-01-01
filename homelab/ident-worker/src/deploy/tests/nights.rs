use super::requests::NO_RIGHT;
use super::restoring::{lost, restored};
use super::stating::typed;
use ident_host::RestoreStage;

use crate::machine::Machine as _;

use super::{COPY, FOLDER, Fake, HASHER, MAIN, backed_up, hashed, run, sent};

type Check = Result<(), String>;

const SETTINGS: &str = "h/ident-backup/id.example.org/settings-as-deployed.json";
const LIST: &str = "h/ident-backup/id.example.org/applications-as-deployed.json";

/// The last backup of `backed_up`, and some from before it.
fn stored() -> Result<Fake, String> {
    let mut machine = backed_up()?;
    for (name, text) in [
        ("nightly/2026-12-25.age", "rows of 25"),
        ("nightly/2026-12-25-232003.age", "rows of the evening"),
        ("nightly/2026-12-26.age", "26"),
        ("nightly/../../2026-12-24.age", "no night"),
        ("nightly/2026-12-2x.age", "no night"),
        ("nightly/2026-12-23.age.old", "no night"),
        ("restore/2026-12-22.age", "no night"),
    ] {
        machine.objects.insert(name.to_owned(), text.into());
    }
    Ok(machine)
}

fn no(machine: &mut Fake, line: &str) -> String {
    machine.said.clear();
    typed(machine, line).err().unwrap_or_default()
}

#[test]
fn the_nights_are_listed_the_newest_first_and_nothing_else_of_the_bucket() -> Check {
    let mut machine = stored()?;
    let held = format!("{FOLDER}/backup-2026-12-26.age");
    machine.files.insert(held, "26".to_owned());
    let other = format!("{FOLDER}/backup-2026-12-25.age");
    machine.files.insert(other, "cut".to_owned());
    let files = machine.files.clone();
    typed(&mut machine, "cloudflare backup --list")?;
    let lines = machine.said.lines().filter(|line| line.starts_with("  "));
    let lines: Vec<Vec<_>> = lines
        .map(|line| line.split_whitespace().collect())
        .collect();
    assert_eq!(
        lines,
        [
            vec!["2026-12-27", "11", "bytes"],
            vec!["2026-12-26", "2", "bytes", "in", "your", "folder"],
            vec!["2026-12-25-232003", "19", "bytes"],
            vec!["2026-12-25", "10", "bytes"],
        ]
    );
    let next = "ident cloudflare backup --night 2026-12-27\n";
    assert!(machine.said.ends_with(next), "{}", machine.said);
    assert_eq!(machine.files, files);

    machine
        .files
        .insert(format!("{FOLDER}/recipient.txt"), "age1other".to_owned());
    machine.said.clear();
    typed(&mut machine, "cloudflare backup --list")?;
    assert!(!machine.said.contains("in your folder"), "{}", machine.said);
    Ok(())
}

#[test]
fn the_night_that_was_asked_for_is_copied_and_no_other() -> Check {
    for (night, text, proof) in [
        ("2026-12-25", "rows of 25", "no digest of it"),
        (
            "2026-12-25-232003",
            "rows of the evening",
            "no digest of it",
        ),
        ("2026-12-27", "sealed rows", "with the digest"),
    ] {
        let mut machine = stored()?;
        let before = machine.files.clone();
        let line = format!("cloudflare backup --night {night}");
        typed(&mut machine, &line)?;
        assert!(machine.said.contains(proof), "{}", machine.said);
        let to = format!("{FOLDER}/backup-{night}.age");
        let mut files = machine.files.clone();
        assert_eq!(files.remove(&to).as_deref(), Some(text));
        files.remove(SETTINGS);
        assert_eq!(files, before);
        typed(&mut machine, &line)?;
        machine.files.insert(to.clone(), "mine".to_owned());
        let why = no(&mut machine, &line);
        assert!(why.contains("left as it is"), "{why}");
        assert_eq!(machine.files.get(&to).map(String::as_str), Some("mine"));
    }
    Ok(())
}

#[test]
fn a_night_that_is_not_there_or_does_not_arrive_leaves_no_file() -> Check {
    type Case = (fn(&mut Fake), &'static str, &'static str);
    let cases: [Case; 10] = [
        (|_| {}, "2026-12-24", "It has these:\n  2026-12-27 "),
        (|_| {}, "../../2026-12-24", "no backup \"../../2026-12-24\""),
        (
            |machine| machine.objects.clear(),
            "2026-12-25",
            "has no backup. The first",
        ),
        (
            |machine| machine.bucket = false,
            "2026-12-25",
            "has no bucket",
        ),
        (
            |machine| machine.broken = (1, "objects?", NO_RIGHT),
            "2026-12-25",
            "Workers R2 Storage: Read",
        ),
        (
            |machine| machine.broken = (1, "2026-12-25", "<html>\n200"),
            "2026-12-25",
            "not the whole backup",
        ),
        (
            |machine| machine.broken = (1, "2026-12-25", "\n000"),
            "2026-12-25",
            "not copied",
        ),
        (
            |machine| machine.remove(FOLDER),
            "2026-12-25",
            "no keys file for",
        ),
        (
            |machine| {
                let recipient = format!("{FOLDER}/recipient.txt");
                machine.files.insert(recipient, "age1other".to_owned());
            },
            "2026-12-25",
            "another secret line",
        ),
        (
            |machine| {
                machine.objects.remove("latest.json");
                set(machine, &[("IDENT_EXPORT_TO", "age1other")]);
            },
            "2026-12-25",
            "another secret line",
        ),
    ];
    for (change, night, word) in cases {
        let mut machine = stored()?;
        change(&mut machine);
        let files = machine.files.clone();
        let why = no(&mut machine, &format!("cloudflare backup --night {night}"));
        assert!(why.contains(word), "{word}: {why}");
        assert_eq!(machine.files, files, "{word}");
    }
    for line in [
        "backup --list --now",
        "backup --now --night 2026-12-25",
        "backup --night",
    ] {
        assert!(!no(&mut stored()?, &format!("cloudflare {line}")).is_empty());
    }
    Ok(())
}

#[test]
fn a_night_is_found_without_the_note_and_without_the_deployment() -> Check {
    let night = "cloudflare backup --night 2026-12-25";
    let copied = format!("{FOLDER}/backup-2026-12-25.age");
    for (note, worker) in [(false, true), (true, false), (false, false)] {
        let mut machine = stored()?;
        if !note {
            machine.objects.remove("latest.json");
        }
        if !worker {
            machine.workers.clear();
        }
        let why = no(&mut machine, night);
        assert_eq!(machine.files.contains_key(&copied), note || worker);
        assert_eq!(why.contains("in the dashboard under R2"), !note && !worker);
        typed(&mut machine, "cloudflare backup --list")?;
        assert!(machine.said.contains("  2026-12-25 "), "{}", machine.said);
    }
    Ok(())
}

const CLIENTS: &str = r#"{"clients":[{"client_id":"bank","redirect_uris":["https://bank.example.org/cb"],"token_endpoint_auth_method":"none","id_token_signed_response_alg":"ES256","groups":["family"],"passkey_only":true}],"resources":[{"resource":"https://api.example.org","scope":"notes","access_token_signed_response_alg":"ES256"}]}"#;

const SET: &str = "--mail-from id@example.org --passwords on --clients c.json --refresh-secs 86400 --pair-idle-secs 7200";

/// An account without a deployment, where a restore ends well.
fn gone() -> Fake {
    let mut machine = lost("id.example.org", 1);
    machine.notes = vec![Some(RestoreStage::Done { untold: 0 })];
    machine
}

/// A deployment with these flags, and an account without one where the folder has what its backup saved.
fn as_deployed(flags: &str) -> Result<(Fake, Fake), String> {
    let mut old = backed_up()?;
    old.files.insert("c.json".to_owned(), CLIENTS.to_owned());
    run(&mut old, &format!("{flags} --yes"))?;
    typed(&mut old, "cloudflare backup")?;
    assert!(old.files.contains_key(COPY));
    let mut new = gone();
    for path in [SETTINGS, LIST] {
        if let Some(text) = old.files.get(path) {
            new.files.insert(path.to_owned(), text.clone());
        }
    }
    Ok((old, new))
}

#[test]
fn a_restore_with_the_settings_beside_the_backup_sets_all_as_it_was() -> Check {
    for flags in [
        "",
        SET,
        "--near any --passwords https://ranges.example.org/range/",
    ] {
        let (old, mut new) = as_deployed(flags)?;
        for worker in [MAIN, HASHER] {
            let secrets = old.workers.get(worker).map(|one| one.secrets.values());
            for secret in secrets.into_iter().flatten() {
                for path in [SETTINGS, LIST] {
                    let text = old.files.get(path);
                    assert!(text.is_none_or(|text| !text.contains(secret.as_str())));
                }
            }
        }
        restored(
            &mut new,
            &format!("--from backup.age --settings {SETTINGS} --yes"),
        )?;
        let list = old.files.get(LIST).map(|text| text.trim_end());
        assert_eq!(list, flags.contains("c.json").then_some(CLIENTS));
        let said = "All is set as h/";
        assert!(new.said.contains(said), "{flags}: {}", new.said);
        let set = |machine: &Fake| {
            let mut all = sent(machine).variables;
            all.retain(|name, _| !["IDENT_EXPORT_TO", "MADE_BY"].contains(&name.as_str()));
            all
        };
        assert_eq!(set(&new), set(&old), "{flags}");
    }
    Ok(())
}

#[test]
fn a_restore_says_what_it_sets_otherwise_than_it_was_and_the_command_that_does_not() -> Check {
    let (_, mut new) = as_deployed(SET)?;
    let flags =
        "--from backup.age --address id.example.org --near enam --name Hearth --account a1 --yes";
    restored(&mut new, flags)?;
    for word in [
        "NOT SET AS IT WAS",
        "--mail-from from id@example.org to none",
        "--passwords from https://api.pwnedpasswords.com/range/ to none",
        "--refresh-secs from 86400 to none",
        "GONE FROM THE APPLICATIONS FILE: bank, https://api.example.org",
        &format!("ident cloudflare restore --from backup.age --account a1 --settings {SETTINGS}\n"),
    ] {
        assert!(new.said.contains(word), "{word}: {}", new.said);
    }
    assert!(!new.said.contains("It changes --name"), "{}", new.said);

    let (_, mut new) = as_deployed(SET)?;
    new.files.remove(LIST);
    restored(&mut new, flags)?;
    assert!(new.said.contains("cannot compare it"), "{}", new.said);

    let mut without = gone();
    restored(&mut without, flags)?;
    assert!(!without.said.contains("settings-as-deployed"));
    Ok(())
}

fn set(machine: &mut Fake, all: &[(&str, &str)]) {
    if let Some(main) = machine.workers.get_mut(MAIN) {
        for (name, text) in all {
            main.variables
                .insert((*name).to_owned(), (*text).to_owned());
        }
    }
}

#[test]
fn settings_that_cannot_be_told_are_not_written_over_and_the_backup_is_there() -> Check {
    type Case = (fn(&mut Fake), &'static str);
    let cases: [Case; 5] = [
        (|machine| machine.workers.clear(), "could not be read"),
        (
            |machine| machine.broken = (1, "/deployments", NO_RIGHT),
            "could not be read",
        ),
        (
            |machine| {
                let other = [
                    ("IDENT_ISSUER", "https://other.example.org"),
                    ("IDENT_RP_ID", "other.example.org"),
                ];
                set(machine, &other);
            },
            "is not at https://id.example.org",
        ),
        (
            |machine| set(machine, &[("IDENT_EXPORT_TO", "age1other")]),
            "is not that of the Worker ident",
        ),
        (
            |machine| set(machine, &[("IDENT_RESTORE", "x")]),
            "A restore into this deployment is not over",
        ),
    ];
    for (change, why) in cases {
        let mut machine = backed_up()?;
        machine
            .files
            .insert(SETTINGS.to_owned(), "before".to_owned());
        machine.files.insert(LIST.to_owned(), "apps".to_owned());
        change(&mut machine);
        typed(&mut machine, "cloudflare backup")?;
        let held = machine.files.get(COPY).map(|text| hashed(text));
        assert_eq!(held, Some(hashed("sealed rows")));
        let kept = machine.files.get(SETTINGS).map(String::as_str);
        assert_eq!(kept, Some("before"), "{why}");
        let kept_list = machine.files.get(LIST).map(String::as_str);
        assert_eq!(kept_list, Some("apps"), "{why}");
        for word in ["was not saved", why] {
            assert!(machine.said.contains(word), "{word}: {}", machine.said);
        }
    }
    Ok(())
}

#[test]
fn a_full_disk_leaves_the_settings_that_were_saved_before() -> Check {
    let (mut machine, _) = as_deployed(SET)?;
    let files = machine.files.clone();
    for part in ["settings-as-deployed", "applications-as-deployed"] {
        machine.full = Some(part);
        machine.said.clear();
        typed(&mut machine, "cloudflare backup")?;
        assert_eq!(machine.files, files, "{part}");
        assert!(machine.said.contains("was not saved"), "{}", machine.said);
    }
    machine.full = None;
    if let Some(main) = machine.workers.get_mut(MAIN) {
        main.variables
            .retain(|name, _| !name.starts_with("IDENT_CLIENTS"));
    }
    typed(&mut machine, "cloudflare backup")?;
    assert!(!machine.files.contains_key(LIST));
    assert_ne!(machine.files.get(SETTINGS), files.get(SETTINGS));
    Ok(())
}

#[test]
fn a_call_that_failed_is_told_and_is_no_missing_note_or_worker() -> Check {
    for (note, call, word) in [
        (true, "latest.json", "Which backup is the last"),
        (false, "/deployments", "What is deployed could not be read"),
    ] {
        let mut machine = stored()?;
        if !note {
            machine.objects.remove("latest.json");
        }
        let files = machine.files.clone();
        machine.broken = (1, call, NO_RIGHT);
        let why = no(&mut machine, "cloudflare backup --night 2026-12-25");
        assert!(why.contains(word), "{why}");
        assert_eq!(machine.files, files);
    }
    Ok(())
}
