use std::collections::BTreeSet;

use ident_base::{Secret, UnixTime, b64url_decode, b64url_encode};
use ident_host::{
    DEPLOY_KEY, KeyInfo, LatestBackup, Left, Order, Received, Reply, Rewrapped, operator_key,
};
use serde::Deserialize;
use serde_json::from_str;

use super::requests::{TOKEN, good};
use super::{Answer, FOLDER, Fake, HASHER, KEK, KEYS, MAIN, PEPPER, Stop, founded, hashed, listed};
use crate::deploy::keys_file::mark;
use crate::deploy::operate::{Operation, operate};
use crate::entropy::source;
use crate::operator::{ANSWER_QUEUE, QUESTION_KEY};

type Check = Result<(), String>;

const NOW: u64 = 1_798_500_000;
const DAY: u64 = 86_400;
const KEK_2: &str = "IDENT_KEK_2";
const PEPPER_2: &str = "IDENT_PEPPER_2";
const KEYS_2: &str = "h/ident-backup/id.example.org/keys-2.age";
const LINK: &str = "/link#AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

#[derive(Default)]
pub(super) struct Running {
    pub(super) pulls: bool,
    waiting: Vec<(String, u64)>,
    orders: Vec<Order>,
    keys: Vec<KeyInfo>,
    sealed: [Vec<u32>; 2],
    passwords: Vec<u32>,
    since: Option<([u32; 2], u64)>,
    unread: u32,
    shut: u32,
    slow: u64,
    rival: bool,
    /// Without them it is a version that does not know the question.
    admins: Option<Vec<&'static str>>,
    backup: Option<LatestBackup>,
    deaf: bool,
    /// What the deployment says of an administrator.
    pub(super) administered: Option<Reply>,
    /// How many questions of a deploy the version before the new one drops.
    pub(super) drops: usize,
    pub(super) questions: usize,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Body {
    body: String,
    content_type: String,
    acks: Vec<Ack>,
}

#[derive(Deserialize)]
struct Ack {
    lease_id: String,
}

impl Fake {
    pub(super) fn queue(&self, name: &str) -> String {
        let pulls = self.running.pulls && name == ANSWER_QUEUE;
        let mut consumers = Vec::new();
        if pulls {
            consumers.push(r#"{"type":"http_pull","consumer_id":"pull"}"#.to_owned());
        }
        if let Some((worker, _)) = self.readers.get(name).and_then(|one| one.split_once(' ')) {
            let key = self.names_reader.unwrap_or("script_name");
            let kind = if worker == "http_pull" {
                worker
            } else {
                "worker"
            };
            consumers.push(format!(
                r#"{{"type":"{kind}","consumer_id":"of-{name}","{key}":"{worker}"}}"#
            ));
        }
        let consumers = listed(consumers.into_iter());
        format!(r#"{{"queue_id":"id-{name}","queue_name":"{name}","consumers":{consumers}}}"#)
    }

    pub(super) fn posted(&mut self, path: &str, body: &str) -> Option<Answer> {
        let body: Body = from_str(body).ok()?;
        match path.strip_prefix("accounts/a1/queues/")? {
            "id-operator-commands/messages" => {
                assert_eq!(body.content_type, "text");
                let sealed = b64url_decode(&body.body).unwrap_or_default();
                let deaf = self.running.deaf;
                if let Some(reply) = self.serve(&sealed).filter(|_| !deaf) {
                    let message = (b64url_encode(&reply), self.now * 1_000);
                    self.running.waiting.push(message);
                }
                Some(good("{}"))
            }
            "id-operator-answers/messages/pull" if self.running.pulls => {
                let all = self.running.waiting.iter().enumerate();
                let messages = listed(all.map(|(at, (body, time))| {
                    format!(r#"{{"body":"{body}","id":"m","timestamp_ms":{time},"attempts":1,"lease_id":"{at}"}}"#)
                }));
                Some(good(&format!(r#"{{"messages":{messages}}}"#)))
            }
            "id-operator-answers/messages/ack" => {
                let acks = body.acks.iter();
                let done: BTreeSet<usize> =
                    acks.filter_map(|one| one.lease_id.parse().ok()).collect();
                for at in done.iter().rev() {
                    self.running.waiting.remove(*at);
                }
                Some(good(&format!(
                    r#"{{"ackCount":{},"retryCount":0}}"#,
                    done.len()
                )))
            }
            _ => None,
        }
    }

    pub(super) fn rival(&mut self) {
        if let Some(main) = self.workers.get_mut(MAIN).filter(|_| self.running.rival) {
            main.secrets.insert(KEK_2.to_owned(), "z".repeat(42) + "w");
        }
    }

    fn held(&self, worker: &str, prefix: &str) -> Vec<u32> {
        let held = self.workers.get(worker).map(|one| one.secrets.keys());
        held.into_iter()
            .flatten()
            .filter_map(|name| name.strip_prefix(prefix)?.parse().ok())
            .collect()
    }

    fn question(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        self.running.questions += 1;
        if self.running.questions <= self.running.drops {
            return None;
        }
        let key = self.secret(MAIN, QUESTION_KEY)?;
        let key = Secret::from_b64url(key).ok()?;
        let received = Received::open(sealed, &key)?;
        assert_eq!(received.order(), Some(&Order::Administrator));
        let reply = self.running.administered.as_ref()?;
        let now = UnixTime::new(self.now);
        received.answered(reply, DEPLOY_KEY, &key, now, &mut source())
    }

    fn serve(&mut self, sealed: &[u8]) -> Option<Vec<u8>> {
        if sealed.starts_with(&DEPLOY_KEY.to_be_bytes()) {
            return self.question(sealed);
        }
        let keks = self.held(MAIN, "IDENT_KEK_");
        let kek = *keks.last()?;
        let secret = self.secret(MAIN, &format!("IDENT_KEK_{kek}"))?;
        let raw: [u8; 32] = b64url_decode(secret).ok()?.try_into().ok()?;
        let key = operator_key(&Secret::new(raw))?;
        let received = Received::open(sealed, &key)?;
        let order = received.order()?.clone();
        self.running.orders.push(order.clone());
        let reply = match order {
            Order::Keys => Reply::Keys(self.running.keys.clone()),
            Order::Link { username } => match username.as_str() {
                "ada" | "ada-lovelace" => Reply::Link(LINK.to_owned().into()),
                "bob" => Reply::Forbidden,
                _ => Reply::Missing,
            },
            Order::Replace { kids, leaked } => {
                let keys = &mut self.running.keys;
                keys.retain(|key| !leaked || !kids.contains(&key.kid));
                Reply::Keys(keys.clone())
            }
            Order::Rewrap { page } => {
                self.now += self.running.slow;
                Reply::Rewrapped(self.rewrap(kek, &keks, page))
            }
            Order::Backup => match self.running.backup.clone() {
                Some(latest) => {
                    self.now += self.running.slow;
                    self.objects.insert(latest.name.clone(), "rows".into());
                    Reply::Backup(latest)
                }
                None => Reply::NoBackup("Storage".to_owned()),
            },
            Order::Administrator => return None,
            Order::Administrators => match &self.running.admins {
                Some(names) => {
                    let names = names.iter().map(|name| (*name).to_owned());
                    Reply::Administrators(names.collect())
                }
                None => Reply::Unknown,
            },
        };
        let now = UnixTime::new(self.now);
        received.answered(&reply, kek, &key, now, &mut source())
    }

    fn rewrap(&mut self, kek: u32, keks: &[u32], page: u32) -> Rewrapped {
        let main = self.workers.get(MAIN).cloned().unwrap_or_default();
        let given = main.variables.get("IDENT_PEPPERS").cloned();
        let given = given.unwrap_or_default();
        let pepper = given.rsplit(',').next().unwrap_or_default();
        let pepper = pepper.parse().unwrap_or_default();
        let newest = [kek, pepper];
        let since = self.running.since.filter(|(held, _)| *held == newest);
        let (_, since) = *self
            .running
            .since
            .insert(since.unwrap_or((newest, self.now)));
        let mut out = Rewrapped {
            kek,
            older_kek: keks.iter().copied().find(|one| *one != kek),
            pepper,
            kek_clear_at: since + 90_000,
            pepper_clear_at: since + 90_000,
            next: (page == 0).then_some(1),
            ..Rewrapped::default()
        };
        let [first, second] = &mut self.running.sealed;
        let accounts = if page == 0 { first } else { second };
        for version in accounts.iter_mut().filter(|version| **version != kek) {
            *version = kek;
            out.accounts.moved += 1;
        }
        if page == 0 {
            return out;
        }
        out.accounts.unread = self.running.unread;
        out.accounts.shut = self.running.shut;
        if self.running.shut > 0 {
            out.people.push(("carol".to_owned(), Left::Shut));
        }
        for version in self.running.passwords.iter().filter(|one| **one != pepper) {
            *out.peppers.entry(*version).or_default() += 1;
            out.people.push(("dave".to_owned(), Left::Password));
        }
        out
    }
}

fn info(kid: &str, id_token: bool) -> KeyInfo {
    KeyInfo {
        kid: kid.to_owned(),
        alg: "ES256".to_owned(),
        id_token,
        signs_from: NOW - DAY,
        leaves: None,
    }
}

pub(super) fn used() -> Result<Fake, String> {
    let mut machine = founded()?;
    machine.now = NOW;
    machine.running.keys = vec![info("one", true), info("two", false)];
    machine.running.sealed = [vec![1, 1], vec![1]];
    machine.running.passwords = vec![1];
    Ok(machine)
}

fn ask(machine: &mut Fake, line: &str, answers: &[&'static str]) -> Check {
    machine.changes.clear();
    machine.said.clear();
    machine.arguments.clear();
    machine.answers = answers.to_vec();
    let mut args = line.split_whitespace().map(str::to_owned);
    let name = args.next().unwrap_or_default();
    operate(machine, "t", &Operation::parse(&name, args)?)
}

fn no(machine: &mut Fake, line: &str, answers: &[&'static str]) -> String {
    ask(machine, line, answers).err().unwrap_or_default()
}

#[test]
fn a_link_is_shown_once_to_the_operator_alone() -> Check {
    let mut machine = used()?;
    let other = b64url_encode(&[7; 40]);
    machine.running.waiting = vec![(other.clone(), NOW * 1_000), (other.clone(), 0)];
    ask(&mut machine, "link", &["ada-lovelace"])?;
    let whole = format!("https://id.example.org{LINK}");
    assert_eq!(machine.said.matches(&whole).count(), 1, "{}", machine.said);
    assert!(machine.said.contains("2026-12-29"), "{}", machine.said);
    assert_eq!(
        machine.changes,
        ["POST queues/id-operator-answers/consumers"]
    );
    assert_eq!(machine.running.waiting, [(other, NOW * 1_000)]);
    let files = machine.files.values().cloned().collect::<String>();
    let kept = format!("{}{files}", machine.arguments);
    // a shorter name comes up in the sealed text by chance
    let paper = machine.paper.as_str();
    for hidden in ["ada-lovelace", "/link#", "cloudflare-token", paper] {
        assert!(!kept.contains(hidden), "{hidden}: {kept}");
    }
    assert!(!machine.said.contains("cloudflare-token"));
    ask(&mut machine, "link", &["ada"])?;
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    Ok(())
}

#[test]
fn an_administrator_is_chosen_from_the_list_or_named() -> Check {
    for (admins, typed, chosen) in [
        (Some(vec!["carol", "ada"]), "2", "ada"),
        (Some(vec!["carol", "ada"]), "carol", "carol"),
        (Some(vec!["carol", "ada"]), "dave", "dave"),
        (Some(vec!["carol", "ada"]), "3", "3"),
        (Some(vec!["carol", "ada"]), "0", "0"),
        (Some(vec!["ada", "1"]), "1", "1"),
        (None, "ada", "ada"),
        (None, "1", "1"),
    ] {
        let mut machine = used()?;
        machine.running.admins = admins.clone();
        let done = ask(&mut machine, "link", &[typed]);
        let refused = done.err().unwrap_or_default();
        let missing = refused.contains("knows nothing of that name");
        assert_eq!(missing, chosen != "ada", "{typed}: {refused}");
        let username = chosen.to_owned();
        let want = Order::Link { username };
        assert_eq!(machine.running.orders.last(), Some(&want), "{typed}");
        for (at, name) in (1..).zip(admins.into_iter().flatten()) {
            assert!(machine.said.contains(&format!("\n  {at}  {name}\n")));
        }
    }
    Ok(())
}

#[test]
fn a_backup_is_made_now_and_the_one_that_was_made_is_copied() -> Check {
    let mut machine = used()?;
    machine
        .objects
        .insert("latest.json".to_owned(), "{}".into());
    machine.running.backup = Some(LatestBackup {
        address: "https://id.example.org".to_owned(),
        recipient: machine.recipient(),
        name: "nightly/2026-12-28-232003.age".to_owned(),
        time: NOW + 3,
        bytes: 4,
        sha256: hashed("rows"),
        kek: 1,
        mac: String::new(),
    });
    machine.running.slow = 600;
    ask(&mut machine, "backup --now", &[])?;
    let copy = format!("{FOLDER}/backup-2026-12-28-232003.age");
    assert_eq!(machine.files.get(&copy).map(String::as_str), Some("rows"));
    assert!(machine.said.contains(&format!("Done: {copy}")));
    let set = format!("{FOLDER}/settings-as-deployed.json");
    assert!(machine.files.contains_key(&set), "{}", machine.said);
    assert_eq!(machine.running.orders, [Order::Keys, Order::Backup]);

    machine.running.backup = None;
    let why = no(&mut machine, "backup --now", &[]);
    assert!(why.contains("made no backup: Storage"), "{why}");
    let why = no(&mut machine, "backup", &[]);
    assert!(why.contains("latest.json"), "{why}");
    assert_eq!(machine.running.orders.len(), 4);
    Ok(())
}

#[test]
fn every_command_works_without_made_by_and_a_list_of_administrators() -> Check {
    let mut machine = used()?;
    let main = machine.workers.get_mut(MAIN).ok_or("no Worker")?;
    main.variables.remove("MADE_BY");
    assert_eq!(machine.running.admins, None);
    let name = "nightly/2026-12-28-232003.age";
    let note = LatestBackup {
        address: "https://id.example.org".to_owned(),
        recipient: machine.recipient(),
        name: name.to_owned(),
        time: NOW + 3,
        bytes: 4,
        sha256: hashed("rows"),
        kek: 1,
        mac: String::new(),
    };
    let text = serde_json::to_string(&note).map_err(|e| e.to_string())?;
    machine
        .objects
        .insert("latest.json".to_owned(), text.into());
    machine.running.backup = Some(note);
    for (line, answers, word) in [
        ("backup --now", &[][..], "settings-as-deployed.json"),
        ("backup --list", &[], "2026-12-28-232003"),
        (
            "backup --night 2026-12-28-232003",
            &[],
            "settings-as-deployed.json",
        ),
        ("link", &["ada"], LINK),
        (
            "replace-key --leaked",
            &["1", "y"],
            "The signing keys are now",
        ),
        ("rotate kek", &["y", "y"], "2026-12-30"),
        ("status", &[], "rotate kek"),
        ("rotate pepper", &["y", "y", "y"], "rotate pepper"),
    ] {
        ask(&mut machine, line, answers).map_err(|why| format!("{line}: {why}"))?;
        assert!(machine.said.contains(word), "{line}: {}", machine.said);
    }
    Ok(())
}

#[test]
fn what_cannot_be_asked_changes_nothing() -> Check {
    fn main(machine: &mut Fake) -> &mut super::Worker {
        machine.workers.entry(MAIN.to_owned()).or_default()
    }
    type Case = (&'static str, fn(&mut Fake), &'static str, &'static str);
    let cases: [Case; 9] = [
        ("link", |machine| machine.alone = true, "at a terminal", ""),
        ("link", |_| {}, "nothing of that name", "eve"),
        ("link", |_| {}, "not an administrator", "bob"),
        ("link", |_| {}, "Stopped", ""),
        (
            "link",
            |machine| machine.files.retain(|path, _| !path.starts_with(FOLDER)),
            "not the folder",
            "",
        ),
        (
            "rotate kek",
            |machine| {
                let secrets = &mut main(machine).secrets;
                secrets.insert("IDENT_KEK_7".to_owned(), String::new());
            },
            "none of the keys files",
            "y",
        ),
        ("replace-key --leaked", |_| {}, "no number", "3"),
        ("rotate pepper", |_| {}, "Nothing was changed", "n"),
        (
            "link",
            |machine| {
                let variables = &mut main(machine).variables;
                variables.insert("IDENT_RESTORE".to_owned(), "x".to_owned());
            },
            "A restore into",
            "",
        ),
    ];
    for (line, change, word, typed) in cases {
        let mut machine = used()?;
        machine.running.pulls = true;
        change(&mut machine);
        let before = machine.workers.clone();
        let why = no(&mut machine, line, &[typed]);
        assert!(why.contains(word), "{word}: {why}");
        assert!(why.contains("Nothing was changed"), "{why}");
        assert!(machine.changes.is_empty(), "{:?}", machine.changes);
        assert_eq!(machine.workers, before);
        let mut asked = machine.running.orders.iter();
        assert!(!asked.any(|order| matches!(order, Order::Replace { .. })));
    }
    for line in ["rotate", "rotate all", "link ada", "rotate kek --leaked"] {
        assert!(!no(&mut used()?, line, &[]).is_empty(), "{line}");
    }
    Ok(())
}

#[test]
fn a_deployment_that_is_silent_is_not_waited_for_without_end() -> Check {
    let mut machine = used()?;
    machine.running.deaf = true;
    let why = no(&mut machine, "link", &["ada"]);
    assert!(why.contains("not known whether"), "{why}");
    let waited = machine.now - NOW;
    assert!((180..240).contains(&waited), "{waited}");
    Ok(())
}

#[test]
fn a_call_that_fails_on_the_way_does_not_hide_what_the_deployment_did() -> Check {
    const BROKEN: &str = "{\"success\":false,\"errors\":[{\"code\":10001,\"message\":\"try later\"}],\"result\":null}\n500";
    for lost in ["\n000", BROKEN] {
        let mut machine = used()?;
        machine.broken = (4, "/messages", lost);
        ask(&mut machine, "link", &["ada"])?;
        assert!(machine.said.contains(LINK), "{}", machine.said);
    }
    for (lost, word) in [
        (BROKEN, "try later"),
        (BROKEN, "not known whether"),
        ("{}\n403", "was not asked"),
    ] {
        let mut machine = used()?;
        machine.broken = (usize::MAX, "/messages", lost);
        let why = no(&mut machine, "link", &["ada"]);
        assert!(why.contains(word), "{word}: {why}");
    }
    Ok(())
}

#[test]
fn the_keys_that_were_chosen_are_replaced_and_no_other() -> Check {
    let mut machine = used()?;
    for (line, typed, kid, leaked) in [
        ("replace-key --leaked", "2", "two", true),
        ("replace-key", "all", "one", false),
    ] {
        ask(&mut machine, line, &[typed, "y"])?;
        let kids = vec![kid.to_owned()];
        let want = Order::Replace { kids, leaked };
        assert_eq!(machine.running.orders.last(), Some(&want));
        assert_eq!(machine.said.contains("restore"), leaked);
    }
    Ok(())
}

fn names(machine: &Fake, worker: &str) -> Vec<String> {
    let held = machine.workers.get(worker).map(|one| one.secrets.keys());
    let held = held.into_iter().flatten().cloned();
    held.filter(|name| !name.contains("DIGEST")).collect()
}

#[test]
fn a_key_encryption_key_is_replaced_and_the_old_one_goes_after_the_wait() -> Check {
    let mut machine = used()?;
    let why = no(&mut machine, "rotate kek", &["y", "n"]);
    assert!(why.contains("as it was"), "{why}");
    let text = machine.unsealed(KEYS_2).unwrap_or_default();
    for name in [KEK, KEK_2, PEPPER] {
        assert!(text.contains(&format!("\n{name} ")), "{name}");
    }
    assert_eq!(names(&machine, MAIN), [KEK]);

    ask(&mut machine, "rotate kek", &["y"])?;
    assert_eq!(
        machine.changes,
        ["PUT workers/scripts/ident/secrets IDENT_KEK_2"]
    );
    assert!(!machine.files.contains_key(&format!("{FOLDER}/keys-3.age")));
    assert_eq!(machine.running.sealed, [vec![2, 2], vec![2]]);
    assert!(machine.said.contains("2026-12-30"), "{}", machine.said);

    machine.now += DAY;
    machine.running.slow = 3_600;
    ask(&mut machine, "rotate kek", &["y"])?;
    assert!(machine.now > NOW + 90_000);
    machine.running.slow = 0;
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);

    machine.now += DAY;
    machine.running.unread = 1;
    let why = no(&mut machine, "rotate kek", &["y"]);
    assert!(why.contains("could not be looked at"), "{why}");
    machine.running.unread = 0;

    machine.running.sealed = [vec![2, 2], vec![2, 1]];
    machine.running.orders.clear();
    ask(&mut machine, "rotate kek", &["y"])?;
    let walks = machine.running.orders.iter();
    let walks = walks.filter(|order| matches!(order, Order::Rewrap { page: 0 }));
    assert_eq!(walks.count(), 2);
    assert_eq!(
        machine.changes,
        ["DELETE workers/scripts/ident/secrets/IDENT_KEK_1"]
    );
    assert_eq!(names(&machine, MAIN), [KEK_2]);
    assert!(machine.files.contains_key(KEYS));
    ask(&mut machine, "link", &["ada"])
}

#[test]
fn a_new_keys_file_that_does_not_open_again_is_not_kept() -> Check {
    let mut machine = used()?;
    machine.spoils = true;
    let files = machine.files.clone();
    let why = no(&mut machine, "rotate kek", &["y", "y"]);
    assert!(why.contains("does not open again"), "{why}");
    assert_eq!(machine.files, files);
    Ok(())
}

#[test]
fn a_key_of_another_computer_that_arrives_just_after_is_seen_before_anything_is_sealed() -> Check {
    let mut machine = used()?;
    machine.running.pulls = true;
    machine.running.rival = true;
    let why = no(&mut machine, "rotate kek", &["y", "y"]);
    assert!(why.contains("finish the rotation there"), "{why}");
    assert_eq!(machine.running.sealed, [vec![1, 1], vec![1]]);
    assert_eq!(
        machine.changes,
        ["PUT workers/scripts/ident/secrets IDENT_KEK_2"]
    );
    assert_eq!(names(&machine, MAIN), [KEK, KEK_2]);
    let why = no(&mut machine, "rotate kek", &["y", "y"]);
    assert!(why.contains("another computer"), "{why}");
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    Ok(())
}

#[test]
fn the_old_key_stays_while_something_opens_with_neither() -> Check {
    let mut machine = used()?;
    ask(&mut machine, "rotate kek", &["y", "y"])?;
    machine.now += 2 * DAY;
    machine.running.shut = 1;
    let why = no(&mut machine, "rotate kek", &["y"]);
    assert!(why.contains("the old one stays"), "{why}");
    assert!(why.contains("carol"), "{why}");
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    Ok(())
}

#[test]
fn a_pepper_is_replaced_and_the_old_one_stays_while_a_password_needs_it() -> Check {
    let asked = |machine: &Fake| {
        let main = machine.workers.get(MAIN).cloned().unwrap_or_default();
        main.variables.get("IDENT_PEPPERS").cloned()
    };
    let mut machine = used()?;
    ask(&mut machine, "rotate pepper", &["y", "y", "y"])?;
    assert_eq!(names(&machine, HASHER), [PEPPER, PEPPER_2]);
    assert_eq!(asked(&machine).as_deref(), Some("1,2"));
    let put = "PATCH workers/scripts/ident-hasher/secrets-bulk";
    let puts = machine.changes.iter().position(|call| call == put);
    let main = |call: &String| call == "PUT workers/scripts/ident";
    let main = machine.changes.iter().position(main);
    assert!(puts.is_some() && puts < main, "{:?}", machine.changes);
    assert!(machine.said.contains("dave"), "{}", machine.said);

    machine.now += 2 * DAY;
    ask(&mut machine, "rotate pepper", &["y"])?;
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);

    machine.running.passwords = vec![2];
    machine.commit = Some("b2");
    let why = no(&mut machine, "rotate pepper", &["y"]);
    assert!(why.contains("Not deployed"), "{why}");
    assert!(machine.said.contains("commit b2"), "{}", machine.said);
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    ask(&mut machine, "rotate pepper", &["y", "y"])?;
    assert_eq!(asked(&machine).as_deref(), Some("2"));
    let deleted = "PATCH workers/scripts/ident-hasher/secrets-bulk";
    assert_eq!(machine.changes.last().map(String::as_str), Some(deleted));
    assert_eq!(names(&machine, HASHER), [PEPPER_2]);
    Ok(())
}

#[test]
fn the_deploy_in_a_rotation_goes_on_with_the_token_that_was_typed() -> Check {
    let mut machine = used()?;
    machine.token = None;
    ask(&mut machine, "rotate pepper", &[TOKEN, "y", "y", "y"])?;
    let deployed = machine
        .changes
        .iter()
        .any(|call| call == "PUT workers/scripts/ident");
    assert!(deployed, "{:?}", machine.changes);
    assert_eq!(machine.said.matches("API token").count(), 1);
    assert!(!machine.said.contains(TOKEN), "{}", machine.said);
    Ok(())
}

fn elsewhere(machine: &mut Fake) -> Option<()> {
    let pepper = "z".repeat(43);
    let worker = machine.workers.get_mut(HASHER)?;
    worker.marks.insert(mark(2, &pepper)?);
    worker.secrets.insert(PEPPER_2.to_owned(), pepper);
    Some(())
}

#[test]
fn a_pepper_that_another_computer_made_is_never_taken_for_the_one_in_the_folder() -> Check {
    let mut machine = used()?;
    no(&mut machine, "rotate pepper", &["y", "n"]);
    elsewhere(&mut machine).ok_or("no hashing Worker")?;
    let main = machine.workers.entry(MAIN.to_owned()).or_default();
    main.variables
        .insert("IDENT_PEPPERS".to_owned(), "1,2".to_owned());
    machine.running.passwords = vec![2];
    machine.now += 2 * DAY;
    let before = machine.workers.clone();
    let why = no(&mut machine, "rotate pepper", &["y", "y", "y"]);
    assert!(why.contains("another computer made it"), "{why}");
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    assert_eq!(machine.workers, before);
    ask(&mut machine, "replace-key --leaked", &["1", "y"])?;
    assert!(machine.said.contains("another computer made it"));

    if let Some(worker) = machine.workers.get_mut(HASHER) {
        worker.marks.retain(|name| !name.starts_with("PEPPER_2_"));
    }
    let why = no(&mut machine, "rotate pepper", &["y", "y", "y"]);
    assert!(why.contains("both peppers stay"), "{why}");
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    Ok(())
}

#[test]
fn two_computers_that_upload_a_pepper_at_once_both_stop() -> Check {
    let mut machine = used()?;
    ask(&mut machine, "rotate pepper", &["y", "y", "y"])?;
    let own = machine.secret(HASHER, PEPPER_2).cloned();
    elsewhere(&mut machine).ok_or("no hashing Worker")?;
    if let (Some(worker), Some(own)) = (machine.workers.get_mut(HASHER), own) {
        worker.secrets.insert(PEPPER_2.to_owned(), own);
    }
    machine.running.passwords = vec![2];
    machine.now += 2 * DAY;
    let why = no(&mut machine, "rotate pepper", &["y", "y", "y"]);
    assert!(why.contains("another computer made it"), "{why}");
    assert_eq!(names(&machine, HASHER), [PEPPER, PEPPER_2]);
    Ok(())
}

#[test]
fn a_deployment_whose_first_pepper_has_no_mark_is_rotated() -> Check {
    let mut machine = used()?;
    if let Some(worker) = machine.workers.get_mut(HASHER) {
        worker.marks.clear();
    }
    machine.running.passwords = vec![2];
    ask(&mut machine, "rotate pepper", &["y", "y", "y"])?;
    machine.now += 2 * DAY;
    ask(&mut machine, "rotate pepper", &["y", "y"])?;
    assert_eq!(names(&machine, HASHER), [PEPPER_2]);
    let marks = machine.workers.get(HASHER).map(|one| one.marks.len());
    assert_eq!(marks, Some(1));
    Ok(())
}

#[test]
fn a_restored_deployment_in_the_middle_of_an_old_rotation_ends_that_first() -> Check {
    let mut machine = used()?;
    ask(&mut machine, "rotate kek", &["y", "y"])?;
    let middle = machine.workers.clone();
    machine.now += 2 * DAY;
    ask(&mut machine, "rotate kek", &["y"])?;
    ask(&mut machine, "rotate kek", &["y", "y"])?;
    assert_eq!(names(&machine, MAIN), [KEK_2, "IDENT_KEK_3"]);
    machine.workers = middle;
    machine.now += 2 * DAY;
    ask(&mut machine, "rotate kek", &[])?;
    machine.now += 2 * DAY;
    ask(&mut machine, "rotate kek", &["y"])?;
    assert_eq!(names(&machine, MAIN), [KEK_2]);
    ask(&mut machine, "rotate kek", &["y"])?;
    assert_eq!(
        machine.changes,
        ["PUT workers/scripts/ident/secrets IDENT_KEK_3"]
    );
    Ok(())
}

#[test]
fn a_rotation_that_stopped_anywhere_is_finished_by_the_same_command() -> Check {
    for (line, worker, new) in [
        ("rotate kek", MAIN, KEK_2),
        ("rotate pepper", HASHER, PEPPER_2),
    ] {
        for stop in (0..15).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
            let mut machine = used()?;
            machine.running.pulls = true;
            machine.running.passwords = vec![2];
            for (stop, later) in [(Some(stop), 0), (None, 2 * DAY), (Some(stop), 0), (None, 0)] {
                if names(&machine, worker) == [new] {
                    break;
                }
                machine.stop = stop;
                let done = ask(&mut machine, line, &["y", "y", "y"]);
                if let (true, Err(why)) = (names(&machine, worker) == [new], &done) {
                    assert!(why.contains("gone already"), "{line} {stop:?}: {why}");
                }
                if stop.is_none() {
                    done?;
                }
                machine.now += later;
            }
            assert_eq!(names(&machine, worker), [new], "{line} {stop:?}");
            let more = format!("{FOLDER}/keys-3.age");
            assert!(!machine.files.contains_key(&more), "{line} {stop:?}");
        }
    }
    Ok(())
}
