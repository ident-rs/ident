//! Cloudflare takes a change here as its published description has it. What it says to a domain that a DNS record has is not in that.

use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use serde_json::from_str;

use super::requests::{BUILT, Request, TOKEN, good, missing, refusal};
use super::{
    Answer, BUILT_JSON, FIRST, Fake, HASHER, MAIN, Members, QUEUES, Stop, Variables, Worker,
    answer, asked, deploy, founded, led, refused, run, sent, settled,
};
use crate::deploy::cloudflare::Account;
use crate::deploy::cloudflare::upload::{Own, Upload};

type Check = Result<(), String>;

/// A queue, what else reads it, and how a refusal names both.
pub(super) const OTHERS: [[&str; 3]; 3] = [
    [
        "logout-notices",
        "shop {}",
        "The queue logout-notices of your account is read by the Worker shop,",
    ],
    [
        "operator-answers",
        "shop {}",
        "The queue operator-answers of your account is read by the Worker shop,",
    ],
    [
        "ident-followups",
        "http_pull {}",
        "The queue ident-followups of your account is read by a consumer of the type http_pull,",
    ],
];

/// What a dry run of Wrangler 4.177.0 wrote, cut to what those two files hold, with this test's sender and bucket.
const SENT: &str = include_str!("../../../tests/golden/worker.metadata.json");
const SENT_HASHER: &str = include_str!("../../../tests/golden/worker-hasher.metadata.json");

#[derive(Deserialize)]
struct Metadata {
    main_module: String,
    bindings: Vec<Binding>,
    #[serde(default)]
    keep_bindings: Vec<String>,
}

#[derive(Deserialize)]
struct Binding {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    text: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Secret {
    #[serde(rename = "type")]
    kind: String,
    name: String,
    text: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Secrets {
    secrets: BTreeMap<String, Option<Secret>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Subdomain {
    enabled: bool,
    previews_enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cron {
    cron: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Queue {
    queue_name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bucket {
    name: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Purge {
    delete_messages_permanently: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reader {
    #[serde(rename = "type")]
    kind: String,
    script_name: Option<String>,
    settings: Option<Members>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Domain {
    hostname: String,
    service: String,
    override_existing_origin: bool,
    override_existing_dns_record: bool,
}

impl Fake {
    /// `None` for a change that is not known, or whose form is wrong.
    pub(super) fn changed(
        &mut self,
        method: &str,
        path: &str,
        body: &str,
        request: &Request,
    ) -> Option<Answer> {
        let parts = &request.parts;
        if path.starts_with("zones/") {
            return self.mail_changed(method, path, body);
        }
        let path = path.strip_prefix("accounts/a1/")?;
        let named = match (method, path) {
            ("POST", "queues") => from_str::<Queue>(body).ok()?.queue_name,
            ("POST", "r2/buckets") => from_str::<Bucket>(body).ok()?.name,
            ("PUT", "workers/domains") => from_str::<Domain>(body).ok()?.hostname,
            ("PUT", secret) if secret.ends_with("/secrets") => from_str::<Secret>(body).ok()?.name,
            _ => String::new(),
        };
        let short = path.strip_suffix("?bindings_inherit=strict");
        let at = self.changes.len();
        let call = format!("{method} {} {named}", short.unwrap_or(path));
        self.changes.push(call.trim_end().to_owned());
        let lost = Answer {
            ok: false,
            out: b"\n000".to_vec(),
            err: "curl: (52) Empty reply from server".to_owned(),
        };
        if matches!(self.stop, Some(Stop::Before(stop)) if stop == at) {
            return Some(lost);
        }
        let said = match short {
            Some(path) => self.uploaded(method, path, body, parts)?,
            None if parts.is_empty() => {
                match path.strip_prefix("r2/buckets/sign-in-backups/objects/") {
                    Some(name) => self.filled(method, name, request)?,
                    None => self.set(method, path, body)?,
                }
            }
            None => return None,
        };
        let after = matches!(self.stop, Some(Stop::After(stop)) if stop == at);
        Some(if after { lost } else { said })
    }

    fn filled(&mut self, method: &str, name: &str, request: &Request) -> Option<Answer> {
        assert!(self.bucket, "{name}");
        match method {
            "PUT" => {
                let sent = self.passing.get(request.option("upload-file"))?.clone();
                self.objects.insert(name.to_owned(), sent);
            }
            "DELETE" if self.objects.remove(name).is_none() => {
                return Some(missing(10_007, "The specified key does not exist."));
            }
            "DELETE" => {}
            _ => return None,
        }
        Some(good(&format!(r#"{{"key":"{name}"}}"#)))
    }

    fn uploaded(
        &mut self,
        method: &str,
        path: &str,
        body: &str,
        parts: &[(String, String)],
    ) -> Option<Answer> {
        let name = path.strip_prefix("workers/scripts/")?;
        assert_eq!((method, [MAIN, HASHER].contains(&name)), ("PUT", true));
        let metadata: Metadata = from_str(body).ok()?;
        let files: Option<BTreeSet<_>> = parts
            .iter()
            .skip(1)
            .map(|(part, value)| {
                let (path, more) = value.strip_prefix("@\"")?.split_once("\";type=")?;
                let (kind, file) = more.split_once(";filename=")?;
                let wasm = part.ends_with(".wasm") && kind == "application/wasm";
                let script = !part.ends_with(".wasm") && kind == "application/javascript+module";
                let whole = (wasm || script) && file == part && self.files.contains_key(path);
                whole.then(|| path.rsplit('/').next().unwrap_or_default())
            })
            .collect();
        let files = files?;
        assert!(files.contains(metadata.main_module.as_str()), "{files:?}");
        assert!(files.contains("index_bg.wasm") && !files.contains("deploy.json"));

        let before = self.workers.remove(name).unwrap_or_default();
        let mut worker = Worker {
            open: before.open,
            crons: before.crons,
            ..Worker::default()
        };
        if metadata
            .keep_bindings
            .iter()
            .any(|one| one == "secret_text")
        {
            worker.secrets = before.secrets;
            worker.marks = before.marks;
        }
        let mut given = Variables::new();
        for one in metadata.bindings {
            match (one.kind.as_str(), one.text) {
                ("plain_text", Some(text)) => drop(worker.variables.insert(one.name, text)),
                ("secret_text", Some(text)) => drop(given.insert(one.name, text)),
                _ => drop(worker.bindings.insert((one.name, one.kind))),
            }
        }
        self.workers.insert(name.to_owned(), worker);
        self.uploads.push((name.to_owned(), body.to_owned()));
        for (secret, text) in given {
            self.give(name, secret, text)?;
        }
        Some(good(&format!(r#"{{"id":"{name}"}}"#)))
    }

    /// Every key is in a keys file before Cloudflare has it.
    fn give(&mut self, worker: &str, name: String, text: String) -> Option<()> {
        let free = ["DIGEST", "_MARK_", "_RESTORE_", "QUESTION", "ADMINISTRATOR"];
        if !free.iter().any(|one| name.contains(one)) {
            let held = self.files.keys().filter_map(|path| self.unsealed(path));
            let held: String = held.collect();
            assert!(held.contains(&format!("\n{name} {text}\n")), "{name}");
        }
        let worker = self.workers.get_mut(worker)?;
        if name.contains("_MARK_") {
            worker.marks.insert(name);
        } else {
            worker.secrets.insert(name, text);
        }
        Some(())
    }

    fn take(&mut self, worker: &str, name: &str) -> Option<()> {
        let worker = self.workers.get_mut(worker)?;
        let held = worker.secrets.remove(name).is_some() || worker.marks.remove(name);
        held.then_some(())
    }

    /// `None` for what is no Worker, domain, queue or reader of one.
    fn deleted(&mut self, parts: &[&str]) -> Option<Answer> {
        let gone = match *parts {
            ["workers", "domains", id] => {
                let host = id.strip_prefix("of-")?;
                if self.domains.remove(host).is_some() {
                    return Some(answer(true, "\n204"));
                }
                None
            }
            ["workers", "scripts", name] => {
                let (name, forced) = match name.strip_suffix("?force=true") {
                    Some(name) => (name, true),
                    None => (name, false),
                };
                if name == MAIN && !forced {
                    return Some(refusal(400, 10_064, "This Worker has Durable Objects."));
                }
                if self.workers.remove(name).is_some() {
                    return Some(answer(true, "\n200"));
                }
                None
            }
            ["queues", id, "consumers", reader] => {
                let queue = self.held_queue(id)?;
                if queue == QUEUES[3] && reader == "pull" && self.running.pulls {
                    self.running.pulls = false;
                    return Some(good("null"));
                }
                let own = reader == format!("of-{queue}");
                self.readers.remove(&queue).filter(|_| own).map(drop)
            }
            ["queues", id] => {
                let queue = self.held_queue(id)?;
                let pulled = queue == QUEUES[3] && self.running.pulls;
                if pulled || self.readers.contains_key(&queue) {
                    return Some(refusal(400, 11_005, "Queue still has a consumer."));
                }
                self.queues.retain(|one| *one != queue);
                Some(())
            }
            _ => return None,
        };
        Some(match gone {
            Some(()) => good("null"),
            None => missing(10_007, "It is not there."),
        })
    }

    fn set(&mut self, method: &str, path: &str, body: &str) -> Option<Answer> {
        let parts: Vec<_> = path.split('/').collect();
        if method == "DELETE"
            && let Some(said) = self.deleted(&parts)
        {
            return Some(said);
        }
        if let ["workers", "scripts", name, ..] = parts[..]
            && !self.workers.contains_key(name)
        {
            return Some(missing(10_007, "This Worker does not exist."));
        }
        match (method, parts.as_slice()) {
            ("POST", ["workers", "scripts", name, "subdomain"]) => {
                let set: Subdomain = from_str(body).ok()?;
                let worker = self.workers.get_mut(*name)?;
                worker.open = Some(set.enabled || set.previews_enabled);
            }
            ("PUT", ["workers", "scripts", name, "schedules"]) => {
                let all: Vec<Cron> = from_str(body).ok()?;
                let all: Vec<_> = all.into_iter().map(|one| one.cron).collect();
                self.schedules.push(all.clone());
                self.workers.get_mut(*name)?.crons = all;
            }
            ("PUT", ["workers", "scripts", worker, "secrets"]) => {
                let Secret { kind, name, text } = from_str(body).ok()?;
                (kind == "secret_text").then_some(())?;
                self.give(worker, name, text)?;
            }
            ("PATCH", ["workers", "scripts", worker, "secrets-bulk"]) => {
                let Secrets { secrets } = from_str(body).ok()?;
                (!secrets.is_empty()).then_some(())?;
                for (key, secret) in secrets {
                    let Some(Secret { kind, name, text }) = secret else {
                        self.take(worker, &key)?;
                        continue;
                    };
                    (kind == "secret_text" && name == key).then_some(())?;
                    self.give(worker, name, text)?;
                }
            }
            ("DELETE", ["workers", "scripts", worker, "secrets", name]) => {
                self.take(worker, name)?;
                return Some(good("null"));
            }
            ("PUT", ["workers", "domains"]) => {
                let wanted: Domain = from_str(body).ok()?;
                let held = self.domains.get(&wanted.hostname);
                let other = held.is_some_and(|held| *held != wanted.service);
                let record = held.is_none() && (self.record || self.dns == Some(true));
                if other && !wanted.override_existing_origin {
                    return Some(refusal(409, 100_116, "Hostname already in use."));
                }
                if record && !wanted.override_existing_dns_record {
                    return Some(missing(100_117, "Hostname already has records."));
                }
                self.domains.insert(wanted.hostname, wanted.service);
            }
            ("POST", ["queues"]) => {
                let queue: Queue = from_str(body).ok()?;
                (!self.queues.contains(&queue.queue_name)).then_some(())?;
                self.queues.push(queue.queue_name);
            }
            ("POST", ["r2", "buckets"]) => self.bucket = true,
            ("POST", ["queues", id, "purge"]) => {
                self.held_queue(id)?;
                let purge: Purge = from_str(body).ok()?;
                purge.delete_messages_permanently.then_some(())?;
            }
            (_, ["queues", id, "consumers", reader @ ..]) => {
                let queue = self.held_queue(id)?;
                let wanted: Reader = from_str(body).ok()?;
                if wanted.kind == "http_pull" {
                    (method == "POST" && queue == QUEUES[3]).then_some(())?;
                    self.running.pulls = true;
                    return Some(good("{}"));
                }
                let id = format!("of-{queue}");
                let held = self.readers.contains_key(&queue);
                match (method, reader) {
                    ("POST", []) if held => {
                        return Some(missing(11_004, "Queue already has a consumer."));
                    }
                    ("POST", []) => {}
                    ("PUT", [one]) if held && *one == id => {}
                    _ => return None,
                }
                let settings = serde_json::to_string(&wanted.settings?).ok()?;
                let reader = format!("{} {settings}", wanted.script_name?);
                self.readers.insert(queue, reader);
            }
            _ => return None,
        }
        Some(good("{}"))
    }

    fn held_queue(&self, id: &str) -> Option<String> {
        let name = id.strip_prefix("id-")?;
        self.queues.iter().find(|one| *one == name).cloned()
    }
}

fn read(text: &str) -> Result<Members, String> {
    from_str(text).map_err(|e| e.to_string())
}

#[test]
fn the_metadata_of_both_workers_is_what_wrangler_sent() -> Check {
    let mut machine = Fake::new();
    let account = Account::of(&mut machine, Some("a1"))?;
    let variables = [
        ("IDENT_MAIL_FROM", "id@example.org"),
        ("IDENT_TEST", "text with \"quotes\""),
    ];
    let variables = variables.map(|(name, text)| (name.to_owned(), text.to_owned()));
    let own = Own {
        variables: variables.into(),
        backs: true,
        restoring: false,
    };
    for (folder, worker, own, want) in [
        ("worker", MAIN, own, SENT),
        ("worker-hasher", HASHER, Own::default(), SENT_HASHER),
    ] {
        let upload = Upload::read(&mut machine, &format!("t/worker/{folder}"), worker, own)?;
        upload.send(&mut machine, &account, &Variables::new())?;
        let (_, metadata) = machine.uploads.last().ok_or("no upload")?;
        let (mut got, want) = (read(metadata)?, read(want)?);
        for (name, value) in &want {
            assert_eq!(got.remove(name).as_ref(), Some(value), "{worker}: {name}");
        }
        assert!(got.is_empty(), "{worker}: {got:?}");
    }
    Ok(())
}

#[test]
fn a_built_member_that_the_command_does_not_know_is_refused() {
    let with = |more: &str| BUILT.replacen('{', &format!("{{{more},"), 1);
    let cases = [
        (with(r#""kv_namespaces": []"#), "kv_namespaces"),
        (with(r#""name": "another""#), "not that of the built Worker"),
        (BUILT.replace("CompiledWasm", "Text"), "Text"),
        (BUILT.replace("entry.mjs", "gone.mjs"), "gone.mjs"),
        (
            BUILT.replace("\"max_retries\"", "\"dead_letter_queue\""),
            "dead_letter_queue",
        ),
    ];
    for (text, word) in cases {
        let mut machine = Fake::new();
        machine.files.insert(BUILT_JSON.to_owned(), text);
        let why = run(&mut machine, FIRST).err().unwrap_or_default();
        assert!(why.contains(word) && why.contains(BUILT_JSON), "{why}");
        assert!(machine.changes.is_empty(), "{:?}", machine.changes);
    }
}

#[test]
fn an_update_that_stops_leaves_one_whole_version_and_is_finished_by_the_same_command() -> Check {
    let flags = "--name Hearth-2 --mail-from id@example.org --yes";
    let old = {
        let mut machine = settled()?;
        machine.commit = Some("b2");
        machine
    };
    let start = || {
        let mut machine = founded()?;
        machine.workers.clone_from(&old.workers);
        machine.commit = old.commit;
        machine.paper.clone_from(&old.paper);
        machine.changes.clear();
        Ok::<_, String>(machine)
    };
    let mut whole = start()?;
    run(&mut whole, flags)?;
    let steps = whole.changes.len();
    for stop in (0..steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = start()?;
        machine.stop = Some(stop);
        let why = deploy(&mut machine, "t", &asked(flags)).err();
        let why = why.unwrap_or_default();
        assert!(why.contains("Run the same command again"), "{stop:?} {why}");
        let (now, before, after) = (sent(&machine), sent(&old), sent(&whole));
        let arrived = !matches!(stop, Stop::Before(0..=2) | Stop::After(0..=1));
        let want = if arrived { &after } else { &before };
        assert_eq!(&now, want, "{stop:?}");
        assert_eq!(machine.workers.get(HASHER), old.workers.get(HASHER));
        assert_eq!(led(&machine), led(&old), "{stop:?}");
        run(&mut machine, flags)?;
        assert_eq!(machine.workers, whole.workers, "{stop:?}");
        assert_eq!(led(&machine), led(&whole), "{stop:?}");
    }
    Ok(())
}

#[test]
fn a_domain_that_something_else_has_is_taken_only_when_asked_for() -> Check {
    let host = "id.example.org".to_owned();
    let mut machine = Fake::new();
    machine.domains.insert(host.clone(), "shop".to_owned());
    let why = refused(&mut machine, FIRST);
    assert!(
        why.contains("shop") && why.contains("--replace-address"),
        "{why}"
    );
    run(&mut machine, &format!("{FIRST} --replace-address"))?;
    assert_eq!(machine.domains.get(&host).map(String::as_str), Some(MAIN));

    machine.built = 0;
    machine.domains.insert(host.clone(), "shop".to_owned());
    assert!(refused(&mut machine, "--yes").contains("shop"));

    machine.domains.clear();
    machine.dns = Some(true);
    assert!(refused(&mut machine, "--yes").contains("The DNS has an address"));

    machine.dns = Some(false);
    machine.record = true;
    let why = run(&mut machine, "--yes").err().unwrap_or_default();
    assert!(why.contains("already has records"), "{why}");
    assert!(why.contains("--replace-address"), "{why}");
    assert!(machine.domains.is_empty());
    run(&mut machine, "--yes --replace-address")?;
    assert_eq!(machine.domains.get(&host).map(String::as_str), Some(MAIN));
    Ok(())
}

#[test]
fn a_queue_that_ident_reads_is_set_again_under_each_name_that_cloudflare_gives_it() -> Check {
    for name in ["script_name", "script", "service"] {
        let mut machine = founded()?;
        machine.names_reader = Some(name);
        machine
            .readers
            .insert("logout-notices".to_owned(), "ident {}".to_owned());
        run(&mut machine, "--yes")?;
        let reader = machine.readers.get("logout-notices");
        assert!(reader.is_some_and(|one| one.contains("\"batch_size\":5")));
    }
    Ok(())
}

#[test]
fn a_queue_that_something_else_reads_stops_a_deploy_before_any_change() -> Check {
    for [queue, reader, named] in OTHERS {
        for (mut machine, flags) in [(founded()?, "--yes"), (Fake::new(), FIRST)] {
            machine.built = 0;
            machine.queues = QUEUES.map(str::to_owned).to_vec();
            machine.readers.insert(queue.to_owned(), reader.to_owned());
            let why = refused(&mut machine, flags);
            assert!(why.contains(named), "{why}");
        }
    }
    Ok(())
}

#[test]
fn a_change_that_cloudflare_refuses_is_told_and_not_tried_again() -> Check {
    for (part, step) in [
        ("/ident-hasher?", "Deploying ident-hasher"),
        ("/subdomain", "has an address at workers.dev"),
        ("/queues/", "Letting ident read"),
        ("/schedules", "Setting the schedules"),
    ] {
        let mut machine = founded()?;
        machine.broken = (
            1,
            part,
            "{\"success\":false,\"errors\":[{\"code\":10000,\"message\":\"Authentication error\"}],\"messages\":[],\"result\":null}\n403",
        );
        machine.requests.clear();
        let why = run(&mut machine, "--yes").err().unwrap_or_default();
        for word in [step, "(code 10000)", "lacks a right", "the same command"] {
            assert!(why.contains(word), "{word}: {why}");
        }
        assert!(!why.contains(TOKEN), "{why}");
        let asked = machine.requests.iter().filter(|one| one.contains(part));
        assert_eq!(asked.count(), 1, "{part}");
    }
    Ok(())
}

#[test]
fn an_account_without_a_workers_dev_name_is_told_how_to_get_one() {
    let mut machine = Fake::new();
    machine.broken = (
        1,
        "/ident?",
        "{\"success\":false,\"errors\":[{\"code\":10063,\"message\":\"You need a workers.dev subdomain in order to proceed.\"}],\"messages\":[],\"result\":null}\n403",
    );
    let why = run(&mut machine, FIRST).err().unwrap_or_default();
    let way = "(code 10063). Open Workers & Pages once in the dashboard, then run this again.";
    assert!(why.contains(way), "{why}");
    assert!(!why.contains("lacks a right"), "{why}");
}

#[test]
fn curl_that_ends_without_a_word_is_told_as_that() {
    let mut machine = Fake::new();
    machine.broken = (1, "/ident-hasher?", "");
    let why = run(&mut machine, FIRST).err().unwrap_or_default();
    assert!(why.contains("curl gave no answer"), "{why}");
}

#[test]
fn the_mark_of_a_pepper_that_is_not_used_any_more_goes() -> Check {
    let mut machine = founded()?;
    let marks = |machine: &Fake| machine.workers.get(HASHER).map(|one| one.marks.clone());
    let own = marks(&machine);
    machine.workers.remove(MAIN);
    let hasher = machine.workers.get_mut(HASHER).ok_or("no Worker")?;
    hasher.marks.insert("PEPPER_1_MARK_0".to_owned());
    run(&mut machine, FIRST)?;
    assert_eq!(marks(&machine), own);
    Ok(())
}
