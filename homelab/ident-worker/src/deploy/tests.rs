use std::collections::{BTreeMap, BTreeSet};
use std::io;

use ident_accounts::SetupToken;
use ident_base::{Secret, UnixTime, b64url_encode};
use ident_host::{RestoreId, RestoreNote, RestoreStage};
use serde_json::from_str;
use sha2::{Digest as _, Sha256};

use super::download::download;
use super::keys_file::{Keys, written};
use super::{
    AGAIN, Asked, HASHER, LOGOUT_QUEUE, MAIN, Members, QUEUES, Variables, compact, deploy, pieces,
};
use crate::config::MAX_PIECES;
use crate::machine::{Answer, Machine, Raw};

mod operating;
mod restoring;

const HASHER_JSON: &str = "t/worker/worker-hasher/wrangler.json";
const BUILT_JSON: &str = "t/worker/worker/wrangler.json";
const MAIN_JSON: &str = "t/worker/worker/deploy.json";
const BARE_JSON: &str = "t/ident-bare.json";
const DIGEST: &str = "IDENT_SETUP_DIGEST";
const PEPPER: &str = "IDENT_PEPPER_1";
const KEK: &str = "IDENT_KEK_1";
const FOLDER: &str = "h/ident-backup/id.example.org";
const KEYS: &str = "h/ident-backup/id.example.org/keys-1.age";
const LINE: &str = "AGE-SECRET-KEY-PQ-1";

#[derive(Clone, Default, Debug, PartialEq)]
struct Worker {
    secrets: Variables,
    marks: BTreeSet<String>,
    variables: Variables,
}

#[derive(Clone, Copy, Debug)]
enum Stop {
    Before(usize),
    After(usize),
}

/// Answers in the words of Wrangler 4.177.0.
#[derive(Default)]
struct Fake {
    workers: BTreeMap<String, Worker>,
    queues: Vec<String>,
    bucket: bool,
    objects: BTreeMap<String, String>,
    no_r2: bool,
    no_right: bool,
    commit: Option<&'static str>,
    shipped: Option<&'static str>,
    gits: usize,
    files: BTreeMap<String, String>,
    dns: Option<bool>,
    other: BTreeMap<String, Worker>,
    answers: Vec<&'static str>,
    accounts: Option<&'static str>,
    stop: Option<Stop>,
    alone: bool,
    paper: String,
    slips: Vec<String>,
    lines: Vec<String>,
    sealed: Vec<(String, String)>,
    no_age: bool,
    age_fails: Option<&'static str>,
    backup: Option<(String, Vec<u8>)>,
    blobs: BTreeMap<String, Vec<u8>>,
    notes: Vec<Option<RestoreStage>>,
    note: Option<RestoreNote>,
    ended_at_build: bool,
    ended_at: Option<u64>,
    deaf: Option<&'static str>,
    now: u64,
    mains: Vec<String>,
    health: Option<&'static str>,
    running: operating::Running,
    changes: Vec<String>,
    arguments: String,
    said: String,
    built: usize,
}

fn hashed(text: &str) -> String {
    let sum = Sha256::digest(text);
    sum.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn answer(ok: bool, text: &str) -> Answer {
    let (out, err) = if ok { (text, "") } else { ("", text) };
    Answer {
        ok,
        out: out.to_owned(),
        err: err.to_owned(),
    }
}

fn listed(names: impl Iterator<Item = String>) -> String {
    format!("[{}]", names.collect::<Vec<_>>().join(","))
}

impl Fake {
    fn new() -> Self {
        let files = [
            (
                BUILT_JSON,
                r#"{"main":"entry.mjs","triggers":{"crons":["17 * * * *"]},"workers_dev":false}"#,
            ),
            ("clients.json", r#"{"clients":[]}"#),
            ("no-clients.json", "[]"),
        ];
        Self {
            files: files
                .map(|(path, text)| (path.to_owned(), text.to_owned()))
                .into(),
            dns: Some(false),
            ..Self::default()
        }
    }

    fn change(&mut self, call: &str, path: &str, input: &str) {
        let given: Variables = from_str(input).unwrap_or_default();
        match call.split(' ').collect::<Vec<_>>().as_slice() {
            ["deploy", ..] => {
                let name = if path == HASHER_JSON { HASHER } else { MAIN };
                if name == MAIN {
                    self.mains.extend(self.files.get(path).cloned());
                }
                let worker = self.workers.entry(name.to_owned()).or_default();
                worker.secrets.extend(given);
                let vars = self.files.get(path).map(|text| config(text).1);
                worker.variables = vars.unwrap_or_default();
            }
            ["secret", "put", secret, "--name", name] => {
                let worker = self.workers.entry((*name).to_owned()).or_default();
                worker
                    .secrets
                    .insert((*secret).to_owned(), input.to_owned());
            }
            ["secret", "bulk", "--name", name] => {
                let given: BTreeMap<String, Option<String>> = from_str(input).unwrap_or_default();
                assert!(!given.is_empty(), "{input}");
                let worker = self.workers.entry((*name).to_owned()).or_default();
                for (name, value) in given {
                    match value {
                        Some(value) => drop(worker.secrets.insert(name, value)),
                        None => {
                            let held = worker.secrets.remove(&name).is_some();
                            assert!(worker.marks.remove(&name) || held, "{name}");
                        }
                    }
                }
            }
            ["secret", "delete", secret, "--name", name] => {
                let worker = self.workers.entry((*name).to_owned()).or_default();
                assert!(worker.secrets.remove(*secret).is_some(), "{call}");
            }
            ["queues", "consumer", "http", "add", "operator-answers"] => self.running.pulls = true,
            ["r2", ..] => self.bucket = true,
            ["queues", "purge", queue, "--force"] => {
                assert!(self.queues.iter().any(|held| held == queue));
            }
            ["queues", "create", queue] => self.queues.push((*queue).to_owned()),
            other => self.said.push_str(&format!("no such change: {other:?}")),
        }
        for worker in self.workers.values_mut() {
            let secrets = std::mem::take(&mut worker.secrets).into_iter();
            let (marks, secrets) = secrets.partition(|(name, _)| name.contains("_MARK_"));
            worker.secrets = secrets;
            let marks: Variables = marks;
            worker.marks.extend(marks.into_keys());
        }
    }

    fn end(&mut self) {
        if let Some(main) = self.workers.get_mut(MAIN) {
            main.variables.remove("IDENT_RESTORE");
        }
        self.blobs.clear();
    }

    fn secret(&self, worker: &str, name: &str) -> Option<&String> {
        self.workers.get(worker)?.secrets.get(name)
    }

    fn unsealed(&self, path: &str) -> Option<&(String, String)> {
        let at = self.files.get(path)?.strip_prefix("sealed ")?;
        self.sealed.get(at.parse::<usize>().ok()?)
    }

    fn links(&self) -> Vec<&str> {
        let links = self.said.split_whitespace();
        links.filter(|word| word.contains("/setup#")).collect()
    }

    fn link_opens(&self) -> bool {
        let [link] = self.links()[..] else {
            return false;
        };
        let token = link.strip_prefix("https://id.example.org/setup#");
        let digest = token
            .and_then(|token| SetupToken::parse(token).ok())
            .map(|token| b64url_encode(token.digest().as_bytes()));
        digest.is_some() && digest.as_ref() == self.secret(MAIN, DIGEST)
    }
}

impl Machine for Fake {
    fn say(&mut self, text: &str) {
        self.said.push_str(text);
        self.said.push('\n');
        if let Some(line) = text
            .lines()
            .find(|line| line.trim_start().starts_with(LINE))
        {
            line.trim().clone_into(&mut self.paper);
        }
    }

    fn ask(&mut self, question: &str) -> Option<String> {
        self.say(question);
        if question.contains("line from") {
            if !self.slips.is_empty() {
                return Some(self.slips.remove(0));
            }
            return (!self.paper.is_empty()).then(|| self.paper.clone());
        }
        (!self.answers.is_empty()).then(|| self.answers.remove(0).to_owned())
    }

    fn read(&mut self, path: &str) -> io::Result<String> {
        self.files
            .get(path)
            .cloned()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    fn write(&mut self, path: &str, text: &str) -> io::Result<()> {
        self.files.insert(path.to_owned(), text.to_owned());
        Ok(())
    }

    fn attended(&mut self) -> bool {
        !self.alone
    }

    fn backups(&mut self) -> Option<String> {
        Some("h/ident-backup".to_owned())
    }

    fn there(&mut self, path: &str) -> io::Result<bool> {
        let inside = format!("{path}/");
        let mut files = self.files.keys();
        Ok(files.any(|file| file == path || file.starts_with(&inside)))
    }

    fn names(&mut self, path: &str) -> io::Result<Vec<String>> {
        let inside = format!("{path}/");
        let names: Vec<_> = self
            .files
            .keys()
            .filter_map(|file| Some(file.strip_prefix(&inside)?.to_owned()))
            .collect();
        if names.is_empty() {
            return Err(io::ErrorKind::NotFound.into());
        }
        Ok(names)
    }

    fn create(&mut self, path: &str, files: &[(&str, &str)]) -> io::Result<()> {
        assert_eq!(self.there(path).ok(), Some(false));
        for (name, text) in files {
            self.files
                .insert(format!("{path}/{name}"), (*text).to_owned());
        }
        Ok(())
    }

    fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        if self.there(to)? {
            return Err(io::ErrorKind::DirectoryNotEmpty.into());
        }
        let files = std::mem::take(&mut self.files).into_iter();
        self.files = files
            .map(|(path, text)| match path.strip_prefix(from) {
                Some(name) => (format!("{to}{name}"), text),
                None => (path, text),
            })
            .collect();
        Ok(())
    }

    fn remove(&mut self, path: &str) {
        let inside = format!("{path}/");
        self.files.retain(|file, _| !file.starts_with(&inside));
    }

    fn reserve(&mut self, path: &str) -> io::Result<()> {
        assert_eq!(self.there(path).ok(), Some(false));
        self.write(path, "")
    }

    fn digest(&mut self, path: &str) -> io::Result<(u64, String)> {
        let text = self.read(path)?;
        Ok((text.len().try_into().unwrap_or_default(), hashed(&text)))
    }

    fn publish(&mut self, from: &str, to: &str) -> io::Result<()> {
        if self.there(to)? {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let text = self.read(from)?;
        self.write(to, &text)
    }

    fn discard(&mut self, path: &str) {
        self.files.remove(path);
    }

    fn age(&mut self, program: &str, args: &[&str], input: &str) -> io::Result<Answer> {
        if self.no_age {
            return Err(io::ErrorKind::NotFound.into());
        }
        self.arguments.push_str(&args.join(" "));
        if self.age_fails.is_some_and(|one| args.contains(&one)) {
            return Ok(answer(false, &format!("age: error: {input}")));
        }
        Ok(match (program, args) {
            ("age-keygen", ["-pq"]) => {
                let number = self.lines.len();
                self.lines.push(format!("{LINE}QQ{number}"));
                answer(
                    true,
                    &format!(
                        "# created: 2026-12-27T12:00:00-05:00\n# public key: age1pq{number}\n{LINE}QQ{number}\n"
                    ),
                )
            }
            ("age", ["-e", "-a", "-r", recipient]) => {
                self.sealed
                    .push(((*recipient).to_owned(), input.to_owned()));
                answer(true, &format!("sealed {}", self.sealed.len() - 1))
            }
            ("age", ["-d", "-i", "-", path]) => {
                let at = self.lines.iter().position(|line| *line == input.trim_end());
                match (self.unsealed(path), at) {
                    (Some((recipient, text)), Some(at)) if *recipient == format!("age1pq{at}") => {
                        answer(true, text)
                    }
                    _ => answer(false, &format!("age: error: malformed secret key: {input}")),
                }
            }
            _ => return Err(io::Error::other(args.join(" "))),
        })
    }

    fn unseal(&mut self, path: &str, line: &str) -> io::Result<Option<Vec<u8>>> {
        assert_eq!(path, "backup.age");
        let held = self.backup.clone();
        Ok(held.and_then(|(opener, clear)| (opener == line).then_some(clear)))
    }

    fn object(&mut self, account: &str, args: &[&str], input: &[u8]) -> io::Result<Raw> {
        self.arguments.push_str(&args.join(" "));
        let ["r2", "object", call, name, "--remote", rest @ ..] = args else {
            return Err(io::Error::other(args.join(" ")));
        };
        let own = ["--config", BARE_JSON, "--env", ""];
        assert!(account == "a1" && rest.ends_with(&own) && self.bucket);
        assert_eq!(rest.first() == Some(&"--pipe"), *call != "delete");
        let name = name.strip_prefix("sign-in-backups/").unwrap_or_default();
        if *call == "get" {
            if let (Some(why), true) = (self.deaf, name.ends_with("/state")) {
                return Ok(Raw {
                    ok: false,
                    out: Vec::new(),
                    err: why.to_owned(),
                });
            }
            let held = self.blobs.get(name).cloned();
            return Ok(Raw {
                ok: held.is_some(),
                out: held.unwrap_or_default(),
                err: "X [ERROR] The specified key does not exist.".to_owned(),
            });
        }
        let at = self.changes.len();
        self.changes.push(format!("{call} {name}"));
        let before = matches!(self.stop, Some(Stop::Before(stop)) if stop == at);
        if !before && *call == "put" {
            self.blobs.insert(name.to_owned(), input.to_vec());
        } else if !before {
            self.blobs.remove(name);
        }
        Ok(Raw {
            ok: !before && !matches!(self.stop, Some(Stop::After(stop)) if stop == at),
            out: Vec::new(),
            err: "A fetch request failed".to_owned(),
        })
    }

    fn now(&mut self) -> UnixTime {
        UnixTime::new(self.now)
    }

    fn wait(&mut self, secs: u64) {
        self.now += secs;
        self.rival();
        if self.ended_at.is_some_and(|at| at <= self.now) {
            self.end();
        }
        if !self.notes.is_empty() {
            let at = UnixTime::new(self.now);
            let said = self.notes.remove(0);
            self.note = said.map(|stage| RestoreNote { stage, at }).or(self.note);
        }
        let id = self.workers.get(MAIN).and_then(|main| {
            let id = main.variables.get("IDENT_RESTORE")?;
            RestoreId::parse(id)
        });
        let key = self.secret(MAIN, "IDENT_RESTORE_NOTE_KEY");
        let key = key.and_then(|key| Secret::from_b64url(key).ok());
        if let (Some(id), Some(note), Some(key)) = (id, self.note, key) {
            let sealed = note.seal(&id, &key, [0; 12]).unwrap_or_default();
            self.blobs.insert(id.note(), sealed);
        }
    }

    fn resolves(&mut self, host: &str) -> io::Result<bool> {
        assert!(host.starts_with("id."), "{host}");
        self.dns
            .ok_or_else(|| io::Error::other("Temporary failure in name resolution"))
    }

    fn curl(&mut self, config: &str) -> io::Result<Answer> {
        if config.contains("url = \"https://id.example.org/health\"") {
            return Ok(answer(true, self.health.unwrap_or("ready")));
        }
        Ok(self.api(config))
    }

    fn shipped(&mut self) -> io::Result<Option<String>> {
        Ok(self.shipped.map(str::to_owned))
    }

    fn commit(&mut self) -> Option<String> {
        self.gits += 1;
        self.commit.map(str::to_owned)
    }

    fn build(&mut self) -> io::Result<bool> {
        self.built += 1;
        self.workers.append(&mut self.other);
        if self.ended_at_build {
            self.end();
        }
        Ok(true)
    }

    fn wrangler(
        &mut self,
        account: Option<&str>,
        args: &[&str],
        input: &str,
    ) -> io::Result<Answer> {
        self.arguments.push_str(&args.join(" "));
        let (args, own) = args.split_at(args.len().saturating_sub(4));
        let call = args.join(" ");
        assert!(matches!(own, ["--config", _, "--env", ""]), "{call}");
        let path = own.get(1).copied().unwrap_or_default();
        let bare = args.first() != Some(&"deploy");
        assert_eq!(path == BARE_JSON, bare, "{call}");
        assert_eq!(
            self.files.get(BARE_JSON).map(String::as_str),
            (!call.ends_with("--dry-run")).then_some("{}")
        );
        let needs = !call.starts_with("whoami") && !call.ends_with("--dry-run");
        assert_eq!(account, needs.then_some("a1"), "{call}");
        Ok(match args {
            ["whoami", "--json"] => answer(
                true,
                self.accounts
                    .unwrap_or(r#"{"loggedIn":true,"accounts":[{"id":"a1","name":"Ada"}]}"#),
            ),
            ["auth", "token", "--json"] => {
                answer(true, r#"{"type":"oauth","token":"cloudflare-token"}"#)
            }
            ["secret", "list", "--name", name, "--format", "json"] => {
                match self.workers.get(*name) {
                    None => answer(false, &format!("X [ERROR] Worker \"{name}\" not found.")),
                    Some(worker) => {
                        answer(
                            true,
                            &listed(worker.secrets.keys().chain(&worker.marks).map(|name| {
                                format!(r#"{{"name":"{name}","type":"secret_text"}}"#)
                            })),
                        )
                    }
                }
            }
            ["deployments", "status", "--name", MAIN, "--json"] => answer(
                true,
                r#"{"id":"d","versions":[{"version_id":"v1","percentage":100}]}"#,
            ),
            ["versions", "view", "v1", "--name", MAIN, "--json"] => {
                let worker = self.workers.get(MAIN).cloned().unwrap_or_default();
                let secrets = worker
                    .secrets
                    .keys()
                    .map(|name| format!(r#"{{"name":"{name}","type":"secret_text"}}"#));
                let texts = worker.variables.iter().map(|(name, text)| {
                    format!(r#"{{"name":"{name}","type":"plain_text","text":{text:?}}}"#)
                });
                answer(
                    true,
                    &format!(
                        r#"{{"id":"v1","resources":{{"bindings":{}}}}}"#,
                        listed(secrets.chain(texts))
                    ),
                )
            }
            ["queues", "info", queue] if self.queues.iter().any(|held| held == queue) => {
                answer(true, &format!("Queue Name: {queue}"))
            }
            ["queues", "info", queue] => answer(
                false,
                &format!("X [ERROR] Queue \"{queue}\" does not exist."),
            ),
            ["r2", "bucket", "info", "sign-in-backups", "--json"] => {
                if self.no_right {
                    return Ok(answer(
                        false,
                        "X [ERROR] A request to the Cloudflare API (/accounts/a1/r2/buckets/sign-in-backups) failed.\n\n  Authentication error [code: 10000]",
                    ));
                }
                match (self.no_r2, self.bucket) {
                    (true, _) => answer(
                        false,
                        "X [ERROR] A request to the Cloudflare API (/accounts/a1/r2/buckets/sign-in-backups) failed.\n\n  Please enable R2 through the Cloudflare Dashboard. [code: 10042]",
                    ),
                    (_, false) => answer(
                        false,
                        "X [ERROR] A request to the Cloudflare API (/accounts/a1/r2/buckets/sign-in-backups) failed.\n\n  The specified bucket does not exist. [code: 10006]",
                    ),
                    (_, true) => answer(true, r#"{"name":"sign-in-backups"}"#),
                }
            }
            ["r2", "object", "get", name, "--remote", to @ ..] => {
                let held = name
                    .strip_prefix("sign-in-backups/")
                    .and_then(|name| self.objects.get(name))
                    .cloned();
                match (held, to) {
                    (None, _) => answer(false, "X [ERROR] The specified key does not exist."),
                    (Some(text), ["--pipe"]) => answer(true, &text),
                    (Some(text), ["--file", path]) => {
                        assert_eq!(self.files.get(*path).map(String::as_str), Some(""));
                        self.files.insert((*path).to_owned(), text);
                        answer(true, "Download complete.")
                    }
                    _ => return Err(io::Error::other(call)),
                }
            }
            _ => {
                let at = self.changes.len();
                self.changes.push(if bare {
                    call.clone()
                } else {
                    format!("{call} {path}")
                });
                let mut given: Variables = from_str(input).unwrap_or_default();
                if let ["secret", "put", name, ..] = args {
                    given.insert((*name).to_owned(), input.to_owned());
                }
                given.remove(DIGEST);
                given.retain(|name, _| !name.contains("_MARK_") && !name.contains("_RESTORE_"));
                for (name, value) in given {
                    let line = format!("\n{name} {value}\n");
                    let mut held = self.files.keys().filter_map(|path| self.unsealed(path));
                    assert!(held.any(|(_, text)| text.contains(&line)), "{call}");
                }
                if matches!(self.stop, Some(Stop::Before(stop)) if stop == at) {
                    return Ok(answer(false, "A fetch request failed"));
                }
                if !call.ends_with("--dry-run") {
                    self.change(&call, path, input);
                }
                let broken = matches!(self.stop, Some(Stop::After(stop)) if stop == at);
                answer(!broken, "A fetch request failed")
            }
        })
    }
}

fn config(text: &str) -> (BTreeSet<String>, Variables) {
    let members: Members = from_str(text).unwrap_or_default();
    let vars = members
        .get("vars")
        .map(ToString::to_string)
        .unwrap_or_default();
    (
        members.into_keys().collect(),
        from_str(&vars).unwrap_or_default(),
    )
}

fn asked(flags: &str) -> Asked {
    Asked::parse(flags.split_whitespace().map(str::to_owned)).unwrap_or_default()
}

const FIRST: &str = "--address id.example.org --name Hearth --near enam --yes";

fn run(machine: &mut Fake, flags: &str) -> Result<(), String> {
    machine.changes.clear();
    machine.said.clear();
    machine.stop = None;
    deploy(machine, "t", &asked(flags))
}

fn founded() -> Result<Fake, String> {
    let mut machine = Fake::new();
    run(&mut machine, FIRST)?;
    Ok(machine)
}

#[test]
fn a_deployment_of_before_gets_the_queue_it_lacks_and_is_told_so() -> Result<(), String> {
    let mut machine = founded()?;
    machine.queues.retain(|queue| queue != LOGOUT_QUEUE);
    machine.changes.clear();
    machine.said.clear();
    run(&mut machine, "--yes")?;
    let made = machine
        .changes
        .iter()
        .filter(|call| call.starts_with("queues"));
    assert_eq!(made.collect::<Vec<_>>(), ["queues create logout-notices"]);
    let said = "It makes the queue logout-notices in your account.";
    assert!(machine.said.contains(said), "{}", machine.said);
    machine.said.clear();
    run(&mut machine, "--yes")?;
    assert!(!machine.said.contains("makes the queue"));
    Ok(())
}

#[test]
fn a_first_run_makes_everything_in_order_and_shows_the_link_alone() -> Result<(), String> {
    let machine = founded()?;
    assert_eq!(
        machine.changes,
        [
            format!("deploy --secrets-file /dev/stdin {HASHER_JSON}"),
            "queues create ident-followups".to_owned(),
            "queues create logout-notices".to_owned(),
            "queues create operator-commands".to_owned(),
            "queues create operator-answers".to_owned(),
            "r2 bucket create sign-in-backups".to_owned(),
            format!("deploy --secrets-file /dev/stdin {MAIN_JSON}"),
            "secret put IDENT_SETUP_DIGEST --name ident".to_owned(),
        ]
    );
    let held = |name: &str| -> Vec<String> {
        let worker = machine.workers.get(name);
        worker
            .map(|one| one.secrets.keys().cloned().collect())
            .unwrap_or_default()
    };
    assert_eq!(held(HASHER), ["IDENT_PEPPER_1"]);
    assert_eq!(held(MAIN), ["IDENT_KEK_1", DIGEST]);
    assert!(machine.link_opens(), "{}", machine.said);

    let secrets: BTreeSet<&String> = machine
        .workers
        .values()
        .flat_map(|one| one.secrets.values())
        .collect();
    assert_eq!(secrets.len(), 3);
    let files: String = machine.files.values().map(String::as_str).collect();
    let line = machine.paper.as_str();
    assert_eq!(machine.said.matches(line).count(), 1, "{}", machine.said);
    assert!(!files.contains(line) && !machine.arguments.contains(line));
    let written: Vec<_> = machine
        .files
        .iter()
        .filter(|(path, _)| path.starts_with("h/"))
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let recipient = format!("{FOLDER}/recipient.txt");
    assert_eq!(written, [(KEYS, "sealed 0"), (&recipient, "age1pq0")]);
    for secret in secrets {
        assert_eq!(secret.len(), 43);
        for (place, text) in [
            ("said", &machine.said),
            ("a file", &files),
            ("an argument", &machine.arguments),
        ] {
            assert!(!text.contains(secret.as_str()), "a secret is in {place}");
        }
    }
    let token = machine
        .links()
        .concat()
        .split_once('#')
        .map(|(_, token)| token.to_owned());
    assert!(
        token.is_some_and(|token| !files.contains(&token) && !machine.arguments.contains(&token))
    );
    Ok(())
}

#[test]
fn the_configuration_is_the_built_one_with_the_deployments_own() -> Result<(), String> {
    let mut machine = Fake::new();
    run(
        &mut machine,
        &format!("{FIRST} --clients clients.json --mail-from id@example.org"),
    )?;
    let text = machine.files.get(MAIN_JSON).cloned().unwrap_or_default();
    let (names, vars) = config(&text);
    assert_eq!(
        names.into_iter().collect::<Vec<_>>(),
        [
            "main",
            "name",
            "r2_buckets",
            "routes",
            "send_email",
            "triggers",
            "vars",
            "workers_dev"
        ]
    );
    let bare: String = text.split_whitespace().collect();
    assert!(
        bare.contains(r#""routes":[{"pattern":"id.example.org","custom_domain":true}]"#),
        "{text}"
    );
    assert!(bare.contains(r#""send_email":[{"name":"MAIL"}]"#), "{text}");
    assert!(
        bare.contains(r#""r2_buckets":[{"binding":"BACKUPS","bucket_name":"sign-in-backups"}]"#),
        "{text}"
    );
    let want = [
        ("IDENT_CLIENTS", r#"{"clients":[]}"#),
        ("IDENT_EXPORT_TO", "age1pq0"),
        ("IDENT_ISSUER", "https://id.example.org"),
        ("IDENT_MAIL_FROM", "id@example.org"),
        ("IDENT_NEAR", "enam"),
        ("IDENT_PEPPERS", "1"),
        ("IDENT_RP_ID", "id.example.org"),
        ("IDENT_SERVICE_NAME", "Hearth"),
    ];
    assert_eq!(
        vars,
        want.map(|(name, text)| (name.to_owned(), text.to_owned()))
            .into()
    );
    Ok(())
}

#[test]
fn mail_is_turned_off_again_and_the_plan_says_so() -> Result<(), String> {
    const OFF: &str = "It sends no mail from now on";
    let sender = |machine: &Fake| {
        let text = machine.files.get(MAIN_JSON).cloned().unwrap_or_default();
        let (names, vars) = config(&text);
        (
            names.contains("send_email"),
            vars.get("IDENT_MAIL_FROM").cloned(),
        )
    };
    let on = (true, Some("id@example.org".to_owned()));
    let mut machine = founded()?;
    machine.dns = Some(true);
    run(&mut machine, "--yes --mail-from none")?;
    assert_eq!(sender(&machine), (false, None));
    assert!(!machine.said.contains(OFF), "it sent none before");
    for args in ["--yes --mail-from id@example.org", "--yes"] {
        run(&mut machine, args)?;
        assert_eq!(sender(&machine), on, "{args}");
        assert!(!machine.said.contains(OFF), "{args}");
    }
    run(&mut machine, "--yes --mail-from none")?;
    assert_eq!(sender(&machine), (false, None));
    assert!(machine.said.contains(OFF), "{}", machine.said);
    Ok(())
}

#[test]
fn passwords_are_switched_on_kept_and_switched_off_by_the_command() -> Result<(), String> {
    const LOST: &str = "whoever has a password and no passkey cannot sign in there";
    const PUBLIC: &str = "https://api.pwnedpasswords.com/range/";
    let service = |machine: &Fake| {
        let main = machine.workers.get(MAIN);
        main.and_then(|main| main.variables.get("IDENT_BREACH_RANGE_URL").cloned())
    };
    let mut machine = founded()?;
    machine.dns = Some(true);
    assert_eq!(service(&machine), None);
    assert!(machine.said.contains("Passwords are not offered"));
    let other = "https://ranges.example.org/range/";
    for (flags, url) in [
        ("--passwords none", None),
        ("--passwords on", Some(PUBLIC)),
        ("", Some(PUBLIC)),
        ("--passwords https://ranges.example.org/range/", Some(other)),
    ] {
        machine.said.clear();
        run(&mut machine, &format!("--yes {flags}"))?;
        assert_eq!(service(&machine).as_deref(), url, "{flags}");
        assert!(!machine.said.contains(LOST), "{flags}");
        let word = url.map_or("not offered".to_owned(), |url| {
            format!("five digits of its hash go to {url}, never the password")
        });
        assert_eq!(machine.said.matches(&word).count(), 2, "{}", machine.said);
    }
    machine.said.clear();
    run(&mut machine, "--yes --passwords none")?;
    assert_eq!(service(&machine), None);
    assert!(machine.said.contains(LOST), "{}", machine.said);
    let stored = "the server still takes one with its code";
    assert!(machine.said.contains(stored), "{}", machine.said);
    Ok(())
}

#[test]
fn a_second_run_keeps_every_secret_and_variable() -> Result<(), String> {
    let mut machine = founded()?;
    if let Some(main) = machine.workers.get_mut(MAIN) {
        main.variables
            .insert("IDENT_CODE_SECS".to_owned(), "30".to_owned());
        main.variables
            .insert("IDENT_PEPPERS".to_owned(), "1,2".to_owned());
    }
    if let Some(hasher) = machine.workers.get_mut(HASHER) {
        hasher
            .secrets
            .insert("IDENT_PEPPER_2".to_owned(), "second".to_owned());
    }
    let before = machine.workers.clone();
    machine.dns = Some(true);
    run(&mut machine, "--yes")?;
    assert_eq!(
        machine.changes,
        [
            format!("deploy {HASHER_JSON}"),
            format!("deploy {MAIN_JSON}")
        ]
    );
    assert_eq!(machine.workers, before);
    assert!(
        machine.links().is_empty() && machine.said.contains("--new-link"),
        "{}",
        machine.said
    );
    Ok(())
}

#[test]
fn a_run_after_any_stop_finishes_the_work() -> Result<(), String> {
    for stop in (0..8).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = Fake::new();
        machine.stop = Some(stop);
        let stopped = deploy(&mut machine, "t", &asked(FIRST));
        assert!(
            stopped.is_err_and(|why| why.contains("Run the same command again")),
            "{stop:?}"
        );
        assert!(machine.links().is_empty(), "{stop:?}");
        let before = machine.workers.clone();

        run(&mut machine, FIRST)?;
        // the digest arrived and the run ended before it could show the link
        if matches!(stop, Stop::After(7)) {
            assert!(machine.links().is_empty(), "{stop:?}");
            run(&mut machine, "--new-link --yes")?;
        }
        assert!(
            machine.link_opens() && machine.queues == QUEUES && machine.bucket,
            "{stop:?}: {}",
            machine.said
        );
        assert_eq!(
            (machine.lines.len(), machine.sealed.len()),
            (1, 1),
            "{stop:?}"
        );
        for (worker, secret) in [(HASHER, PEPPER), (MAIN, KEK)] {
            let now = machine.secret(worker, secret);
            assert_eq!(now.map(String::len), Some(43), "{stop:?}");
            let then = before.get(worker).and_then(|one| one.secrets.get(secret));
            assert!(
                then.is_none() || then == now,
                "{stop:?} drew {secret} again"
            );
        }
    }
    Ok(())
}

#[test]
fn a_new_link_takes_the_place_of_the_old() -> Result<(), String> {
    let mut machine = founded()?;
    let old = machine.workers.clone();
    run(&mut machine, "--new-link --yes")?;
    assert!(machine.link_opens(), "{}", machine.said);
    assert_ne!(
        machine.secret(MAIN, DIGEST),
        old.get(MAIN).and_then(|one| one.secrets.get(DIGEST))
    );
    assert_eq!(machine.workers.get(HASHER), old.get(HASHER));
    assert!(machine.said.contains("an administrator already"));
    Ok(())
}

#[test]
fn a_worker_that_came_since_the_look_keeps_its_secret() -> Result<(), String> {
    let there = founded()?.workers;
    for (name, changes) in [(HASHER, 0), (MAIN, 6)] {
        let mut machine = Fake::new();
        machine.other = there.clone();
        machine.other.retain(|one, _| one == name);
        let stopped = run(&mut machine, FIRST);
        assert!(
            stopped.is_err_and(|why| why.contains(&format!("made the Worker {name} since"))),
            "{name}"
        );
        assert_eq!(machine.changes.len(), changes, "{name}");
        assert_eq!(machine.workers.get(name), there.get(name));
        assert!(machine.links().is_empty(), "{name}");
    }
    Ok(())
}

fn refused(machine: &mut Fake, flags: &str) -> String {
    let kept = |machine: &Fake| {
        let mut files = machine.files.clone();
        files.retain(|path, _| path.starts_with("h/"));
        (
            machine.workers.clone(),
            (machine.queues.clone(), machine.bucket),
            files,
        )
    };
    let before = kept(machine);
    let why = run(machine, flags).err().unwrap_or_default();
    assert!(
        machine.changes.is_empty() && machine.built == 0,
        "{flags}: {why}"
    );
    assert_eq!(kept(machine), before);
    for line in &machine.lines {
        assert!(!why.contains(line.as_str()), "{flags}: {why}");
    }
    assert!(
        why.contains("Nothing was changed") || why.contains("Name one"),
        "{flags}: {why}"
    );
    why
}

#[test]
fn what_is_not_safe_is_refused_with_a_word_on_what_to_do() -> Result<(), String> {
    let there = |change: fn(&mut Fake)| {
        let mut machine = founded()?;
        machine.built = 0;
        change(&mut machine);
        Ok::<_, String>(machine)
    };
    let lose = |machine: &mut Fake, worker: &str, secret: &str| {
        machine
            .workers
            .get_mut(worker)
            .map(|one| one.secrets.remove(secret));
    };
    let mut hasher_gone = there(|machine| drop(machine.workers.remove(HASHER)))?;
    assert!(refused(&mut hasher_gone, FIRST).contains("delete nothing"));
    let mut pepper_gone = there(|_| ())?;
    lose(&mut pepper_gone, HASHER, "IDENT_PEPPER_1");
    assert!(refused(&mut pepper_gone, FIRST).contains("without a pepper"));
    let mut kek_gone = there(|_| ())?;
    lose(&mut kek_gone, MAIN, "IDENT_KEK_1");
    assert!(refused(&mut kek_gone, FIRST).contains("without a key-encryption key"));
    let mut other_pepper = there(|machine| {
        if let Some(main) = machine.workers.get_mut(MAIN) {
            main.variables
                .insert("IDENT_PEPPERS".to_owned(), "1,2".to_owned());
        }
    })?;
    assert!(refused(&mut other_pepper, FIRST).contains("no pepper 2"));
    let mut moved = there(|_| ())?;
    assert!(
        refused(&mut moved, "--address new.example.org --yes")
            .contains("at https://id.example.org")
    );
    lose(&mut moved, MAIN, DIGEST);
    assert!(refused(&mut moved, "--address new.example.org --yes").contains("take it away"));

    let mut taken = Fake::new();
    taken.dns = Some(true);
    assert!(refused(&mut taken, FIRST).contains("--replace-address"));
    run(&mut taken, &format!("{FIRST} --replace-address"))?;
    let mut unknown = Fake::new();
    unknown.dns = None;
    assert!(refused(&mut unknown, FIRST).contains("Temporary failure"));
    let mut several = Fake::new();
    several.accounts = Some(r#"{"accounts":[{"id":"a1","name":"Ada"},{"id":"b2","name":"Bo"}]}"#);
    assert!(refused(&mut several, FIRST).contains("--account b2  Bo"));
    run(&mut several, &format!("{FIRST} --account a1"))?;
    let mut blind = Fake::new();
    blind.accounts = Some(r#"{"accounts":[]}"#);
    assert!(refused(&mut blind, FIRST).contains("the right Account Settings: Read"));
    Ok(())
}

#[test]
fn a_value_the_worker_would_refuse_is_refused_first() {
    for (flags, word) in [
        ("--name Hearth --yes", "--address"),
        (
            "--address id.a-long-name-of-a-house.example --yes",
            "--name",
        ),
        (
            "--address https://id.example.org/a --name Hearth",
            "a domain alone",
        ),
        (
            "--address id.example.org --name Hearth --near any --mail-from Ada",
            "IDENT_MAIL_FROM",
        ),
        (
            "--address id.example.org --near any --passwords off",
            "--passwords needs on, none",
        ),
        (
            "--address id.example.org --near any --passwords http://ranges.example.org/",
            "--passwords needs on, none",
        ),
        (
            "--address id.example.org --name Hearth --near any --clients no-clients.json",
            "no list of applications",
        ),
        (
            "--address id.example.org --name Hearth --near any --clients none.json",
            "none.json",
        ),
        ("--address id.example.org --near ENAM --yes", "enam "),
        ("--address id.example.org --yes", "--near"),
    ] {
        let mut machine = Fake::new();
        let why = refused(&mut machine, flags);
        assert!(why.contains(word), "{flags}: {why}");
    }
}

fn list(clients: usize) -> String {
    let client = |at| {
        format!(
            r#"    {{
      "client_id": "app-{at}",
      "redirect_uris": [
        "https://app-{at}.example.org/oauth2/callback",
        "https://app-{at}.example.org/oauth2/silent-renewal"
      ],
      "post_logout_redirect_uris": ["https://app-{at}.example.org/"],
      "token_endpoint_auth_method": "client_secret_basic",
      "client_secret_sha256": "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ",
      "id_token_signed_response_alg": "RS256",
      "groups": ["family", "friends"],
      "preauthorized": true
    }}"#
        )
    };
    let clients: Vec<_> = (0..clients).map(client).collect();
    format!("{{\n  \"clients\": [\n{}\n  ]\n}}\n", clients.join(",\n"))
}

#[test]
fn a_long_list_is_deployed_in_pieces_and_a_shorter_one_leaves_none() -> Result<(), String> {
    let mut machine = founded()?;
    let held = |machine: &Fake| {
        let main = machine.workers.get(MAIN).cloned().unwrap_or_default();
        let mut all = main.variables;
        all.retain(|name, _| name.starts_with("IDENT_CLIENTS"));
        all
    };
    let names = |all: &Variables| all.keys().cloned().collect::<Vec<_>>();
    let long = list(24);
    machine.files.insert("long.json".to_owned(), long.clone());
    run(&mut machine, "--clients long.json --yes")?;
    let deployed = held(&machine);
    assert_eq!(names(&deployed), ["IDENT_CLIENTS", "IDENT_CLIENTS_2"]);
    assert!(deployed.values().all(|piece| piece.len() <= 5_000));
    let joined: String = deployed.values().map(String::as_str).collect();
    let value = |text: &str| from_str::<Members>(text).map_err(|e| e.to_string());
    assert_eq!(value(&joined)?, value(&long)?);

    run(&mut machine, "--yes")?;
    assert_eq!(held(&machine), deployed);

    if let Some(main) = machine.workers.get_mut(MAIN) {
        main.variables.remove("IDENT_CLIENTS_2");
    }
    machine.built = 0;
    let why = refused(&mut machine, "--yes");
    assert!(
        why.contains("IDENT_CLIENTS is refused") && why.contains("again with --clients"),
        "{why}"
    );

    run(&mut machine, "--clients long.json --yes")?;
    run(&mut machine, "--clients clients.json --yes")?;
    assert_eq!(names(&held(&machine)), ["IDENT_CLIENTS"]);
    Ok(())
}

#[test]
fn a_list_that_does_not_fit_is_refused_with_its_measure() {
    for (text, word) in [
        (
            format!(r#"{{"clients":["{}"]}}"#, "a".repeat(65_521)),
            "65537 bytes without the spaces between its values, and 65536 fit",
        ),
        (
            list(25),
            "at most 24 clients, programs and resource servers",
        ),
        ("{\"clients\":\n".to_owned(), "at line 2"),
    ] {
        let mut machine = Fake::new();
        machine.files.insert("list.json".to_owned(), text);
        let why = refused(&mut machine, &format!("{FIRST} --clients list.json"));
        assert!(why.contains(word), "{why}");
    }
}

#[test]
fn a_refused_list_names_the_client_and_the_member() {
    let digest = "LPJNul-wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ";
    for (from, to, words) in [
        (
            "https://app-1.example.org/oauth2/callback",
            "http://app-1.example.org/",
            "redirect_uris of client 2 is not one that can be taken. That is app-1.",
        ),
        (
            "\"client_id\": \"app-1\"",
            "\"client_id\": \"app-0\"",
            "client_id of client 2 is another entry's too",
        ),
        (
            "\"preauthorized\"",
            "\"preauthorised\"",
            "list.json is no list of applications: unknown field `preauthorised`",
        ),
        (
            "\"clients\": [",
            r#""machines": [{"client_id": "nightly-notes", "jwks": {"keys": []}, "resources": []}], "clients": ["#,
            "jwks of program 1 is not one that can be taken. That is nightly-notes.",
        ),
    ] {
        let mut machine = Fake::new();
        let text = list(2).replace(from, to);
        machine.files.insert("list.json".to_owned(), text);
        let why = refused(&mut machine, &format!("{FIRST} --clients list.json"));
        assert!(why.contains(words) && !why.contains(digest), "{why}");
    }
}

#[test]
fn the_plan_names_what_nobody_can_enter_and_the_commit() -> Result<(), String> {
    let mut machine = Fake::new();
    let groups = "[\"family\", \"friends\"]";
    let closed = list(4)
        .replacen(&format!("      \"groups\": {groups},\n"), "", 1)
        .replacen(groups, "[]", 1)
        .replacen(groups, "\"everybody\"", 1);
    machine.files.insert("list.json".to_owned(), closed);
    machine.commit = Some("8d3ef72");
    run(&mut machine, &format!("{FIRST} --clients list.json"))?;
    let word = "since the list names no groups for them: app-0, app-1. ";
    assert!(machine.said.contains(word), "{}", machine.said);
    assert!(machine.said.contains("Commit        8d3ef72\n"));
    machine.said.clear();
    machine.commit = None;
    run(&mut machine, "--yes")?;
    assert!(machine.said.contains(word), "{}", machine.said);
    assert!(machine.said.contains("Commit        not known"));
    machine.said.clear();
    machine.files.insert("list.json".to_owned(), list(1));
    run(&mut machine, "--clients list.json --yes")?;
    assert!(!machine.said.contains("names no groups"));
    Ok(())
}

#[test]
fn a_list_loses_the_whitespace_between_its_values_alone() -> Result<(), String> {
    let read = |text| compact(text).map_err(|e| e.to_string());
    assert_eq!(
        read("{ \"a \\\\\" :\t[ \"\\\" b\", 1 ] ,\r\n\"a \\\\\": \"é  \" }\n")?,
        "{\"a \\\\\":[\"\\\" b\",1],\"a \\\\\":\"é  \"}"
    );
    let split = read("{\"a\": tr ue}");
    assert!(split.is_err_and(|why| why.contains("expected ident")));
    Ok(())
}

#[test]
fn the_longest_list_fits_in_the_pieces_that_the_worker_joins() {
    let longest = format!("a{}bcd", "\u{20ac}".repeat(21_844));
    assert_eq!(longest.len(), 65_536);
    let all = pieces(&longest);
    assert_eq!(all.len(), usize::from(MAX_PIECES));
    let last = format!("IDENT_CLIENTS_{MAX_PIECES}");
    assert!(all.contains_key(&last) && all.values().all(|piece| piece.len() <= 5_000));
}

#[test]
fn it_asks_for_what_it_lacks_and_once_before_it_changes_anything() -> Result<(), String> {
    let mut machine = Fake::new();
    machine.answers = vec!["id.example.org", "any", "n"];
    refused(&mut machine, "");
    assert!(machine.lines.is_empty());
    machine.answers = vec!["id.example.org", "any", "y"];
    run(&mut machine, "")?;
    assert!(machine.link_opens() && machine.answers.is_empty());
    for word in [
        "Ada (a1)",
        "https://id.example.org",
        "Name          id.example.org\n",
    ] {
        assert!(machine.said.contains(word), "{word}");
    }
    Ok(())
}

#[test]
fn the_name_is_the_address_until_one_is_given_and_then_stays() -> Result<(), String> {
    let mut machine = Fake::new();
    for (flags, name) in [
        (
            "--address ID.example.org --near any --yes",
            "id.example.org",
        ),
        ("--yes", "id.example.org"),
        ("--name Hearth --yes", "Hearth"),
        ("--yes", "Hearth"),
        ("--address id.example.org --yes", "Hearth"),
    ] {
        run(&mut machine, flags)?;
        let text = machine.files.get(MAIN_JSON).cloned().unwrap_or_default();
        let (_, vars) = config(&text);
        let shown = vars.get("IDENT_SERVICE_NAME").map(String::as_str);
        assert_eq!(shown, Some(name), "{flags}");
    }
    Ok(())
}

#[test]
fn the_region_is_asked_for_once_and_stays_until_another_is_given() -> Result<(), String> {
    let mut machine = Fake::new();
    let counts = "until its first request";
    for (flags, answers, region, shown, told) in [
        (
            "--address id.example.org --yes",
            vec!["weur"],
            Some("weur"),
            "Region        weur, Western Europe\n",
            true,
        ),
        (
            "--yes",
            vec![],
            Some("weur"),
            "weur, Western Europe\n",
            false,
        ),
        (
            "--near apac-se --yes",
            vec![],
            Some("apac-se"),
            "apac-se, Southeast Asia-Pacific\n",
            true,
        ),
        (
            "--near any --yes",
            vec![],
            None,
            "Region        any: ",
            true,
        ),
        ("--yes", vec![], None, "Region        any: ", false),
    ] {
        machine.answers = answers;
        run(&mut machine, flags)?;
        assert!(machine.answers.is_empty(), "{flags}");
        let main = machine.workers.get(MAIN);
        let held = main.and_then(|main| main.variables.get("IDENT_NEAR"));
        assert_eq!(held.map(String::as_str), region, "{flags}");
        assert!(machine.said.contains(shown), "{flags}: {}", machine.said);
        assert_eq!(machine.said.contains(counts), told, "{flags}");
    }
    Ok(())
}

#[test]
fn a_dry_run_reads_and_changes_no_account() -> Result<(), String> {
    let mut machine = Fake::new();
    run(
        &mut machine,
        "--address id.example.org --name Hearth --dry-run",
    )?;
    let calls = [HASHER_JSON, MAIN_JSON].map(|path| format!("deploy --dry-run {path}"));
    assert_eq!(machine.changes, calls);
    let all = [HASHER_JSON, MAIN_JSON]
        .map(|path| format!("deploy --dry-run --config {path} --env "))
        .concat();
    assert_eq!(machine.arguments, all);
    assert!(machine.said.contains("a first deploy asks"));
    assert!(machine.workers.is_empty() && machine.links().is_empty());
    assert!(!machine.files.keys().any(|path| path.starts_with("h/")));
    Ok(())
}

#[test]
fn a_deployment_made_again_gets_the_keys_of_its_file() -> Result<(), String> {
    let key = |machine: &Fake| {
        [(HASHER, PEPPER), (MAIN, KEK)].map(|(worker, name)| machine.secret(worker, name).cloned())
    };
    for left in [None, Some("IDENT_PEPPER_1"), Some("IDENT_PEPPER_2")] {
        let mut machine = founded()?;
        let (keys, files) = (key(&machine), machine.files.clone());
        machine.workers.clear();
        if let Some(name) = left {
            let worker = machine.workers.entry(HASHER.to_owned()).or_default();
            worker.secrets.insert(name.to_owned(), "another".to_owned());
        }
        run(&mut machine, FIRST)?;
        assert_eq!(key(&machine), keys, "{left:?}");
        assert_eq!(machine.files.get(KEYS), files.get(KEYS));
        assert_eq!(machine.lines.len(), 1);
        assert!(!machine.said.contains(&machine.paper));
        let main = machine.workers.get(MAIN).cloned().unwrap_or_default();
        let peppers = main.variables.get("IDENT_PEPPERS").map(String::as_str);
        assert_eq!(peppers, Some("1"), "{left:?}");
    }
    let mut machine = founded()?;
    let keys = key(&machine);
    machine.workers.clear();
    machine.remove(FOLDER);
    run(&mut machine, FIRST)?;
    assert_eq!(machine.lines.len(), 2);
    assert_ne!(key(&machine), keys);
    Ok(())
}

#[test]
fn a_mistyped_line_is_asked_for_again_and_none_ends_the_run() -> Result<(), String> {
    let mut machine = Fake::new();
    machine.slips = vec![
        "AGE-SECRET-KEY-PQ-1QZ0".to_owned(),
        "age-secret-key-pq-1 qq 0".to_owned(),
    ];
    run(&mut machine, FIRST)?;
    let word = "first 20 characters are right";
    assert_eq!(machine.said.matches(word).count(), 1, "{}", machine.said);

    machine.workers.clear();
    machine.lines.push(format!("{LINE}QQ1"));
    machine.slips = vec!["mistyped".to_owned(), format!("{LINE}QQ1")];
    run(&mut machine, FIRST)?;
    let word = "That line does not open the file";
    assert_eq!(machine.said.matches(word).count(), 2, "{}", machine.said);

    machine.workers.clear();
    machine.built = 0;
    machine.slips = vec![String::new()];
    assert!(refused(&mut machine, FIRST).contains("If the paper is lost"));
    let mut machine = Fake::new();
    machine.slips = vec!["mistyped".to_owned(), String::new()];
    assert!(refused(&mut machine, FIRST).contains("opens nothing: throw it away"));
    Ok(())
}

#[test]
fn a_run_without_what_the_keys_file_needs_changes_nothing() -> Result<(), String> {
    let mut alone = Fake::new();
    alone.alone = true;
    assert!(refused(&mut alone, FIRST).contains("at a terminal"));
    assert!(alone.lines.is_empty());
    let mut missing = Fake::new();
    missing.no_age = true;
    assert!(refused(&mut missing, FIRST).contains("age-keygen does not start"));
    for (argument, word) in [
        ("-pq", "made no key"),
        ("-e", "did not seal"),
        ("-d", "does not open again"),
    ] {
        let mut failing = Fake::new();
        failing.age_fails = Some(argument);
        assert!(refused(&mut failing, FIRST).contains(word), "{argument}");
    }

    let mut machine = founded()?;
    machine.alone = true;
    machine.no_age = true;
    run(&mut machine, "--yes")?;
    assert!(!machine.said.contains("no keys file"), "{}", machine.said);
    machine.remove(FOLDER);
    run(&mut machine, "--yes")?;
    assert!(machine.said.contains("no keys file"), "{}", machine.said);

    machine.alone = false;
    machine.no_age = false;
    machine.built = 0;
    machine.workers.remove(MAIN);
    let why = refused(&mut machine, FIRST);
    assert!(
        why.contains(&format!("copy its folder to {FOLDER}")),
        "{why}"
    );
    let mut machine = Fake::new();
    machine
        .files
        .insert(format!("{FOLDER}/apps.json"), "{}".to_owned());
    let why = refused(&mut machine, FIRST);
    assert!(why.contains("Before a first deploy, move the folder away"));
    Ok(())
}

#[test]
fn a_keys_file_of_another_deployment_or_another_maker_is_refused() -> Result<(), String> {
    let change = |change: fn(&str) -> String| {
        let mut machine = founded()?;
        machine.workers.clear();
        machine.built = 0;
        for (_, text) in &mut machine.sealed {
            *text = change(text);
        }
        Ok::<_, String>(refused(&mut machine, FIRST))
    };
    assert!(
        change(|text| text.replace("\nIDENT_KEK_1 ", "\nIDENT_KEK_1 A"))?
            .contains("did not have your secret line")
    );
    assert!(
        change(|text| text.split("mac ").next().unwrap_or_default().to_owned())?
            .contains("did not have your secret line")
    );
    assert!(change(|_| String::new())?.contains("did not have your secret line"));

    let mut other = founded()?;
    other.workers.clear();
    other.built = 0;
    let keys = Keys {
        peppers: [(1, "a".to_owned())].into(),
        keks: [(1, "b".to_owned())].into(),
        recipient: "age1pq0".to_owned(),
        ..Keys::default()
    };
    let text = written(&keys, "id.example.net", "2026-12-27", &other.paper);
    other.sealed = vec![("age1pq0".to_owned(), text)];
    let why = refused(&mut other, FIRST);
    assert!(
        why.contains("of id.example.net and not of id.example.org"),
        "{why}"
    );
    Ok(())
}

#[test]
fn a_later_keys_file_has_the_newest_keys_and_must_agree_with_the_older() -> Result<(), String> {
    let first = founded()?;
    let of = |kind: &str| first.secret(if kind == PEPPER { HASHER } else { MAIN }, kind);
    let (pepper, kek) = (of(PEPPER).cloned(), of(KEK).cloned());
    let (pepper, kek) = (pepper.unwrap_or_default(), kek.unwrap_or_default());
    let again = |one: &str| {
        let mut machine = Fake::new();
        machine.files.extend(first.files.clone());
        machine.lines.clone_from(&first.lines);
        machine.sealed.clone_from(&first.sealed);
        machine.paper.clone_from(&first.paper);
        let keys = Keys {
            peppers: [(1, pepper.clone())].into(),
            keks: [(1, one.to_owned()), (2, "second".to_owned())].into(),
            recipient: "age1pq0".to_owned(),
            ..Keys::default()
        };
        let text = written(&keys, "id.example.org", "2026-12-28", &machine.paper);
        machine.sealed.push(("age1pq0".to_owned(), text));
        let file = format!("{FOLDER}/keys-2.age");
        machine.files.insert(file, "sealed 1".to_owned());
        machine
    };
    let mut machine = again(&kek);
    run(&mut machine, FIRST)?;
    assert_eq!(machine.secret(HASHER, PEPPER), Some(&pepper));
    assert_eq!(machine.secret(MAIN, KEK), None);
    assert_eq!(
        machine.secret(MAIN, "IDENT_KEK_2").map(String::as_str),
        Some("second")
    );
    assert!(machine.said.contains("keys-2.age"), "{}", machine.said);

    let why = refused(&mut again("other"), FIRST);
    assert!(why.contains("do not have the same keys"), "{why}");
    let mut machine = again(&kek);
    if let Some((recipient, _)) = machine.sealed.first_mut() {
        "age1pq9".clone_into(recipient);
    }
    let why = refused(&mut machine, FIRST);
    assert!(
        why.contains("and not h/ident-backup/id.example.org/keys-1.age"),
        "{why}"
    );
    Ok(())
}

#[test]
fn a_folder_that_is_not_of_the_deployed_keys_is_named() -> Result<(), String> {
    let mut first = Fake::new();
    first.stop = Some(Stop::Before(0));
    let stopped = deploy(&mut first, "t", &asked(FIRST));
    assert!(stopped.is_err_and(|why| why.contains(AGAIN)));
    let mut second = Fake::new();
    second.lines.push(String::new());
    run(&mut second, FIRST)?;
    let word = "is not that of the deployed keys";
    run(&mut second, "--yes")?;
    assert!(!second.said.contains(word), "{}", second.said);
    first.workers = second.workers.clone();
    first.queues.clone_from(&second.queues);
    first.bucket = true;
    run(&mut first, "--yes")?;
    assert!(first.said.contains(word), "{}", first.said);
    assert_eq!(first.workers, second.workers);
    Ok(())
}

#[test]
fn a_flag_is_known_and_has_its_value() {
    for (flags, wrong) in [
        ("--adress id", "there is no flag --adress"),
        ("--yes --name", "--name needs a value"),
    ] {
        let read = Asked::parse(flags.split_whitespace().map(str::to_owned));
        assert_eq!(read, Err(wrong.to_owned()));
    }
}

#[test]
fn a_login_that_may_not_read_the_buckets_is_told_what_to_do_and_changes_nothing() {
    let mut machine = Fake::new();
    machine.no_right = true;
    let said = run(&mut machine, FIRST).err().unwrap_or_default();
    assert!(said.starts_with("Cloudflare does not let this login read the R2 buckets. Nothing was changed. If you use an API token, give it the permission to edit Workers R2 Storage. If you used `wrangler login`, run it again"), "{said}");
    assert!(said.contains("[code: 10000]"), "{said}");
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
}

#[test]
fn an_account_without_r2_is_deployed_without_backups_until_it_has_it() -> Result<(), String> {
    let binds = |machine: &Fake| {
        let text = machine.files.get(MAIN_JSON).cloned().unwrap_or_default();
        config(&text).0.contains("r2_buckets")
    };
    let mut machine = Fake::new();
    machine.no_r2 = true;
    run(&mut machine, FIRST)?;
    assert!(
        machine
            .said
            .contains("Backups       none: this account has no R2 yet")
    );
    assert!(!binds(&machine) && !machine.bucket && machine.link_opens());
    machine.no_r2 = false;
    for (changes, makes) in [(3, true), (2, false)] {
        run(&mut machine, "--yes")?;
        assert_eq!(machine.changes.len(), changes);
        assert_eq!(machine.said.contains("It makes the bucket"), makes);
        assert!(machine.said.contains("Backups       each night"));
        assert!(binds(&machine) && machine.bucket);
    }
    if let Some(main) = machine.workers.get_mut(MAIN) {
        main.variables.remove("IDENT_EXPORT_TO");
    }
    run(&mut machine, "--yes")?;
    assert!(
        machine
            .said
            .contains("Backups       none: the Worker ident has no IDENT_EXPORT_TO")
    );
    assert!(!binds(&machine));
    Ok(())
}

fn backed_up() -> Result<Fake, String> {
    let mut machine = founded()?;
    let (name, text) = ("nightly/2026-12-27.age", "sealed rows");
    let note = format!(
        r#"{{"address":"https://id.example.org","recipient":"age1pq0","name":"{name}","time":1798357260,"bytes":11,"sha256":"{}","kek":1,"mac":""}}"#,
        hashed(text)
    );
    machine.objects.insert(name.to_owned(), text.to_owned());
    machine.objects.insert("latest.json".to_owned(), note);
    machine.said.clear();
    Ok(machine)
}

const COPY: &str = "h/ident-backup/id.example.org/backup-2026-12-27.age";

#[test]
fn the_last_backup_is_copied_whole_beside_the_keys_file() -> Result<(), String> {
    let mut machine = backed_up()?;
    let mut files = machine.files.clone();
    files.insert(COPY.to_owned(), "sealed rows".to_owned());
    download(&mut machine, "t", Some("a1"))?;
    assert!(machine.said.contains(&format!("Done: {COPY}")));
    assert_eq!(machine.files, files);
    download(&mut machine, "t", None)?;
    assert!(machine.said.contains("already and whole"));
    machine.files.insert(COPY.to_owned(), "another".to_owned());
    let why = download(&mut machine, "t", None).err().unwrap_or_default();
    assert!(why.contains("left as it is"), "{why}");
    assert_eq!(machine.files.get(COPY).map(String::as_str), Some("another"));
    Ok(())
}

#[test]
fn a_backup_that_is_not_whole_or_not_of_this_folder_leaves_no_file() -> Result<(), String> {
    let changed = |from: &str, to: &str| {
        let mut machine = backed_up()?;
        if let Some(note) = machine.objects.get_mut("latest.json") {
            assert!(note.contains(from));
            *note = note.replace(from, to);
        }
        Ok::<_, String>(machine)
    };
    let mut none = backed_up()?;
    none.objects.clear();
    let mut cut = backed_up()?;
    cut.objects
        .insert("nightly/2026-12-27.age".to_owned(), "sealed row".to_owned());
    let mut other_bytes = backed_up()?;
    other_bytes.objects.insert(
        "nightly/2026-12-27.age".to_owned(),
        "Sealed rows".to_owned(),
    );
    let mut gone = backed_up()?;
    gone.objects.remove("nightly/2026-12-27.age");
    let mut no_folder = backed_up()?;
    no_folder.remove(FOLDER);
    for (mut machine, word) in [
        (none, "names no backup"),
        (cut, "not the whole backup"),
        (other_bytes, "not the whole backup"),
        (gone, "was not copied"),
        (no_folder, "no keys file for id.example.org"),
        (changed("age1pq0", "age1pq1")?, "another secret line"),
        (changed("https://id", "https://../id")?, "damaged"),
        (changed("https://id", "http://id")?, "damaged"),
        (changed("id.example.org", "")?, "damaged"),
        (
            changed("nightly/2026-12-27", "nightly/2026-12-26")?,
            "damaged",
        ),
        (changed("nightly/", "nightly/../")?, "damaged"),
        (changed("1798357260", "18446744073709551615")?, "damaged"),
        (
            changed("\"time\"", "\"when\"")?,
            "not one that this version",
        ),
    ] {
        let files = machine.files.clone();
        let why = download(&mut machine, "t", None).err().unwrap_or_default();
        assert!(why.contains(word), "{word}: {why}");
        assert_eq!(machine.files, files, "{word}");
    }
    Ok(())
}

#[test]
fn a_deployment_names_the_commit_it_was_built_from_or_none() -> Result<(), String> {
    let mut machine = Fake::new();
    for (flags, commit) in [
        (FIRST, Some("8d3ef72")),
        ("--yes", Some("a87fa19-changed")),
        ("--yes", None),
    ] {
        machine.commit = commit;
        run(&mut machine, flags)?;
        let main = machine.workers.get(MAIN);
        let held = main.and_then(|main| main.variables.get("IDENT_COMMIT"));
        assert_eq!(held.map(String::as_str), commit);
    }
    assert_eq!(machine.built, 3);
    Ok(())
}

#[test]
fn a_release_deploys_what_it_holds_under_the_commit_it_names() -> Result<(), String> {
    let mut machine = Fake::new();
    machine.shipped = Some("8d3ef72a87fa19c0b5d4e6f1029384756abcdef0\n");
    machine.commit = Some("that of the folder around it");
    run(&mut machine, FIRST)?;
    assert_eq!((machine.built, machine.gits), (0, 0));
    let main = machine.workers.get(MAIN);
    let held = main.and_then(|main| main.variables.get("IDENT_COMMIT"));
    assert_eq!(
        held.map(String::as_str),
        Some("8d3ef72a87fa19c0b5d4e6f1029384756abcdef0")
    );
    Ok(())
}

#[test]
fn a_release_whose_commit_is_no_commit_changes_nothing() {
    for text in [
        "",
        "8d3ef72",
        "8d3ef72a87fa19c0b5d4e6f1029384756abcdef0-changed",
        "zd3ef72a87fa19c0b5d4e6f1029384756abcdef0",
    ] {
        let mut machine = Fake::new();
        machine.shipped = Some(text);
        let stopped = refused(&mut machine, FIRST);
        assert!(stopped.contains("40 hex digits"), "{stopped}");
        assert_eq!((machine.built, machine.gits), (0, 0));
    }
}
