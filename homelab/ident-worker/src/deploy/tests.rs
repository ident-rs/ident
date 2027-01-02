use std::collections::{BTreeMap, BTreeSet};
use std::io;

use ident_accounts::SetupToken;
use ident_base::{Secret, UnixTime, b64url_encode};
use ident_host::{
    AgeIdentity, AgeSealer, Reply, RestoreId, RestoreNote, RestoreStage, age_armor, age_unarmor,
};
use serde_json::from_str;
use sha2::{Digest as _, Sha256};

use super::cloudflare::Account;
use super::cloudflare::upload::Members;
use super::download::{copy, newest};
use super::keys_file::{Keys, written};
use super::{AGAIN, Asked, HASHER, LOGOUT_QUEUE, MAIN, QUEUES, Variables, compact, deploy, pieces};
use crate::config::MAX_PIECES;
use crate::entropy::source;
use crate::machine::{Answer, Machine};

mod guides;
mod leaving;
mod mail;
mod nights;
mod operating;
mod requests;
mod restoring;
mod stating;
mod telling;
mod writing;

const HASHER_JSON: &str = "t/worker/worker-hasher/wrangler.json";
const BUILT_JSON: &str = "t/worker/worker/wrangler.json";
const TEMPORARY: &str = "tmp";
const DIGEST: &str = "IDENT_SETUP_DIGEST";
const PEPPER: &str = "IDENT_PEPPER_1";
const KEK: &str = "IDENT_KEK_1";
const FOLDER: &str = "h/ident-backup/id.example.org";
const KEYS: &str = "h/ident-backup/id.example.org/keys-1.age";
const LINE: &str = "AGE-SECRET-KEY-PQ-1";
/// A secret line, and a keys file for it as release 0.1.1 wrote one, which age 1.4.0 sealed.
const SEALED_BY_AGE: &str = include_str!("../../tests/golden/keys-0.1.1.txt");

#[derive(Clone, Default, Debug, PartialEq)]
struct Worker {
    secrets: Variables,
    marks: BTreeSet<String>,
    variables: Variables,
    /// Of every binding but the secrets, its name and its kind.
    bindings: BTreeSet<(String, String)>,
    crons: Vec<String>,
    /// Whether it has an address at workers.dev.
    open: Option<bool>,
}

#[derive(Clone, Copy, Debug)]
enum Stop {
    Before(usize),
    After(usize),
}

/// Cloudflare answers as `requests` says.
#[derive(Default)]
struct Fake {
    workers: BTreeMap<String, Worker>,
    queues: Vec<String>,
    /// What reads a queue: a Worker with its settings.
    readers: BTreeMap<String, String>,
    /// How the list of the queues names the Worker that reads one.
    names_reader: Option<&'static str>,
    /// Each domain with its Worker.
    domains: BTreeMap<String, String>,
    mail: mail::MailFake,
    bucket: bool,
    objects: BTreeMap<String, Vec<u8>>,
    /// What is in the temporary folder now.
    passing: BTreeMap<String, Vec<u8>>,
    /// How many bytes of an object arrive before the connection breaks.
    breaks_at: Option<usize>,
    no_r2: bool,
    token: Option<&'static str>,
    requests: Vec<String>,
    /// How many requests, whose path has this part, get this answer.
    broken: (usize, &'static str, &'static str),
    shared: bool,
    commit: Option<&'static str>,
    shipped: Option<&'static str>,
    gits: usize,
    files: BTreeMap<String, String>,
    dns: Option<bool>,
    /// A record of the address that the computer's own DNS does not show.
    record: bool,
    other: BTreeMap<String, Worker>,
    answers: Vec<&'static str>,
    accounts: Option<&'static str>,
    stop: Option<Stop>,
    alone: bool,
    paper: String,
    slips: Vec<fn(&str) -> String>,
    lines: Vec<String>,
    spoils: bool,
    /// The disk is full at a file whose path has this part.
    full: Option<&'static str>,
    backup: Vec<u8>,
    notes: Vec<Option<RestoreStage>>,
    note: Option<RestoreNote>,
    ended_at_build: bool,
    ended_at: Option<u64>,
    now: u64,
    /// The metadata of every upload, each with its Worker.
    uploads: Vec<(String, String)>,
    schedules: Vec<Vec<String>>,
    health: Option<&'static str>,
    /// What it says at first, before `health`.
    healths: Vec<&'static str>,
    /// Another run deploys this commit while this one waits.
    redeployed: Option<&'static str>,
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
        out: out.as_bytes().to_vec(),
        err: err.to_owned(),
    }
}

fn listed(names: impl Iterator<Item = String>) -> String {
    format!("[{}]", names.collect::<Vec<_>>().join(","))
}

fn old_line() -> String {
    SEALED_BY_AGE.lines().next().unwrap_or_default().to_owned()
}

fn recipient_of(line: &str) -> String {
    let identity = AgeIdentity::parse(line);
    identity.map_or_else(|e| e.to_string(), |own| own.recipient().to_string())
}

fn sealed(line: &str, clear: &[u8]) -> Vec<u8> {
    let mut file = Vec::new();
    let done = AgeIdentity::parse(line).and_then(|own| {
        let mut sealer = AgeSealer::new(&own.recipient(), &mut source(), &mut file)?;
        sealer.write(clear, &mut file)?;
        sealer.finish(&mut file)
    });
    assert_eq!(done, Ok(()));
    file
}

impl Fake {
    fn new() -> Self {
        let files = [
            (BUILT_JSON, requests::BUILT),
            ("t/worker/worker/entry.mjs", "the entry"),
            ("t/worker/worker/index.js", "the glue"),
            ("t/worker/worker/index_bg.wasm", "the code"),
            ("t/worker/worker/deploy.json", "left by an earlier release"),
            (HASHER_JSON, requests::BUILT_HASHER),
            ("t/worker/worker-hasher/entry.mjs", "its entry"),
            ("t/worker/worker-hasher/index_bg.wasm", "its code"),
            ("clients.json", r#"{"clients":[]}"#),
            ("no-clients.json", "[]"),
        ];
        Self {
            files: files
                .map(|(path, text)| (path.to_owned(), text.to_owned()))
                .into(),
            dns: Some(false),
            token: Some(requests::TOKEN),
            ..Self::default()
        }
    }

    fn mains(&self) -> Vec<&str> {
        let all = self.uploads.iter();
        let all = all.filter(|(worker, _)| worker == MAIN);
        all.map(|(_, text)| text.as_str()).collect()
    }

    fn end(&mut self) {
        if let Some(main) = self.workers.get_mut(MAIN) {
            main.variables.remove("IDENT_RESTORE");
        }
        self.objects.clear();
    }

    fn secret(&self, worker: &str, name: &str) -> Option<&String> {
        self.workers.get(worker)?.secrets.get(name)
    }

    fn recipient(&self) -> String {
        recipient_of(&self.paper)
    }

    fn unsealed(&self, path: &str) -> Option<String> {
        let file = age_unarmor(self.files.get(path)?)?;
        let clear = AgeIdentity::parse(&self.paper).ok()?.open(&file)?;
        String::from_utf8(clear.to_vec()).ok()
    }

    fn seal(&mut self, path: &str, text: &str) {
        let file = age_armor(&sealed(&self.paper, text.as_bytes()));
        self.files.insert(path.to_owned(), file);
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
            self.lines.push(self.paper.clone());
        }
    }

    fn ask(&mut self, question: &str) -> Option<String> {
        self.say(question);
        if question.contains("line from") {
            if !self.slips.is_empty() {
                return Some(self.slips.remove(0)(&self.paper));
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

    fn bytes(&mut self, path: &str) -> io::Result<Vec<u8>> {
        if let Some(held) = self.passing.get(path) {
            return Ok(held.clone());
        }
        let text = self.read(path)?;
        Ok(match path {
            "backup.age" => self.backup.clone(),
            _ if self.spoils && path.contains(".part-") => text.replacen('A', "B", 1).into_bytes(),
            _ => text.into_bytes(),
        })
    }

    fn write(&mut self, path: &str, text: &str) -> io::Result<()> {
        let full = self.full.is_some_and(|part| path.contains(part)) && !text.is_empty();
        let text = if full { "{" } else { text };
        self.files.insert(path.to_owned(), text.to_owned());
        if full {
            return Err(io::ErrorKind::StorageFull.into());
        }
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

    fn create(&mut self, path: &str, files: &[(&str, &[u8])]) -> io::Result<()> {
        assert_eq!(self.there(path).ok(), Some(false));
        for (name, bytes) in files {
            let (path, bytes) = (format!("{path}/{name}"), bytes.to_vec());
            if path.starts_with(TEMPORARY) {
                self.passing.insert(path, bytes);
            } else {
                let text = String::from_utf8(bytes).map_err(io::Error::other)?;
                self.files.insert(path, text);
            }
        }
        Ok(())
    }

    fn temporary(&mut self) -> io::Result<String> {
        Ok(TEMPORARY.to_owned())
    }

    fn rename(&mut self, from: &str, to: &str) -> io::Result<()> {
        if self.there(to)? && !self.files.contains_key(to) {
            return Err(io::ErrorKind::DirectoryNotEmpty.into());
        }
        self.files.remove(to);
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
        self.passing.retain(|file, _| !file.starts_with(&inside));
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

    fn now(&mut self) -> UnixTime {
        UnixTime::new(self.now)
    }

    fn wait(&mut self, secs: u64) {
        self.now += secs;
        self.rival();
        if let (Some(commit), Some(main)) = (self.redeployed, self.workers.get_mut(MAIN)) {
            let name = "IDENT_COMMIT".to_owned();
            main.variables.insert(name, commit.to_owned());
        }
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
            self.objects.insert(id.note(), sealed);
        }
    }

    fn resolves(&mut self, host: &str) -> io::Result<bool> {
        assert!(host.starts_with("id."), "{host}");
        self.dns
            .ok_or_else(|| io::Error::other("Temporary failure in name resolution"))
    }

    fn token(&mut self) -> Option<String> {
        self.token.map(str::to_owned)
    }

    fn curl(&mut self, config: &str) -> io::Result<Answer> {
        let said = self.requested(config);
        assert_eq!(said.as_ref().err(), None);
        said.map_err(io::Error::other)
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
}

/// What the last upload of `ident` binds and says.
fn sent(machine: &Fake) -> Worker {
    machine.workers.get(MAIN).cloned().unwrap_or_default()
}

fn binds(machine: &Fake, name: &str, kind: &str) -> bool {
    let bindings = sent(machine).bindings;
    bindings.contains(&(name.to_owned(), kind.to_owned()))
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

/// One that is known to have an administrator.
fn settled() -> Result<Fake, String> {
    let mut machine = founded()?;
    let main = machine.workers.get_mut(MAIN).ok_or("no Worker")?;
    main.secrets.insert(MARK.to_owned(), "yes".to_owned());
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
        .filter(|call| call.starts_with("POST queues "));
    assert_eq!(made.collect::<Vec<_>>(), ["POST queues logout-notices"]);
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
            "PUT workers/scripts/ident-hasher",
            "POST workers/scripts/ident-hasher/subdomain",
            "POST queues ident-followups",
            "POST queues logout-notices",
            "POST queues operator-commands",
            "POST queues operator-answers",
            "POST r2/buckets sign-in-backups",
            "PUT workers/scripts/ident",
            "POST workers/scripts/ident/subdomain",
            "PUT workers/domains id.example.org",
            "POST queues/id-ident-followups/consumers",
            "POST queues/id-logout-notices/consumers",
            "POST queues/id-operator-commands/consumers",
            "PUT workers/scripts/ident/schedules",
            "PUT workers/scripts/ident/secrets IDENT_SETUP_DIGEST",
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
        .map(|(path, text)| (path.as_str(), text.lines().next().unwrap_or_default()))
        .collect();
    let recipient = format!("{FOLDER}/recipient.txt");
    let armor = "-----BEGIN AGE ENCRYPTED FILE-----";
    assert_eq!(written, [(KEYS, armor), (&recipient, &machine.recipient())]);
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
fn a_deployment_has_what_was_built_and_its_own() -> Result<(), String> {
    let mut machine = Fake::new();
    run(
        &mut machine,
        &format!("{FIRST} --clients clients.json --mail-from id@example.org"),
    )?;
    let main = sent(&machine);
    for (name, kind) in [
        ("ACCOUNTS", "durable_object_namespace"),
        ("BACKUPS", "r2_bucket"),
        ("FOLLOWUPS", "queue"),
        ("HASHER", "service"),
        ("LIMIT_LOGIN", "ratelimit"),
        ("MAIL", "send_email"),
    ] {
        assert!(binds(&machine, name, kind), "{name}: {:?}", main.bindings);
    }
    assert_eq!(main.crons, ["17 * * * *", "41 7,8,9 * * *"]);
    for worker in [MAIN, HASHER] {
        let open = machine.workers.get(worker).and_then(|one| one.open);
        assert_eq!(open, Some(false), "{worker}");
    }
    let domain = ("id.example.org".to_owned(), MAIN.to_owned());
    assert_eq!(machine.domains, [domain].into());
    assert_eq!(
        machine.readers.get("operator-commands").map(String::as_str),
        Some(
            r#"ident {"batch_size":1,"max_concurrency":1,"max_retries":5,"max_wait_time_ms":1000,"retry_delay":20}"#
        )
    );
    assert_eq!(machine.readers.len(), 3);
    let recipient = machine.recipient();
    let want = [
        ("IDENT_CLIENTS", r#"{"clients":[]}"#),
        ("IDENT_EXPORT_TO", recipient.as_str()),
        ("IDENT_ISSUER", "https://id.example.org"),
        ("IDENT_MAIL_FROM", "id@example.org"),
        ("IDENT_NEAR", "enam"),
        ("IDENT_PEPPERS", "1"),
        ("IDENT_RP_ID", "id.example.org"),
        ("IDENT_SERVICE_NAME", "Hearth"),
        ("MADE_BY", "deploy"),
    ];
    assert_eq!(
        main.variables,
        want.map(|(name, text)| (name.to_owned(), text.to_owned()))
            .into()
    );
    Ok(())
}

#[test]
fn mail_is_turned_off_again_and_the_plan_says_so() -> Result<(), String> {
    const OFF: &str = "It sends no mail from now on";
    let sender = |machine: &Fake| {
        let from = sent(machine).variables.get("IDENT_MAIL_FROM").cloned();
        (binds(machine, "MAIL", "send_email"), from)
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

fn lifetimes(machine: &Fake) -> Vec<(&str, &str)> {
    let main = machine.workers.get(MAIN);
    let variables = main.into_iter().flat_map(|main| &main.variables);
    variables
        .filter(|(name, _)| {
            ["REFRESH", "PASSKEY", "PAIR"]
                .iter()
                .any(|kind| name.starts_with(&format!("IDENT_{kind}_")))
        })
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

#[test]
fn a_dry_run_shows_a_lifetime_and_sends_nothing() -> Result<(), String> {
    let mut machine = Fake::new();
    machine.token = None;
    run(
        &mut machine,
        "--address id.example.org --refresh-secs 7776000 --dry-run",
    )?;
    let shown = "Lifetimes     --refresh-secs 7776000; any other as deployed";
    assert!(machine.said.contains(shown), "{}", machine.said);
    run(
        &mut machine,
        "--address id.example.org --refresh-secs none --dry-run",
    )?;
    let shown = "Lifetimes     --refresh-secs none; any other as deployed";
    assert!(machine.said.contains(shown), "{}", machine.said);
    assert!(machine.requests.is_empty() && machine.workers.is_empty());
    Ok(())
}

#[test]
fn a_lifetime_is_set_kept_and_taken_back() -> Result<(), String> {
    let mut machine = founded()?;
    machine.dns = Some(true);
    assert_eq!(lifetimes(&machine), []);
    if let Some(main) = machine.workers.get_mut(MAIN) {
        main.variables
            .insert("IDENT_PAIR_IDLE_SECS".to_owned(), "86400".to_owned());
    }
    let set = [
        ("IDENT_PAIR_ABSOLUTE_SECS", "172800"),
        ("IDENT_PAIR_IDLE_SECS", "86400"),
        ("IDENT_PASSKEY_ABSOLUTE_SECS", "31536000"),
        ("IDENT_PASSKEY_IDLE_SECS", "7200"),
        ("IDENT_REFRESH_SECS", "7776000"),
    ];
    let flags = "--refresh-secs 7776000 --passkey-absolute-secs 31536000 --passkey-idle-secs 7200 --pair-absolute-secs 172800";
    for flags in [flags, ""] {
        run(&mut machine, &format!("--yes {flags}"))?;
        assert_eq!(lifetimes(&machine), set, "{flags}");
        assert!(
            machine.said.contains("--pair-idle-secs 86400"),
            "{}",
            machine.said
        );
    }
    run(&mut machine, "--yes --refresh-secs none")?;
    assert_eq!(lifetimes(&machine), set[..4]);
    Ok(())
}

#[test]
fn a_lifetime_the_worker_would_refuse_is_refused_first() -> Result<(), String> {
    let mut machine = founded()?;
    machine.dns = Some(true);
    machine.built = 0;
    let session = "from 7200 to 31536000";
    for (flag, value, range) in [
        ("--refresh-secs", "0", "from 1 to 31536000"),
        ("--refresh-secs", "31536001", "from 1 to 31536000"),
        ("--passkey-absolute-secs", "7199", session),
        ("--passkey-idle-secs", "31536001", session),
        ("--pair-absolute-secs", "30d", session),
        ("--pair-idle-secs", "07200", session),
    ] {
        let why = refused(&mut machine, &format!("--yes {flag} {value}"));
        let word = format!("{flag} takes whole seconds {range}");
        assert!(why.contains(&word), "{flag} {value}: {why}");
    }
    // one that the dashboard holds stops the update too, also when its other half is given
    if let Some(main) = machine.workers.get_mut(MAIN) {
        main.variables
            .insert("IDENT_PASSKEY_IDLE_SECS".to_owned(), "60".to_owned());
    }
    let why = refused(&mut machine, "--yes --passkey-absolute-secs 86400");
    assert!(
        why.starts_with("IDENT_PASSKEY_IDLE_SECS is refused. --passkey-idle-secs"),
        "{why}"
    );
    run(&mut machine, "--yes --passkey-idle-secs none")?;
    assert_eq!(lifetimes(&machine), []);
    Ok(())
}

#[test]
fn a_second_run_keeps_every_secret_and_variable() -> Result<(), String> {
    let mut machine = settled()?;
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
            "PUT workers/scripts/ident-hasher",
            "POST workers/scripts/ident-hasher/subdomain",
            "PUT workers/scripts/ident",
            "POST workers/scripts/ident/subdomain",
            "PUT queues/id-ident-followups/consumers/of-ident-followups",
            "PUT queues/id-logout-notices/consumers/of-logout-notices",
            "PUT queues/id-operator-commands/consumers/of-operator-commands",
            "PUT workers/scripts/ident/schedules",
        ]
    );
    assert_eq!(machine.workers, before);
    assert!(
        machine.links().is_empty() && !machine.said.contains("--new-link"),
        "{}",
        machine.said
    );
    Ok(())
}

/// What leads to the deployment.
fn led(machine: &Fake) -> String {
    let (main, hasher) = (sent(machine), machine.workers.get(HASHER));
    let hasher = hasher.map(|one| one.open);
    let (crons, open) = (main.crons, main.open);
    let (domains, readers) = (&machine.domains, &machine.readers);
    format!("{crons:?} {open:?} {hasher:?} {domains:?} {readers:?}")
}

#[test]
fn a_run_after_any_stop_finishes_the_work() -> Result<(), String> {
    let whole = founded()?;
    let steps = whole.changes.len();
    for stop in (0..steps).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        let mut machine = Fake::new();
        machine.stop = Some(stop);
        let why = deploy(&mut machine, "t", &asked(FIRST)).err();
        let why = why.unwrap_or_default();
        assert!(why.contains("Run the same command again"), "{stop:?} {why}");
        let shown = format!("{why}{}{}", machine.said, machine.arguments);
        assert!(machine.links().is_empty(), "{stop:?}");
        let before = machine.workers.clone();

        run(&mut machine, FIRST)?;
        // the digest arrived and the run ended before it could show the link
        if matches!(stop, Stop::After(at) if at + 1 == steps) {
            assert!(machine.links().is_empty(), "{stop:?}");
            run(&mut machine, "--new-link --yes")?;
        }
        assert!(
            machine.link_opens() && machine.queues == QUEUES && machine.bucket,
            "{stop:?}: {}",
            machine.said
        );
        assert_eq!(led(&machine), led(&whole), "{stop:?}");
        assert_eq!(machine.lines.len(), 1, "{stop:?}");
        for (worker, secret) in [(HASHER, PEPPER), (MAIN, KEK)] {
            let now = machine.secret(worker, secret);
            assert_eq!(now.map(String::len), Some(43), "{stop:?}");
            assert!(now.is_some_and(|now| !shown.contains(now)), "{stop:?}");
            let then = before.get(worker).and_then(|one| one.secrets.get(secret));
            assert!(
                then.is_none() || then == now,
                "{stop:?} drew {secret} again"
            );
        }
    }
    Ok(())
}

/// As release 0.1.1 left one that it restored: with no link, and no word of who made it.
fn unmarked() -> Result<Fake, String> {
    let mut machine = founded()?;
    let main = machine.workers.get_mut(MAIN).ok_or("no Worker")?;
    main.variables.remove("MADE_BY");
    main.secrets.remove(DIGEST);
    // nobody is there to type the line from the paper
    machine.alone = true;
    machine.paper.clear();
    Ok(machine)
}

const MARK: &str = "HAS_ADMINISTRATOR";
const CANNOT_TELL: &str = "cannot tell whether there is an administrator";

#[test]
fn an_update_alone_learns_once_that_there_is_an_administrator() -> Result<(), String> {
    let mut machine = unmarked()?;
    machine.running.administered = Some(Reply::Administrator(true));
    machine.running.drops = 2;
    run(&mut machine, "--yes")?;
    assert_eq!(
        machine.changes[8..],
        [
            "PUT workers/scripts/ident/secrets QUESTION_KEY",
            "POST queues/id-operator-answers/consumers",
            "PATCH workers/scripts/ident/secrets-bulk",
        ]
    );
    let held: Vec<_> = sent(&machine).secrets.into_keys().collect();
    assert_eq!(held, [MARK, KEK]);
    for word in ["It asks the deployment whether", "It has an administrator"] {
        assert!(machine.said.contains(word), "{word}: {}", machine.said);
    }
    assert!(!machine.said.contains(CANNOT_TELL), "{}", machine.said);
    assert_eq!(machine.running.questions, 3);

    let before = machine.workers.clone();
    run(&mut machine, "--yes")?;
    assert_eq!(machine.workers, before);
    assert_eq!(machine.changes.len(), 8, "{:?}", machine.changes);
    assert_eq!(machine.running.questions, 3);
    for word in ["administrator", "setup link", "--new-link"] {
        assert!(!machine.said.contains(word), "{word}: {}", machine.said);
    }
    Ok(())
}

#[test]
fn a_deployment_without_an_administrator_is_never_marked_and_the_way_to_a_link_is_told()
-> Result<(), String> {
    let mut machine = unmarked()?;
    machine.running.administered = Some(Reply::Administrator(false));
    let before = machine.workers.clone();
    for times in 1..=2 {
        run(&mut machine, "--yes")?;
        assert_eq!(machine.workers, before);
        assert_eq!(machine.running.questions, times);
        for word in [
            "Nobody gave their names with a setup link yet, or",
            "did not finish in the 15 minutes after it. A new link: ident cloudflare deploy --new-link",
            "the restore holds every administrator who is left. No link opens there:",
            "ident cloudflare restore`, and choose an administrator who can still sign in",
        ] {
            assert!(machine.said.contains(word), "{word}: {}", machine.said);
        }
    }
    run(&mut machine, "--new-link --yes")?;
    assert!(machine.link_opens(), "{}", machine.said);
    assert_eq!(machine.running.questions, 2);
    Ok(())
}

#[test]
fn no_answer_or_a_doubtful_one_marks_nothing_and_breaks_no_update() -> Result<(), String> {
    const NO_RIGHT: &str = "{}\n403";
    type Case = (Option<Reply>, (usize, &'static str, &'static str));
    let yes = || Some(Reply::Administrator(true));
    let cases: [Case; 7] = [
        (None, (0, "", "")),
        (Some(Reply::Failed), (0, "", "")),
        (Some(Reply::Unknown), (0, "", "")),
        (Some(Reply::Untimely(1)), (0, "", "")),
        (yes(), (usize::MAX, "/messages", NO_RIGHT)),
        (yes(), (usize::MAX, "/messages", "\n000")),
        (
            yes(),
            (usize::MAX, "/id-operator-answers/consumers", NO_RIGHT),
        ),
    ];
    for (reply, broken) in cases {
        let mut machine = unmarked()?;
        let case = format!("{reply:?} {broken:?}");
        machine.running.administered = reply;
        machine.broken = broken;
        let before = machine.workers.clone();
        run(&mut machine, "--yes")?;
        assert_eq!(machine.workers, before, "{case}");
        assert!(machine.now <= 110, "{case}: {}", machine.now);
        for word in [
            CANNOT_TELL,
            "ident cloudflare deploy --new-link",
            "is updated. It answers and is ready",
        ] {
            assert!(machine.said.contains(word), "{case}: {}", machine.said);
        }
        assert!(machine.links().is_empty(), "{case}");
    }
    Ok(())
}

#[test]
fn a_call_that_fails_while_it_learns_breaks_no_update_and_the_next_one_learns() -> Result<(), String>
{
    for stop in (8..11).flat_map(|at| [Stop::Before(at), Stop::After(at)]) {
        for is in [true, false] {
            let mut machine = unmarked()?;
            machine.running.administered = Some(Reply::Administrator(is));
            machine.changes.clear();
            machine.stop = Some(stop);
            deploy(&mut machine, "t", &asked("--yes"))?;
            run(&mut machine, "--yes")?;
            let held = sent(&machine).secrets;
            assert_eq!(held.contains_key(MARK), is, "{stop:?}");
            assert!(!held.contains_key("QUESTION_KEY"), "{stop:?}");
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
    assert!(
        machine
            .said
            .contains("finished with an earlier link, this one opens nothing")
    );
    Ok(())
}

#[test]
fn a_worker_that_came_since_the_look_keeps_its_secret() -> Result<(), String> {
    let there = founded()?.workers;
    for (name, changes) in [(HASHER, 0), (MAIN, 7)] {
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
    let why = refused(&mut hasher_gone, FIRST);
    assert!(why.contains("delete nothing. With a backup they make a new deployment: homelab/RECOVERY.md, \"Restore\"."), "{why}");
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
    several.accounts = Some(r#"[{"id":"a1","name":"Ada"},{"id":"b2","name":"Bo"}]"#);
    assert!(refused(&mut several, FIRST).contains("--account b2  Bo"));
    run(&mut several, &format!("{FIRST} --account a1"))?;
    let mut blind = Fake::new();
    blind.accounts = Some("[]");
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
        (
            "[\"family\", \"friends\"]",
            "\"everybody\"",
            "groups of client 1 is \"everybody\", and no application is open to everybody any more. Write the names of groups, as in [\"family\"], and put into those groups whom you let in. That is app-0.",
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
fn a_deployed_list_that_lets_in_everybody_stops_the_update_before_it_changes_anything()
-> Result<(), String> {
    let mut machine = Fake::new();
    machine.files.insert("list.json".to_owned(), list(2));
    run(&mut machine, &format!("{FIRST} --clients list.json"))?;
    let main = machine.workers.get_mut(MAIN).ok_or("no Worker")?;
    let deployed = main.variables.get_mut("IDENT_CLIENTS").ok_or("no list")?;
    *deployed = deployed.replacen(r#"["family","friends"]"#, r#""everybody""#, 1);
    machine.built = 0;
    let why = refused(&mut machine, "--yes");
    for words in [
        "That is app-0.",
        "Write the names of groups",
        "run this again with --clients FILE",
        "Nothing was changed.",
    ] {
        assert!(why.contains(words), "{words}: {why}");
    }
    run(&mut machine, "--clients list.json --yes")
}

#[test]
fn the_plan_names_what_nobody_can_enter_and_the_commit() -> Result<(), String> {
    let mut machine = Fake::new();
    let groups = "[\"family\", \"friends\"]";
    let closed = list(4)
        .replacen(&format!("      \"groups\": {groups},\n"), "", 1)
        .replacen(groups, "[]", 1);
    machine.files.insert("list.json".to_owned(), closed);
    machine.commit = Some("8d3ef72");
    run(&mut machine, &format!("{FIRST} --clients list.json"))?;
    let word = "since the list names no groups for them: app-0, app-1. ";
    assert!(machine.said.contains(word), "{}", machine.said);
    assert!(machine.said.contains("Commit        8d3ef72\n"));
    let unseen = "A service in no group is seen by nobody.";
    assert!(!machine.said.contains(unseen), "a first deploy has none");
    machine.said.clear();
    machine.commit = None;
    run(&mut machine, "--yes")?;
    assert!(machine.said.contains(word), "{}", machine.said);
    assert!(machine.said.contains("Commit        not known"));
    assert!(machine.said.contains(unseen));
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
fn an_oversized_apps_json_round_trips_through_chunking_and_reassembly() -> Result<(), String> {
    use crate::config::{self, Refused, Variable};
    use ident_host::{Bundle, ClientsError};

    // Build a realistic oversized apps.json (>60 KB, spanning 13 chunks, within MAX_LISTED=24)
    // by giving 20 clients multiple long redirect URIs.
    let mut entries = Vec::new();
    for i in 0..20 {
        let uris: Vec<String> = (0..4)
            .map(|u| {
                format!(
                    r#""https://app-{i:02}.example.org/cb/{u}/{}""#,
                    "a".repeat(720)
                )
            })
            .collect();
        entries.push(format!(
            r#"{{"client_id":"app-{i:02}","redirect_uris":[{}],"token_endpoint_auth_method":"none","id_token_signed_response_alg":"ES256","groups":["staff"]}}"#,
            uris.join(",")
        ));
    }
    let raw = format!("{{\"clients\":[\n  {}\n]}}", entries.join(",\n  "));
    let compacted = compact(&raw).map_err(|e| e.to_string())?;
    assert!(
        compacted.len() > 60_000 && compacted.len() <= 65_536,
        "len={}",
        compacted.len()
    );

    let chunked = pieces(&compacted);
    assert!(chunked.len() >= 13 && chunked.len() <= usize::from(MAX_PIECES));
    assert!(chunked.values().all(|piece| piece.len() <= 5_000));

    let mut given = vec![
        (Variable::Issuer, Some("https://id.example.org".to_owned())),
        (Variable::RpId, Some("example.org".to_owned())),
        (Variable::ServiceName, Some("Example".to_owned())),
        (Variable::Peppers, Some("1".to_owned())),
    ];
    for (name, text) in &chunked {
        let var = config::variable(name)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("unexpected var {name}"))?;
        given.push((var, Some(text.clone())));
    }
    let settings = config::settings(&given).map_err(|e| e.to_string())?;
    assert_eq!(settings.declared().0, Some(compacted.as_str()));
    let pages = Bundle::read(b"[]", |_| None).map_err(|e| format!("{e:?}"))?;
    settings
        .deployment(pages, true)
        .map_err(|e| e.to_string())?;

    // Dropping a middle chunk must refuse the deployment instead of silently truncating.
    let mut gapped = given.clone();
    gapped.retain(|(var, _)| *var != Variable::ClientsPiece(7));
    let pages = Bundle::read(b"[]", |_| None).map_err(|e| format!("{e:?}"))?;
    let err = config::settings(&gapped)
        .and_then(|s| s.deployment(pages, true))
        .err();
    assert_eq!(err, Some(Refused::Clients(ClientsError::Malformed)));

    // Multi-byte UTF-8 characters sitting right across exact 5,000-byte cut points
    // split cleanly on char boundaries and reassemble byte-for-byte.
    let utf8_text = format!(
        r#"{{"clients":[{{"client_id":"u","redirect_uris":["https://u.example/cb"],"token_endpoint_auth_method":"none","id_token_signed_response_alg":"ES256","groups":["{}"]}}]}}"#,
        "é".repeat(4_000)
    );
    let utf8_chunks = pieces(&utf8_text);
    assert!(utf8_chunks.len() >= 2);
    assert!(utf8_chunks.values().all(|piece| piece.len() <= 5_000));
    let mut joined = String::new();
    for idx in 1..=utf8_chunks.len() {
        let key = if idx == 1 {
            "IDENT_CLIENTS".to_owned()
        } else {
            format!("IDENT_CLIENTS_{idx}")
        };
        joined.push_str(utf8_chunks.get(&key).ok_or("missing utf8 chunk")?);
    }
    assert_eq!(joined, utf8_text);
    Ok(())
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
        let vars = sent(&machine).variables;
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
fn a_dry_run_without_a_token_shows_what_it_would_send_and_asks_nobody() -> Result<(), String> {
    let mut machine = Fake::new();
    machine.token = None;
    run(
        &mut machine,
        "--address id.example.org --name Hearth --dry-run",
    )?;
    assert!(machine.requests.is_empty() && machine.arguments.is_empty());
    for word in [
        "a first deploy asks",
        "The Worker ident-hasher would be sent",
        "\"text\": \"https://id.example.org\"",
        "t/worker/worker/index_bg.wasm",
        "17 * * * *; 41 7,8,9 * * *",
    ] {
        assert!(machine.said.contains(word), "{word}: {}", machine.said);
    }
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
fn a_keys_file_in_the_form_of_0_1_1_that_the_age_program_sealed_opens() -> Result<(), String> {
    let (line, armor) = SEALED_BY_AGE.split_once('\n').ok_or("no line")?;
    let mut machine = Fake::new();
    line.clone_into(&mut machine.paper);
    machine.files.insert(KEYS.to_owned(), armor.to_owned());
    run(&mut machine, FIRST)?;
    for (worker, name, key) in [(HASHER, PEPPER, [1; 32]), (MAIN, KEK, [2; 32])] {
        assert_eq!(machine.secret(worker, name), Some(&b64url_encode(&key)));
    }
    Ok(())
}

#[test]
fn a_mistyped_line_is_asked_for_again_and_none_ends_the_run() -> Result<(), String> {
    let mut machine = Fake::new();
    machine.slips = vec![
        |line| format!("{}!", line.get(..20).unwrap_or_default()),
        |line| line.to_ascii_lowercase().replace('q', " q "),
    ];
    run(&mut machine, FIRST)?;
    let word = "first 20 characters are right";
    assert_eq!(machine.said.matches(word).count(), 1, "{}", machine.said);
    assert_eq!(machine.said.matches("That is not the line").count(), 1);

    machine.workers.clear();
    machine.slips = vec![|line| line.replacen("-PQ-1", "-PQ-1Q", 1), |_| old_line()];
    run(&mut machine, FIRST)?;
    let word = "That line does not open the file";
    assert_eq!(machine.said.matches(word).count(), 2, "{}", machine.said);

    machine.workers.clear();
    machine.built = 0;
    machine.slips = vec![|_| String::new()];
    assert!(refused(&mut machine, FIRST).contains("If the paper is lost"));
    let mut machine = Fake::new();
    machine.slips = vec![|_| "mistyped".to_owned(), |_| String::new()];
    assert!(refused(&mut machine, FIRST).contains("opens nothing: throw it away"));
    Ok(())
}

#[test]
fn a_run_without_what_the_keys_file_needs_changes_nothing() -> Result<(), String> {
    let mut alone = Fake::new();
    alone.alone = true;
    assert!(refused(&mut alone, FIRST).contains("at a terminal"));
    assert!(alone.lines.is_empty());
    let mut spoilt = Fake::new();
    spoilt.spoils = true;
    assert!(refused(&mut spoilt, FIRST).contains("does not open again"));

    let mut machine = founded()?;
    machine.alone = true;
    run(&mut machine, "--yes")?;
    assert!(!machine.said.contains("no keys file"), "{}", machine.said);
    machine.remove(FOLDER);
    run(&mut machine, "--yes")?;
    assert!(machine.said.contains("no keys file"), "{}", machine.said);

    machine.alone = false;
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
        let text = machine.unsealed(KEYS).ok_or("not opened")?;
        machine.seal(KEYS, &change(&text));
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
        recipient: other.recipient(),
        ..Keys::default()
    };
    let text = written(&keys, "id.example.net", "2026-12-27", &other.paper);
    other.seal(KEYS, &text);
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
        machine.paper.clone_from(&first.paper);
        let keys = Keys {
            peppers: [(1, pepper.clone())].into(),
            keks: [(1, one.to_owned()), (2, "second".to_owned())].into(),
            recipient: machine.recipient(),
            ..Keys::default()
        };
        let text = written(&keys, "id.example.org", "2026-12-28", &machine.paper);
        machine.seal(&format!("{FOLDER}/keys-2.age"), &text);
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
    let other = age_armor(&sealed(&old_line(), b"of another deployment"));
    machine.files.insert(KEYS.to_owned(), other);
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
    machine.broken = (
        1,
        "/r2/",
        "{\"success\":false,\"errors\":[{\"code\":10000,\"message\":\"Authentication error\"}],\"messages\":[],\"result\":null}\n403",
    );
    let said = run(&mut machine, FIRST).err().unwrap_or_default();
    assert!(said.starts_with("The R2 buckets could not be read. The token needs the right Workers R2 Storage: Edit. Nothing was changed."), "{said}");
    assert!(said.contains("Authentication error (code 10000)"), "{said}");
    assert!(machine.changes.is_empty(), "{:?}", machine.changes);
}

#[test]
fn an_account_without_r2_is_deployed_without_backups_until_it_has_it() -> Result<(), String> {
    let binds = |machine: &Fake| binds(machine, "BACKUPS", "r2_bucket");
    let mut machine = Fake::new();
    machine.no_r2 = true;
    run(&mut machine, FIRST)?;
    assert!(
        machine
            .said
            .contains("Backups       none: this account has no R2 yet")
    );
    assert!(!binds(&machine) && !machine.bucket && machine.link_opens());
    if let Some(main) = machine.workers.get_mut(MAIN) {
        main.secrets.insert(MARK.to_owned(), "yes".to_owned());
    }
    machine.no_r2 = false;
    for (changes, makes) in [(9, true), (8, false)] {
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
        r#"{{"address":"https://id.example.org","recipient":"{}","name":"{name}","time":1798357260,"bytes":11,"sha256":"{}","kek":1,"mac":""}}"#,
        machine.recipient(),
        hashed(text)
    );
    machine.objects.insert(name.to_owned(), text.into());
    machine
        .objects
        .insert("latest.json".to_owned(), note.into());
    machine.said.clear();
    Ok(machine)
}

fn download(machine: &mut Fake, account: Option<&str>) -> Result<String, String> {
    let account = Account::of(machine, account)?;
    let latest = newest(machine, &account)?;
    copy(machine, &account, &latest)
}

const COPY: &str = "h/ident-backup/id.example.org/backup-2026-12-27.age";

#[test]
fn the_last_backup_is_copied_whole_beside_the_keys_file() -> Result<(), String> {
    let mut machine = backed_up()?;
    let mut files = machine.files.clone();
    files.insert(COPY.to_owned(), "sealed rows".to_owned());
    download(&mut machine, Some("a1"))?;
    assert!(machine.said.contains(&format!("Done: {COPY}")));
    assert_eq!(machine.files, files);
    download(&mut machine, None)?;
    assert!(machine.said.contains("already and whole"));
    machine.files.insert(COPY.to_owned(), "another".to_owned());
    let why = download(&mut machine, None).err().unwrap_or_default();
    assert!(why.contains("left as it is"), "{why}");
    assert_eq!(machine.files.get(COPY).map(String::as_str), Some("another"));
    Ok(())
}

#[test]
fn a_backup_that_is_not_whole_or_not_of_this_folder_leaves_no_file() -> Result<(), String> {
    let changed = |from: &str, to: &str| {
        let mut machine = backed_up()?;
        if let Some(note) = machine.objects.get_mut("latest.json") {
            let text = String::from_utf8_lossy(note);
            assert!(text.contains(from));
            *note = text.replace(from, to).into();
        }
        Ok::<_, String>(machine)
    };
    let mut none = backed_up()?;
    none.objects.clear();
    let mut cut = backed_up()?;
    cut.objects
        .insert("nightly/2026-12-27.age".to_owned(), "sealed row".into());
    let mut other_bytes = backed_up()?;
    other_bytes
        .objects
        .insert("nightly/2026-12-27.age".to_owned(), "Sealed rows".into());
    let mut gone = backed_up()?;
    gone.objects.remove("nightly/2026-12-27.age");
    let mut no_folder = backed_up()?;
    no_folder.remove(FOLDER);
    for (mut machine, word) in [
        (none, "names no backup"),
        (cut, "not the whole backup"),
        (other_bytes, "not the whole backup"),
        (gone, "nightly/2026-12-27.age and does not have it"),
        (no_folder, "no keys file for id.example.org"),
        (changed("\"age1pq1", "\"age1pq2")?, "another secret line"),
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
        let why = download(&mut machine, None).err().unwrap_or_default();
        assert!(why.contains(word), "{word}: {why}");
        assert_eq!(machine.files, files, "{word}");
    }
    Ok(())
}

#[test]
fn only_a_bucket_without_the_note_names_no_backup() -> Result<(), String> {
    const NO_KEY: &str = r#"{"success":false,"errors":[{"code":10007,"message":"no"}]}"#;
    let none = "names no backup";
    let without = |change: fn(&mut Fake)| {
        let mut machine = backed_up()?;
        change(&mut machine);
        Ok::<_, String>(machine)
    };
    let mut cases = vec![
        (without(|machine| machine.objects.clear())?, none),
        (without(|machine| machine.bucket = false)?, "has no bucket"),
        (without(|machine| machine.no_r2 = true)?, "has no R2"),
    ];
    let broken = format!("{NO_KEY}\n500");
    for (part, first) in [
        ("/latest.json", "could not be read"),
        ("/nightly/", "not copied"),
    ] {
        for (instead, word) in [
            (requests::NO_RIGHT, "Workers R2 Storage: Read"),
            ("<html>\n403", "lacks a right"),
            ("<html>\n404", "refused this with 404"),
            (broken.as_str(), "no good answer (status 500)"),
            ("\n000", "no good answer (status 000)"),
            ("{}\n429", "Wait five minutes"),
        ] {
            let mut machine = backed_up()?;
            machine.broken = (1, part, instead.to_owned().leak());
            cases.push((machine, word));
            let mut machine = backed_up()?;
            machine.broken = (1, part, instead.to_owned().leak());
            cases.push((machine, first));
        }
    }
    for (mut machine, word) in cases {
        let files = machine.files.clone();
        let why = download(&mut machine, None).err().unwrap_or_default();
        assert!(why.contains(word), "{word}: {why}");
        assert_eq!(why.contains(none), word == none, "{word}: {why}");
        assert_eq!(machine.files, files, "{word}");
    }
    Ok(())
}

#[test]
fn a_backup_whose_connection_breaks_leaves_no_file_and_is_copied_by_the_next_run()
-> Result<(), String> {
    let mut machine = backed_up()?;
    let note = machine.objects.get("latest.json").map_or(0, Vec::len);
    // the note is shorter than where it breaks, and arrives whole
    let long = "r".repeat(note + 9);
    let text = String::from_utf8_lossy(machine.objects.get("latest.json").ok_or("no note")?);
    let text = text.replace("\"bytes\":11", &format!("\"bytes\":{}", long.len()));
    let text = text.replace(&hashed("sealed rows"), &hashed(&long));
    machine
        .objects
        .insert("latest.json".to_owned(), text.into());
    machine
        .objects
        .insert("nightly/2026-12-27.age".to_owned(), long.clone().into());
    let files = machine.files.clone();
    machine.breaks_at = Some(note + 4);
    let why = download(&mut machine, None).err().unwrap_or_default();
    assert!(why.contains("no good answer (status 200)"), "{why}");
    assert!(why.contains("bytes missing"), "{why}");
    assert_eq!(machine.files, files);
    machine.breaks_at = None;
    download(&mut machine, None)?;
    assert_eq!(machine.files.get(COPY), Some(&long));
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
