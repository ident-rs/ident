use std::collections::BTreeMap;
use std::fmt::Write as _;

use ident_accounts::ADMIN_LINK_SECS;
use ident_base::{Secret, UnixTime, b64url_decode, b64url_encode};
use ident_host::{
    COMMAND_SECS, Command, Day, KeyInfo, Order, PEPPERS, Reply, SecretKind, operator_key,
    parse_name,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::download::{copy, download};
use super::keys_file::{Keys, Place, mark, marks, used};
use super::{Account, HASHER, MAIN, account, deployed, rotate, secrets, step, told, wrangler};
use crate::config::{self, Variable};
use crate::entropy::source;
use crate::machine::Machine;
use crate::operator::{ANSWER_QUEUE, COMMAND_QUEUE};

pub(crate) const USAGE: &str = "\
usage: ident backup [--now] [--account ID]
Copies the last backup from your Cloudflare account into ~/ident-backup/<address>, beside the keys file. With --now the deployment makes one first, which asks for the secret line.
usage: ident link [--account ID]
Makes a new sign-in link for an administrator who has lost everything, and asks for the sign-in name.
usage: ident replace-key [--leaked] [--account ID]
Lists the signing keys and replaces those you choose: at once with --leaked, and otherwise within about 25 hours.
usage: ident rotate kek|pepper [--account ID]
Replaces the key-encryption key or the pepper, one step a run. Each run says when to run it again.";

const AFTER_LEAK: &str = "The backups made until now still have the leaked key, and a restore of one brings it back. So run `ident backup --now` next. If you ever restore an older one, run this command again right after it.";

const NOTHING: &str = "Nothing was changed.";
/// Longer than the platform delivers a command again.
const PATIENCE: u64 = 180;
/// As long as Cloudflare lets the deployment work on a backup.
const BACKUP_PATIENCE: u64 = 900;
const PAUSE: u64 = 2;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Do {
    Backup { now: bool },
    Link,
    Replace { leaked: bool },
    Rotate(SecretKind),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Operation {
    what: Do,
    account: Option<String>,
}

impl Operation {
    pub(crate) fn parse(
        name: &str,
        mut args: impl Iterator<Item = String>,
    ) -> Result<Self, String> {
        let mut what = match name {
            "backup" => Do::Backup { now: false },
            "link" => Do::Link,
            "replace-key" => Do::Replace { leaked: false },
            _ => match args.next().as_deref() {
                Some("kek") => Do::Rotate(SecretKind::Kek),
                Some("pepper") => Do::Rotate(SecretKind::Pepper),
                _ => return Err("rotate needs kek or pepper".to_owned()),
            },
        };
        let mut account = None;
        while let Some(flag) = args.next() {
            match (flag.as_str(), &mut what) {
                ("--account", _) => {
                    account = Some(args.next().ok_or("--account needs a value")?);
                }
                ("--now", Do::Backup { now }) => *now = true,
                ("--leaked", Do::Replace { leaked }) => *leaked = true,
                _ => return Err(format!("there is no flag {flag}")),
            }
        }
        Ok(Self { what, account })
    }
}

pub(super) struct Opened {
    pub(super) account: Account,
    pub(super) bare: String,
    pub(super) host: String,
    pub(super) place: Place,
    pub(super) keys: Keys,
    pub(super) line: String,
    pub(super) keks: Vec<u32>,
    pub(super) peppers: Vec<u32>,
    pub(super) listed: Vec<u32>,
    other: Option<u32>,
    pub(super) commit: Option<String>,
}

fn versions(names: &[String], kind: SecretKind) -> Vec<u32> {
    let mut held: Vec<_> = names
        .iter()
        .filter_map(|name| parse_name(name).filter(|(found, _)| *found == kind))
        .map(|(_, version)| version)
        .collect();
    held.sort_unstable();
    held
}

pub(super) fn vouched(names: &[String], keys: &Keys, version: u32) -> Option<bool> {
    let marks = marks(version);
    let mut held = names.iter().filter(|name| name.starts_with(&marks));
    let own = keys.peppers.get(&version);
    let own = own.and_then(|pepper| mark(version, pepper));
    let first = held.next()?;
    Some(own.as_ref() == Some(first) && held.next().is_none())
}

fn unkept(held: &[u32], kept: &BTreeMap<u32, String>) -> Option<u32> {
    let mut held = held.iter().copied();
    held.find(|version| !kept.contains_key(version))
}

impl Opened {
    fn new(machine: &mut impl Machine, target: &str, asked: Option<&str>) -> Result<Self, String> {
        if !machine.attended() {
            return Err(format!(
                "This asks for your secret line, so it needs you at a terminal, with nothing behind it that keeps what is shown (no | and no >). {NOTHING}"
            ));
        }
        let bare = format!("{target}/ident-bare.json");
        machine
            .write(&bare, "{}")
            .map_err(|e| format!("{bare}: {e}. {NOTHING}"))?;
        let account = account(machine, &bare, asked)?;
        let none = |name: &str| {
            format!(
                "Your account has no Worker {name}, so there is no deployment to ask. {NOTHING}"
            )
        };
        let names = secrets(machine, Some(&account), &bare, MAIN, NOTHING)?;
        let keks = versions(&names.ok_or_else(|| none(MAIN))?, SecretKind::Kek);
        let names = secrets(machine, Some(&account), &bare, HASHER, NOTHING)?;
        let hashing = names.ok_or_else(|| none(HASHER))?;
        let peppers = versions(&hashing, SecretKind::Pepper);
        let variables = deployed(machine, &account, &bare)?;
        let host = variables
            .get(Variable::Issuer.name())
            .and_then(|issuer| issuer.strip_prefix("https://"))
            .ok_or_else(|| {
                format!(
                    "The Worker {MAIN} has no address, so this command did not make it. {NOTHING}"
                )
            })?
            .to_owned();
        if variables.contains_key(Variable::Restore.name()) {
            return Err(format!(
                "A restore into this deployment is not over, and until then it takes no command. {NOTHING}"
            ));
        }
        let listed = variables
            .get(PEPPERS)
            .and_then(|text| config::peppers(text));
        let place = Place::of(machine, &host)?;
        if !place.held() || !place.is_of(machine, variables.get(Variable::ExportTo.name())) {
            return Err(format!(
                "{} is not the folder of the keys files of this deployment, and without them nobody can ask it anything. Copy the folder there from where you keep it. {NOTHING}",
                place.folder
            ));
        }
        machine.say(&format!(
            "The deployment at https://{host}, in the account {} ({}).",
            account.name, account.id
        ));
        let lost = "Without the paper this command can do nothing.";
        let (keys, line) = used(machine, &place, &host, lost)?;
        let unkept = unkept(&keks, &keys.keks).or_else(|| unkept(&peppers, &keys.peppers));
        if let Some(version) = unkept {
            return Err(format!(
                "The deployment has a key of version {version} that is in none of the keys files in {}. Another computer made it: copy its newest keys file into the folder. {NOTHING}",
                place.folder
            ));
        }
        let mut held = peppers.iter().copied();
        let other = held.find(|version| vouched(&hashing, &keys, *version) == Some(false));
        Ok(Self {
            account,
            bare,
            host,
            place,
            keys,
            line,
            keks,
            peppers,
            listed: listed.unwrap_or_default(),
            other,
            commit: variables.get(Variable::Commit.name()).cloned(),
        })
    }

    pub(super) fn stranger(&self, version: u32) -> String {
        format!(
            "The deployment has another pepper {version} than {}: another computer made it. Without that computer's newest keys file no backup opens a password. Go on there, or bring its folder here: first move the file here to another place and keep it, then copy the other computer's keys files into the folder.",
            self.place.file()
        )
    }

    pub(super) fn change(
        &self,
        machine: &mut impl Machine,
        what: &str,
        args: &[&str],
        input: &str,
    ) -> Result<(), String> {
        step(machine, Some(&self.account), what, &self.bare, args, input)
    }
}

fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '"' | '\\' => out.extend(['\\', c]),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[derive(Deserialize)]
struct Token {
    token: Option<String>,
    key: Option<String>,
    email: Option<String>,
}

#[derive(Deserialize)]
struct Said<T> {
    success: bool,
    result: Option<T>,
    errors: Option<Vec<Wrong>>,
}

#[derive(Deserialize)]
struct Wrong {
    message: String,
}

#[derive(Deserialize)]
struct Queue {
    queue_id: String,
    queue_name: String,
    #[serde(default)]
    consumers: Vec<Consumer>,
}

#[derive(Deserialize)]
struct Consumer {
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Pulled {
    messages: Vec<Message>,
}

#[derive(Deserialize)]
struct Message {
    body: String,
    lease_id: String,
    timestamp_ms: u64,
}

#[derive(Deserialize)]
struct Any {}

enum Failed {
    Refused(String),
    Unknown(String),
}

impl From<Failed> for String {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Refused(why) | Failed::Unknown(why) => why,
        }
    }
}

pub(super) struct Channel<'a> {
    of: &'a Opened,
    kek: u32,
    key: Secret<32>,
    commands: String,
    answers: String,
}

impl<'a> Channel<'a> {
    pub(super) fn open(
        machine: &mut impl Machine,
        of: &'a Opened,
        kek: u32,
    ) -> Result<(Self, Vec<KeyInfo>), String> {
        let unread =
            || format!("The key-encryption key {kek} in the keys file is damaged. {NOTHING}");
        let text = of.keys.keks.get(&kek).ok_or_else(unread)?;
        let raw: [u8; 32] = b64url_decode(text)
            .ok()
            .and_then(|raw| raw.try_into().ok())
            .ok_or_else(unread)?;
        let mut channel = Self {
            of,
            kek,
            key: operator_key(&Secret::new(raw)).ok_or_else(unread)?,
            commands: String::new(),
            answers: String::new(),
        };
        let queues: Vec<Queue> = channel.api(machine, "queues?per_page=100", None)?;
        let find = |name: &str| {
            let mut queues = queues.iter();
            queues.find(|one| one.queue_name == name).ok_or_else(|| {
                format!("The account has no queue {name}: this deployment is older than this command. Run `ident deploy` first. {NOTHING}")
            })
        };
        channel.commands.clone_from(&find(COMMAND_QUEUE)?.queue_id);
        let answers = find(ANSWER_QUEUE)?;
        channel.answers.clone_from(&answers.queue_id);
        if !answers.consumers.iter().any(|one| one.kind == "http_pull") {
            let args = ["queues", "consumer", "http", "add", ANSWER_QUEUE];
            of.change(machine, "Letting your account read the answers", &args, "")?;
        }
        match channel.ask(machine, Order::Keys)? {
            Reply::Keys(keys) => Ok((channel, keys)),
            other => Err(refused(&other)),
        }
    }

    fn api<T: DeserializeOwned>(
        &self,
        machine: &mut impl Machine,
        path: &str,
        body: Option<&str>,
    ) -> Result<T, Failed> {
        let account = &self.of.account;
        // the token of `wrangler login` lasts an hour, and Wrangler renews it
        let args = ["auth", "token", "--json"];
        let answer = wrangler(machine, Some(account), &self.of.bare, &args, "");
        let answer = answer.map_err(Failed::Refused)?;
        let what =
            "Wrangler gave no token for Cloudflare's API. Run `wrangler login`, then this again.";
        // the error could hold the token
        let token: Token = told(&answer, what).map_err(|_| Failed::Refused(what.to_owned()))?;
        let headers = match token {
            Token {
                token: Some(token), ..
            } => vec![format!("Authorization: Bearer {token}")],
            Token {
                key: Some(key),
                email: Some(email),
                ..
            } => vec![
                format!("X-Auth-Key: {key}"),
                format!("X-Auth-Email: {email}"),
            ],
            _ => return Err(Failed::Refused(what.to_owned())),
        };
        let base = "https://api.cloudflare.com/client/v4/accounts";
        let url = quoted(&format!("{base}/{}/{path}", account.id));
        let mut how = format!(
            "url = {url}\nsilent\nshow-error\nproto = \"=https\"\nmax-time = 30\nwrite-out = \"\\n%{{http_code}}\"\n"
        );
        for header in headers {
            let _ = writeln!(how, "header = {}", quoted(&header));
        }
        if let Some(body) = body {
            how.push_str("header = \"Content-Type: application/json\"\n");
            let _ = writeln!(how, "data-raw = {}", quoted(body));
        }
        let answer = machine.curl(&how).map_err(|e| {
            Failed::Refused(format!(
                "curl does not start ({e}). Install it, then run this again."
            ))
        })?;
        let (text, status) = answer.out.rsplit_once('\n').unwrap_or_default();
        let errors = match serde_json::from_str(text).ok() {
            Some(Said {
                success: true,
                result: Some(result),
                ..
            }) => return Ok(result),
            Some(Said { errors, .. }) => errors.unwrap_or_default(),
            None => Vec::new(),
        };
        let mut why: Vec<_> = errors.into_iter().map(|one| one.message).collect();
        why.extend(Some(answer.err.trim().to_owned()).filter(|err| !err.is_empty()));
        let why = why.join("; ");
        Err(if status.starts_with('4') {
            Failed::Refused(format!(
                "Cloudflare's API refused this with {status}: {why}. An API token needs the permission to edit queues."
            ))
        } else {
            Failed::Unknown(format!(
                "Cloudflare's API gave no good answer (status {status}): {why}."
            ))
        })
    }

    pub(super) fn ask(&self, machine: &mut impl Machine, order: Order) -> Result<Reply, String> {
        let mut e = source();
        let patience = if order == Order::Backup {
            BACKUP_PATIENCE
        } else {
            PATIENCE
        };
        let command = Command::new(order, &mut e);
        let begun = machine.now().secs();
        let sealed = command
            .seal(self.kek, &self.key, UnixTime::new(begun), &mut e)
            .ok_or("The command could not be sealed.")?;
        let body = format!(
            r#"{{"body":"{}","content_type":"text"}}"#,
            b64url_encode(&sealed)
        );
        let to = format!("queues/{}/messages", self.commands);
        let mut last = match self.api::<Any>(machine, &to, Some(&body)) {
            Err(Failed::Refused(why)) => {
                return Err(format!("{why} The deployment was not asked."));
            }
            pushed => pushed.err().map(String::from),
        };
        let mut told = false;
        loop {
            match self.look(machine, &command) {
                Ok(Some(reply)) => return Ok(reply),
                Ok(None) => {}
                Err(failed) => last = Some(failed.into()),
            }
            let now = machine.now().secs();
            if now > begun + patience {
                let last = last.map(|why| format!("\nThe last call that failed: {why}"));
                return Err(format!(
                    "The deployment did not answer within {} minutes, so it is not known whether it did what was asked. Run the same command again, which does no harm. If it stays so, `wrangler tail ident` says why while this runs: one that still makes a backup answers when that is over, one that waits for its restore answers nothing, and one whose keys were replaced from another computer refuses these.{}",
                    patience / 60,
                    last.unwrap_or_default()
                ));
            }
            if !told && now > begun + 20 {
                told = true;
                machine.say(&format!(
                    "Waiting for the deployment. This can take {} minutes ...",
                    patience / 60
                ));
            }
            machine.wait(PAUSE);
        }
    }

    fn look(&self, machine: &mut impl Machine, command: &Command) -> Result<Option<Reply>, Failed> {
        let from = format!("queues/{}/messages", self.answers);
        let how = r#"{"batch_size":10,"visibility_timeout_ms":5000}"#;
        let pulled: Pulled = self.api(machine, &format!("{from}/pull"), Some(how))?;
        let now = machine.now().secs();
        let mut found = None;
        let mut done = Vec::new();
        for message in pulled.messages {
            let bytes = b64url_decode(&message.body).unwrap_or_default();
            let mine = command.is_answered_by(&bytes);
            if mine {
                found = found.or(command.answer(&bytes, &self.key));
            }
            if mine || message.timestamp_ms / 1_000 + COMMAND_SECS < now {
                done.push(format!(r#"{{"lease_id":{:?}}}"#, message.lease_id));
            }
        }
        if !done.is_empty() {
            let acks = format!(r#"{{"acks":[{}],"retries":[]}}"#, done.join(","));
            let _ = self.api::<Any>(machine, &format!("{from}/ack"), Some(&acks));
        }
        Ok(found)
    }
}

pub(super) fn refused(reply: &Reply) -> String {
    match reply {
        Reply::Missing => format!("The deployment knows nothing of that name. {NOTHING}"),
        Reply::Forbidden => format!(
            "That is not an administrator who is active. For anybody else an administrator makes a link under People. {NOTHING}"
        ),
        Reply::Untimely(now) => format!(
            "The command came too late or too early: the deployment's clock says {}. If your computer's clock is right, run this again. {NOTHING}",
            when(*now)
        ),
        Reply::NoBackup(why) => format!(
            "The deployment made no backup: {why}. `wrangler tail ident` can say more while you run this again."
        ),
        Reply::Unknown => format!(
            "The deployment is of an older version than this command. Run `ident deploy` first. {NOTHING}"
        ),
        _ => "The deployment could not finish this, and may have done a part. Run the same command again.".to_owned(),
    }
}

pub(super) fn when(secs: u64) -> String {
    let minutes = secs % 86_400 / 60;
    let day = Day(UnixTime::new(secs));
    format!("{day} {:02}:{:02} UTC", minutes / 60, minutes % 60)
}

pub(super) fn agreed(machine: &mut impl Machine, question: &str) -> bool {
    let answer = machine
        .ask(&format!("{question} [y/N]"))
        .unwrap_or_default();
    matches!(answer.as_str(), "y" | "Y" | "yes")
}

pub(crate) fn operate(
    machine: &mut impl Machine,
    target: &str,
    asked: &Operation,
) -> Result<(), String> {
    if asked.what == (Do::Backup { now: false }) {
        return download(machine, target, asked.account.as_deref());
    }
    let opened = Opened::new(machine, target, asked.account.as_deref())?;
    let newest = opened.keks.last().copied();
    let newest =
        newest.ok_or_else(|| format!("The Worker {MAIN} has no key-encryption key. {NOTHING}"))?;
    if let Some(version) = opened.other {
        let why = opened.stranger(version);
        if matches!(asked.what, Do::Rotate(_)) {
            return Err(format!("{why} {NOTHING}"));
        }
        machine.say(&format!("\n{why} This command goes on all the same."));
    }
    if let Do::Rotate(kind) = asked.what {
        return rotate::rotate(machine, target, opened, newest, kind);
    }
    let (channel, keys) = Channel::open(machine, &opened, newest)?;
    match asked.what {
        Do::Backup { .. } => {
            machine.say("\nThe deployment makes a backup ...");
            match channel.ask(machine, Order::Backup)? {
                Reply::Backup(latest) => copy(machine, &opened.account, &opened.bare, &latest),
                other => Err(refused(&other)),
            }
        }
        Do::Replace { leaked } => replace(machine, &channel, &keys, leaked),
        _ => link(machine, &channel),
    }
}

fn link(machine: &mut impl Machine, channel: &Channel<'_>) -> Result<(), String> {
    let username = machine
        .ask("\nThe sign-in name of the administrator (Enter alone stops):")
        .filter(|name| !name.is_empty())
        .ok_or_else(|| format!("Stopped. {NOTHING}"))?;
    match channel.ask(machine, Order::Link { username })? {
        Reply::Link(link) => {
            let ends = when(machine.now().secs().saturating_add(ADMIN_LINK_SECS));
            machine.say(&format!(
                "
This is the link, shown this once:

    https://{}{}

Whoever opens it can enrol a new passkey and is that administrator, so give it to nobody else. It works once, until {}. The history of the account shows that a link was made, and names no administrator for it. When it is used, close this window.",
                channel.of.host,
                link.as_str(),
                ends
            ));
            Ok(())
        }
        other => Err(refused(&other)),
    }
}

fn listed(keys: &[KeyInfo], now: u64) -> String {
    let mut out = String::new();
    for (at, key) in keys.iter().enumerate() {
        let what = if key.id_token {
            "ID tokens"
        } else {
            "access tokens"
        };
        let signs = if key.signs_from > now {
            "from"
        } else {
            "since"
        };
        let leaves = key.leaves.map(|at| format!(", leaves after {}", when(at)));
        let _ = writeln!(
            out,
            "  {}  {:<9}  {what:<13}  {}  signs {signs} {}{}",
            at + 1,
            key.alg,
            key.kid,
            when(key.signs_from),
            leaves.unwrap_or_default()
        );
    }
    out
}

fn replace(
    machine: &mut impl Machine,
    channel: &Channel<'_>,
    keys: &[KeyInfo],
    leaked: bool,
) -> Result<(), String> {
    if keys.is_empty() {
        return Err(format!("The deployment has no signing keys yet. {NOTHING}"));
    }
    let now = machine.now().secs();
    machine.say(&format!("\nThe signing keys:\n{}", listed(keys, now)));
    let question = "Which one is to be replaced? Its number, several with spaces between, or all (Enter alone stops):";
    let answer = machine.ask(question).unwrap_or_default();
    let chosen: Option<Vec<&KeyInfo>> = if answer == "all" {
        Some(keys.iter().collect())
    } else {
        let numbers = answer.split_whitespace();
        numbers
            .map(|one| keys.get(one.parse::<usize>().ok()?.checked_sub(1)?))
            .collect()
    };
    let chosen = chosen
        .filter(|chosen| !chosen.is_empty())
        .ok_or_else(|| format!("That is no number of the list. {NOTHING}"))?;
    machine.say(if leaked {
        "\nThese keys sign nothing from now on and are taken out of the published set. Where no other key signs, the new one begins 20 minutes from now: until then nobody signs in to the applications of that algorithm. People whose application still holds a token of the old key may have to sign in again. An application trusts the old key until it reads the set again, 5 minutes for one that heeds what it is told: restart those that may not."
    } else {
        "\nThese keys go on until their last tokens have run out, about 25 hours after the new ones begin, which is 20 minutes from now. Nobody notices. A key that nobody asks for any more gets no new one and leaves in about 25 hours. If somebody else may have a key, stop here and run this with --leaked."
    });
    if !agreed(machine, "\nGo on?") {
        return Err(NOTHING.to_owned());
    }
    let kids = chosen.iter().map(|key| key.kid.clone()).collect();
    match channel.ask(machine, Order::Replace { kids, leaked })? {
        Reply::Keys(keys) => {
            let now = machine.now().secs();
            let keys = listed(&keys, now);
            machine.say(&format!("\nDone. The signing keys are now:\n{keys}"));
            if leaked {
                machine.say(AFTER_LEAK);
            }
            Ok(())
        }
        other => Err(refused(&other)),
    }
}
