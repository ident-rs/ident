use std::collections::BTreeMap;
use std::fmt::Write as _;

use ident_accounts::ADMIN_LINK_SECS;
use ident_base::{Secret, UnixTime, b64url_decode};
use ident_host::{
    COMMAND_SECS, Command, Day, KeyInfo, Order, PEPPERS, Reply, SecretKind, operator_key,
    parse_name,
};

use super::cloudflare::Account;
use super::cloudflare::api::Failed;
use super::cloudflare::mail;
use super::cloudflare::status::status;
use super::download::{copy, list, newest, night};
use super::keys_file::{Keys, Place, mark, marks, used};
use super::{HASHER, MAIN, beside, rotate, served_host, settings, step};
use crate::config::{self, Variable};
use crate::entropy::source;
use crate::machine::Machine;
use crate::operator::{ANSWER_QUEUE, COMMAND_QUEUE};

pub(crate) const USAGE: &str = "\
usage: ident cloudflare status [--settings FILE] [--account ID]
Says what runs, whether it answers, when the last backup was made and what is set. It reads alone, changes nothing and does not ask for the secret line.
usage: ident cloudflare dns-check [--domain DOMAIN] [--settings FILE] [--account ID]
Checks the mail domain's Email Sending status and DNS records. It reads alone, changes nothing and does not ask for the secret line. Without --domain it checks the deployment's mail sender, or mail_from in --settings.
usage: ident cloudflare backup [--now | --list | --night NIGHT] [--settings FILE] [--account ID]
Copies the last backup from your Cloudflare account into ~/ident-backup/<address>, beside the keys file, and saves beside it what is set, for a restore. With --now the deployment makes one first, which asks for the secret line. --list shows the backups of the last 30 days and copies none. --night copies one of them, named as in that list, such as 2026-12-27.
usage: ident cloudflare link [--settings FILE] [--account ID]
Makes a new sign-in link for an administrator who has lost everything. It lists the administrators and asks for which.
usage: ident cloudflare replace-key [--leaked] [--settings FILE] [--account ID]
Lists the signing keys and replaces those you choose: at once with --leaked, and otherwise within about 25 hours.
usage: ident cloudflare rotate kek|pepper [--settings FILE] [--account ID]
Replaces the key-encryption key or the pepper, one step a run. Each run says when to run it again.
Of the settings file these take the account alone.";

const AFTER_LEAK: &str = "The backups made until now still have the leaked key, and a restore of one brings it back. So run `ident cloudflare backup --now` next. If you ever restore an older one, run this command again right after it.";

const NOTHING: &str = "Nothing was changed.";
const NOT_ASKED: &str = "The deployment was not asked.";
/// Longer than the platform delivers a command again.
const PATIENCE: u64 = 180;
/// As long as Cloudflare lets the deployment work on a backup.
const BACKUP_PATIENCE: u64 = 900;
pub(super) const PAUSE: u64 = 2;

#[derive(Debug, PartialEq, Eq)]
enum Which {
    Last,
    Now,
    List,
    Night(String),
}

#[derive(Debug, PartialEq, Eq)]
enum Do {
    Status,
    DnsCheck { domain: Option<String> },
    Backup(Which),
    Link,
    Replace { leaked: bool },
    Rotate(SecretKind),
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Operation {
    what: Do,
    account: Option<String>,
    settings: Option<String>,
}

impl Operation {
    pub(crate) fn parse(
        name: &str,
        mut args: impl Iterator<Item = String>,
    ) -> Result<Self, String> {
        let mut what = match name {
            "status" => Do::Status,
            "dns-check" => Do::DnsCheck { domain: None },
            "backup" => Do::Backup(Which::Last),
            "link" => Do::Link,
            "replace-key" => Do::Replace { leaked: false },
            _ => match args.next().as_deref() {
                Some("kek") => Do::Rotate(SecretKind::Kek),
                Some("pepper") => Do::Rotate(SecretKind::Pepper),
                _ => return Err("rotate needs kek or pepper".to_owned()),
            },
        };
        let (mut account, mut settings) = (None, None);
        while let Some(flag) = args.next() {
            match (flag.as_str(), &mut what) {
                ("--account", _) => {
                    account = Some(args.next().ok_or("--account needs a value")?);
                }
                ("--settings", _) => {
                    settings = Some(args.next().ok_or("--settings needs a value")?);
                }
                ("--domain", Do::DnsCheck { domain }) => {
                    *domain = Some(args.next().ok_or("--domain needs a value")?);
                }
                ("--now" | "--list" | "--night", Do::Backup(which)) => {
                    if *which != Which::Last {
                        return Err("backup takes one of --now, --list and --night".to_owned());
                    }
                    *which = match flag.as_str() {
                        "--now" => Which::Now,
                        "--list" => Which::List,
                        _ => Which::Night(args.next().ok_or("--night needs a value")?),
                    };
                }
                ("--leaked", Do::Replace { leaked }) => *leaked = true,
                _ => return Err(format!("there is no flag {flag}")),
            }
        }
        Ok(Self {
            what,
            account,
            settings,
        })
    }
}

impl Operation {
    /// A rotation of the pepper deploys.
    pub(super) fn sends(&self) -> bool {
        matches!(self.what, Do::Rotate(_))
    }
}

pub(super) struct Opened {
    pub(super) account: Account,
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

pub(super) fn versions(names: &[String], kind: SecretKind) -> Vec<u32> {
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

/// Refuses a folder that lacks a key of the deployment.
pub(super) fn covered(
    place: &Place,
    keys: &Keys,
    keks: &[u32],
    peppers: &[u32],
) -> Result<(), String> {
    let unkept = unkept(keks, &keys.keks).or_else(|| unkept(peppers, &keys.peppers));
    unkept.map_or(Ok(()), |version| {
        Err(format!(
            "The deployment has a key of version {version} that is in none of the keys files in {}. Another computer made it: copy its newest keys file into the folder.",
            place.folder
        ))
    })
}

pub(super) fn stranger(place: &Place, version: u32) -> String {
    format!(
        "The deployment has another pepper {version} than {}: another computer made it. Without that computer's newest keys file no backup opens a password. Go on there, or bring its folder here: first move the file here to another place and keep it, then copy the other computer's keys files into the folder.",
        place.file()
    )
}

impl Opened {
    fn new(machine: &mut impl Machine, asked: Option<&str>) -> Result<Self, String> {
        if !machine.attended() {
            return Err(format!(
                "This asks for your secret line, so it needs you at a terminal, with nothing behind it that keeps what is shown (no | and no >). {NOTHING}"
            ));
        }
        let account = Account::of(machine, asked)?;
        let none = |name: &str| {
            format!(
                "Your account has no Worker {name}, so there is no deployment to ask. {NOTHING}"
            )
        };
        let names = account.secrets(machine, MAIN, NOTHING)?;
        let keks = versions(&names.ok_or_else(|| none(MAIN))?, SecretKind::Kek);
        let names = account.secrets(machine, HASHER, NOTHING)?;
        let hashing = names.ok_or_else(|| none(HASHER))?;
        let peppers = versions(&hashing, SecretKind::Pepper);
        let variables = account.deployed(machine)?;
        let host = served_host(&variables)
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
            "The deployment at https://{host}, in the account {account}."
        ));
        let lost = "Without the paper this command can do nothing.";
        let (keys, line) = used(machine, &place, &host, lost)?;
        covered(&place, &keys, &keks, &peppers).map_err(|why| format!("{why} {NOTHING}"))?;
        let mut held = peppers.iter().copied();
        let other = held.find(|version| vouched(&hashing, &keys, *version) == Some(false));
        Ok(Self {
            account,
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
}

pub(super) struct Channel<'a> {
    of: &'a Opened,
    kek: u32,
    key: Secret<32>,
    queues: Queues,
}

/// The ids of the two queues of the operator.
pub(super) struct Queues {
    pub(super) commands: String,
    answers: String,
}

impl Queues {
    pub(super) fn open(machine: &mut impl Machine, account: &Account) -> Result<Self, String> {
        let queues = account.queues(machine, &[COMMAND_QUEUE, ANSWER_QUEUE], NOT_ASKED)?;
        let find = |name: &str| {
            let mut queues = queues.iter();
            queues.find(|one| one.name == name).ok_or_else(|| {
                format!("The account has no queue {name}: this deployment is older than this command. Run `ident cloudflare deploy` first. {NOTHING}")
            })
        };
        let commands = find(COMMAND_QUEUE)?.id.clone();
        let answers = find(ANSWER_QUEUE)?;
        if !answers.is_pulled() {
            let what = "Letting your account read the answers";
            step(machine, what, |machine| {
                account.let_pull(machine, &answers.id)
            })?;
        }
        Ok(Self {
            commands,
            answers: answers.id.clone(),
        })
    }

    pub(super) fn look(
        &self,
        machine: &mut impl Machine,
        account: &Account,
        command: &Command,
        key: &Secret<32>,
    ) -> Result<Option<Reply>, Failed> {
        let pulled = account.pull(machine, &self.answers)?;
        let now = machine.now().secs();
        let mut found = None;
        let mut done = Vec::new();
        for message in pulled {
            let bytes = b64url_decode(&message.body).unwrap_or_default();
            let mine = command.is_answered_by(&bytes);
            if mine {
                found = found.or(command.answer(&bytes, key));
            }
            if mine || message.timestamp_ms / 1_000 + COMMAND_SECS < now {
                done.push(message.lease_id);
            }
        }
        if !done.is_empty() {
            let _ = account.acknowledge(machine, &self.answers, &done);
        }
        Ok(found)
    }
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
        let channel = Self {
            of,
            kek,
            key: operator_key(&Secret::new(raw)).ok_or_else(unread)?,
            queues: Queues::open(machine, &of.account)?,
        };
        match channel.ask(machine, Order::Keys)? {
            Reply::Keys(keys) => Ok((channel, keys)),
            other => Err(refused(&other)),
        }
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
        let account = &self.of.account;
        let mut last = match account.push(machine, &self.queues.commands, &sealed) {
            Err(Failed::Refused { why, .. }) => {
                return Err(format!(
                    "{why} The token needs the right Queues: Edit. {NOT_ASKED}"
                ));
            }
            pushed => pushed.err().map(String::from),
        };
        let mut told = false;
        loop {
            match self.queues.look(machine, account, &command, &self.key) {
                Ok(Some(reply)) => return Ok(reply),
                Ok(None) => {}
                Err(failed) => last = Some(failed.into()),
            }
            let now = machine.now().secs();
            if now > begun + patience {
                let last = last.map(|why| format!("\nThe last call that failed: {why}"));
                return Err(format!(
                    "The deployment did not answer within {} minutes, so it is not known whether it did what was asked. Run the same command again, which does no harm. If it stays so, the log in the dashboard, under Workers, {MAIN}, Observability, says why: one that still makes a backup answers when that is over, one that waits for its restore answers nothing, and one whose keys were replaced from another computer refuses these.{}",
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
            "The deployment made no backup: {why}. The log in the dashboard, under Workers, {MAIN}, Observability, can say more."
        ),
        Reply::Unknown => format!(
            "The deployment is of an older version than this command. Run `ident cloudflare deploy` first. {NOTHING}"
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
    let file = settings::read(machine, asked.settings.as_deref())?;
    let account = asked.account.as_deref().or(file.account.as_deref());
    match &asked.what {
        Do::Status => {
            let account = Account::of(machine, account)?;
            return status(machine, &account);
        }
        Do::DnsCheck { domain } => {
            let domain = domain.as_deref().map(mail::parse_domain_flag).transpose()?;
            let account = Account::of(machine, account)?;
            return mail::dns_check(
                machine,
                &account,
                domain.as_deref(),
                file.mail_from.as_deref(),
            );
        }
        Do::Backup(Which::Now) => {}
        Do::Backup(which) => {
            let account = Account::of(machine, account)?;
            let host = match which {
                Which::List => return list(machine, &account),
                Which::Night(asked) => night(machine, &account, asked)?,
                _ => {
                    let latest = newest(machine, &account)?;
                    copy(machine, &account, &latest)?
                }
            };
            beside::keep(machine, &account, &host);
            return Ok(());
        }
        _ => {}
    }
    let opened = Opened::new(machine, account)?;
    let newest = opened.keks.last().copied();
    let newest =
        newest.ok_or_else(|| format!("The Worker {MAIN} has no key-encryption key. {NOTHING}"))?;
    if let Some(version) = opened.other {
        let why = stranger(&opened.place, version);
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
        Do::Backup(_) => {
            machine.say("\nThe deployment makes a backup ...");
            match channel.ask(machine, Order::Backup)? {
                Reply::Backup(latest) => {
                    let host = copy(machine, &opened.account, &latest)?;
                    beside::keep(machine, &opened.account, &host);
                    Ok(())
                }
                other => Err(refused(&other)),
            }
        }
        Do::Replace { leaked } => replace(machine, &channel, &keys, leaked),
        _ => link(machine, &channel),
    }
}

fn link(machine: &mut impl Machine, channel: &Channel<'_>) -> Result<(), String> {
    // an older deployment does not know this order, and one with many accounts cannot look at all
    let names = match channel.ask(machine, Order::Administrators)? {
        Reply::Administrators(names) => names,
        _ => Vec::new(),
    };
    let question = if names.is_empty() {
        "\nThe sign-in name of the administrator (Enter alone stops):".to_owned()
    } else {
        let listed = (1..).zip(&names);
        let listed = listed.map(|(at, name)| format!("\n  {at}  {name}"));
        format!(
            "\nThe administrators who are active:{}\nFor which one? The number or the sign-in name (Enter alone stops):",
            listed.collect::<String>()
        )
    };
    let typed = machine
        .ask(&question)
        .filter(|typed| !typed.is_empty())
        .ok_or_else(|| format!("Stopped. {NOTHING}"))?;
    // a sign-in name can be a number too, and then it is the name
    let numbered = || names.get(typed.parse::<usize>().ok()?.checked_sub(1)?);
    let username = match numbered() {
        Some(name) if !names.contains(&typed) => name.clone(),
        _ => typed,
    };
    machine.say(&format!("Making a link for {username} ..."));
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
