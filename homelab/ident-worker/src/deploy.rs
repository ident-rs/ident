mod download;
mod keys_file;
pub(crate) mod operate;
pub(crate) mod restore;
mod rotate;

use std::collections::BTreeMap;

use ident_accounts::{ErrorKind, ServiceName, SetupToken};
use ident_base::b64url_encode;
use ident_host::{
    Bundle, ClientsError, MAX_LIST_BYTES, PEPPERS, SETUP_DIGEST, SecretKind, misread, parse_name,
};
use serde::de::{DeserializeOwned, IgnoredAny};
use serde::{Deserialize, Serialize};

use crate::backups::BACKUPS;
use crate::config::{self, Refused, Settings, Variable};
use crate::cron::RESTORE_CRON;
use crate::entropy::source;
use crate::followups::FOLLOWUP_QUEUE;
use crate::logouts::LOGOUT_QUEUE;
use crate::machine::{Answer, Machine};
use crate::operator::{ANSWER_QUEUE, COMMAND_QUEUE};
use crate::outbound::RangeUrl;
use keys_file::Place;

const MAIN: &str = "ident";

/// `workerd/deploy.mjs` writes this name too.
const HASHER: &str = "ident-hasher";

const BUCKET: &str = "sign-in-backups";

const QUEUES: [&str; 4] = [FOLLOWUP_QUEUE, LOGOUT_QUEUE, COMMAND_QUEUE, ANSWER_QUEUE];

const MAX_VARIABLE: usize = 5 * 1024;

/// Cloudflare's 5 KB can be read as 5,000 bytes too.
const MAX_PIECE: usize = 5_000;

const SECRETS: [&str; 2] = ["--secrets-file", "/dev/stdin"];

const ANY: &str = "any";

const NONE: &str = "none";

const ON: &str = "on";

const PUBLIC_RANGES: &str = "https://api.pwnedpasswords.com/range/";

const AGAIN: &str = "Run the same command again: it goes on where this one stopped.";

const KEPT: &str = "If you have the keys files and the paper that opens them, they still hold every pepper and every key-encryption key. This command cannot put them back yet, so keep both and delete nothing. With a backup they make a new deployment: homelab/DEPLOY.md says how to restore.";

pub(crate) const USAGE: &str = "\
usage: ident deploy [flags]
  --address DOMAIN     where people sign in, such as id.example.org: a domain of your Cloudflare account
  --name NAME          what people see the service called, in their password manager too; without one it is the address
  --near REGION        where its objects are made, for good: enam, weur and others, or any; a first deploy without it lists
                       them and asks
  --mail-from ADDRESS  the sender of its mails, or none to send none; a first deploy without it sends none
  --passwords SERVICE  on offers passwords, always with a one-time code, beside passkeys; none offers none, as does a first
                       deploy without it. When somebody sets a password, the first five digits of its hash go to a service
                       that lists leaked ones, never the password: for on that is api.pwnedpasswords.com. For another give
                       its https address, ending in /
  --clients FILE       the applications, one JSON object
  --account ID         the Cloudflare account, when you have several
  --replace-address    take the address although the DNS has it already
  --new-link           a new setup link in the place of one that was lost
  --yes                do not ask before changing anything; a first deploy asks for its secret line all the same
  --dry-run            build and show; needs no account, makes no key and changes nothing
A later run keeps the address, the name, the region, the sender, the passwords and the applications that you do not give again.";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Asked {
    address: Option<String>,
    name: Option<String>,
    near: Option<String>,
    mail_from: Option<String>,
    passwords: Option<String>,
    clients: Option<String>,
    account: Option<String>,
    replace_address: bool,
    new_link: bool,
    yes: bool,
    dry_run: bool,
    peppers: Option<String>,
}

impl Asked {
    pub(crate) fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut asked = Self::default();
        while let Some(flag) = args.next() {
            let slot = match flag.as_str() {
                "--address" => &mut asked.address,
                "--name" => &mut asked.name,
                "--near" => &mut asked.near,
                "--mail-from" => &mut asked.mail_from,
                "--passwords" => &mut asked.passwords,
                "--clients" => &mut asked.clients,
                "--account" => &mut asked.account,
                other => {
                    let switch = match other {
                        "--replace-address" => &mut asked.replace_address,
                        "--new-link" => &mut asked.new_link,
                        "--yes" => &mut asked.yes,
                        "--dry-run" => &mut asked.dry_run,
                        _ => return Err(format!("there is no flag {other}")),
                    };
                    *switch = true;
                    continue;
                }
            };
            *slot = Some(args.next().ok_or_else(|| format!("{flag} needs a value"))?);
        }
        Ok(asked)
    }
}

#[derive(Deserialize)]
struct Who {
    accounts: Vec<Account>,
}

#[derive(Deserialize)]
struct Account {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct Named {
    name: String,
}

#[derive(Deserialize)]
struct Deployment {
    versions: Vec<Share>,
}

#[derive(Deserialize)]
struct Share {
    version_id: String,
}

#[derive(Deserialize)]
struct Version {
    resources: Resources,
}

#[derive(Deserialize)]
struct Resources {
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
struct Binding {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    text: Option<String>,
}

type Variables = BTreeMap<String, String>;

#[expect(
    clippy::disallowed_types,
    reason = "the members `just worker` wrote pass through as they are"
)]
type Members = BTreeMap<String, serde_json::Value>;

#[derive(Serialize)]
struct Configuration<'a> {
    name: &'a str,
    routes: [Route<'a>; 1],
    vars: &'a Variables,
    #[serde(skip_serializing_if = "Option::is_none")]
    send_email: Option<[Mail; 1]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    r2_buckets: Option<[Bucket; 1]>,
    #[serde(flatten)]
    built: Members,
}

#[derive(Serialize)]
struct Route<'a> {
    pattern: &'a str,
    custom_domain: bool,
}

#[derive(Serialize)]
struct Mail {
    name: &'static str,
}

#[derive(Serialize)]
struct Bucket {
    binding: &'static str,
    bucket_name: &'static str,
}

struct Main {
    variables: Variables,
    digest: bool,
}

#[derive(Default)]
struct Found {
    account: Option<Account>,
    peppers: Vec<u32>,
    main: Option<Main>,
    missing: Vec<&'static str>,
    bucket: Storage,
}

impl Found {
    const fn unmade(&self) -> &'static str {
        if self.peppers.is_empty() {
            HASHER
        } else {
            MAIN
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Storage {
    There,
    #[default]
    Missing,
    Off,
}

fn failed(what: &str, answer: &Answer) -> String {
    let said = if answer.err.trim().is_empty() {
        &answer.out
    } else {
        &answer.err
    };
    format!("{what} Wrangler says:\n\n{}", said.trim())
}

fn wrangler(
    machine: &mut impl Machine,
    account: Option<&Account>,
    config: &str,
    args: &[&str],
    input: &str,
) -> Result<Answer, String> {
    let args = [args, &["--config", config, "--env", ""]].concat();
    machine
        .wrangler(account.map(|one| one.id.as_str()), &args, input)
        .map_err(unstarted)
}

fn unstarted(e: std::io::Error) -> String {
    format!(
        "Wrangler does not start ({e}). ./setup.sh installs it, and its last line says how to have it on your PATH."
    )
}

fn told<T: DeserializeOwned>(answer: &Answer, what: &str) -> Result<T, String> {
    let read = answer
        .ok
        .then(|| serde_json::from_str(&answer.out).ok())
        .flatten();
    read.ok_or_else(|| failed(what, answer))
}

fn account(machine: &mut impl Machine, bare: &str, asked: Option<&str>) -> Result<Account, String> {
    let answer = wrangler(machine, None, bare, &["whoami", "--json"], "")?;
    let what = "Your Cloudflare account could not be read. Run `wrangler login` first; an API token needs the right Account Settings: Read. Nothing was changed.";
    let Who { mut accounts } = told(&answer, what)?;
    if let Some(id) = asked {
        accounts.retain(|one| one.id == id);
    }
    if accounts.len() > 1 {
        let list: Vec<_> = accounts
            .iter()
            .map(|one| format!("  --account {}  {}", one.id, one.name))
            .collect();
        return Err(format!(
            "You have several accounts. Name one:\n{}",
            list.join("\n")
        ));
    }
    accounts
        .pop()
        .ok_or_else(|| "Wrangler is logged in to no such account. An API token sees one only with the right Account Settings: Read. Nothing was changed.".to_owned())
}

fn secrets(
    machine: &mut impl Machine,
    account: Option<&Account>,
    bare: &str,
    name: &str,
    so: &str,
) -> Result<Option<Vec<String>>, String> {
    let args = ["secret", "list", "--name", name, "--format", "json"];
    let answer = wrangler(machine, account, bare, &args, "")?;
    if !answer.ok && answer.err.contains(&format!("Worker \"{name}\" not found")) {
        return Ok(None);
    }
    let what = format!(
        "The Worker {name} could not be read. An API token needs the right Workers Scripts: Edit. {so}"
    );
    let named: Vec<Named> = told(&answer, &what)?;
    Ok(Some(named.into_iter().map(|one| one.name).collect()))
}

fn deployed(
    machine: &mut impl Machine,
    account: &Account,
    bare: &str,
) -> Result<Variables, String> {
    let what = "What is deployed could not be read. Nothing was changed.";
    let args = ["deployments", "status", "--name", MAIN, "--json"];
    let answer = wrangler(machine, Some(account), bare, &args, "")?;
    let deployment: Deployment = told(&answer, what)?;
    let [Share { version_id }] = deployment.versions.as_slice() else {
        return Err("Two versions of the Worker ident share its requests. Finish that with `wrangler versions deploy --name ident`, then run this again.".to_owned());
    };
    let args = ["versions", "view", version_id, "--name", MAIN, "--json"];
    let answer = wrangler(machine, Some(account), bare, &args, "")?;
    let version: Version = told(&answer, what)?;
    let texts = version.resources.bindings.into_iter();
    Ok(texts
        .filter(|one| one.kind == "plain_text")
        .filter_map(|one| Some((one.name, one.text?)))
        .collect())
}

fn look(machine: &mut impl Machine, bare: &str, asked: &Asked) -> Result<Found, String> {
    let account = account(machine, bare, asked.account.as_deref())?;
    let so = "Nothing was changed.";
    let hasher = secrets(machine, Some(&account), bare, HASHER, so)?;
    let main = secrets(machine, Some(&account), bare, MAIN, so)?;
    let mut peppers: Vec<u32> = hasher
        .iter()
        .flatten()
        .filter_map(|name| match parse_name(name)? {
            (SecretKind::Pepper, version) => Some(version),
            _ => None,
        })
        .collect();
    peppers.sort_unstable();
    if hasher.is_some() && peppers.is_empty() {
        return Err(format!(
            "Your account has a Worker ident-hasher without a pepper, which this command did not make so. If it is another project's, use another account. If its pepper was deleted, no password that was set under it works without it. {KEPT} Nothing was changed."
        ));
    }
    let main = match main {
        None => None,
        Some(_) if peppers.is_empty() => {
            return Err(format!(
                "The Worker ident is there and its hashing Worker is not. A new pepper would open none of the passwords, so none was made. {KEPT} Only if nobody uses this deployment yet, take it away as homelab/DEPLOY.md says and run this again. Nothing was changed."
            ));
        }
        Some(names) => {
            let kek = |name: &String| matches!(parse_name(name), Some((SecretKind::Kek, _)));
            let variables = deployed(machine, &account, bare)?;
            if !names.iter().any(kek) || !variables.contains_key(Variable::Issuer.name()) {
                return Err(format!(
                    "Your account has a Worker ident without a key-encryption key or an address, which this command did not make so. If it is another project's, use another account. If its key was deleted, a new one would open nothing that the old one closed. {KEPT} Nothing was changed."
                ));
            }
            let digest = names.iter().any(|name| name == SETUP_DIGEST);
            Some(Main { variables, digest })
        }
    };
    let mut missing = Vec::new();
    for queue in QUEUES {
        let args = ["queues", "info", queue];
        let answer = wrangler(machine, Some(&account), bare, &args, "")?;
        let absent = format!("Queue \"{queue}\" does not exist");
        if !answer.ok && answer.err.contains(&absent) {
            missing.push(queue);
        } else if !answer.ok {
            let why = "The queues could not be read. An API token needs the right Queues: Edit. Nothing was changed.";
            return Err(failed(why, &answer));
        }
    }
    let args = ["r2", "bucket", "info", BUCKET, "--json"];
    let answer = wrangler(machine, Some(&account), bare, &args, "")?;
    // no such bucket, an account without R2, a login without the right to ask
    let bucket = match &answer {
        Answer { ok: true, .. } => Storage::There,
        Answer { err, .. } if err.contains("[code: 10006]") => Storage::Missing,
        Answer { err, .. } if err.contains("[code: 10042]") => Storage::Off,
        Answer { err, .. } if err.contains("[code: 10000]") => {
            return Err(failed(
                "Cloudflare does not let this login read the R2 buckets. Nothing was changed. If you use an API token, give it the permission to edit Workers R2 Storage. If you used `wrangler login`, run it again and allow all it asks for. Then give this command again.",
                &answer,
            ));
        }
        _ => {
            return Err(failed(
                "The buckets could not be read. Nothing was changed.",
                &answer,
            ));
        }
    };
    Ok(Found {
        account: Some(account),
        peppers,
        main,
        missing,
        bucket,
    })
}

fn variables(
    machine: &mut impl Machine,
    asked: &Asked,
    found: &Found,
) -> Result<(Variables, String), String> {
    let main = found.main.as_ref();
    let mut all = main.map(|main| main.variables.clone()).unwrap_or_default();
    let before = all.get(Variable::Issuer.name()).cloned();

    let question = "The address people sign in at, a domain of your Cloudflare account, such as id.example.org:";
    let address = asked
        .address
        .clone()
        .or_else(|| before.clone())
        .or_else(|| machine.ask(question))
        .filter(|text| !text.is_empty())
        .ok_or("--address is needed. Nothing was changed.")?;
    let host = address
        .strip_prefix("https://")
        .unwrap_or(&address)
        .to_ascii_lowercase();
    if host.contains(['/', ':']) {
        return Err(format!(
            "{address} is not a domain alone, such as id.example.org. Nothing was changed."
        ));
    }
    let issuer = format!("https://{host}");
    if before.as_ref() != Some(&issuer) {
        if let Some(before) = before {
            return Err(format!(
                "This account's ident is at {before}. At another address no passkey made there works, every application is turned away and its keys file is of no use, so its address does not change. If nobody uses it yet, take it away as homelab/DEPLOY.md says and run this again. Nothing was changed."
            ));
        }
        if found.account.is_some()
            && !asked.replace_address
            && machine.resolves(&host).map_err(|why| format!(
                "Whether the DNS has an address for {host} already could not be found out ({why}). Try again, or, if you know that nothing you need is there, run this with --replace-address. Nothing was changed."
            ))?
        {
            return Err(format!(
                "The DNS has an address for {host} already, and this would take its place. Choose another, or delete the record. If nothing you need is there, or the record is one for every name (*), run this again with --replace-address. Nothing was changed."
            ));
        }
        all.insert(Variable::RpId.name().to_owned(), host.clone());
        all.insert(Variable::Issuer.name().to_owned(), issuer);
    }

    let service = Variable::ServiceName.name();
    if let Some(name) = &asked.name {
        all.insert(service.to_owned(), name.clone());
    } else if !all.contains_key(service) {
        if ServiceName::parse(&host).is_err_and(|e| e.kind() == ErrorKind::TooLarge) {
            return Err("--name is needed, since the address is longer than a name can be. Nothing was changed.".to_owned());
        }
        all.insert(service.to_owned(), host.clone());
    }
    let near = Variable::Near.name();
    if let Some(name) = region(machine, asked, main.is_none())? {
        if name == ANY {
            all.remove(near);
        } else {
            all.insert(near.to_owned(), name);
        }
    }
    let sender = Variable::MailFrom.name();
    if let Some(from) = &asked.mail_from {
        if from == NONE {
            all.remove(sender);
        } else {
            all.insert(sender.to_owned(), from.clone());
        }
    }
    let ranges = Variable::BreachRangeUrl.name();
    match asked.passwords.as_deref() {
        None => {}
        Some(NONE) => drop(all.remove(ranges)),
        Some(service) => {
            let url = if service == ON {
                PUBLIC_RANGES
            } else {
                service
            };
            if RangeUrl::parse(url).is_none() {
                return Err(format!(
                    "--passwords needs {ON}, {NONE} or an https address that ends in /, such as {PUBLIC_RANGES}. Nothing was changed."
                ));
            }
            all.insert(ranges.to_owned(), url.to_owned());
        }
    }
    if let Some(path) = &asked.clients {
        let text = machine
            .read(path)
            .map_err(|e| format!("{path} cannot be read: {e}. Nothing was changed."))?;
        let list =
            compact(&text).map_err(|e| format!("{path} is no JSON: {e}. Nothing was changed."))?;
        if list.len() > MAX_LIST_BYTES {
            return Err(format!(
                "{path} is too long: {} bytes without the spaces between its values, and {MAX_LIST_BYTES} fit. Take out applications or addresses that nobody uses. Nothing was changed.",
                list.len()
            ));
        }
        if let Some(wrong) = misread(&text) {
            return Err(format!(
                "{path} is no list of applications: {wrong}. Nothing was changed."
            ));
        }
        all.retain(|name, _| !name.starts_with(config::PIECE));
        all.extend(pieces(&list));
    }
    let held = if main.is_none() {
        vec![1]
    } else {
        found.peppers.clone()
    };
    if let Some(peppers) = &asked.peppers {
        all.insert(PEPPERS.to_owned(), peppers.clone());
    }
    let listed = all.entry(PEPPERS.to_owned()).or_insert_with(|| {
        let versions: Vec<_> = held.iter().map(u32::to_string).collect();
        versions.join(",")
    });
    let listed = config::peppers(listed).unwrap_or_default();
    if let Some(gone) = listed.iter().find(|version| !held.contains(version)) {
        return Err(format!(
            "The hashing Worker has no pepper {gone}, which {PEPPERS} names. Nothing was changed."
        ));
    }
    judged(&all).map_err(|wrong| {
        let list = asked.clients.is_none() && wrong.starts_with("IDENT_CLIENTS is ");
        let way = if list {
            " Run this again with --clients and the file of your applications, which replaces the whole list."
        } else {
            ""
        };
        format!("{wrong}.{way} Nothing was changed.")
    })?;
    Ok((all, host))
}

fn compact(text: &str) -> serde_json::Result<String> {
    serde_json::from_str::<IgnoredAny>(text)?;
    let (mut quoted, mut escaped) = (false, false);
    let kept = text.chars().filter(|c| {
        if *c == '"' && !escaped {
            quoted = !quoted;
        }
        escaped = quoted && *c == '\\' && !escaped;
        quoted || !c.is_ascii_whitespace()
    });
    Ok(kept.collect())
}

fn pieces(list: &str) -> Variables {
    let mut all = Variables::new();
    let mut name = Variable::Clients.name().to_owned();
    let mut rest = list;
    while rest.len() > MAX_PIECE {
        let mut cuts = (0..=MAX_PIECE).rev();
        let cut = cuts.find(|at| rest.is_char_boundary(*at));
        let (piece, after) = rest.split_at(cut.unwrap_or(rest.len()));
        all.insert(name, piece.to_owned());
        name = format!("{}{}", config::PIECE, all.len().saturating_add(1));
        rest = after;
    }
    all.insert(name, rest.to_owned());
    all
}

fn region(
    machine: &mut impl Machine,
    asked: &Asked,
    first: bool,
) -> Result<Option<String>, String> {
    let regions: String = config::REGIONS
        .iter()
        .chain(&[(ANY, "no matter: each is made near whoever first needs it")])
        .map(|(name, called)| format!("  {name:<8} {called}\n"))
        .collect();
    let name = match &asked.near {
        Some(name) => name.clone(),
        None if !first || asked.dry_run => return Ok(None),
        None => {
            let question = format!(
                "Near which region should accounts, sessions and keys live? Take the one nearest to most of the people. What is made stays where it is.\n{regions}Region:"
            );
            machine.ask(&question).unwrap_or_default()
        }
    };
    if name == ANY || config::region(&name).is_some() {
        return Ok(Some(name));
    }
    Err(format!(
        "--near needs one of these names:\n{regions}Nothing was changed."
    ))
}

#[derive(Deserialize)]
struct Listed {
    #[serde(alias = "resource")]
    client_id: String,
    #[serde(default)]
    groups: Taken,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Taken {
    Names(Vec<IgnoredAny>),
    Word(IgnoredAny),
}

impl Default for Taken {
    fn default() -> Self {
        Self::Names(Vec::new())
    }
}

#[derive(Default, Deserialize)]
struct Lists {
    #[serde(default)]
    clients: Vec<Listed>,
    #[serde(default)]
    machines: Vec<Listed>,
    #[serde(default)]
    resources: Vec<Listed>,
}

impl Lists {
    fn of(settings: &Settings) -> Self {
        let (list, _) = settings.declared();
        let list = list.and_then(|list| serde_json::from_str(list).ok());
        list.unwrap_or_default()
    }

    fn named(&self, refused: &Refused) -> Option<&str> {
        let entry = match refused {
            Refused::Clients(ClientsError::Client(at, _)) => self.clients.get(*at),
            Refused::Clients(ClientsError::Machine(at, _)) => self.machines.get(*at),
            Refused::Clients(ClientsError::Resource(at, _)) => self.resources.get(*at),
            _ => None,
        };
        entry.map(|entry| entry.client_id.as_str())
    }
}

fn settings(all: &Variables) -> Result<Settings, String> {
    let mut given = Vec::new();
    for (name, text) in all {
        if let Some(variable) = config::variable(name).map_err(|e| e.to_string())? {
            given.push((variable, Some(text.clone())));
        }
    }
    config::settings(&given).map_err(|e| e.to_string())
}

fn judged(all: &Variables) -> Result<(), String> {
    for (name, text) in all {
        if text.len() > MAX_VARIABLE {
            return Err(format!(
                "{name} is longer than the {MAX_VARIABLE} bytes that Cloudflare holds"
            ));
        }
    }
    let settings = settings(all)?;
    let no_pages = Bundle::read(b"[]", |_| None).map_err(|e| format!("{e:?}"))?;
    settings.deployment(no_pages, false).map(drop).map_err(|e| {
        match Lists::of(&settings).named(&e) {
            Some(name) => format!("{e}. That is {name}"),
            None => e.to_string(),
        }
    })
}

fn passwords(all: &Variables) -> String {
    all.get(Variable::BreachRangeUrl.name()).map_or_else(
        || "not offered, only passkeys. `ident deploy --passwords on` offers them".to_owned(),
        |url| format!("offered, always with a one-time code. When somebody sets one, the first five digits of its hash go to {url}, never the password"),
    )
}

fn plan(
    asked: &Asked,
    found: &Found,
    all: &Variables,
    link: bool,
    place: Option<&Place>,
    backs: bool,
    commit: Option<&str>,
) -> String {
    let text = |variable: Variable| all.get(variable.name()).map_or("", String::as_str);
    let account = found.account.as_ref().map_or_else(
        || "none: this is a dry run".to_owned(),
        |one| format!("{} ({})", one.name, one.id),
    );
    let mail = match text(Variable::MailFrom) {
        "" => "none: you hand over each invitation and recovery link yourself",
        from => from,
    };
    let before = found.main.as_ref().map(|main| &main.variables);
    let near = match text(Variable::Near) {
        "" if asked.dry_run && asked.near.is_none() => "not given: a first deploy asks".to_owned(),
        "" => format!("{ANY}: each object is made near whoever first needs it"),
        name => format!("{name}, {}", config::region(name).unwrap_or_default()),
    };
    let offered = if asked.dry_run && asked.passwords.is_none() {
        "not given: as deployed, and none on a first deploy".to_owned()
    } else {
        passwords(all)
    };
    let clients = match (text(Variable::Clients), &asked.clients) {
        ("", _) => "none yet",
        (_, Some(path)) => path,
        _ => "as deployed",
    };
    let backups = match (backs, found.bucket) {
        (true, _) => format!("each night, sealed, in the R2 bucket {BUCKET}, kept for 30 days"),
        (false, Storage::Off) => "none: this account has no R2 yet. Switch it on in the dashboard under Storage & databases, R2, Overview, and run this again".to_owned(),
        (false, _) => format!("none: the Worker {MAIN} has no {}, so they could be sealed for nobody", Variable::ExportTo.name()),
    };
    let mut lines = vec![
        String::new(),
        format!("Account       {account}"),
        format!("Address       {}", text(Variable::Issuer)),
        format!("Name          {}", text(Variable::ServiceName)),
        format!("Region        {near}"),
        format!("Mail from     {mail}"),
        format!("Passwords     {offered}"),
        format!("Applications  {clients}"),
        format!("Backups       {backups}"),
        format!(
            "Commit        {}",
            commit.unwrap_or("not known, so no backup says which version of the code reads it")
        ),
        String::new(),
    ];
    let lists = settings(all).map(|settings| Lists::of(&settings));
    let closed = lists.unwrap_or_default().clients.into_iter();
    let closed =
        closed.filter(|client| matches!(&client.groups, Taken::Names(names) if names.is_empty()));
    let closed: Vec<_> = closed.map(|client| client.client_id).collect();
    if !closed.is_empty() {
        lines.push(format!(
            "NOBODY CAN ENTER these applications, since the list names no groups for them: {}. Give each its \"groups\", or \"groups\": \"everybody\" to let every account in.",
            closed.join(", ")
        ));
    }
    let verb = if found.main.is_some() {
        "updates"
    } else {
        "makes"
    };
    lines.push(format!(
        "This {verb} the Worker {MAIN}, with the hashing Worker {HASHER} beside it."
    ));
    if !found.missing.is_empty() {
        let queues = found.missing.join(" and ");
        lines.push(format!("It makes the queue {queues} in your account."));
    }
    if backs && found.bucket == Storage::Missing {
        lines.push(format!("It makes the bucket {BUCKET}. Past what Cloudflare gives free of charge, what lies there costs you."));
    }
    let issuer = Variable::Issuer.name();
    if before.and_then(|all| all.get(issuer)) != all.get(issuer) {
        lines.push("The address gets a DNS record and a certificate. A record or another Worker's domain that is there already is replaced. Passkeys work at this address alone, so choose it for good.".to_owned());
    }
    let near = Variable::Near.name();
    if before.is_none_or(|before| before.get(near) != all.get(near)) {
        lines.push("The region counts for an object only until its first request, which makes it. No object that is there moves.".to_owned());
    }
    let sender = Variable::MailFrom.name();
    if before.is_some_and(|before| before.contains_key(sender)) && !all.contains_key(sender) {
        lines.push("It sends no mail from now on: nobody can recover by mail, and nobody is told by mail of a recovery, a changed address, a sign-in from a new browser or a last day that is near. A mail that still waits is not sent.".to_owned());
    }
    let ranges = Variable::BreachRangeUrl.name();
    if before.is_some_and(|before| before.contains_key(ranges)) && !all.contains_key(ranges) {
        lines.push("No page offers a password from now on, the sign-in page included: whoever has a password and no passkey cannot sign in there, an administrator too. This command cannot see who that is, so ask people to add a passkey first. Their passwords stay stored, and the server still takes one with its code from a program: whoever's password others may know has to remove it under Your account.".to_owned());
    }
    lines.push(match place {
        None => "Accounts, sessions and keys stay as they are.".to_owned(),
        Some(place) if place.held() => format!("It takes the keys from the keys file {} and asks for the secret line on your paper, which opens it.", place.file()),
        Some(place) => format!("It draws the keys and first puts them, sealed, into the keys file {}, since nobody can read them back from Cloudflare. It shows one secret line that opens the file, and asks you to type it back from paper. Have two sheets and a pen ready.", place.file()),
    });
    if link {
        lines.push("It shows a setup link at the end.".to_owned());
    }
    lines.join("\n")
}

/// The commit of the release that this command is of, or `None` in a clone.
pub(crate) fn released(machine: &mut impl Machine) -> Result<Option<String>, String> {
    let wrong = |what: &str| {
        format!(
            "The file COMMIT beside this command {what}. Unpack the release again. Nothing was changed."
        )
    };
    let held = machine.shipped();
    let held = held.map_err(|e| wrong(&format!("cannot be read: {e}")))?;
    let Some(text) = held else { return Ok(None) };
    let commit = text.trim();
    if commit.len() != 40 || !commit.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(wrong("does not hold a commit of 40 hex digits"));
    }
    Ok(Some(commit.to_owned()))
}

fn commit(machine: &mut impl Machine) -> Result<Option<String>, String> {
    Ok(released(machine)?.or_else(|| machine.commit()))
}

fn build(machine: &mut impl Machine) -> Result<(), String> {
    // a release holds its Workers built
    if released(machine)?.is_some() {
        return Ok(());
    }
    let built = machine
        .build()
        .map_err(|e| format!("just does not start: {e}. Nothing at Cloudflare was changed."))?;
    if !built {
        return Err(
            "The build failed, as it says above. Nothing at Cloudflare was changed.".to_owned(),
        );
    }
    Ok(())
}

fn configured(
    machine: &mut impl Machine,
    target: &str,
    all: &Variables,
    host: &str,
    backs: bool,
    restoring: bool,
) -> Result<(String, String), String> {
    let from = format!("{target}/worker/worker/wrangler.json");
    let to = format!("{target}/worker/worker/deploy.json");
    let configuration = |text: &str| {
        let sends = all.contains_key(Variable::MailFrom.name());
        let mut built: Members = serde_json::from_str(text)?;
        if restoring {
            let crons = built
                .get_mut("triggers")
                .and_then(|all| all.get_mut("crons"));
            let crons = crons.and_then(|all| all.as_array_mut());
            let crons = crons.ok_or_else(|| serde::de::Error::custom("it has no triggers"))?;
            crons.push(RESTORE_CRON.into());
        }
        serde_json::to_string_pretty(&Configuration {
            name: MAIN,
            routes: [Route {
                pattern: host,
                custom_domain: true,
            }],
            vars: all,
            send_email: sends.then_some([Mail { name: "MAIL" }]),
            r2_buckets: backs.then_some([Bucket {
                binding: BACKUPS,
                bucket_name: BUCKET,
            }]),
            built,
        })
    };
    let text = machine.read(&from).map_err(|e| format!("{from}: {e}"))?;
    let text = configuration(&text).map_err(|e| format!("{from}: {e}"))?;
    machine
        .write(&to, &text)
        .map_err(|e| format!("{to}: {e}"))?;
    Ok((format!("{target}/worker/worker-hasher/wrangler.json"), to))
}

fn step(
    machine: &mut impl Machine,
    account: Option<&Account>,
    what: &str,
    config: &str,
    args: &[&str],
    input: &str,
) -> Result<(), String> {
    machine.say(&format!("{what} ..."));
    let answer = wrangler(machine, account, config, args, input)?;
    if answer.ok {
        return Ok(());
    }
    Err(format!(
        "{}\n\n{AGAIN}",
        failed(&format!("{what}: this did not work."), &answer)
    ))
}

pub(crate) fn deploy(
    machine: &mut impl Machine,
    target: &str,
    asked: &Asked,
) -> Result<(), String> {
    let commit = commit(machine)?;
    let bare = &format!("{target}/ident-bare.json");
    let found = if asked.dry_run {
        Found::default()
    } else {
        machine
            .write(bare, "{}")
            .map_err(|e| format!("{bare}: {e}. Nothing was changed."))?;
        look(machine, bare, asked)?
    };
    let main = found.main.as_ref();
    if main.is_some_and(|main| main.variables.contains_key(Variable::Restore.name())) {
        return Err("A restore into this deployment is not over, and an update now would stop it. Run the restore again, with the same command: it goes on with it. Or take the deployment away as homelab/DEPLOY.md says. Nothing was changed.".to_owned());
    }
    let (mut all, host) = variables(machine, asked, &found)?;
    let link = asked.new_link || !found.main.as_ref().is_some_and(|main| main.digest);
    let place = place(machine, asked, &found, &host)?;
    let sealed = place.is_some() || all.contains_key(Variable::ExportTo.name());
    let backs = sealed && found.bucket != Storage::Off;
    machine.say(&plan(
        asked,
        &found,
        &all,
        link,
        place.as_ref(),
        backs,
        commit.as_deref(),
    ));
    if !asked.dry_run && !asked.yes {
        let answer = machine.ask("\nGo on? [y/N]").unwrap_or_default();
        if !matches!(answer.as_str(), "y" | "Y" | "yes") {
            return Err("Nothing was changed. (--yes answers beforehand.)".to_owned());
        }
    }
    let keys = match &place {
        Some(place) if !asked.dry_run => Some(keys_file::keys(machine, place, &host)?),
        _ => None,
    };
    let (mut peppers, mut keks) = (None, None);
    if let Some(keys) = &keys {
        all.insert(Variable::ExportTo.name().to_owned(), keys.recipient.clone());
        peppers = Secrets::newest(SecretKind::Pepper, &keys.peppers);
        keks = Secrets::newest(SecretKind::Kek, &keys.keks);
        if let Some((version, _)) = keys.peppers.last_key_value() {
            all.insert(PEPPERS.to_owned(), version.to_string());
        }
    }
    all.remove(Variable::Commit.name());
    if let Some(commit) = commit {
        all.insert(Variable::Commit.name().to_owned(), commit);
    }
    build(machine)?;
    let (hasher, main) = configured(machine, target, &all, &host, backs, false)?;
    if asked.dry_run {
        for (name, config) in [(HASHER, &hasher), (MAIN, &main)] {
            let what = format!("Trying {name} without an account");
            step(machine, None, &what, config, &["deploy", "--dry-run"], "")?;
        }
        machine.say(&format!(
            "\nThis was a dry run: nothing was changed. {main} is the configuration."
        ));
        return Ok(());
    }

    let offered = format!("Passwords are {}.", passwords(&all));
    let account = found.account.as_ref();
    let absent = found.unmade();
    let secrets = peppers.map(|given| (given, absent));
    upload(machine, account, bare, HASHER, &hasher, secrets)?;
    stores(machine, &found, bare, backs)?;
    let secrets = keks.map(|given| (given, MAIN));
    upload(machine, account, bare, MAIN, &main, secrets)?;
    if !link {
        machine.say(&format!("\nDone: https://{host} is up to date. Its setup link was shown by an earlier run. Was it lost before anybody used it? Then: ident deploy --new-link\n{offered}"));
        return Ok(());
    }
    let token = SetupToken::generate(&mut source());
    let digest = b64url_encode(token.digest().as_bytes());
    let args = ["secret", "put", SETUP_DIGEST, "--name", MAIN];
    let what = "Making the setup link";
    step(machine, account, what, bare, &args, &digest)?;
    let useless = if asked.new_link {
        " If there is an administrator already, this link opens nothing and does no harm."
    } else {
        ""
    };
    machine.say(&format!("
Done. This is the setup link, shown this once:

    https://{host}/setup#{}

Open it yourself, now: whoever uses it becomes the administrator.{useless} It works once, and until then it does not run out. After you give your names you have 15 minutes to make your passkey. A new address can take up to half an hour to answer where the DNS was asked for it before it was there, as this computer may have done: a phone on mobile data can be sooner.
Lost before anybody used it? Then: ident deploy --new-link
Keep the secret line on paper, and a copy of the folder ~/ident-backup away from this computer: homelab/DEPLOY.md says why.
{offered}", token.display()));
    Ok(())
}

fn stores(
    machine: &mut impl Machine,
    found: &Found,
    bare: &str,
    backs: bool,
) -> Result<(), String> {
    let account = found.account.as_ref();
    for queue in &found.missing {
        let what = format!("Creating the queue {queue}");
        let args = ["queues", "create", queue];
        step(machine, account, &what, bare, &args, "")?;
    }
    if backs && found.bucket == Storage::Missing {
        let what = format!("Creating the bucket {BUCKET}");
        let args = ["r2", "bucket", "create", BUCKET];
        step(machine, account, &what, bare, &args, "")?;
    }
    Ok(())
}

fn place(
    machine: &mut impl Machine,
    asked: &Asked,
    found: &Found,
    host: &str,
) -> Result<Option<Place>, String> {
    let place = Place::of(machine, host);
    if let Some(main) = &found.main {
        let deployed = main.variables.get(Variable::ExportTo.name());
        if let Some(place) = place.ok().filter(Place::held) {
            if !place.is_of(machine, deployed) {
                machine.say(&format!("\nThe folder {} is not that of the deployed keys: its recipient.txt is not what the Worker {MAIN} has as {}. So neither this folder nor the paper that opens it is known to keep the keys in use. Look for the folder and the paper of the run that made this deployment, perhaps on another computer. An update needs neither.", place.folder, Variable::ExportTo.name()));
            }
        } else {
            machine.say(&format!("\nThis computer has no keys file for {host}. Update as you like, but see that you still have a copy: homelab/DEPLOY.md says what is lost without it."));
        }
        return Ok(None);
    }
    let place = place?;
    if !place.held() && !found.peppers.is_empty() {
        return Err(format!(
            "The hashing Worker {HASHER} is there and the Worker {MAIN} is not, so an earlier run stopped half way, and this computer has no keys file for {host}. If that run was on another computer, copy its folder to {}. Otherwise, since nobody can have an account yet, take away what is there as homelab/DEPLOY.md says and run this again. Nothing was changed.",
            place.folder
        ));
    }
    if !asked.dry_run && !machine.attended() {
        return Err("A run that sets the keys shows or asks for a secret line, so it needs you at a terminal, with nothing behind it that keeps what is shown (no | and no >). Nothing was changed.".to_owned());
    }
    Ok(Some(place))
}

struct Secrets(String);

impl Secrets {
    fn of(
        kind: SecretKind,
        all: &BTreeMap<u32, String>,
        named: impl Fn(u32) -> bool,
    ) -> Option<Self> {
        let mut given = Variables::new();
        for (version, value) in all.iter().filter(|(version, _)| named(**version)) {
            given.insert(format!("{}{version}", kind.prefix()), value.clone());
            if kind == SecretKind::Pepper {
                given.insert(keys_file::mark(*version, value)?, "mark".to_owned());
            }
        }
        serde_json::to_string(&given).ok().map(Self)
    }

    fn and(self, more: Variables) -> Option<Self> {
        let mut all: Variables = serde_json::from_str(&self.0).ok()?;
        all.extend(more);
        serde_json::to_string(&all).ok().map(Self)
    }

    fn newest(kind: SecretKind, all: &BTreeMap<u32, String>) -> Option<Self> {
        let (newest, _) = all.last_key_value()?;
        Self::of(kind, all, |version| version == *newest)
    }
}

fn unmark(
    machine: &mut impl Machine,
    account: Option<&Account>,
    bare: &str,
    texts: &str,
) -> Result<(), String> {
    let held = secrets(machine, account, bare, HASHER, AGAIN)?;
    let stale = |name: &String| name.contains("_MARK_") && !texts.contains(name.as_str());
    let stale: Vec<_> = held.into_iter().flatten().filter(stale).collect();
    if stale.is_empty() {
        return Ok(());
    }
    let what = "Deleting the marks of the peppers before";
    step(machine, account, what, bare, &BULK, &deleting(&stale))
}

const BULK: [&str; 4] = ["secret", "bulk", "--name", HASHER];

fn deleting(names: &[String]) -> String {
    let names: Vec<_> = names.iter().map(|name| format!("{name:?}:null")).collect();
    format!("{{{}}}", names.join(","))
}

fn upload(
    machine: &mut impl Machine,
    account: Option<&Account>,
    bare: &str,
    name: &str,
    config: &str,
    given: Option<(Secrets, &str)>,
) -> Result<(), String> {
    let mut args = vec!["deploy"];
    let mut input = String::new();
    if let Some((Secrets(texts), absent)) = given {
        if secrets(machine, account, bare, absent, AGAIN)?.is_some() {
            return Err(format!(
                "Another run has made the Worker {absent} since this one looked, so this one left it as it is. Run the same command again: it reads what is there now."
            ));
        }
        if name == HASHER {
            unmark(machine, account, bare, &texts)?;
        }
        args.extend(SECRETS);
        input = texts;
    }
    let what = format!("Deploying {name}");
    step(machine, account, &what, config, &args, &input)
}

#[cfg(test)]
mod tests;
