pub(crate) mod action;
mod beside;
pub(crate) mod cloudflare;
mod download;
mod guide;
mod health;
mod keys_file;
mod learn;
pub(crate) mod operate;
pub(crate) mod restore;
mod rotate;
mod settings;
mod shown;

use std::collections::BTreeMap;

use ident_accounts::{ErrorKind, SESSION_MAX_SECS, SESSION_MIN_SECS, ServiceName, SetupToken};
use ident_base::b64url_encode;
use ident_host::{
    Bundle, ClientsError, MAX_LIST_BYTES, PEPPERS, SETUP_DIGEST, SecretKind, misread, parse_name,
};
use ident_oidc_provider::MAX_REFRESH_SECS;
use ident_webauthn_rp::RpId;
use serde::Deserialize;
use serde::de::IgnoredAny;

use crate::config::{self, Refused, Settings, Variable};
use crate::entropy::source;
use crate::followups::FOLLOWUP_QUEUE;
use crate::logouts::LOGOUT_QUEUE;
use crate::machine::Machine;
use crate::operator::{ANSWER_QUEUE, COMMAND_QUEUE};
use crate::outbound::RangeUrl;
use cloudflare::api::Failed;
use cloudflare::mail::{self, MailPlan};
use cloudflare::upload::{Own, Upload};
use cloudflare::{Account, Storage};
use guide::Guide;
use health::{Health, Updated};
use keys_file::Place;
use learn::{ADMINISTERED, learn};

const MAIN: &str = "ident";

/// `workerd/deploy.mjs` writes this name too.
const HASHER: &str = "ident-hasher";

const BUCKET: &str = "sign-in-backups";

const QUEUES: [&str; 4] = [FOLLOWUP_QUEUE, LOGOUT_QUEUE, COMMAND_QUEUE, ANSWER_QUEUE];

const MAX_VARIABLE: usize = 5 * 1024;

/// Cloudflare's 5 KB can be read as 5,000 bytes too.
const MAX_PIECE: usize = 5_000;

const ANY: &str = "any";

const NONE: &str = "none";

const ON: &str = "on";

const PUBLIC_RANGES: &str = "https://api.pwnedpasswords.com/range/";

const AGAIN: &str = "Run the same command again: it goes on where this one stopped.";

const UNOPENED: &str = "If the paper is lost and nobody uses this deployment, take away what is there of it with `ident cloudflare take-away`, move that folder away and run this again.";

struct Lifetime {
    flag: &'static str,
    variable: Variable,
    /// The range of the Worker's builder, for the words of a refusal; `config` is what refuses.
    min: u64,
    max: u64,
}

impl Lifetime {
    const fn session(flag: &'static str, variable: Variable) -> Self {
        Self {
            flag,
            variable,
            min: SESSION_MIN_SECS,
            max: SESSION_MAX_SECS,
        }
    }
}

const LIFETIMES: [Lifetime; 5] = [
    Lifetime {
        flag: "--refresh-secs",
        variable: Variable::RefreshSecs,
        min: 1,
        max: MAX_REFRESH_SECS,
    },
    Lifetime::session("--passkey-absolute-secs", Variable::PasskeyAbsoluteSecs),
    Lifetime::session("--passkey-idle-secs", Variable::PasskeyIdleSecs),
    Lifetime::session("--pair-absolute-secs", Variable::PairAbsoluteSecs),
    Lifetime::session("--pair-idle-secs", Variable::PairIdleSecs),
];

pub(crate) const USAGE: &str = "\
usage: ident cloudflare deploy [flags]
  --address DOMAIN     where people sign in, such as id.example.org: a domain of your Cloudflare account
  --name NAME          what people see the service called, in their password manager too; without one it is the address
  --near REGION        where its objects are made, for good: enam, weur and others, or any; a first deploy without it lists
                       them and asks
  --mail-from ADDRESS  the sender of its mails, or none to send none; a first deploy without it sends none. With Account,
                       Email Sending: Edit on the token, it sets up a missing mail domain after showing its DNS records,
                       and --mail-from none removes one that this command made
  --passwords SERVICE  on offers passwords, always with a one-time code, beside passkeys; none offers none, as does a first
                       deploy without it. When somebody sets a password, the first five digits of its hash go to a service
                       that lists leaked ones, never the password: for on that is api.pwnedpasswords.com. For another give
                       its https address, ending in /
  --refresh-secs SECONDS
                       how long an application with refresh keeps its access
  --passkey-absolute-secs SECONDS, --passkey-idle-secs SECONDS
                       how long a sign-in with a passkey lasts, in all and unused
  --pair-absolute-secs SECONDS, --pair-idle-secs SECONDS
                       the same for a password with its code. For each of these five, none is the default, as is a first
                       deploy without it
  --clients FILE       the applications, one JSON object
  --settings FILE      the settings of this list down to here and the account, as one JSON object, where no flag gives them:
                       { \"address\": \"id.example.org\", \"refresh_secs\": 86400, \"clients\": \"apps.json\",
                         \"cloudflare\": { \"account\": \"...\", \"near\": \"enam\" } }
  --account ID         the Cloudflare account, when you have several
  --replace-address    take the address although the DNS or another Worker has it already
  --new-link           a new setup link, where the one before was lost or nobody made a passkey in time with it. It takes
                       the place of an account that was never finished, and of no other
  --yes                do not ask before changing anything; a first deploy asks for its secret line all the same
  --dry-run            build and show, makes no key and changes nothing. With CLOUDFLARE_API_TOKEN set it reads what is
                       deployed and says what would change; without that it needs no account
A later run keeps the address, the name, the region, the sender, the passwords, the lifetimes and the applications that neither a flag nor the settings file gives.";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Asked {
    address: Option<String>,
    name: Option<String>,
    near: Option<String>,
    mail_from: Option<String>,
    passwords: Option<String>,
    /// In the order of `LIFETIMES`.
    lifetimes: [Option<String>; LIFETIMES.len()],
    clients: Option<String>,
    account: Option<String>,
    settings: Option<String>,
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
            if let Some(slot) = asked.slot(&flag) {
                *slot = Some(args.next().ok_or_else(|| format!("{flag} needs a value"))?);
                continue;
            }
            let switch = match flag.as_str() {
                "--replace-address" => &mut asked.replace_address,
                "--new-link" => &mut asked.new_link,
                "--yes" => &mut asked.yes,
                "--dry-run" => &mut asked.dry_run,
                _ => return Err(format!("there is no flag {flag}")),
            };
            *switch = true;
        }
        Ok(asked)
    }

    /// Where the value of a flag goes.
    fn slot(&mut self, flag: &str) -> Option<&mut Option<String>> {
        Some(match flag {
            "--address" => &mut self.address,
            "--name" => &mut self.name,
            "--near" => &mut self.near,
            "--mail-from" => &mut self.mail_from,
            "--passwords" => &mut self.passwords,
            "--clients" => &mut self.clients,
            "--account" => &mut self.account,
            "--settings" => &mut self.settings,
            _ => {
                let mut lifetimes = LIFETIMES.iter().zip(&mut self.lifetimes);
                lifetimes.find(|(one, _)| one.flag == flag)?.1
            }
        })
    }

    /// With what the settings file states where no flag does.
    fn settled(&self, machine: &mut impl Machine) -> Result<Self, String> {
        let file = settings::read(machine, self.settings.as_deref())?;
        let mut asked = self.clone();
        for (slot, given) in [
            (&mut asked.address, file.address),
            (&mut asked.name, file.name),
            (&mut asked.near, file.near),
            (&mut asked.mail_from, file.mail_from),
            (&mut asked.passwords, file.passwords),
            (&mut asked.clients, file.clients),
            (&mut asked.account, file.account),
        ]
        .into_iter()
        .chain(asked.lifetimes.iter_mut().zip(file.lifetimes))
        {
            if slot.is_none() {
                *slot = given;
            }
        }
        Ok(asked)
    }

    /// How a flag of a deploy is given: `rotate pepper`, which deploys too, takes none.
    fn with(&self, flag: &str) -> String {
        if self.peppers.is_some() {
            format!("run `ident cloudflare deploy {flag}` and then this again")
        } else {
            format!("run this again with {flag}")
        }
    }
}

type Variables = BTreeMap<String, String>;

/// Says which command made the deployment. Without `IDENT_`, or a Worker of a release before it would refuse it.
const MADE_BY: &str = "MADE_BY";
const BY_DEPLOY: &str = "deploy";
const BY_RESTORE: &str = "restore";

struct Main {
    variables: Variables,
    digest: bool,
    administered: bool,
}

impl Main {
    fn made_by(&self, command: &str) -> bool {
        self.variables.get(MADE_BY).is_some_and(|by| by == command)
    }

    /// Nothing there says whether there is an administrator.
    fn unknown(&self) -> bool {
        !self.administered && !self.made_by(BY_RESTORE) && !self.linkless()
    }

    /// Without a link nobody can have set it up.
    fn linkless(&self) -> bool {
        !self.digest && self.made_by(BY_DEPLOY)
    }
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

fn kept() -> String {
    format!(
        "If you have the keys files and the paper that opens them, they still hold every pepper and every key-encryption key. This command cannot put them back yet, so keep both and delete nothing. With a backup they make a new deployment: {}.",
        Guide::Restore
    )
}

fn look(machine: &mut impl Machine, account: Account) -> Result<Found, String> {
    let (so, kept) = ("Nothing was changed.", kept());
    let hasher = account.secrets(machine, HASHER, so)?;
    let main = account.secrets(machine, MAIN, so)?;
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
            "Your account has a Worker ident-hasher without a pepper, which this command did not make so. If it is another project's, use another account. If its pepper was deleted, no password that was set under it works without it. {kept} Nothing was changed."
        ));
    }
    let main = match main {
        None => None,
        Some(_) if peppers.is_empty() => {
            return Err(format!(
                "The Worker ident is there and its hashing Worker is not. A new pepper would open none of the passwords, so none was made. {kept} Only if nobody uses this deployment yet, take it away with `ident cloudflare take-away` and run this again. Nothing was changed."
            ));
        }
        Some(names) => {
            let kek = |name: &String| matches!(parse_name(name), Some((SecretKind::Kek, _)));
            let variables = account.deployed(machine)?;
            if !names.iter().any(kek) || !variables.contains_key(Variable::Issuer.name()) {
                return Err(format!(
                    "Your account has a Worker ident without a key-encryption key or an address, which this command did not make so. If it is another project's, use another account. If its key was deleted, a new one would open nothing that the old one closed. {kept} Nothing was changed."
                ));
            }
            let digest = names.iter().any(|name| name == SETUP_DIGEST);
            let administered = names.iter().any(|name| name == ADMINISTERED);
            Some(Main {
                variables,
                digest,
                administered,
            })
        }
    };
    let there = account.own_queues(machine)?;
    let missing = QUEUES
        .into_iter()
        .filter(|queue| !there.iter().any(|one| one.name == *queue))
        .collect();
    let bucket = account.bucket(machine)?;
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
    let host = domain_of(&address)?;
    let issuer = format!("https://{host}");
    if before.as_ref() != Some(&issuer) {
        if let Some(before) = before {
            return Err(format!(
                "This account's ident is at {before}. At another address no passkey made there works, every application is turned away and its keys file is of no use, so its address does not change. If nobody uses it yet, take it away with `ident cloudflare take-away` and run this again. Nothing was changed."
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
    for (one, given) in LIFETIMES.iter().zip(&asked.lifetimes) {
        match given.as_deref() {
            None => {}
            Some(NONE) => drop(all.remove(one.variable.name())),
            Some(secs) => drop(all.insert(one.variable.name().to_owned(), secs.to_owned())),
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
    lifetimes(&all)?;
    judged(&all).map_err(|wrong| {
        let list = asked.clients.is_none() && wrong.starts_with("IDENT_CLIENTS is ");
        let way = if list {
            format!(
                " To replace the whole list, {}.",
                asked.with("--clients FILE")
            )
        } else {
            String::new()
        };
        format!("{wrong}.{way} Nothing was changed.")
    })?;
    Ok((all, host))
}

fn domain_of(address: &str) -> Result<String, String> {
    let host = address.strip_prefix("https://").unwrap_or(address);
    if host.contains(['/', ':']) {
        return Err(
            "The address has to be a domain alone, such as id.example.org. Nothing was changed."
                .to_owned(),
        );
    }
    Ok(host.to_ascii_lowercase())
}

/// The host of `IDENT_ISSUER`, when it is a domain alone.
fn served_host(all: &Variables) -> Option<&str> {
    let host = all.get(Variable::Issuer.name())?.strip_prefix("https://")?;
    RpId::parse(host).ok().map(|_| host)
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

/// Each lifetime is tried alone, as the Worker reads it at its start, so that the refusal can name its flag.
fn lifetimes(all: &Variables) -> Result<(), String> {
    let mut rest = all.clone();
    for one in &LIFETIMES {
        rest.remove(one.variable.name());
    }
    let Ok(_) = settings(&rest) else {
        // something else is wrong, which `judged` names
        return Ok(());
    };
    for Lifetime {
        flag,
        variable,
        min,
        max,
    } in &LIFETIMES
    {
        let name = variable.name();
        let Some(secs) = all.get(name) else { continue };
        let mut with = rest.clone();
        with.insert(name.to_owned(), secs.clone());
        settings(&with).map_err(|_| {
            format!(
                "{name} is refused. {flag} takes whole seconds from {min} to {max}, or {NONE} for the default. Nothing was changed."
            )
        })?;
    }
    Ok(())
}

fn passwords(all: &Variables) -> String {
    all.get(Variable::BreachRangeUrl.name()).map_or_else(
        || "not offered, only passkeys. `ident cloudflare deploy --passwords on` offers them".to_owned(),
        |url| format!("offered, always with a one-time code. When somebody sets one, the first five digits of its hash go to {url}, never the password"),
    )
}

struct Proposed<'a> {
    all: &'a Variables,
    link: bool,
    place: Option<&'a Place>,
    backs: bool,
    commit: Option<&'a str>,
    mail: &'a MailPlan,
}

fn plan(asked: &Asked, found: &Found, proposed: &Proposed<'_>) -> String {
    let Proposed {
        all,
        link,
        place,
        backs,
        commit,
        mail,
    } = *proposed;
    let text = |variable: Variable| all.get(variable.name()).map_or("", String::as_str);
    let account = found.account.as_ref().map_or_else(
        || "not asked, since CLOUDFLARE_API_TOKEN is not set".to_owned(),
        Account::to_string,
    );
    let unread = found.account.is_none();
    let before = found.main.as_ref().map(|main| &main.variables);
    let near = if asked.dry_run && asked.near.is_none() && before.is_none() {
        "not given: a first deploy asks".to_owned()
    } else {
        shown::region(all)
    };
    let offered = if unread && asked.passwords.is_none() {
        "not given: as deployed, and none on a first deploy".to_owned()
    } else {
        passwords(all)
    };
    let others = if unread {
        "as deployed, and the default on a first deploy"
    } else {
        "the default"
    };
    let mut lasting = all.clone();
    if unread {
        for (one, given) in LIFETIMES.iter().zip(&asked.lifetimes) {
            if let Some(secs) = given {
                lasting.insert(one.variable.name().to_owned(), secs.clone());
            }
        }
    }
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
        format!("Mail from     {}", shown::mail(all)),
        format!("Passwords     {offered}"),
        format!("Lifetimes     {}", shown::lifetimes(&lasting, others)),
        format!("Applications  {clients}"),
        format!("Backups       {backups}"),
        format!("Commit        {}", shown::commit(before, commit)),
        String::new(),
    ];
    let lists = settings(all).map(|settings| Lists::of(&settings));
    let closed = lists.unwrap_or_default().clients.into_iter();
    let closed =
        closed.filter(|client| matches!(&client.groups, Taken::Names(names) if names.is_empty()));
    let closed: Vec<_> = closed.map(|client| client.client_id).collect();
    if !closed.is_empty() {
        lines.push(format!(
            "NOBODY CAN ENTER these applications, since the list names no groups for them: {}. Give each its \"groups\".",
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
    if let Some(before) = before {
        lines.extend(shown::changes(before, all));
    }
    if found.main.is_some() {
        lines.push("A service in no group is seen by nobody. If a release before 0.1.2 is deployed, everybody saw it until now: afterwards the page Services names each of them.".to_owned());
    }
    if !found.missing.is_empty() {
        let queues = found.missing.join(" and ");
        lines.push(format!("It makes the queue {queues} in your account."));
    }
    if backs && found.bucket == Storage::Missing {
        lines.push(format!("It makes the bucket {BUCKET}. Past what Cloudflare gives free of charge, what lies there costs you."));
    }
    let issuer = Variable::Issuer.name();
    if before.and_then(|all| all.get(issuer)) != all.get(issuer) {
        let taken = replaced(asked.replace_address);
        lines.push(format!("The address gets a DNS record and a certificate. {taken} Passkeys work at this address alone, so choose it for good."));
    }
    let near = Variable::Near.name();
    if before.is_none_or(|before| before.get(near) != all.get(near)) {
        lines.push("The region counts for an object only until its first request, which makes it. No object that is there moves.".to_owned());
    }
    let sender = Variable::MailFrom.name();
    if before.is_some_and(|before| before.contains_key(sender)) && !all.contains_key(sender) {
        lines.push("It sends no mail from now on: nobody can recover by mail, and nobody is told by mail of a recovery, a changed address, a sign-in from a new browser or a last day that is near. A mail that still waits is not sent.".to_owned());
    }
    lines.extend(mail.lines());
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
    } else if found.main.as_ref().is_some_and(Main::unknown) {
        lines.push(
            "It asks the deployment whether there is an administrator, and notes it there if so."
                .to_owned(),
        );
    }
    lines.join("\n")
}

const fn replaced(asked: bool) -> &'static str {
    if asked {
        "A record or another Worker's domain that is there already is replaced."
    } else {
        "A record or another Worker's domain that is there already is not replaced: then this stops."
    }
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

/// `ident-hasher` and `ident`, as they are sent.
fn read(machine: &mut impl Machine, target: &str, own: Own) -> Result<(Upload, Upload), String> {
    let folder = |name: &str| format!("{target}/worker/{name}");
    let hasher = Upload::read(machine, &folder("worker-hasher"), HASHER, Own::default())?;
    let main = Upload::read(machine, &folder("worker"), MAIN, own)?;
    Ok((hasher, main))
}

fn step<M: Machine>(
    machine: &mut M,
    what: &str,
    call: impl FnOnce(&mut M) -> Result<(), Failed>,
) -> Result<(), String> {
    machine.say(&format!("{what} ..."));
    call(machine).map_err(|why| {
        let why = String::from(why);
        format!("{what}: this did not work.\n\n{why}\n\n{AGAIN}")
    })
}

fn domains_unread(why: Failed) -> String {
    format!(
        "The domains of your Workers could not be read. The token needs the right Workers Scripts: Edit. Nothing was changed.\n\n{}",
        String::from(why)
    )
}

/// Refuses a domain that another Worker or a DNS record has.
fn unclaimed(
    machine: &mut impl Machine,
    account: &Account,
    asked: &Asked,
    host: &str,
) -> Result<(), String> {
    let other = account.domain(machine, host).map_err(domains_unread)?;
    if asked.replace_address {
        return Ok(());
    }
    let way = asked.with("--replace-address");
    match other.as_ref().map(|one| one.service.as_str()) {
        Some(MAIN) => Ok(()),
        Some(other) => Err(format!(
            "The address {host} leads to another Worker of your account, {other}, and this would take it away from that. Choose another, or, if that Worker does not need it, {way}. Nothing was changed."
        )),
        None if machine.resolves(host).map_err(|why| format!(
            "Whether the DNS has an address for {host} already could not be found out ({why}). Try again, or, if you know that nothing you need is there, {way}. Nothing was changed."
        ))? => Err(format!(
            "The DNS has an address for {host} already, and this would take its place. Choose another, or delete the record. If nothing you need is there, or the record is one for every name (*), {way}. Nothing was changed."
        )),
        None => Ok(()),
    }
}

pub(crate) fn deploy(
    machine: &mut impl Machine,
    target: &str,
    asked: &Asked,
) -> Result<(), String> {
    let asked = &asked.settled(machine)?;
    // a dry run asks nobody for a token
    let account = if asked.dry_run && machine.token().is_none() {
        None
    } else {
        Some(Account::of(machine, asked.account.as_deref())?)
    };
    deploy_to(machine, target, asked, account, false)
}

/// A dry run can be without an account.
fn deploy_to(
    machine: &mut impl Machine,
    target: &str,
    asked: &Asked,
    account: Option<Account>,
    defer_mail: bool,
) -> Result<(), String> {
    let commit = commit(machine)?;
    let found = match account {
        None => Found::default(),
        Some(account) => look(machine, account)?,
    };
    let main = found.main.as_ref();
    if main.is_some_and(|main| main.variables.contains_key(Variable::Restore.name())) {
        return Err("A restore into this deployment is not over, and an update now would stop it. Run the restore again, with the same command: it goes on with it. Or take the deployment away with `ident cloudflare take-away`. Nothing was changed.".to_owned());
    }
    let (mut all, host) = variables(machine, asked, &found)?;
    if let Some(account) = &found.account {
        unclaimed(machine, account, asked, &host)?;
    }
    let before_vars = main.map(|main| &main.variables);
    let mail = match &found.account {
        Some(account) => MailPlan::look(machine, account, before_vars, &all, defer_mail)?,
        None => MailPlan::default(),
    };
    if main.is_none() {
        all.insert(MADE_BY.to_owned(), BY_DEPLOY.to_owned());
    }
    let link = asked.new_link || main.is_none_or(Main::linkless);
    let place = place(machine, asked, &found, &host)?;
    let sealed = place.is_some() || all.contains_key(Variable::ExportTo.name());
    let backs = sealed && found.bucket != Storage::Off;
    let proposed = Proposed {
        all: &all,
        link,
        place: place.as_ref(),
        backs,
        commit: commit.as_deref(),
        mail: &mail,
    };
    machine.say(&plan(asked, &found, &proposed));
    if !asked.dry_run && !asked.yes {
        let answer = machine.ask("\nGo on? [y/N]").unwrap_or_default();
        if !matches!(answer.as_str(), "y" | "Y" | "yes") {
            return Err("Nothing was changed. (--yes answers beforehand.)".to_owned());
        }
    }
    if !asked.dry_run {
        mail.confirm_apex(machine)?;
    }
    // one that nobody can have set up is not well yet, and has no version to go back to
    let running = found.main.as_ref().filter(|main| !main.linkless());
    let before = match running {
        Some(_) if !asked.dry_run => Health::of(machine, &host).ok(),
        _ => None,
    };
    let keys = match &place {
        Some(place) if !asked.dry_run => Some(keys_file::keys(machine, place, &host, UNOPENED)?),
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
    if let Some(commit) = &commit {
        all.insert(Variable::Commit.name().to_owned(), commit.clone());
    }
    build(machine)?;
    let offered = format!("Passwords are {}.", passwords(&all));
    let own = Own {
        variables: all.clone(),
        backs,
        restoring: false,
    };
    let (hasher, mut main) = read(machine, target, own)?;
    let Some(account) = found.account.as_ref().filter(|_| !asked.dry_run) else {
        for one in [hasher, main] {
            let shown = one.shown()?;
            machine.say(&shown);
        }
        machine.say("\nThis was a dry run: nothing was changed.");
        return Ok(());
    };

    let absent = found.unmade();
    let secrets = peppers.map(|given| (given, absent));
    upload(machine, account, &hasher, secrets)?;
    stores(machine, account, &found, backs)?;
    let domain = Claim::of(&host, asked);
    let before_sender = found
        .main
        .as_ref()
        .and_then(|main| main.variables.get(Variable::MailFrom.name()).cloned());
    let mut final_marks = mail.keep_marks.clone();
    match &mail.make {
        mail::Make::Create {
            domain,
            zone,
            pending,
            dmarc,
            ..
        } => {
            let mut prep_marks = mail.old_marks.clone();
            prep_marks.extend(final_marks.iter().cloned());
            let mut prep_vars = all.clone();
            match &before_sender {
                Some(old) => {
                    prep_vars.insert(Variable::MailFrom.name().to_owned(), old.clone());
                }
                None => {
                    prep_vars.remove(Variable::MailFrom.name());
                }
            }
            if !*pending {
                let mut with_pending = prep_marks.clone();
                with_pending.push(mail::Mark {
                    domain: domain.clone(),
                    zone: zone.clone(),
                    id: None,
                    dmarc: *dmarc,
                });
                mail::write_marks(&mut prep_vars, &with_pending);
                main.own.variables = prep_vars.clone();
                upload(
                    machine,
                    account,
                    &main,
                    keks.take().map(|given| (given, MAIN)),
                )?;
            }
            machine.say(&format!("Setting up the mail domain {domain} ..."));
            let tag = match mail::create_subdomain(machine, account, zone, domain) {
                Ok(tag) => tag,
                Err(why) => {
                    let refused = matches!(why, Failed::Refused { .. });
                    let mut err = mail::create_failed(domain, why);
                    if refused {
                        mail::write_marks(&mut prep_vars, &prep_marks);
                        main.own.variables = prep_vars;
                        if let Err(revert_why) = upload(machine, account, &main, None) {
                            err.push_str(&format!(
                                "\n\nThe pending mark for {domain} could not be removed either: {revert_why}"
                            ));
                        }
                    }
                    return Err(err);
                }
            };
            let what = format!("Setting up DNS records for the mail domain {domain}");
            step(machine, &what, |machine| {
                mail::fix_dns(machine, account, zone, &tag)
            })?;
            final_marks.push(mail::Mark {
                domain: domain.clone(),
                zone: zone.clone(),
                id: Some(tag),
                dmarc: *dmarc,
            });
        }
        mail::Make::Finish {
            domain,
            zone,
            tag,
            dmarc,
            ..
        } => {
            let what = format!("Setting up DNS records for the mail domain {domain}");
            step(machine, &what, |machine| {
                mail::fix_dns(machine, account, zone, tag)
            })?;
            final_marks.push(mail::Mark {
                domain: domain.clone(),
                zone: zone.clone(),
                id: Some(tag.clone()),
                dmarc: *dmarc,
            });
        }
        mail::Make::None
        | mail::Make::AlreadyThere(_)
        | mail::Make::Disabled(_)
        | mail::Make::NoRight(_)
        | mail::Make::NoZone(_)
        | mail::Make::LeftAlone(_) => {}
    }

    let mut serving_vars = all.clone();
    if mail.remove.is_empty() {
        mail::write_marks(&mut serving_vars, &final_marks);
    } else {
        let mut with_old = mail.old_marks.clone();
        with_old.extend(final_marks.iter().cloned());
        mail::write_marks(&mut serving_vars, &with_old);
    }
    main.own.variables = serving_vars;
    upload_main(machine, account, &main, keks, &domain)?;

    if !mail.remove.is_empty() {
        mail.remove_all(machine, account)?;
        let mut clean_vars = all;
        mail::write_marks(&mut clean_vars, &final_marks);
        main.own.variables = clean_vars;
        upload(machine, account, &main, None)?;
    }
    let updated = running.map(|main| Updated {
        host: &host,
        before,
        was: main
            .variables
            .get(Variable::Commit.name())
            .map(String::as_str),
        own: commit.as_deref(),
    });
    if !link {
        let seen = match &updated {
            Some(updated) => updated.seen(machine, account)?,
            None => String::new(),
        };
        let unlinked = running.map_or("", |main| without_link(machine, account, main));
        machine.say(&format!(
            "\nDone: ident at https://{host} is updated. {seen}{unlinked}\n{offered}"
        ));
        return Ok(());
    }
    let token = SetupToken::generate(&mut source());
    let digest = b64url_encode(token.digest().as_bytes());
    step(machine, "Making the setup link", |machine| {
        account.put_secret(machine, MAIN, SETUP_DIGEST, &digest)
    })?;
    let useless = if asked.new_link {
        " It takes the place of an account that was never finished, and of no other: if somebody finished with an earlier link, this one opens nothing and does no harm."
    } else {
        ""
    };
    machine.say(&format!("
Done. This is the setup link, shown this once:

    https://{host}/setup#{}

Open it yourself, now: whoever uses it becomes the administrator.{useless} It works once, and until then it does not run out. After you give your names you have 15 minutes to make your passkey. A new address can take up to half an hour to answer where the DNS was asked for it before it was there, as this computer may have done: a phone on mobile data can be sooner.
Lost, or the 15 minutes have passed? Then: ident cloudflare deploy --new-link
Keep the secret line on paper, and a copy of the folder ~/ident-backup away from this computer. Why: {}.
{offered}", token.display(), Guide::Keep));
    if let Some(updated) = updated {
        let seen = updated.seen(machine, account)?;
        machine.say(&format!("\n{seen}"));
    }
    Ok(())
}

const NOBODY: &str = " It has no administrator who can sign in. What helps depends on how that came:
- Nobody gave their names with a setup link yet, or somebody did and did not finish in the 15 minutes after it. A new link: ident cloudflare deploy --new-link
- It was restored from a backup, and the restore holds every administrator who is left. No link opens there: run `ident cloudflare backup --now`, then `ident cloudflare take-away`, restore that backup with `ident cloudflare restore`, and choose an administrator who can still sign in.";

fn without_link(machine: &mut impl Machine, account: &Account, main: &Main) -> &'static str {
    if main.administered {
        ""
    } else if !main.unknown() {
        " It was restored from a backup, with its administrators, so it needs no setup link."
    } else {
        match learn(machine, account) {
            Some(true) => " It has an administrator, so it needs no setup link.",
            Some(false) => NOBODY,
            None => {
                " This command cannot tell whether there is an administrator: if nobody has finished the setup yet, run ident cloudflare deploy --new-link."
            }
        }
    }
}

fn stores(
    machine: &mut impl Machine,
    account: &Account,
    found: &Found,
    backs: bool,
) -> Result<(), String> {
    for queue in &found.missing {
        let what = format!("Creating the queue {queue}");
        step(machine, &what, |machine| {
            account.create_queue(machine, queue)
        })?;
    }
    if backs && found.bucket == Storage::Missing {
        let what = format!("Creating the bucket {BUCKET}");
        step(machine, &what, |machine| account.create_bucket(machine))?;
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
            machine.say(&format!("\nThis computer has no keys file for {host}. Update as you like, but see that you still have a copy. What is lost without it: {}.", Guide::Keep));
        }
        return Ok(None);
    }
    let place = place?;
    if !place.held() && !found.peppers.is_empty() {
        return Err(format!(
            "The hashing Worker {HASHER} is there and the Worker {MAIN} is not, so an earlier run stopped half way, and this computer has no keys file for {host}. If that run was on another computer, copy its folder to {}. Otherwise, since nobody can have an account yet, take away what is there with `ident cloudflare take-away` and run this again. Nothing was changed.",
            place.folder
        ));
    }
    if !asked.dry_run && !machine.attended() {
        return Err("A run that sets the keys shows or asks for a secret line, so it needs you at a terminal, with nothing behind it that keeps what is shown (no | and no >). Nothing was changed.".to_owned());
    }
    Ok(Some(place))
}

struct Secrets(Variables);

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
        Some(Self(given))
    }

    fn and(mut self, more: Variables) -> Self {
        self.0.extend(more);
        self
    }

    fn newest(kind: SecretKind, all: &BTreeMap<u32, String>) -> Option<Self> {
        let (newest, _) = all.last_key_value()?;
        Self::of(kind, all, |version| version == *newest)
    }
}

fn unmark(machine: &mut impl Machine, account: &Account, given: &Variables) -> Result<(), String> {
    let held = account.secrets(machine, HASHER, AGAIN)?;
    let stale = |name: &String| name.contains("_MARK_") && !given.contains_key(name);
    let stale: Vec<_> = held.into_iter().flatten().filter(stale).collect();
    if stale.is_empty() {
        return Ok(());
    }
    let what = "Deleting the marks of the peppers before";
    step(machine, what, |machine| {
        account.change_secrets(machine, HASHER, deleting(&stale))
    })
}

fn deleting(names: &[String]) -> impl Iterator<Item = (&String, Option<&String>)> {
    names.iter().map(|name| (name, None))
}

fn upload(
    machine: &mut impl Machine,
    account: &Account,
    one: &Upload,
    given: Option<(Secrets, &str)>,
) -> Result<(), String> {
    let mut secrets = Variables::new();
    if let Some((Secrets(given), absent)) = given {
        if account.secrets(machine, absent, AGAIN)?.is_some() {
            return Err(format!(
                "Another run has made the Worker {absent} since this one looked, so this one left it as it is. Run the same command again: it reads what is there now."
            ));
        }
        if one.worker == HASHER {
            unmark(machine, account, &given)?;
        }
        secrets = given;
    }
    one.send(machine, account, &secrets)
}

/// The domain that is to lead to `ident`.
struct Claim<'a> {
    host: &'a str,
    /// Also where a record or another Worker has it.
    replace: bool,
    way: String,
}

impl<'a> Claim<'a> {
    fn of(host: &'a str, asked: &Asked) -> Self {
        Self {
            host,
            replace: asked.replace_address,
            way: asked.with("--replace-address"),
        }
    }
}

/// The Worker `ident`, and then what leads to it: the domain, the queues and the schedules.
fn upload_main(
    machine: &mut impl Machine,
    account: &Account,
    main: &Upload,
    given: Option<Secrets>,
    domain: &Claim<'_>,
) -> Result<(), String> {
    upload(machine, account, main, given.map(|given| (given, MAIN)))?;
    account.lead(machine, domain)?;
    main.consume(machine, account)?;
    main.schedule(machine, account)
}

#[cfg(test)]
mod tests;
