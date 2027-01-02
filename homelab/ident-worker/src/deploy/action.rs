use ident_oidc_provider::ClientSecret;

use super::cloudflare::PLATFORM;
use super::cloudflare::take_away::{self, Leaving};
use super::operate::{self, Operation};
use super::{Asked, USAGE, deploy, released, restore};
use crate::entropy::source;
use crate::machine::Machine;

const PLATFORMS: [&str; 1] = [PLATFORM];

const ACTIONS: [&str; 9] = [
    "deploy",
    "status",
    "dns-check",
    "backup",
    "link",
    "rotate",
    "replace-key",
    "restore",
    "take-away",
];

const HELP: &str = "\
usage: ident cloudflare ACTION [flags]
  deploy       makes a deployment, or updates it
  status       says what runs, whether it answers and when the last backup was made; changes nothing
  dns-check    checks the DNS records of the mail domain; changes nothing
  backup       copies the last backup to this computer, and with --now makes one first
  link         makes a sign-in link for an administrator who has lost everything
  rotate       replaces the key-encryption key or the pepper
  replace-key  replaces signing keys
  restore      makes a new deployment out of a backup
  take-away    deletes the deployment with every account
What an action takes: ident cloudflare ACTION --help
usage: ident secret
Makes the secret of an application for the applications file, and its digest.
The guides: homelab/DEPLOY.md, homelab/APPLICATIONS.md and, for a bad hour, homelab/RECOVERY.md.
The version of this command: --version in the place of all that.";

const SECRET: &str = "\
usage: ident secret
Makes a secret for an application, and the digest that its entry in the applications file has. It reaches nothing and keeps nothing.";

pub(crate) enum Action {
    Help(&'static str),
    Version,
    Secret,
    Deploy(Asked),
    Operate(Operation),
    Restore(Asked, String),
    TakeAway(Leaving),
}

fn usage(action: &str) -> Option<&'static str> {
    Some(match action {
        "deploy" => USAGE,
        "status" | "dns-check" | "backup" | "link" | "replace-key" | "rotate" => operate::USAGE,
        "restore" => restore::USAGE,
        "take-away" => take_away::USAGE,
        "secret" => SECRET,
        _ => return None,
    })
}

/// Help is given wherever it is asked for, so that nobody runs an action to learn what it does.
fn help(args: &[String]) -> Option<&'static str> {
    let flag = |one: &String| matches!(one.as_str(), "--help" | "-h");
    let word = args.iter().take(2).any(|one| one == "help");
    (word || args.iter().any(flag)).then(|| {
        let mut named = args.iter().filter_map(|one| usage(one));
        named.next().unwrap_or(HELP)
    })
}

impl Action {
    pub(crate) fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let args: Vec<_> = args.collect();
        if let Some(help) = help(&args) {
            return Ok(Self::Help(help));
        }
        let mut args = args.into_iter();
        let platform = args.next().unwrap_or_default();
        if platform == "--version" {
            return Ok(Self::Version);
        }
        if platform == "secret" {
            return match args.next() {
                None => Ok(Self::Secret),
                Some(more) => Err(format!("there is no flag {more}\n{SECRET}")),
            };
        }
        let name = args.next().unwrap_or_default();
        if !PLATFORMS.contains(&platform.as_str()) {
            return Err(unplaced(&platform, &name));
        }
        let Some(usage) = usage(&name).filter(|_| ACTIONS.contains(&name.as_str())) else {
            let what = if name.is_empty() {
                "no action is named".to_owned()
            } else {
                format!("there is no action {name:?}")
            };
            return Err(format!("{what}\n{HELP}"));
        };
        let parsed = match name.as_str() {
            "deploy" => Asked::parse(args).map(Self::Deploy),
            "restore" => restore::parse(args).map(|(asked, from)| Self::Restore(asked, from)),
            "take-away" => Leaving::parse(args).map(Self::TakeAway),
            _ => Operation::parse(&name, args).map(Self::Operate),
        };
        parsed.map_err(|wrong| format!("{wrong}\n{usage}"))
    }

    /// Whether it needs the Workers that were built.
    pub(crate) fn sends(&self) -> bool {
        match self {
            Self::Help(_) | Self::Version | Self::Secret | Self::TakeAway(_) => false,
            Self::Operate(asked) => asked.sends(),
            Self::Deploy(_) | Self::Restore(..) => true,
        }
    }

    pub(crate) fn run(&self, machine: &mut impl Machine, target: &str) -> Result<(), String> {
        match self {
            Self::Help(text) => {
                machine.say(text);
                Ok(())
            }
            Self::Version => {
                let commit = released(machine)?.map_or_else(
                    || "not from a release".to_owned(),
                    |commit| format!("commit {commit}"),
                );
                machine.say(&format!("ident {}, {commit}", env!("CARGO_PKG_VERSION")));
                Ok(())
            }
            Self::Secret => {
                let secret = ClientSecret::generate(&mut source());
                machine.say(&format!(
                    "The secret, for the application. It is shown this once:\n\n    {}\n\nIts digest, for the entry of the application in the file:\n\n    \"client_secret_sha256\": \"{}\"\n",
                    secret.to_text(),
                    secret.digest().to_b64url()
                ));
                Ok(())
            }
            Self::Deploy(asked) => deploy(machine, target, asked),
            Self::Operate(asked) => operate::operate(machine, target, asked),
            Self::Restore(asked, from) => restore::restore(machine, target, asked, from),
            Self::TakeAway(asked) => take_away::take_away(machine, asked),
        }
    }
}

/// Before a platform was written, the action came first.
fn unplaced(first: &str, second: &str) -> String {
    let mut given = [first, second].into_iter();
    let action = given.find(|one| ACTIONS.contains(one));
    let what = if first.is_empty() || action == Some(first) || first.starts_with('-') {
        "no platform is named".to_owned()
    } else {
        format!("there is no platform {first:?}")
    };
    format!(
        "{what}. It comes first now: ident {PLATFORM} {}
The platforms are: {}
The actions are: {}
Nothing was changed.",
        action.unwrap_or("deploy"),
        PLATFORMS.join(", "),
        ACTIONS.join(", ")
    )
}
