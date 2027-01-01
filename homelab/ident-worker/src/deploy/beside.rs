//! What was set, beside the copies of the backups: no backup holds it. It has no secret, and the form of `--settings`.

use std::collections::BTreeMap;
use std::io;

use serde::Serialize;

use super::cloudflare::{Account, PLATFORM};
use super::keys_file::Place;
use super::{
    ANY, Found, LIFETIMES, MAIN, NONE, ON, PUBLIC_RANGES, Variables, settings, shown, variables,
};
use crate::config::Variable;
use crate::machine::Machine;

const FILE: &str = "settings-as-deployed.json";
const APPLICATIONS: &str = "applications-as-deployed.json";

const APART: &str = "What was set in the dashboard alone is not in it.";

/// After a backup was copied, so a failure is told and stops nothing.
pub(super) fn keep(machine: &mut impl Machine, account: &Account, host: &str) {
    let Ok(place) = Place::of(machine, host) else {
        return;
    };
    let path = format!("{}/{FILE}", place.folder);
    let own = format!("https://{host}");
    let saved = account.deployed(machine).and_then(|all| {
        if all.get(Variable::Issuer.name()) != Some(&own) {
            return Err(format!("The Worker {MAIN} is not at {own}."));
        }
        if !place.is_of(machine, all.get(Variable::ExportTo.name())) {
            return Err(format!(
                "The folder {} is not that of the Worker {MAIN}.",
                place.folder
            ));
        }
        if all.contains_key(Variable::Restore.name()) {
            return Err("A restore into this deployment is not over, and what it set may not be what was set before.".to_owned());
        }
        written(machine, &place.folder, &all)
            .map_err(|e| format!("{} cannot be written: {e}.", place.folder))
    });
    let said = match saved {
        Ok(()) => format!(
            "What is set now is beside it, in {path}: a restore takes it with --settings. {APART}"
        ),
        Err(why) => format!(
            "What is set was not saved beside the backup. If {path} is there, it stays as it was.\n{why}"
        ),
    };
    machine.say(&said);
}

/// The old files go only when the new ones are whole.
fn written(machine: &mut impl Machine, folder: &str, all: &Variables) -> io::Result<()> {
    let list = settings(all).map_err(io::Error::other)?;
    let (list, _) = list.declared();
    let stated = serde_json::to_string_pretty(&stated(all, list.is_some()))?;
    let [applications, file] = [APPLICATIONS, FILE].map(|name| format!("{folder}/{name}"));
    let gone = list.is_none().then(|| applications.clone());
    let texts = [(applications, list), (file, Some(stated.as_str()))];
    let texts = texts.into_iter().filter_map(|(to, text)| {
        let part = format!("{to}.part-{}", std::process::id());
        Some((part, to, text?))
    });
    let texts: Vec<_> = texts.collect();
    let done = texts
        .iter()
        .try_for_each(|(part, _, text)| {
            machine.reserve(part)?;
            machine.write(part, &format!("{text}\n"))
        })
        .and_then(|()| {
            let mut texts = texts.iter();
            texts.try_for_each(|(part, to, _)| machine.rename(part, to))
        });
    for (part, ..) in &texts {
        machine.discard(part);
    }
    done?;
    if let Some(gone) = gone {
        machine.discard(&gone);
    }
    Ok(())
}

#[derive(Serialize)]
#[serde(untagged)]
enum Member<'a> {
    Text(&'a str),
    Secs(u64),
    Block(BTreeMap<String, Member<'a>>),
}

/// Without the account, since a restore can go into another one.
fn stated(all: &Variables, lists: bool) -> Member<'_> {
    let text = |variable: Variable| all.get(variable.name()).map(String::as_str);
    let passwords = match text(Variable::BreachRangeUrl) {
        Some(PUBLIC_RANGES) => ON,
        other => other.unwrap_or(NONE),
    };
    let issuer = text(Variable::Issuer).unwrap_or_default();
    let near = Member::Text(text(Variable::Near).unwrap_or(ANY));
    let mut file = BTreeMap::from(
        [
            (
                "address",
                Member::Text(issuer.trim_start_matches("https://")),
            ),
            (
                "name",
                Member::Text(text(Variable::ServiceName).unwrap_or_default()),
            ),
            (
                "mail_from",
                Member::Text(text(Variable::MailFrom).unwrap_or(NONE)),
            ),
            ("passwords", Member::Text(passwords)),
            (PLATFORM, Member::Block([("near".to_owned(), near)].into())),
        ]
        .map(|(name, member)| (name.to_owned(), member)),
    );
    if lists {
        file.insert("clients".to_owned(), Member::Text(APPLICATIONS));
    }
    for one in &LIFETIMES {
        let secs = text(one.variable).and_then(|secs| secs.parse().ok());
        let secs = secs.map_or(Member::Text(NONE), Member::Secs);
        file.insert(settings::member(one.flag), secs);
    }
    Member::Block(file)
}

/// How what a restore is about to set differs from what was set, where the folder can say it.
pub(super) fn compared(
    machine: &mut impl Machine,
    place: &Place,
    all: &Variables,
    again: &str,
) -> Option<String> {
    let path = format!("{}/{FILE}", place.folder);
    machine.there(&path).ok().filter(|there| *there)?;
    let was = settings::read(machine, Some(&path))
        .and_then(|asked| variables(machine, &asked, &Found::default()));
    Some(match was {
        Err(why) => {
            format!("WHAT WAS SET is in {path}, and this command cannot compare it. {why}")
        }
        Ok((was, _)) => {
            let other = shown::differences(&was, all);
            if other.is_empty() {
                format!("All is set as {path} says. {APART}")
            } else {
                format!(
                    "NOT SET AS IT WAS. This differs from {path}:\n{}\n{APART}\nTo set all as that file says, stop here and run: {again} --settings {path}",
                    other.join("\n")
                )
            }
        }
    })
}
