//! What is set, in the words of the plan, of a restore and of `status`.

use std::collections::BTreeSet;

use super::cloudflare::mail::MAIL_DOMAIN;
use super::{ANY, LIFETIMES, Lists, MADE_BY, NONE, Variables, settings};
use crate::config::{self, Variable};

pub(super) fn text(all: &Variables, variable: Variable) -> &str {
    all.get(variable.name()).map_or("", String::as_str)
}

pub(super) fn region(all: &Variables) -> String {
    match text(all, Variable::Near) {
        "" => format!("{ANY}: each object is made near whoever first needs it"),
        name => format!("{name}, {}", config::region(name).unwrap_or_default()),
    }
}

pub(super) fn mail(all: &Variables) -> &str {
    match text(all, Variable::MailFrom) {
        "" => "none: you hand over each invitation and recovery link yourself",
        from => from,
    }
}

/// `others` says what those have that are not set.
pub(super) fn lifetimes(all: &Variables, others: &str) -> String {
    let set = LIFETIMES.iter().filter_map(|one| {
        let secs = all.get(one.variable.name())?;
        Some(format!("{} {secs}", one.flag))
    });
    let set: Vec<_> = set.collect();
    if set.is_empty() {
        others.to_owned()
    } else {
        format!("{}; any other {others}", set.join(", "))
    }
}

/// Every id of the applications file, those of programs and resource servers too.
pub(super) fn declared(all: &Variables) -> BTreeSet<String> {
    let lists = settings(all).map(|settings| Lists::of(&settings));
    let Lists {
        clients,
        machines,
        resources,
    } = lists.unwrap_or_default();
    let every = clients.into_iter().chain(machines).chain(resources);
    every.map(|one| one.client_id).collect()
}

pub(super) fn commit(before: Option<&Variables>, comes: Option<&str>) -> String {
    let new = comes.unwrap_or("not known, so no backup says which version of the code reads it");
    let Some(before) = before else {
        return new.to_owned();
    };
    match before.get(Variable::Commit.name()) {
        Some(runs) if Some(runs.as_str()) == comes => format!("{new}, which runs now too"),
        Some(runs) => format!("{new}; now {runs} runs"),
        None => format!("{new}; the one that runs now is not named"),
    }
}

/// What an update changes of the settings.
pub(super) fn changes(before: &Variables, all: &Variables) -> Vec<String> {
    let mut said = differences(before, all);
    if said.is_empty() {
        said.push("It changes no setting.".to_owned());
    }
    said
}

pub(super) fn differences(before: &Variables, all: &Variables) -> Vec<String> {
    let list = |name: &str| name.starts_with(Variable::Clients.name());
    let names: BTreeSet<_> = before.keys().chain(all.keys()).collect();
    let mut said: Vec<_> = names
        .into_iter()
        .filter(|name| {
            !list(name)
                && *name != Variable::Commit.name()
                && *name != MADE_BY
                && *name != MAIL_DOMAIN
        })
        .filter(|name| before.get(*name) != all.get(*name))
        .map(|name| {
            let of = |all: &Variables| all.get(name).cloned().unwrap_or(NONE.to_owned());
            format!(
                "It changes {} from {} to {}.",
                flag(name),
                of(before),
                of(all)
            )
        })
        .collect();
    let pieces = |all: &Variables| {
        let mut all = all.clone();
        all.retain(|name, _| list(name));
        all
    };
    if pieces(before) != pieces(all) {
        said.extend(applications(&declared(before), &declared(all)));
    }
    said
}

fn flag(name: &str) -> &str {
    let named = [
        (Variable::ServiceName, "--name"),
        (Variable::Near, "--near"),
        (Variable::MailFrom, "--mail-from"),
        (Variable::BreachRangeUrl, "--passwords"),
    ];
    let lifetimes = LIFETIMES.iter().map(|one| (one.variable, one.flag));
    let mut all = named.into_iter().chain(lifetimes);
    all.find(|(variable, _)| variable.name() == name)
        .map_or(name, |(_, flag)| flag)
}

fn applications(before: &BTreeSet<String>, all: &BTreeSet<String>) -> Vec<String> {
    let only = |one: &BTreeSet<String>, other: &BTreeSet<String>| {
        let only: Vec<_> = one.difference(other).cloned().collect();
        (!only.is_empty()).then(|| only.join(", "))
    };
    let new = only(all, before).map(|new| format!(
        "NEW IN THE APPLICATIONS FILE: {new}. If one of them is on the page Applications already, the file takes it over, and the one of the page is removed for good, with its secret. This command cannot see that page, so look there before you go on."
    ));
    let gone = only(before, all).map(|gone| {
        format!("GONE FROM THE APPLICATIONS FILE: {gone}. Nobody can sign in to them any more.")
    });
    let said: Vec<_> = new.into_iter().chain(gone).collect();
    if said.is_empty() {
        return vec![
            "It changes what the applications file says of applications that are in it already."
                .to_owned(),
        ];
    }
    said
}
