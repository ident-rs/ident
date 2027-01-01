use ident_host::{BACKUP_OVERDUE_SECS, SecretKind};

use super::super::download::{checked, kept_at, newest};
use super::super::health::Health;
use super::super::keys_file::Place;
use super::super::operate::{versions, when};
use super::super::{HASHER, MAIN, commit, passwords, shown};
use super::Account;
use super::take_away::age;
use crate::config::Variable;
use crate::machine::Machine;

const NOTHING: &str = "This only read. Nothing was changed.";

pub(in crate::deploy) fn status(
    machine: &mut impl Machine,
    account: &Account,
) -> Result<(), String> {
    let main = account.secrets(machine, MAIN, NOTHING)?;
    let hasher = account.secrets(machine, HASHER, NOTHING)?;
    if main.is_none() {
        let what = match hasher {
            None => "`ident cloudflare deploy` makes one.",
            Some(_) => {
                "Its Worker ident-hasher is there, so a first deploy or a take-away stopped half way: the same command finishes it."
            }
        };
        machine.say(&format!(
            "The account {account} has no Worker {MAIN}, so no deployment. {what}\n{NOTHING}"
        ));
        return Ok(());
    }
    let all = account.deployed(machine)?;
    let issuer = shown::text(&all, Variable::Issuer);
    let host = issuer.strip_prefix("https://").ok_or_else(|| {
        format!("The Worker {MAIN} has no address, so this command did not make it. {NOTHING}")
    })?;
    let runs = match all.get(Variable::Commit.name()) {
        Some(runs) => format!("commit {runs}"),
        None => "a commit that it does not name".to_owned(),
    };
    let own = commit(machine).ok().flatten();
    let own = own.as_deref().unwrap_or("not known");
    let health = match Health::of(machine, host) {
        Ok(Health::Ready) => "ready".to_owned(),
        Ok(Health::NotReady) => "not ready: its storage does not answer, or its first signing keys are not made yet. The log in the dashboard, under Workers, ident, Observability, says more".to_owned(),
        Ok(Health::Silent(why)) => format!("NO GOOD ANSWER to this computer: {why}. Open {issuer}/ in a browser"),
        Err(e) => format!("not asked: curl does not start ({e})"),
    };
    let backup = backup(machine, account, host);
    let mut lines = vec![
        format!("Account       {account}"),
        format!("Address       {issuer}"),
        format!("Health        {health}"),
        format!("Runs          {runs}"),
        format!("This command  commit {own}"),
        format!("Last backup   {backup}"),
        format!("Name          {}", shown::text(&all, Variable::ServiceName)),
        format!("Region        {}", shown::region(&all)),
        format!("Mail from     {}", shown::mail(&all)),
        format!("Passwords     {}", passwords(&all)),
        format!("Lifetimes     {}", shown::lifetimes(&all, "the default")),
        format!(
            "Applications  {} entries of the file. Those added on the page are not seen here",
            shown::declared(&all).len()
        ),
        String::new(),
    ];
    let hashing = hasher.as_deref().unwrap_or_default();
    for (names, kind, called, again) in [
        (
            main.as_deref().unwrap_or_default(),
            SecretKind::Kek,
            "KEY-ENCRYPTION KEY",
            "kek` again: it finishes, or says how long to wait.",
        ),
        (
            hashing,
            SecretKind::Pepper,
            "PEPPER",
            "pepper` again now and then: it finishes once every password has moved.",
        ),
    ] {
        if versions(names, kind).len() > 1 {
            lines.push(format!("THE {called} IS BEING REPLACED, and the old one is still there. Run `ident cloudflare rotate {again}"));
        }
    }
    if hasher.is_none() {
        lines.push(format!("THE WORKER {HASHER} IS GONE, and no password works without it. Delete nothing, and keep the keys files and the paper: they still hold its key."));
    }
    if all.contains_key(Variable::Restore.name()) {
        lines.push(
            "A RESTORE INTO IT IS NOT OVER. The same `ident cloudflare restore` goes on with it."
                .to_owned(),
        );
    }
    lines.push(NOTHING.to_owned());
    machine.say(&lines.join("\n"));
    Ok(())
}

fn backup(machine: &mut impl Machine, account: &Account, host: &str) -> String {
    let latest = newest(machine, account).and_then(|latest| {
        let (of, stamp) = checked(&latest)?;
        Ok((latest, of, stamp))
    });
    let (latest, of, stamp) = match latest {
        Ok(latest) => latest,
        Err(why) => return why,
    };
    let made = when(latest.time);
    if of != host {
        return format!("none of this deployment: the last in the bucket is of {of}, {made}");
    }
    let now = machine.now().secs();
    let old = now.saturating_sub(latest.time);
    let late = if old > BACKUP_OVERDUE_SECS {
        ", OVERDUE since one is made each night"
    } else {
        ""
    };
    let age = age(old);
    let copied = Place::of(machine, host)
        .and_then(|place| {
            machine
                .digest(&kept_at(&place, &stamp))
                .map_err(|e| e.to_string())
        })
        .is_ok_and(|held| held == (latest.bytes, latest.sha256));
    let copied = if copied {
        "in your folder ~/ident-backup too"
    } else {
        "not in the folder ~/ident-backup of this computer: `ident cloudflare backup` copies it"
    };
    format!("{made}, {age}{late}, {copied}")
}
