use ident_base::UnixTime;
use ident_host::{LatestBackup, SecretKind};

use super::super::download::{checked, kept_at, newest};
use super::super::keys_file::{Place, used};
use super::super::operate::{covered, stranger, versions, vouched, when};
use super::super::restore::{CLOSE, LEFT};
use super::super::{
    BUCKET, HASHER, MAIN, Variables, domain_of, domains_unread, served_host, settings, step,
};
use super::mail::LeavingMail;
use super::upload::Domain;
use super::{Account, Queue};
use crate::config::Variable;
use crate::machine::Machine;

pub(crate) const USAGE: &str = "\
usage: ident cloudflare take-away [flags]
  --address DOMAIN     the address of the deployment, which is needed once its Worker ident is gone
  --settings FILE      takes the address and the account from this file, where no flag gives them
  --account ID         the Cloudflare account, when you have several
  --without-backup     do not ask for the last backup in ~/ident-backup/<address>: what is in none is lost
Deletes the deployment with every account, for good, and removes a mail domain that this command made. It first sees that
you have the last backup, and asks for your secret line, to see that your keys files open and have every key. Then it asks
you to type the address.
The bucket with the backups and the folder ~/ident-backup stay.";

const NOTHING: &str = "Nothing was changed.";

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Leaving {
    address: Option<String>,
    account: Option<String>,
    settings: Option<String>,
    without_backup: bool,
}

impl Leaving {
    pub(crate) fn parse(mut args: impl Iterator<Item = String>) -> Result<Self, String> {
        let mut asked = Self::default();
        while let Some(flag) = args.next() {
            let slot = match flag.as_str() {
                "--address" => &mut asked.address,
                "--account" => &mut asked.account,
                "--settings" => &mut asked.settings,
                "--without-backup" => {
                    asked.without_backup = true;
                    continue;
                }
                _ => return Err(format!("there is no flag {flag}")),
            };
            *slot = Some(args.next().ok_or_else(|| format!("{flag} needs a value"))?);
        }
        Ok(asked)
    }
}

/// What is there of a deployment.
struct There {
    host: String,
    domain: Option<Domain>,
    mail: LeavingMail,
    queues: Vec<Queue>,
    main: Option<Variables>,
    keks: Vec<u32>,
    /// The names of the secrets of the hashing Worker.
    hashing: Vec<String>,
    peppers: Vec<u32>,
}

pub(crate) fn take_away(machine: &mut impl Machine, asked: &Leaving) -> Result<(), String> {
    let file = settings::read(machine, asked.settings.as_deref())?;
    let address = asked.address.as_deref().or(file.address.as_deref());
    let id = asked.account.as_deref().or(file.account.as_deref());
    let account = Account::of(machine, id)?;
    let there = There::look(machine, &account, address)?;
    let names = there.names();
    if names.is_empty() {
        machine.say(&format!(
            "The account {account} has nothing of a deployment at {}. {NOTHING}",
            there.host
        ));
        return Ok(());
    }
    let backup = match &there.main {
        Some(_) if !asked.without_backup => Some(there.kept(machine, &account)?),
        _ => None,
    };
    let now = machine.now();
    let kept_mail = if there.mail.kept.is_empty() {
        String::new()
    } else {
        format!("\n{}", there.mail.kept.join("\n"))
    };
    machine.say(&format!(
        "
Account       {account}
Address       https://{}
Last backup   {}

This deletes, for good:
  {}
{}{kept_mail}",
        there.host,
        there.saved(backup.as_ref(), now),
        names.join("\n  "),
        there.lost(),
    ));
    let typed = machine
        .ask("\nType the address to delete all of this (Enter alone stops):")
        .unwrap_or_default();
    if !typed.eq_ignore_ascii_case(&there.host) {
        return Err(format!("That is not {}. {NOTHING}", there.host));
    }
    let left = there
        .restoring()
        .map_or_else(String::new, |()| format!("\n{LEFT}"));
    there.delete(machine, &account).map_err(|why| {
        format!(
            "{why} If you gave no address, give it now with --address {}: once the Worker {MAIN} is gone, nothing here says it.{left}",
            there.host
        )
    })?;
    machine.say(&format!(
        "
Done: nothing of the deployment at https://{} is left but its backups. The bucket {BUCKET} stays, and nothing deletes old backups from it any more: empty and delete it in the dashboard under R2 to be rid of them. If you have its folder in ~/ident-backup, that stays too, and a new deployment at this address takes its keys. For new ones, move the folder away first.{kept_mail}{left}",
        there.host
    ));
    Ok(())
}

impl There {
    fn look(
        machine: &mut impl Machine,
        account: &Account,
        address: Option<&str>,
    ) -> Result<Self, String> {
        let asked = address.map(domain_of).transpose()?;
        let asked = asked.filter(|host| !host.is_empty());
        let names = account.secrets(machine, MAIN, NOTHING)?;
        let main = match &names {
            Some(_) => Some(account.deployed(machine)?),
            None => None,
        };
        let serves = match &main {
            None => None,
            Some(all) => Some(served_host(all).ok_or_else(|| {
                format!(
                    "The Worker {MAIN} has no address, so this command did not make it. {NOTHING}"
                )
            })?),
        };
        let host = match (asked, serves) {
            (Some(asked), Some(serves)) if asked != serves => {
                return Err(format!(
                    "This account's {MAIN} is at https://{serves} and not at https://{asked}. {NOTHING}"
                ));
            }
            (Some(host), _) => host,
            (None, Some(serves)) => serves.to_owned(),
            (None, None) => {
                return Err(format!(
                    "--address is needed, since no Worker {MAIN} is there that says it. {NOTHING}"
                ));
            }
        };
        let hashing = account.secrets(machine, HASHER, NOTHING)?;
        let hashing = hashing.unwrap_or_default();
        let queues = account.own_queues(machine)?;
        let domain = account.domain(machine, &host).map_err(domains_unread)?;
        let mail = LeavingMail::look(machine, account, main.as_ref())?;
        Ok(Self {
            domain: domain.filter(|one| one.service == MAIN),
            mail,
            host,
            queues,
            main,
            keks: versions(&names.unwrap_or_default(), SecretKind::Kek),
            peppers: versions(&hashing, SecretKind::Pepper),
            hashing,
        })
    }

    /// One without a pepper is perhaps another project's.
    const fn hashes(&self) -> bool {
        !self.peppers.is_empty()
    }

    fn names(&self) -> Vec<String> {
        let domain = self
            .domain
            .as_ref()
            .map(|_| format!("the domain {}, with its DNS record", self.host));
        let mail = self.mail.names();
        let main = self
            .main
            .as_ref()
            .map(|_| format!("the Worker {MAIN}, with every account, session and signing key"));
        let queues = self.queues.iter();
        let queues = queues.map(|one| format!("the queue {}", one.name));
        let hasher = self.hashes().then(|| format!("the Worker {HASHER}"));
        domain
            .into_iter()
            .chain(mail)
            .chain(main)
            .chain(queues)
            .chain(hasher)
            .collect()
    }

    fn restoring(&self) -> Option<()> {
        let main = self.main.as_ref()?;
        main.contains_key(Variable::Restore.name()).then_some(())
    }

    /// The last backup, once the folder is seen to have it whole, and every key.
    fn kept(&self, machine: &mut impl Machine, account: &Account) -> Result<LatestBackup, String> {
        let wrong = |why: String| {
            let way = match self.restoring() {
                Some(()) => {
                    "A restore into this deployment is not over. If you give it up and still have the backup that you gave it, run this again with --without-backup."
                }
                None => {
                    "`ident cloudflare backup --now` makes a backup and copies it, and `ident cloudflare backup` copies the last. If nobody uses this deployment, or what is in it may be lost, run this again with --without-backup."
                }
            };
            format!("{why}\n\n{way} {NOTHING}")
        };
        let latest = newest(machine, account).map_err(wrong)?;
        let (host, stamp) = checked(&latest).map_err(wrong)?;
        if host != self.host {
            return Err(wrong(format!(
                "The last backup in the bucket {BUCKET} is of {host} and not of {}.",
                self.host
            )));
        }
        let place = Place::of(machine, &host).map_err(wrong)?;
        let deployed = self.main.as_ref();
        let deployed = deployed.and_then(|all| all.get(Variable::ExportTo.name()));
        if !place.is_of(machine, deployed) || deployed != Some(&latest.recipient) {
            return Err(wrong(format!(
                "{} is not the folder of the keys files of this deployment and its last backup, and no backup opens without them. Copy the folder there from where you keep it.",
                place.folder
            )));
        }
        let file = kept_at(&place, &stamp);
        match machine.digest(&file) {
            Ok((bytes, sum)) if (bytes, &sum) == (latest.bytes, &latest.sha256) => {}
            Ok(_) => {
                return Err(wrong(format!(
                    "{file} is not the backup of that name in the bucket. Move it away."
                )));
            }
            Err(e) => {
                return Err(wrong(format!(
                    "The last backup, of {}, is not in your folder: {file} cannot be read ({e}).",
                    when(latest.time)
                )));
            }
        }
        if !machine.attended() {
            return Err(wrong("This asks for your secret line, so it needs you at a terminal, with nothing behind it that keeps what is shown (no | and no >).".to_owned()));
        }
        let lost = "Without the paper and a keys file that it opens, no backup opens. If what is in this deployment may be lost, run this again with --without-backup.";
        let (keys, _) = used(machine, &place, &host, lost)?;
        machine.say(&format!("\n{CLOSE}"));
        let keks = [&self.keks[..], &[latest.kek]].concat();
        covered(&place, &keys, &keks, &self.peppers).map_err(wrong)?;
        let mut held = self.peppers.iter().copied();
        let other = held.find(|version| vouched(&self.hashing, &keys, *version) == Some(false));
        other.map_or(Ok(latest), |version| Err(wrong(stranger(&place, version))))
    }

    fn saved(&self, backup: Option<&LatestBackup>, now: UnixTime) -> String {
        match backup {
            Some(latest) => format!(
                "of {}, {}, in your folder, whose keys files open with your line. The backup itself was compared and not opened",
                when(latest.time),
                age(now.secs().saturating_sub(latest.time))
            ),
            None if self.main.is_some() => "not looked for, as --without-backup says".to_owned(),
            None => format!("not looked for: the Worker {MAIN} is gone, and the accounts with it"),
        }
    }

    const fn lost(&self) -> &'static str {
        if self.main.is_some() {
            "Nobody can sign in to any application from then on. What people changed since the last backup is in none."
        } else {
            "The accounts are gone already."
        }
    }

    /// The domain goes first, so that nobody signs in to something half deleted.
    fn delete(&self, machine: &mut impl Machine, account: &Account) -> Result<(), String> {
        if let Some(domain) = &self.domain {
            let what = format!("Taking the domain {} away", self.host);
            let path = format!("workers/domains/{}", domain.id);
            step(machine, &what, |machine| account.delete(machine, &path))?;
        }
        // the mail domain goes before the Worker, since the mark goes with the Worker
        self.mail.delete(machine, account)?;
        for queue in &self.queues {
            for reader in queue.readers() {
                let what = format!("Taking a reader off the queue {}", queue.name);
                let path = format!("queues/{}/consumers/{reader}", queue.id);
                step(machine, &what, |machine| account.delete(machine, &path))?;
            }
        }
        if self.main.is_some() {
            // without force Cloudflare keeps a Worker that has objects
            let path = format!("workers/scripts/{MAIN}?force=true");
            let what = format!("Deleting the Worker {MAIN} with every account");
            step(machine, &what, |machine| account.delete(machine, &path))?;
        }
        for queue in &self.queues {
            let what = format!("Deleting the queue {}", queue.name);
            let path = format!("queues/{}", queue.id);
            step(machine, &what, |machine| account.delete(machine, &path))?;
        }
        if self.hashes() {
            let what = format!("Deleting the Worker {HASHER}");
            let path = format!("workers/scripts/{HASHER}");
            step(machine, &what, |machine| account.delete(machine, &path))?;
        }
        Ok(())
    }
}

pub(super) fn age(secs: u64) -> String {
    match secs / 3_600 {
        0 => "less than an hour old".to_owned(),
        1 => "1 hour old".to_owned(),
        hours @ 2..48 => format!("{hours} hours old"),
        hours => format!("{} days old", hours / 24),
    }
}
