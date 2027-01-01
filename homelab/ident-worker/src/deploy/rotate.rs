use std::ops::Deref;

use ident_host::{Left, MAX_NAMED, Order, Reply, Rewrapped, SecretKind};

use super::keys_file::{add, marks};
use super::operate::{Channel, Opened, agreed, refused, stranger, vouched, when};
use super::{AGAIN, Asked, HASHER, MAIN, Secrets, commit, deleting, deploy_to, step};
use crate::machine::Machine;

fn called(kind: SecretKind) -> (&'static str, &'static str) {
    match kind {
        SecretKind::Pepper => ("pepper", HASHER),
        _ => ("key-encryption key", MAIN),
    }
}

fn filed(of: &Opened, kind: SecretKind) -> u32 {
    let newest = of.keys.of(kind).last_key_value();
    newest.map_or(0, |(version, _)| *version)
}

pub(super) fn rotate(
    machine: &mut impl Machine,
    target: &str,
    mut of: Opened,
    newest: u32,
    kind: SecretKind,
) -> Result<(), String> {
    let (called, _) = called(kind);
    drop(Channel::open(machine, &of, newest)?);
    let held = match kind {
        SecretKind::Pepper => &of.peppers,
        _ => &of.keks,
    };
    let next = match held[..] {
        [only] => {
            begin(machine, &mut of, kind, only)?;
            if kind == SecretKind::Kek {
                settled(machine, &of)?;
            }
            filed(&of, kind)
        }
        [.., last] => last,
        [] => {
            return Err(format!(
                "The deployment has no {called}. Nothing was changed."
            ));
        }
    };
    match kind {
        SecretKind::Pepper => pepper(machine, target, &of, newest, next),
        _ => kek(machine, &of, next),
    }
}

fn begin(
    machine: &mut impl Machine,
    of: &mut Opened,
    kind: SecretKind,
    only: u32,
) -> Result<(), String> {
    let (called, worker) = called(kind);
    if filed(of, kind) == only {
        machine.say(&format!(
            "
This replaces the {called}. The new one goes into a new keys file first. Then the deployment gets it beside the old one, and loses the old one in a later run, a day from now at the earliest. Nobody notices."
        ));
        if kind == SecretKind::Pepper {
            machine.say("A password moves to the new pepper only when its person signs in with it, so the old one stays until each has, which can take months. The main Worker is told of it by a deploy of the code of this version, and you are asked before.");
        }
        if !agreed(machine, "\nGo on?") {
            return Err("Nothing was changed.".to_owned());
        }
        let date = when(machine.now().secs());
        add(
            machine,
            &mut of.place,
            &of.host,
            &of.line,
            &mut of.keys,
            kind,
            &date,
        )?;
    }
    machine.say(&format!(
        "\nThe new {called} is in {}, which your line has opened. Copy that file now to where you keep the other copy of the folder, away from this computer. If a file of that name is there already, do not write over it: it holds other keys, so stop here and go on where that file was made. Keep the older files too. Until you go on, nothing at Cloudflare is changed, and you can stop here for as long as you like.",
        of.place.file()
    ));
    let question = "\nIs it copied, and shall the deployment have the new one?";
    if !agreed(machine, question) {
        return Err(
            "The deployment is as it was. The next run goes on with the same keys file.".to_owned(),
        );
    }
    let next = filed(of, kind);
    let name = format!("{}{next}", kind.prefix());
    let there = of.account.secrets(machine, worker, AGAIN)?;
    if there.iter().flatten().any(|one| *one == name) {
        return Err(format!(
            "Another run gave the deployment a {called} of this version meanwhile, so this one left it. {AGAIN}"
        ));
    }
    let what = format!("Giving {worker} the new {called}");
    if kind == SecretKind::Pepper {
        let given = Secrets::newest(kind, &of.keys.peppers);
        let Secrets(given) = given.ok_or("The keys file has no pepper.")?;
        step(machine, &what, |machine| {
            let given = given.iter().map(|(name, text)| (name, Some(text)));
            of.account.change_secrets(machine, worker, given)
        })?;
        of.peppers.push(next);
    } else {
        let value = of.keys.keks.get(&next).cloned().unwrap_or_default();
        step(machine, &what, |machine| {
            of.account.put_secret(machine, worker, &name, &value)
        })?;
        of.keks.push(next);
    }
    Ok(())
}

fn settled(machine: &mut impl Machine, of: &Opened) -> Result<(), String> {
    machine.say("Waiting a minute, in case another computer gives it a key at this moment ...");
    machine.wait(SETTLE);
    let next = filed(of, SecretKind::Kek);
    Channel::open(machine, of, next).map(drop).map_err(|why| {
        format!(
            "{why}\n\nThe deployment does not answer under the new key of {}. Nothing was sealed by this run and nothing deleted. If this goes on, another computer gave it another key at the same moment: then finish the rotation there. Keep the file here, but move it out of the folder, and copy that computer's keys files into it.",
            of.place.file()
        )
    })
}

fn kek(machine: &mut impl Machine, of: &Opened, next: u32) -> Result<(), String> {
    let mut held = of.keks.iter().copied();
    let old = held.find(|version| *version != next);
    let old = old.ok_or("The deployment has one key-encryption key, so nothing is to be done.")?;
    let (channel, _) = Channel::open(machine, of, next)?;
    machine.say("Sealing everything under the new key ...");
    let begun = machine.now().secs();
    let mut walk = Walk::over(machine, &channel, SecretKind::Kek, next)?;
    machine.say(&format!(
        "{} signing keys and {} one-time-code keys were sealed under it in this run.",
        walk.keys.moved, walk.accounts.moved
    ));
    if begun < walk.kek_clear_at {
        machine.say(&later(SecretKind::Kek, old, walk.kek_clear_at));
        return Ok(());
    }
    if walk.moved() > 0 {
        walk = Walk::over(machine, &channel, SecretKind::Kek, next)?;
        if walk.moved() > 0 {
            return Err(format!(
                "Something still comes in under the old key, so it stays. {AGAIN}"
            ));
        }
    }
    let damaged = walk.keys.shut + walk.keys.lost + walk.accounts.shut + walk.accounts.lost;
    if damaged > 0 {
        return Err(format!(
            "{} signing keys and {} one-time-code keys open with no key that the deployment has, so the old one stays until none is left. Both keys stay, and everything else works. A person among them signs in with a passkey, or by a recovery, and sets up password and code anew. Replace such a signing key with ident cloudflare replace-key. Then run this again.{}",
            walk.keys.shut + walk.keys.lost,
            walk.accounts.shut + walk.accounts.lost,
            walk.named(Left::Shut)
        ));
    }
    let question = format!(
        "\nNothing needs the key-encryption key {old} any more. Delete it at Cloudflare? It stays in the keys files, for the backups made under it."
    );
    if !agreed(machine, &question) {
        return Err("Both keys stay, and everything works. Run this again to finish.".to_owned());
    }
    delete(machine, of, SecretKind::Kek, old)
}

fn pepper(
    machine: &mut impl Machine,
    target: &str,
    of: &Opened,
    kek: u32,
    next: u32,
) -> Result<(), String> {
    let mut held = of.peppers.iter().copied();
    let old = held.find(|version| *version != next);
    let old = old.ok_or("The deployment has one pepper, so nothing is to be done.")?;
    vouch(machine, of, next)?;
    if !of.listed.contains(&next) {
        machine.say("\nThe hashing Worker has both peppers. The main one is told so by a deploy:");
        list(machine, target, of, &format!("{old},{next}"))?;
    }
    if of.listed != [next] {
        let (channel, _) = Channel::open(machine, of, kek)?;
        let begun = machine.now().secs();
        let walk = Walk::over(machine, &channel, SecretKind::Pepper, next)?;
        let left: u32 = walk.peppers.values().sum();
        if left > 0 {
            machine.say(&format!(
                "\n{left} passwords are under the old pepper. Each moves when its person signs in with it, and everything works meanwhile. Run `ident cloudflare rotate pepper` again now and then: it finishes once there is none left. Somebody who uses a passkey alone can remove the password on the account page.{}",
                walk.named(Left::Password)
            ));
            return Ok(());
        }
        if begun < walk.pepper_clear_at {
            machine.say(&later(SecretKind::Pepper, old, walk.pepper_clear_at));
            return Ok(());
        }
        let question = format!(
            "\nNo password is under the pepper {old} any more. Delete it at Cloudflare? It stays in the keys files, for the backups made before. A deploy takes it off the main Worker's list first."
        );
        if !agreed(machine, &question) {
            return Err(
                "Both peppers stay, and everything works. Run this again to finish.".to_owned(),
            );
        }
        vouch(machine, of, next)?;
        list(machine, target, of, &next.to_string())?;
    }
    vouch(machine, of, next)?;
    delete(machine, of, SecretKind::Pepper, old)
}

fn vouch(machine: &mut impl Machine, of: &Opened, version: u32) -> Result<(), String> {
    let names = of.account.secrets(machine, HASHER, AGAIN)?;
    match vouched(&names.unwrap_or_default(), &of.keys, version) {
        Some(true) => Ok(()),
        Some(false) => Err(format!(
            "{} Both peppers stay.",
            stranger(&of.place, version)
        )),
        None => Err(format!(
            "Nothing at Cloudflare says whether the pepper {version} of the deployment is the one in your keys files, since no command of this version put it there. So both peppers stay, and everything works."
        )),
    }
}

fn list(
    machine: &mut impl Machine,
    target: &str,
    of: &Opened,
    versions: &str,
) -> Result<(), String> {
    let own = commit(machine)?;
    let own = own.as_deref().unwrap_or("that Git does not name");
    let was = of.commit.as_deref().unwrap_or("that it does not name");
    let code = if own == was {
        format!("The deployment has the code of this version already, commit {own}.")
    } else {
        format!(
            "The deployment has the code of commit {was}, and gets that of this version, commit {own}."
        )
    };
    if !agreed(machine, &format!("\n{code} Deploy it?")) {
        return Err(
            "Not deployed. Both peppers stay, and everything works. Run this again to go on."
                .to_owned(),
        );
    }
    let asked = Asked {
        yes: true,
        peppers: Some(versions.to_owned()),
        ..Asked::default()
    };
    deploy_to(machine, target, &asked, Some(of.account.clone()), true)
}

fn delete(
    machine: &mut impl Machine,
    of: &Opened,
    kind: SecretKind,
    old: u32,
) -> Result<(), String> {
    let (called, worker) = called(kind);
    let name = format!("{}{old}", kind.prefix());
    let what = format!("Deleting the old {called}");
    let deleted = if kind == SecretKind::Pepper {
        let held = of.account.secrets(machine, worker, AGAIN)?;
        let marks = marks(old);
        let mut gone: Vec<_> = held.into_iter().flatten().collect();
        gone.retain(|one| *one == name || one.starts_with(&marks));
        step(machine, &what, |machine| {
            of.account.change_secrets(machine, worker, deleting(&gone))
        })
    } else {
        step(machine, &what, |machine| {
            of.account.delete_secret(machine, worker, &name)
        })
    };
    deleted.map_err(|why| {
        format!("{why} If it then offers to replace the {called}, the old one is gone already and nothing is left to do: answer n.")
    })?;
    machine.say(&format!(
        "\nDone. The deployment has the new {called} alone. Keep every keys file: a backup from before needs the older ones."
    ));
    Ok(())
}

fn later(kind: SecretKind, old: u32, clear: u64) -> String {
    let (called, _) = called(kind);
    let word = match kind {
        SecretKind::Pepper => PEPPER,
        _ => KEK,
    };
    format!(
        "\nThe deployment uses the new {called}. The old one, version {old}, stays until {}, since a mail or a request on its way may still need it. Run `ident cloudflare rotate {word}` again after that: it looks once more and deletes it. Until then everything works, and nothing hurries.",
        when(clear)
    )
}

/// How long another computer's upload may take to arrive.
const SETTLE: u64 = 60;

const KEK: &str = "kek";
const PEPPER: &str = "pepper";

struct Walk(Rewrapped);

impl Deref for Walk {
    type Target = Rewrapped;

    fn deref(&self) -> &Rewrapped {
        &self.0
    }
}

impl Walk {
    fn over(
        machine: &mut impl Machine,
        channel: &Channel<'_>,
        kind: SecretKind,
        next: u32,
    ) -> Result<Self, String> {
        let mut all = Rewrapped::default();
        let mut page = Some(0);
        while let Some(at) = page {
            if at > 0 {
                machine.say(&format!("{at} pages of accounts are done, going on ..."));
            }
            let found = match channel.ask(machine, Order::Rewrap { page: at })? {
                Reply::Rewrapped(found) => found,
                other => return Err(refused(&other)),
            };
            let current = match kind {
                SecretKind::Pepper => found.pepper,
                _ => found.kek,
            };
            if current != next {
                return Err(format!(
                    "The deployment does not use the new one yet, which can take a minute. {AGAIN}"
                ));
            }
            page = found.next;
            all = joined(all, found);
        }
        let walk = Self(all);
        let unread = walk.keys.unread + walk.accounts.unread;
        if unread > 0 {
            return Err(format!(
                "{unread} keys or accounts could not be looked at, so the old one stays. {AGAIN}{}",
                walk.named(Left::Unread)
            ));
        }
        Ok(walk)
    }

    fn moved(&self) -> u32 {
        self.keys.moved + self.accounts.moved
    }

    fn named(&self, left: Left) -> String {
        let people = self.people.iter().filter(|(_, why)| *why == left);
        let names: String = people.map(|(name, _)| format!("\n  {name}")).collect();
        if names.is_empty() {
            return names;
        }
        format!("\nThe first of them:{names}")
    }
}

fn joined(before: Rewrapped, mut out: Rewrapped) -> Rewrapped {
    out.keys.moved += before.keys.moved;
    out.accounts.moved += before.accounts.moved;
    out.accounts.shut += before.accounts.shut;
    out.accounts.lost += before.accounts.lost;
    out.accounts.unread += before.accounts.unread;
    for (version, count) in before.peppers {
        *out.peppers.entry(version).or_default() += count;
    }
    let people = before.people.into_iter().chain(out.people);
    out.people = people.take(MAX_NAMED).collect();
    out
}
