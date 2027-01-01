use std::collections::{BTreeMap, BTreeSet};

use ident_accounts::{AccountId, CopiedAdmin, Restored, Standing, Username};
use ident_base::{Entropy as _, Secret, UnixTime, b64url_encode};
use ident_host::{
    Address, AgeIdentity, BackupFile, Day, FileError, OwnOrigin, PEPPERS, RESTORE_KEY,
    RESTORE_NOTE_KEY, RestoreId, RestoreNote, RestorePlan, RestoreStage, SecretKind,
};
use ident_oidc_provider::IssuerUrl;
use ident_webauthn_rp::RpId;

use super::cloudflare::api::Failed;
use super::cloudflare::mail;
use super::cloudflare::objects::Unread;
use super::cloudflare::upload::{Own, Upload};
use super::cloudflare::{Account, Storage};
use super::guide::Guide;
use super::health::Health;
use super::keys_file::{self, Keys, Place};
use super::operate::when;
use super::{
    AGAIN, Asked, BUCKET, BY_RESTORE, Claim, Found, HASHER, MADE_BY, MAIN, QUEUES, Secrets,
    Variables, beside, build, commit, deleting, look, passwords, read, replaced, shown, step,
    stores, unclaimed, upload, upload_main, variables,
};
use crate::config::Variable;
use crate::entropy::source;
use crate::machine::Machine;

pub(crate) const USAGE: &str = "\
usage: ident cloudflare restore --from FILE [flags]
  --from FILE          the backup, such as ~/ident-backup/id.example.org/backup-2026-12-27.age
  The other flags are those of ident cloudflare deploy, --settings too, but for --new-link and --dry-run. Give the address,
  the applications and the rest as they were: no backup holds them. If people signed in with a password, that takes
  --passwords on. `ident cloudflare backup` saves all of them beside its copy: where the folder has
  settings-as-deployed.json, give that with --settings, and this says what differs from it.
It makes a new deployment and fills it. It never touches one that is in use.";

pub(super) const CHANGED: &str = "-changed";

const LOOK_SECS: u64 = 15;
const ELSEWHERE_SECS: u64 = 60;
/// Cloudflare takes up to 15 minutes until a new schedule runs.
const SILENT_SECS: u64 = 20 * 60;
const GIVEN_UP_SECS: u64 = 45 * 60;

pub(super) const LEFT: &str = "Once no restore is under way any more, look in the dashboard under R2, in the bucket sign-in-backups, whether anything is left under restore/. That is a copy of the accounts, of an earlier try perhaps. Its key was the deployment's alone and nobody has it once that is taken away or is restored, so it opens no more, and is to be deleted.";

const GONE_SINCE: &str = "It brings back what was taken away since then: passkeys that were removed, recovery codes that were used, people who were turned off, administrators who are none any more, applications that were removed, and the secrets that applications had then, also one that was renewed because it had leaked. It brings back the keys of that night too: a signing key that was replaced since, also when it had leaked, and the key-encryption key and the pepper from before a rotation. So once this command has said Done, look through the people and the applications, renew the applications' secrets, and replace such keys again. The order counts: first `ident cloudflare rotate kek`, until it says that the deployment uses the new key, and only then `ident cloudflare replace-key --leaked`, or the new signing key is sealed under a key that leaked. `ident cloudflare rotate pepper` can come last.";

pub(super) const CLOSE: &str = "The secret line stands further up in this window. Close the window when this run is over, and the tmux or screen session if it is in one.";

enum Over {
    Here(u32),
    Elsewhere,
}

pub(super) fn drawn() -> (Secret<32>, String) {
    let mut bytes = [0; 32];
    source().fill(&mut bytes);
    (Secret::new(bytes), b64url_encode(&bytes))
}

pub(crate) fn parse(args: impl Iterator<Item = String>) -> Result<(Asked, String), String> {
    let (mut rest, mut from) = (Vec::new(), None);
    let mut args = args;
    while let Some(flag) = args.next() {
        if flag == "--from" {
            from = Some(args.next().ok_or("--from needs a value")?);
        } else {
            rest.push(flag);
        }
    }
    let asked = Asked::parse(rest.into_iter())?;
    if asked.new_link || asked.dry_run {
        return Err("a restore takes neither --new-link nor --dry-run".to_owned());
    }
    Ok((asked, from.ok_or("--from is needed")?))
}

/// Hands `with` a file that has these bytes, for its owner alone and gone afterwards.
fn passing<M: Machine, E: From<Failed>>(
    machine: &mut M,
    bytes: &[u8],
    with: impl FnOnce(&mut M, &str) -> Result<(), E>,
) -> Result<(), E> {
    let wrong = |e| Failed::Refused {
        status: 0,
        codes: Vec::new(),
        why: format!("A file in the temporary folder cannot be written: {e}."),
    };
    let folder = machine.temporary().map_err(wrong)?;
    let (_, random) = drawn();
    let folder = format!("{folder}/ident-{random}");
    let done = machine
        .create(&folder, &[("sealed", bytes)])
        .map_err(|e| wrong(e).into())
        .and_then(|()| with(machine, &format!("{folder}/sealed")));
    machine.remove(&folder);
    done
}

fn newer(keys: &Keys, kek: u32) -> Option<(u32, &str)> {
    let (version, date) = keys.made.range(kek.checked_add(1)?..).next()?;
    Some((*version, date))
}

/// The dates of `when` sort as texts.
fn vouched(
    machine: &mut impl Machine,
    from: &str,
    (kek, made): (u32, UnixTime),
    (newer, date): (u32, &str),
) -> Result<(), String> {
    let of = when(made.secs());
    if *of > *date {
        return Err(format!(
            "{from} is under the key-encryption key {kek} and says that it was made on {of}. That key was replaced: the keys file with the key-encryption key {newer} is from {date}. So whoever has the old key can have written it, and it is not restored. Take a backup from before that day, or one under the newer key.\nThere are two cases in which it can still be yours: `ident cloudflare rotate kek` was stopped before the deployment had the new key, or the deployment was itself restored from an older backup and the key not replaced again. If one of them is so and nobody else can have the old key, move the keys files that have the newer key out of the folder, run this again, and put them back once it has said Done. Nothing was changed."
        ));
    }
    machine.say(&format!(
        "
This backup is under a key that was replaced: its tag is made with the key-encryption key {kek}, and the keys file with the key-encryption key {newer} is from {date}. The backup says that it was made on {of}. It is complete, but that does not prove who made it: whoever has the old key can write such a file, with any date, and with administrators and passkeys of their own.
Restore it only if you took this copy out of the bucket before the key was replaced, and before anybody else can have had it, and kept it since where nobody else can write."
    ));
    let answer = machine
        .ask("\nDid you take this copy out before the key was replaced? Type yes to go on:")
        .unwrap_or_default();
    if answer.trim().eq_ignore_ascii_case("yes") {
        return Ok(());
    }
    Err("Stopped: this backup is restored only if you say that. (--yes does not answer this question.) Nothing was changed.".to_owned())
}

struct Site<'a> {
    target: &'a str,
    found: &'a Found,
    account: &'a Account,
    all: Variables,
    host: String,
    asked: &'a Asked,
    place: Place,
    close: &'static str,
}

pub(crate) fn restore(
    machine: &mut impl Machine,
    target: &str,
    asked: &Asked,
    from: &str,
) -> Result<(), String> {
    if !machine.attended() {
        return Err("A restore asks for the secret line and names people, so it needs you at a terminal, with nothing behind it that keeps what is shown (no | and no >). Nothing was changed.".to_owned());
    }
    let asked = &asked.settled(machine)?;
    let account = Account::of(machine, asked.account.as_deref())?;
    let found = look(machine, account)?;
    let name = Variable::Restore.name();
    let begun = found.main.as_ref().map(|main| main.variables.get(name));
    if begun == Some(None) {
        let main = found.main.as_ref();
        let at = main.and_then(|main| main.variables.get(Variable::Issuer.name()));
        return Err(format!(
            "Your account has the Worker {MAIN} already, and a restore goes only into a new deployment: what is there would be lost. If this command had said before that everything is stored, the restore is done, and {} serves. {LEFT} Otherwise, if you want to lose what is there, take it away with `ident cloudflare take-away` and run this again. Nothing was changed.",
            at.map_or("the deployment", String::as_str)
        ));
    }
    let begun = begun.flatten().map(|id| {
        RestoreId::parse(id).ok_or_else(|| format!("The Worker {MAIN} has {name} with another text than this command writes. Nothing was changed."))
    });
    let begun = begun.transpose()?;
    if found.bucket == Storage::Off {
        return Err("This account has no R2 yet, which a restore goes through. Switch it on in the dashboard under Storage & databases, R2, Overview, and run this again. Nothing was changed.".to_owned());
    }
    let (all, host) = variables(machine, asked, &found)?;
    let place = Place::of(machine, &host)?;
    if !place.held() {
        return Err(format!(
            "This computer has no keys file for {host}, and a backup is of no use without it. Copy its folder to {} and run this again. Nothing was changed.",
            place.folder
        ));
    }
    let account = found
        .account
        .as_ref()
        .ok_or("There is no account. Nothing was changed.")?;
    unclaimed(machine, account, asked, &host)?;
    let site = Site {
        target,
        found: &found,
        account,
        all,
        host,
        asked,
        place,
        close: "",
    };
    match begun {
        Some(id) => site.go_on(machine, asked, &id),
        None => site.begin(machine, asked, from),
    }
}

impl Site<'_> {
    fn open(
        &mut self,
        machine: &mut impl Machine,
    ) -> Result<(Keys, BTreeMap<u32, Secret<32>>, String), String> {
        let lost = "Without the line on the paper nothing opens a backup.";
        let (keys, line) = keys_file::used(machine, &self.place, &self.host, lost)?;
        let mut keks = BTreeMap::new();
        for (version, text) in &keys.keks {
            let kek = Secret::from_b64url(text).map_err(|_| {
                format!("The key-encryption key {version} in the keys file is none. Nothing was changed.")
            })?;
            keks.insert(*version, kek);
        }
        self.close = CLOSE;
        machine.say(&format!("\n{CLOSE}"));
        Ok((keys, keks, line))
    }

    fn begin(
        mut self,
        machine: &mut impl Machine,
        asked: &Asked,
        from: &str,
    ) -> Result<(), String> {
        match machine.there(from) {
            Ok(true) => {}
            Ok(false) => return Err(format!("There is no file {from}. Nothing was changed.")),
            Err(e) => return Err(format!("{from} cannot be read: {e}. Nothing was changed.")),
        }
        let (keys, keks, line) = self.open(machine)?;
        let sealed = machine
            .bytes(from)
            .map_err(|e| format!("{from} cannot be read: {e}. Nothing was changed."))?;
        let clear = AgeIdentity::parse(&line)
            .ok()
            .and_then(|identity| identity.open(&sealed))
            .ok_or_else(|| format!("Your secret line opens the keys file and not the whole of {from}: the copy is cut or damaged, or was sealed for another line. Take another copy or another night. Nothing was changed."))?;
        let own = commit(machine)?;
        let held = keys.peppers.keys().copied().collect();
        let file = self
            .address()
            .and_then(|address| {
                BackupFile::read(&clear, &address, &keks, &held)
                    .map_err(|error| self.refusal(error, &clear, own.as_deref()))
            })
            .map_err(|why| format!("{from} {why} Nothing was changed."))?;
        drop((sealed, clear));

        let made = file.time();
        let by = made_by(file.commit(), own.as_deref());
        match newer(&keys, file.kek()) {
            None => machine.say(&format!(
                "\nThe backup is whole. It was made for https://{} on {}. {by}",
                self.host,
                moment(made)
            )),
            Some(newer) => {
                vouched(machine, from, (file.kek(), made), newer)?;
                machine.say(&format!("\n{by}"));
            }
        }
        let now = machine.now();
        let offered = self.all.contains_key(Variable::BreachRangeUrl.name());
        let chosen = chosen(machine, &file.administrators(now), offered)?;
        let mut peppers = file.peppers().clone();
        if peppers.is_empty() {
            peppers.extend(keys.peppers.keys().last());
        }
        let ((key, key_text), (note, note_text)) = (drawn(), drawn());
        let given = [(RESTORE_KEY, key_text), (RESTORE_NOTE_KEY, note_text)];
        let given = given.map(|(name, text)| (name.to_owned(), text)).into();
        let unready = "The restore could not be made ready with these keys. Nothing was changed.";
        let [peppers_given, keks_given] = [
            (SecretKind::Pepper, &keys.peppers, &peppers),
            (SecretKind::Kek, &keys.keks, file.keks()),
        ]
        .map(|(kind, all, named)| Secrets::of(kind, all, |version| named.contains(&version)));
        let keks_given = keks_given.ok_or(unready)?.and(given);
        let versions: Vec<_> = peppers.iter().map(u32::to_string).collect();
        let kek = keks.get(&file.kek());
        let ids: BTreeSet<AccountId> = chosen.values().cloned().collect();
        let plan = kek.and_then(|kek| file.plan(&ids, kek, &key, &mut source()));
        let plan = plan.ok_or(unready)?.map_err(|why| {
            format!("The backup cannot be restored: {why:?}. Nothing was changed.")
        })?;

        machine.say(&self.words(&chosen, plan.restored(), made));
        let mut again = format!("ident cloudflare restore --from {from}");
        if let Some(account) = &asked.account {
            again.push_str(&format!(" --account {account}"));
        }
        if asked.replace_address {
            again.push_str(" --replace-address");
        }
        if let Some(said) = beside::compared(machine, &self.place, &self.all, &again) {
            machine.say(&format!("\n{said}"));
        }
        if !asked.yes {
            let answer = machine.ask("\nGo on? [y/N]").unwrap_or_default();
            if !matches!(answer.as_str(), "y" | "Y" | "yes") {
                return Err("Nothing was changed. (--yes answers beforehand.)".to_owned());
            }
        }
        self.all.insert(PEPPERS.to_owned(), versions.join(","));
        let recipient = keys.recipient;
        self.all
            .insert(Variable::ExportTo.name().to_owned(), recipient);
        self.all
            .insert(Variable::Restore.name().to_owned(), plan.id().to_string());
        self.built(machine)?;
        self.sent(machine, &plan, peppers_given, keks_given)
            .map_err(|why| format!("{why}\n{LEFT}"))?;
        let over = self.follow(machine, plan.id(), &note)?;
        self.finish(machine, plan.id(), &over)?;
        let (people, lost) = (names(&chosen), losses(plan.restored()));
        machine.say(&format!("{people} can sign in now.{lost}"));
        Ok(())
    }

    fn go_on(
        mut self,
        machine: &mut impl Machine,
        asked: &Asked,
        id: &RestoreId,
    ) -> Result<(), String> {
        if !self
            .place
            .is_of(machine, self.all.get(Variable::ExportTo.name()))
        {
            return Err(format!(
                "The folder {} is not that of the deployment that is being restored. Nothing was changed.",
                self.place.folder
            ));
        }
        machine.say("\nA restore into this deployment is not over. This run goes on with it, and with the file and the administrators that were given then. For another night or other administrators, stop here, take the deployment away with `ident cloudflare take-away` and run this again.");
        if !asked.yes {
            let answer = machine.ask("\nGo on? [y/N]").unwrap_or_default();
            if !matches!(answer.as_str(), "y" | "Y" | "yes") {
                return Err("Nothing was changed. (--yes answers beforehand.)".to_owned());
            }
        }
        self.built(machine)?;
        let over = match self.restoring(machine)? {
            None => Over::Elsewhere,
            Some(now) if now == id.to_string() => {
                let (note, text) = drawn();
                let what = "Giving the deployment a new key for the note of the restore";
                step(machine, what, |machine| {
                    let account = self.account;
                    account.put_secret(machine, MAIN, RESTORE_NOTE_KEY, &text)
                })?;
                let (_, main) = self.read(machine, true)?;
                self.deployed(machine, &main, None)?;
                self.follow(machine, id, &note)?
            }
            Some(_) => {
                return Err("Another restore into this deployment has begun since this run looked. Nothing was changed.".to_owned());
            }
        };
        self.finish(machine, id, &over)
    }

    fn restoring(&self, machine: &mut impl Machine) -> Result<Option<String>, String> {
        let mut all = self.account.deployed(machine)?;
        Ok(all.remove(Variable::Restore.name()))
    }

    fn address(&self) -> Result<Address, String> {
        let issuer = IssuerUrl::parse(&format!("https://{}", self.host)).ok();
        let address = issuer.and_then(|issuer| {
            let own = OwnOrigin::of(&issuer).ok()?;
            let rp = RpId::parse(self.all.get(Variable::RpId.name())?).ok()?;
            Address::new(issuer, own, rp).ok()
        });
        address.ok_or_else(|| "cannot be restored at this address.".to_owned())
    }

    fn refusal(&self, error: FileError, clear: &[u8], own: Option<&str>) -> String {
        match error {
            FileError::Version(kind, version) => format!(
                "needs {}{version}, which no keys file in {} has. A later copy of that folder may have a later keys file.",
                kind.prefix(),
                self.place.folder
            ),
            FileError::Tag => "is cut, was changed, or is of a deployment with other keys. Take another copy or another night.".to_owned(),
            FileError::Address => format!(
                "is of a deployment at another address than https://{}. Passkeys work at their own address alone, so restore it there.",
                self.host
            ),
            _ => {
                let commit = BackupFile::named_commit(clear);
                let way = match commit {
                    Some(commit) if Some(commit) == own && !commit.ends_with(CHANGED) => {
                        "This is the version that wrote it, so take another night.".to_owned()
                    }
                    Some(commit) => format!(
                        "{} Restore with that version, and then update. How: {}.",
                        wrote(commit),
                        Guide::Older
                    ),
                    None => format!(
                        "It does not name the commit that wrote it. Try the version that was deployed that night. How: {}.",
                        Guide::Older
                    ),
                };
                format!("holds something that this version does not read, and nothing is left out. {way}")
            }
        }
    }

    fn words(
        &self,
        chosen: &BTreeMap<String, AccountId>,
        restored: &Restored,
        made: UnixTime,
    ) -> String {
        let clients = match self.all.contains_key(Variable::Clients.name()) {
            true => "from the file that you gave",
            false => {
                "none declared: without --clients those that were declared are turned away until you deploy with it"
            }
        };
        let hidden = match restored.unfinished() {
            0 => String::new(),
            count => format!(
                " {count} more were invited or deleted that night: invite again whom you miss, by another username."
            ),
        };
        let lost = losses(restored);
        let settings = self.settings();
        let more = if self.found.missing.len() < QUEUES.len() {
            "\nMessages that still wait in the queues of an earlier deployment are deleted."
        } else {
            ""
        };
        format!(
            "
Account       {}
Address       https://{}
Name          {}
Region        {}
Mail from     {}
Passwords     {}
Lifetimes     {}
Applications  {clients}
People        {}, as they were on {}.{hidden}
Sign in       {}. Everybody else is held until one of them opens their account.

This makes the Worker {MAIN}, with the hashing Worker {HASHER} beside it, out of the backup. The address gets a DNS record and a certificate. {} Nobody can sign in before all of it is there: that takes some minutes, and about 25 more for 2,000 people, since every application is told that the logins from before have ended.{more}

{GONE_SINCE}{lost}

{settings}",
            self.account,
            self.host,
            shown::text(&self.all, Variable::ServiceName),
            shown::region(&self.all),
            shown::mail(&self.all),
            passwords(&self.all),
            shown::lifetimes(&self.all, "the default, as no flag gives it"),
            restored.accounts().len(),
            moment(made),
            names(chosen),
            replaced(self.asked.replace_address),
        )
    }

    fn settings(&self) -> String {
        let passwords = if self.all.contains_key(Variable::BreachRangeUrl.name()) {
            "Passwords are offered: whoever had one signs in with it and its one-time code. "
        } else {
            "No page offers a password, the sign-in page included: only people with a passkey can sign in there, administrators too, until `ident cloudflare deploy --passwords on`. "
        };
        format!(
            "{passwords}What you had set in the dashboard is in no backup. Set it there again once this command has said Done, and not before, for its last upload would take it away."
        )
    }

    fn built(&mut self, machine: &mut impl Machine) -> Result<(), String> {
        self.all.insert(MADE_BY.to_owned(), BY_RESTORE.to_owned());
        self.all.remove(Variable::Commit.name());
        if let Some(commit) = commit(machine)? {
            self.all.insert(Variable::Commit.name().to_owned(), commit);
        }
        build(machine)
    }

    fn read(
        &self,
        machine: &mut impl Machine,
        restoring: bool,
    ) -> Result<(Upload, Upload), String> {
        let own = Own {
            variables: self.all.clone(),
            backs: true,
            restoring,
        };
        read(machine, self.target, own)
    }

    fn deployed(
        &self,
        machine: &mut impl Machine,
        main: &Upload,
        keks: Option<Secrets>,
    ) -> Result<(), String> {
        let domain = Claim::of(&self.host, self.asked);
        upload_main(machine, self.account, main, keks, &domain)
    }

    fn sent(
        &self,
        machine: &mut impl Machine,
        plan: &RestorePlan,
        peppers: Option<Secrets>,
        keks: Secrets,
    ) -> Result<(), String> {
        let (hasher, main) = self.read(machine, true)?;
        let peppers = peppers.map(|given| (given, self.found.unmade()));
        upload(machine, self.account, &hasher, peppers)?;
        for queue in self.account.queues(machine, &QUEUES, AGAIN)? {
            let what = format!("Emptying the queue {}", queue.name);
            step(machine, &what, |machine| {
                self.account.empty_queue(machine, &queue.id)
            })?;
        }
        stores(machine, self.account, self.found, true)?;
        let pieces: Vec<_> = plan.pieces().collect();
        for (at, (name, sealed)) in (1..).zip(&pieces) {
            let what = format!("Storing the sealed copy, part {at} of {}", pieces.len());
            step(machine, &what, |machine| {
                passing(machine, sealed, |machine, file| {
                    self.account.put_object(machine, name, file)
                })
            })?;
        }
        self.deployed(machine, &main, Some(keks))
    }

    fn follow(
        &self,
        machine: &mut impl Machine,
        id: &RestoreId,
        key: &Secret<32>,
    ) -> Result<Over, String> {
        machine.say("\nThe deployment restores itself now, each minute a part. Its first word can take 15 minutes. You can stop this command with Ctrl-C at any time: the restore goes on, and the same command follows it again.");
        let (mut last, mut since, mut hinted) = (None::<RestoreNote>, machine.now(), false);
        let (mut asked, mut told, mut unproven) = (since, false, false);
        let mut waited = 0;
        loop {
            let (held, deaf) = match self.account.object(machine, &id.note()) {
                Ok(held) => (held, None),
                Err(Unread::Missing) => (Vec::new(), None),
                Err(why) => (Vec::new(), Some(String::from(why))),
            };
            if let Some(why) = deaf.as_ref().filter(|_| !told) {
                told = true;
                machine.say(&format!(
                    "The note of the restore cannot be read. This command tries on.\n\n{why}\n"
                ));
            }
            let deaf = deaf.is_some();
            let note = RestoreNote::open(&held, id, key);
            if note.is_none()
                && !deaf
                && machine.now().secs().saturating_sub(asked.secs()) >= ELSEWHERE_SECS
            {
                asked = machine.now();
                if let Ok(None) = self.restoring(machine) {
                    return Ok(Over::Elsewhere);
                }
            }
            if let Some(note) = note.filter(|note| unproven || Some(*note) != last) {
                let same = last.is_some_and(|last| last.stage == note.stage);
                let clock = clock(note.at);
                let said = match note.stage {
                    RestoreStage::Done { untold } if self.serves(machine)? => {
                        return Ok(Over::Here(untold));
                    }
                    RestoreStage::Done { .. } => (!same).then(|| {
                        format!(
                            "the note in the bucket says that everything is stored. This command goes on once https://{} answers and says so too",
                            self.host
                        )
                    }),
                    RestoreStage::Occupied => {
                        return Err(self.ended(
                            machine,
                            id,
                            "it is not empty, so nothing was stored in it",
                        ));
                    }
                    RestoreStage::Differs => {
                        return Err(self.ended(
                            machine,
                            id,
                            "it holds something that is not of this restore",
                        ));
                    }
                    RestoreStage::Under { of: 0, .. } => Some("it has begun".to_owned()),
                    RestoreStage::Under { done, of } => {
                        Some(format!("{done} of {of} parts are stored"))
                    }
                    _ if same => None,
                    RestoreStage::Piece => Some(
                        "a part was not in the bucket, or did not open. It tries again each minute. If it stays so, somebody deleted or replaced the part: take the deployment away with `ident cloudflare take-away` and run this again"
                            .to_owned(),
                    ),
                    RestoreStage::Unanswered => {
                        Some("its storage did not answer. It tries again each minute".to_owned())
                    }
                };
                if let Some(said) = said {
                    machine.say(&format!("{clock}  {said}"));
                }
                if !same || matches!(note.stage, RestoreStage::Under { .. }) {
                    (since, hinted) = (machine.now(), false);
                }
                unproven = matches!(note.stage, RestoreStage::Done { .. });
                last = Some(note);
            }
            let quiet = machine.now().secs().saturating_sub(since.secs());
            if last.is_none() && !deaf && quiet / 60 > waited {
                waited = quiet / 60;
                machine.say(&format!(
                    "Waiting for Cloudflare to start the restore: {waited} min so far, and up to 15 are normal."
                ));
            }
            if quiet >= GIVEN_UP_SECS {
                let minutes = GIVEN_UP_SECS / 60;
                if unproven {
                    return Err(format!(
                        "The note in the bucket says that everything is stored, but this command has had no word of it from https://{0} for {minutes} minutes. Open https://{0}/ in a browser. If the sign-in page comes, everything is stored and people can sign in: keep the deployment. Something keeps curl on this computer from the address, such as a filter here or a bot rule at Cloudflare. Run the same command on a computer that reaches it, or do what stands in {2}. If no page comes, the address does not lead to the deployment yet: run the same command again later. {1}",
                        self.host,
                        self.close,
                        Guide::Wrong
                    ));
                }
                let known = if deaf {
                    format!(
                        "This command has learned nothing new for {minutes} minutes, and at last it could not read the note of the restore, for the reason given above. So it does not know how far the restore is."
                    )
                } else {
                    format!(
                        "The deployment has said nothing new for {minutes} minutes, and nothing yet of an end. The log in the dashboard, under Workers, {MAIN}, Observability, shows what each run says, one a minute."
                    )
                };
                return Err(format!(
                    "{known} This command stops waiting, which stops no restore. The same command follows it again. To give up, take the deployment away with `ident cloudflare take-away`. {LEFT} {}",
                    self.close
                ));
            }
            if quiet >= SILENT_SECS && !hinted {
                hinted = true;
                machine.say(&format!("Nothing new for {} minutes. The log in the dashboard, under Workers, {MAIN}, Observability, shows what each run says.", SILENT_SECS / 60));
            }
            machine.wait(LOOK_SECS);
        }
    }

    fn serves(&self, machine: &mut impl Machine) -> Result<bool, String> {
        let health = Health::of(machine, &self.host).map_err(|e| {
            format!("curl does not start ({e}). Install it, then run this again: the restore goes on meanwhile. {}", self.close)
        })?;
        Ok(!matches!(health, Health::Silent(_)))
    }

    fn ended(&self, machine: &mut impl Machine, id: &RestoreId, why: &str) -> String {
        let tidied = self.tidied(machine, id);
        format!(
            "The deployment refuses the restore: {why}. It serves nobody. Take it away with `ident cloudflare take-away` and run this again.{tidied}\n{LEFT}\n{}",
            self.close
        )
    }

    fn tidied(&self, machine: &mut impl Machine, id: &RestoreId) -> String {
        let pieces = (0_u32..).map(|at| format!("{}{at}", id.prefix()));
        let left = pieces
            .map(|name| self.gone(machine, &name))
            .find(|gone| *gone != Some(true));
        if left == Some(Some(false)) && self.gone(machine, &id.note()).is_some() {
            return String::new();
        }
        format!(
            "\nNot all that the restore had in the bucket {BUCKET} could be deleted, a sealed copy of the accounts perhaps. Delete what begins with {} there, in the dashboard under R2.",
            id.prefix()
        )
    }

    fn gone(&self, machine: &mut impl Machine, name: &str) -> Option<bool> {
        let account = self.account;
        let held = passing(machine, &[], |machine, file| {
            account.copy_object(machine, name, file)
        });
        match held {
            Ok(()) => match account.delete_object(machine, name).map_err(Unread::from) {
                // another run of this command can have been quicker
                Ok(()) | Err(Unread::Missing) => Some(true),
                Err(_) => None,
            },
            Err(Unread::Missing) => Some(false),
            Err(_) => None,
        }
    }

    fn keyless(&self, machine: &mut impl Machine) -> Result<(), String> {
        let held = self.account.secrets(machine, MAIN, AGAIN)?;
        let ours = |name: &String| [RESTORE_KEY, RESTORE_NOTE_KEY].contains(&name.as_str());
        let keys: Vec<_> = held.into_iter().flatten().filter(ours).collect();
        if keys.is_empty() {
            return Ok(());
        }
        let what = "Taking the keys of the restore away";
        step(machine, what, |machine| {
            let account = self.account;
            account.change_secrets(machine, MAIN, deleting(&keys))
        })
    }

    fn finish(
        &mut self,
        machine: &mut impl Machine,
        id: &RestoreId,
        over: &Over,
    ) -> Result<(), String> {
        let untold = match over {
            Over::Here(untold) => {
                machine.say("Everything is stored, and the deployment serves again.");
                self.keyless(machine)?;
                self.all.remove(Variable::Restore.name());
                let (_, main) = self.read(machine, false)?;
                // before the upload, which ends the restore: after it, the same command goes on with nothing
                main.schedule(machine, self.account)?;
                if let Err(why) = upload(machine, self.account, &main, None) {
                    // the upload can have arrived all the same
                    if !matches!(self.restoring(machine), Ok(None)) {
                        return Err(why);
                    }
                }
                *untold
            }
            Over::Elsewhere => {
                machine.say("Another run of this command has ended the restore, and says who could not be told of it.");
                0
            }
        };
        let tidied = self.tidied(machine, id);
        let untold = match untold {
            0 => String::new(),
            count => format!(
                "\nThe applications of {count} people could not be told that their logins from before have ended. There they stay signed in until that ends by itself."
            ),
        };
        let mail = mail::restored_note(machine, self.account, &self.all).unwrap_or_default();
        machine.say(&format!(
            "
Done: https://{} serves again.{tidied}{untold}{mail}
{GONE_SINCE}
{}
Everybody but the administrators whom you chose is held until one of these opens their account. How: {}.
{LEFT}
{}",
            self.host,
            self.settings(),
            Guide::Held,
            self.close,
        ));
        Ok(())
    }
}

fn wrote(commit: &str) -> String {
    match commit.strip_suffix(CHANGED) {
        Some(commit) => format!(
            "Commit {commit} wrote it, with changes that are in no commit: only whoever has them can be sure that this commit reads it right."
        ),
        None => format!("Commit {commit} wrote it."),
    }
}

pub(super) fn made_by(commit: &str, own: Option<&str>) -> String {
    match (commit, own) {
        ("", _) => {
            "It does not name the commit that wrote it. This version reads all of it.".to_owned()
        }
        (one, Some(own)) if one == own && !own.ends_with(CHANGED) => {
            "The version that wrote it is this one.".to_owned()
        }
        (one, _) => format!(
            "{} It is not for certain the version here. This version reads all of it and writes it again as the same bytes. To be certain, stop, restore with that version and then update. How: {}.",
            wrote(one),
            Guide::Older
        ),
    }
}

fn clock(at: UnixTime) -> String {
    let minutes = at.secs() / 60;
    format!("{:02}:{:02} UTC", minutes / 60 % 24, minutes % 60)
}

fn moment(at: UnixTime) -> String {
    format!("{} at {}", Day(at), clock(at))
}

fn names(chosen: &BTreeMap<String, AccountId>) -> String {
    let all: Vec<_> = chosen.keys().map(String::as_str).collect();
    all.join(", ")
}

fn chosen(
    machine: &mut impl Machine,
    all: &[CopiedAdmin],
    offered: bool,
) -> Result<BTreeMap<String, AccountId>, String> {
    let ready: BTreeMap<_, _> = all
        .iter()
        .filter(|one| one.standing() == Standing::Active)
        .map(|one| (one.username().as_str().to_owned(), one.account().clone()))
        .collect();
    if ready.is_empty() {
        return Err("No administrator of this backup could sign in: each was turned off, had ended, or had nothing to sign in with. Take another night. Nothing was changed.".to_owned());
    }
    let mut list = String::new();
    for one in all {
        let how = match one.standing() {
            Standing::Active => "",
            Standing::Disabled => "   turned off, cannot be chosen",
            Standing::Ended => "   their last day is over, cannot be chosen",
            _ => "   has nothing to sign in with, cannot be chosen",
        };
        list.push_str(&format!("\n    {}{how}", one.username().as_str()));
    }
    let password = if offered {
        "a passkey or a password"
    } else {
        "a passkey: no page takes a password, since this command was not given --passwords on. If one of them needs it, stop here and give the command again with it"
    };
    machine.say(&format!(
        "\nIts administrators:\n{list}\n\nOnly those whom you choose can sign in at first, for a passkey or a password that was lost since then works again. Choose people who are still to be administrators and still have theirs, {password}.\n\nOne is enough. Everybody else is held, the other administrators too, until one who can sign in opens their account on the page People. Then they sign in with what they had when the backup was made."
    ));
    loop {
        let question = "\nWho can sign in at first? Type one username, or several with a space between them (Enter alone stops):";
        let answer = machine.ask(question).unwrap_or_default().to_lowercase();
        let given: BTreeSet<_> = answer.split_whitespace().collect();
        if given.is_empty() {
            return Err("Stopped. Nothing was changed.".to_owned());
        }
        match given.iter().find(|name| !ready.contains_key(**name)) {
            Some(name) => machine.say(&format!("{name} cannot be chosen.")),
            None => {
                return Ok(ready
                    .into_iter()
                    .filter(|(name, _)| given.contains(name.as_str()))
                    .collect());
            }
        }
    }
}

fn losses(restored: &Restored) -> String {
    let mut said = String::new();
    let moved: Vec<_> = restored
        .without_address()
        .iter()
        .map(Username::as_str)
        .collect();
    if !moved.is_empty() {
        said.push_str(&format!(
            "\nThese people lose their mail address, which another account of the backup has too. Give each a new one: {}.",
            moved.join(", ")
        ));
    }
    let fewer: Vec<_> = restored
        .without_passkeys()
        .iter()
        .map(|(name, count)| format!("{} ({count})", name.as_str()))
        .collect();
    if !fewer.is_empty() {
        said.push_str(&format!(
            "\nThe backup does not hold every passkey of these people, who changed them while it was made. In brackets is how many each has to add again: {}.",
            fewer.join(", ")
        ));
    }
    said
}
