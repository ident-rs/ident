use ident_base::UnixTime;
use ident_host::{BACKUP_PREFIX, LATEST_BACKUP, LatestBackup, backup_stamp};
use ident_webauthn_rp::RpId;

use super::cloudflare::Account;
use super::cloudflare::objects::Unread;
use super::keys_file::Place;
use super::operate::when;
use super::{BUCKET, MAIN, served_host};
use crate::config::Variable;
use crate::machine::Machine;

const FIRST: &str = "The first is made in the night after `ident cloudflare deploy` has said that it makes them, or by `ident cloudflare backup --now`.";

fn note(machine: &mut impl Machine, account: &Account) -> Result<Option<Vec<u8>>, String> {
    match account.object(machine, LATEST_BACKUP) {
        Ok(note) => Ok(Some(note)),
        Err(Unread::Missing) => Ok(None),
        Err(why) => Err(format!(
            "Which backup is the last could not be read.\n\n{}",
            String::from(why)
        )),
    }
}

/// The backup that the bucket names as the last.
pub(super) fn newest(
    machine: &mut impl Machine,
    account: &Account,
) -> Result<LatestBackup, String> {
    let note = note(machine, account)?
        .ok_or_else(|| format!("The bucket {BUCKET} names no backup. {FIRST}"))?;
    serde_json::from_slice(&note)
        .map_err(|_| format!("The note {LATEST_BACKUP} in the bucket {BUCKET} is not one that this version of the command reads."))
}

/// A backup in the bucket. The note there has the digest of the last one alone.
struct One<'a> {
    name: &'a str,
    stamp: &'a str,
    made: String,
    bytes: u64,
    sha256: Option<&'a str>,
}

impl One<'_> {
    fn is(&self, (bytes, sha256): &(u64, String)) -> bool {
        self.bytes == *bytes && self.sha256.is_none_or(|own| own == sha256)
    }

    fn copy(
        &self,
        machine: &mut impl Machine,
        account: &Account,
        host: &str,
        place: &Place,
    ) -> Result<(), String> {
        let (made, to) = (&self.made, kept_at(place, self.stamp));
        if machine
            .there(&to)
            .map_err(|e| format!("{to} cannot be read: {e}."))?
        {
            let whole = match self.sha256 {
                Some(_) => "already and whole",
                None => "already, as long as in the bucket",
            };
            return match machine.digest(&to) {
                Ok(held) if self.is(&held) => {
                    machine.say(&format!("The backup of {made} is there {whole}: {to}"));
                    Ok(())
                }
                _ => Err(format!(
                    "{to} is there and is not the backup of that name in the bucket. It was left as it is. Move it away and run this again."
                )),
            };
        }

        machine.say(&format!(
            "Copying the backup of {made}, {} bytes ...",
            self.bytes
        ));
        let part = format!("{to}.part-{}", std::process::id());
        let copied = machine
            .reserve(&part)
            .map_err(|e| format!("{part} cannot be written: {e}."))
            .and_then(|()| {
                let copied = account.copy_object(machine, self.name, &part);
                copied.map_err(|why| match why {
                    Unread::Missing => format!(
                        "The bucket {BUCKET} names the backup {} and does not have it. `ident cloudflare backup --now` makes another.",
                        self.name
                    ),
                    why => format!("The backup was not copied.\n\n{}", String::from(why)),
                })
            })
            .and_then(|()| {
                let held = machine
                    .digest(&part)
                    .map_err(|e| format!("{part} cannot be read: {e}."))?;
                if !self.is(&held) {
                    return Err(
                        "What arrived is not the whole backup, and was deleted. Run this again."
                            .to_owned(),
                    );
                }
                machine
                    .publish(&part, &to)
                    .map_err(|e| format!("{to} cannot be made: {e}."))
            });
        machine.discard(&part);
        copied?;
        let proof = match self.sha256 {
            Some(_) => "as long and with the digest that the bucket names",
            None => "as long as the bucket says, which has no digest of it",
        };
        machine.say(&format!(
            "
Done: {to}
It is the backup of {made} for {host}, {proof}. Whether it is yours only your secret line and the keys file can tell, when it is restored.
Keep a copy of the folder {} away from this computer.",
            place.folder
        ));
        Ok(())
    }
}

fn placed(
    machine: &mut impl Machine,
    host: &str,
    recipient: Option<&String>,
) -> Result<Place, String> {
    let place = Place::of(machine, host)?;
    if !place.held() {
        return Err(format!(
            "This computer has no keys file for {host}, and a backup is of no use without it. Copy its folder to {} and run this again.",
            place.folder
        ));
    }
    if !place.is_of(machine, recipient) {
        return Err(format!(
            "The backup is sealed for another secret line than that of the folder {}. Look for the folder and the paper of the run that made this deployment.",
            place.folder
        ));
    }
    Ok(place)
}

/// Gives the domain that it is of.
pub(super) fn copy(
    machine: &mut impl Machine,
    account: &Account,
    latest: &LatestBackup,
) -> Result<String, String> {
    let (host, stamp) = checked(latest)?;
    let place = placed(machine, &host, Some(&latest.recipient))?;
    let one = One {
        name: &latest.name,
        stamp: &stamp,
        made: when(latest.time),
        bytes: latest.bytes,
        sha256: Some(&latest.sha256),
    };
    one.copy(machine, account, &host, &place)?;
    Ok(host)
}

/// The stamp in the name of a backup: a day, and the time too when it was asked for.
fn stamp_of(name: &str) -> Option<&str> {
    let stamp = name.strip_prefix(BACKUP_PREFIX)?.strip_suffix(".age")?;
    let like = |form: &str| {
        let mut pairs = stamp.bytes().zip(form.bytes());
        let alike = |(a, b): (u8, u8)| {
            if b == b'0' {
                a.is_ascii_digit()
            } else {
                a == b
            }
        };
        stamp.len() == form.len() && pairs.all(alike)
    };
    (like("0000-00-00") || like("0000-00-00-000000")).then_some(stamp)
}

/// The stamp and the length of each backup in the bucket, the newest first.
fn nights(machine: &mut impl Machine, account: &Account) -> Result<Vec<(String, u64)>, String> {
    let held = account.objects(machine, BACKUP_PREFIX).map_err(|why| {
        let why = String::from(why);
        format!("Which backups there are could not be read.\n\n{why}")
    })?;
    let stamps = held.iter();
    let stamps = stamps.filter_map(|one| Some((stamp_of(&one.key)?.to_owned(), one.size)));
    let mut all: Vec<_> = stamps.collect();
    all.sort_unstable_by(|a, b| b.cmp(a));
    if all.is_empty() {
        return Err(format!("The bucket {BUCKET} has no backup. {FIRST}"));
    }
    Ok(all)
}

/// The domain that the backups are of, their recipient, and the last of them where the bucket names it.
fn of_whom(
    machine: &mut impl Machine,
    account: &Account,
) -> Result<(String, Option<String>, Option<LatestBackup>), String> {
    if let Some(note) = note(machine, account)?
        && let Ok(latest) = serde_json::from_slice::<LatestBackup>(&note)
        && let Ok((host, _)) = checked(&latest)
    {
        let recipient = Some(latest.recipient.clone());
        return Ok((host, recipient, Some(latest)));
    }
    let found = account.deployed(machine).and_then(|all| {
        let host = served_host(&all)
            .map(str::to_owned)
            .ok_or_else(|| format!("The Worker {MAIN} has no address."))?;
        let recipient = all.get(Variable::ExportTo.name()).cloned();
        Ok((host, recipient))
    });
    let (host, recipient) = found.map_err(|why| {
        format!("Neither the bucket nor a Worker {MAIN} says which address these backups are of. Download the one you want in the dashboard under R2, {BUCKET}, {BACKUP_PREFIX}, and give its path to `ident cloudflare restore --from`.\n\n{why}")
    })?;
    Ok((host, recipient, None))
}

fn lines(all: &[(String, u64)], here: impl Fn(&str) -> bool) -> String {
    let lines = all.iter().map(|(stamp, bytes)| {
        let here = if here(stamp) { "  in your folder" } else { "" };
        format!("\n  {stamp:<17}  {bytes:>10} bytes{here}")
    });
    lines.collect()
}

pub(super) fn list(machine: &mut impl Machine, account: &Account) -> Result<(), String> {
    let all = nights(machine, account)?;
    let place = of_whom(machine, account).and_then(|(host, recipient, _)| {
        let place = Place::of(machine, &host)?;
        Ok((place, recipient))
    });
    let mut held = Vec::new();
    if let Ok((place, recipient)) = place
        && place.is_of(machine, recipient.as_ref())
    {
        for (stamp, bytes) in &all {
            let digest = machine.digest(&kept_at(&place, stamp));
            if digest.is_ok_and(|(length, _)| length == *bytes) {
                held.push(stamp.clone());
            }
        }
    }
    let lines = lines(&all, |stamp| held.iter().any(|one| one == stamp));
    let newest = all.first().map_or("", |(stamp, _)| stamp);
    machine.say(&format!(
        "The backups in the bucket {BUCKET}, the newest first. One with a time was asked for, and the time is UTC.{lines}\nTo copy one into your folder, such as the newest: ident cloudflare backup --night {newest}"
    ));
    Ok(())
}

/// Gives the domain that it is of.
pub(super) fn night(
    machine: &mut impl Machine,
    account: &Account,
    asked: &str,
) -> Result<String, String> {
    let all = nights(machine, account)?;
    let Some((stamp, bytes)) = all.iter().find(|(stamp, _)| stamp == asked) else {
        return Err(format!(
            "The bucket {BUCKET} has no backup {asked:?}. It has these:{}\nGive one after --night as it stands here.",
            lines(&all, |_| false)
        ));
    };
    let name = format!("{BACKUP_PREFIX}{stamp}.age");
    let (host, recipient, latest) = of_whom(machine, account)?;
    if let Some(latest) = latest.filter(|latest| latest.name == name) {
        return copy(machine, account, &latest);
    }
    let place = placed(machine, &host, recipient.as_ref())?;
    let one = One {
        name: &name,
        stamp,
        made: stamp.clone(),
        bytes: *bytes,
        sha256: None,
    };
    one.copy(machine, account, &host, &place)?;
    Ok(host)
}

pub(super) fn kept_at(place: &Place, stamp: &str) -> String {
    format!("{}/backup-{stamp}.age", place.folder)
}

/// The domain that it is of, and the stamp in its name.
pub(super) fn checked(latest: &LatestBackup) -> Result<(String, String), String> {
    parts(latest)
        .ok_or_else(|| format!("The note {LATEST_BACKUP} in the bucket {BUCKET} is damaged."))
}

fn parts(latest: &LatestBackup) -> Option<(String, String)> {
    let host = latest.address.strip_prefix("https://")?;
    let named = RpId::parse(host).ok().is_some();
    let stamps = [false, true].map(|asked| backup_stamp(UnixTime::new(latest.time), asked));
    let mut stamps = stamps.into_iter();
    let stamp = stamps.find(|stamp| latest.name == format!("{BACKUP_PREFIX}{stamp}.age"))?;
    named.then(|| (host.to_owned(), stamp))
}
