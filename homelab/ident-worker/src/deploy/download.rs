use ident_base::UnixTime;
use ident_host::{BACKUP_PREFIX, LATEST_BACKUP, LatestBackup, backup_stamp};

use super::keys_file::Place;
use super::operate::when;
use super::{Account, BUCKET, account, failed, wrangler};
use crate::machine::Machine;

pub(crate) fn download(
    machine: &mut impl Machine,
    target: &str,
    asked: Option<&str>,
) -> Result<(), String> {
    let bare = &format!("{target}/ident-bare.json");
    machine
        .write(bare, "{}")
        .map_err(|e| format!("{bare}: {e}."))?;
    let account = account(machine, bare, asked)?;
    let note = format!("{BUCKET}/{LATEST_BACKUP}");
    let args = ["r2", "object", "get", &note, "--remote", "--pipe"];
    let answer = wrangler(machine, Some(&account), bare, &args, "")?;
    if !answer.ok {
        return Err(failed(
            &format!(
                "The bucket {BUCKET} names no backup. The first is made in the night after `ident deploy` has said that it makes them, or by `ident backup --now`."
            ),
            &answer,
        ));
    }
    let latest: LatestBackup = serde_json::from_str(&answer.out)
        .map_err(|_| format!("The note {LATEST_BACKUP} in the bucket {BUCKET} is not one that this version of the command reads."))?;
    copy(machine, &account, bare, &latest)
}

pub(super) fn copy(
    machine: &mut impl Machine,
    account: &Account,
    bare: &str,
    latest: &LatestBackup,
) -> Result<(), String> {
    let (host, stamp) = checked(latest)
        .ok_or_else(|| format!("The note {LATEST_BACKUP} in the bucket {BUCKET} is damaged."))?;
    let made = when(latest.time);

    let place = Place::of(machine, &host)?;
    if !place.held() {
        return Err(format!(
            "This computer has no keys file for {host}, and a backup is of no use without it. Copy its folder to {} and run this again.",
            place.folder
        ));
    }
    if !place.is_of(machine, Some(&latest.recipient)) {
        return Err(format!(
            "The backup is sealed for another secret line than that of the folder {}. Look for the folder and the paper of the run that made this deployment.",
            place.folder
        ));
    }
    let whole = (latest.bytes, latest.sha256.clone());
    let to = format!("{}/backup-{stamp}.age", place.folder);
    if machine
        .there(&to)
        .map_err(|e| format!("{to} cannot be read: {e}."))?
    {
        return match machine.digest(&to) {
            Ok(held) if held == whole => {
                machine.say(&format!(
                    "The last backup, of {made}, is there already and whole: {to}"
                ));
                Ok(())
            }
            _ => Err(format!(
                "{to} is there and is not the backup of that name in the bucket. It was left as it is. Move it away and run this again."
            )),
        };
    }

    machine.say(&format!(
        "Copying the backup of {made}, {} bytes ...",
        latest.bytes
    ));
    let part = format!("{to}.part-{}", std::process::id());
    let from = format!("{BUCKET}/{}", latest.name);
    let args = ["r2", "object", "get", &from, "--remote", "--file", &part];
    let copied = machine
        .reserve(&part)
        .map_err(|e| format!("{part} cannot be written: {e}."))
        .and_then(|()| wrangler(machine, Some(account), bare, &args, ""))
        .and_then(|answer| {
            if !answer.ok {
                return Err(failed("The backup was not copied.", &answer));
            }
            let held = machine
                .digest(&part)
                .map_err(|e| format!("{part} cannot be read: {e}."))?;
            if held != whole {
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
    machine.say(&format!(
        "
Done: {to}
It is the backup of {made} for {host}, and as long and with the digest that the bucket names. Whether it is yours only your secret line and the keys file can tell, when it is restored.
Keep a copy of the folder {} away from this computer.",
        place.folder
    ));
    Ok(())
}

fn checked(latest: &LatestBackup) -> Option<(String, String)> {
    let host = latest.address.strip_prefix("https://")?;
    let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '.';
    let named = !host.starts_with('.') && !host.is_empty() && host.chars().all(plain);
    let stamps = [false, true].map(|asked| backup_stamp(UnixTime::new(latest.time), asked));
    let mut stamps = stamps.into_iter();
    let stamp = stamps.find(|stamp| latest.name == format!("{BACKUP_PREFIX}{stamp}.age"))?;
    named.then(|| (host.to_owned(), stamp))
}
