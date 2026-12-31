use std::collections::BTreeMap;
use std::io::ErrorKind;

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use ident_base::{Entropy, b64url_decode, b64url_encode};
use ident_host::{SecretKind, parse_name};
use sha2::Sha256;

use crate::entropy::source;
use crate::machine::{Answer, Machine};

const FILE: &str = "keys-1.age";
const RECIPIENT: &str = "recipient.txt";
const TITLE: &str = "Ident keys file 1";
const LINE: &str = "AGE-SECRET-KEY-PQ-1";
const MAC_INFO: &[u8] = b"ident/v1/keys-file";

/// Cloudflare shows a secret's name alone, so this one says which value the pepper has.
pub(super) fn mark(version: u32, pepper: &str) -> Option<String> {
    let mut mac = Hmac::<Sha256>::new_from_slice(pepper.as_bytes()).ok()?;
    mac.update(b"pepper/v1/mark");
    mac.update(&version.to_be_bytes());
    let tag = mac.finalize().into_bytes();
    let tag: String = tag.iter().take(16).map(|b| format!("{b:02x}")).collect();
    Some(format!("{}{tag}", marks(version)))
}

pub(super) fn marks(version: u32) -> String {
    format!("PEPPER_{version}_MARK_")
}

pub(super) struct Place {
    pub(super) folder: String,
    files: Vec<String>,
}

fn number(name: &str) -> Option<u32> {
    let digits = name.strip_prefix("keys-")?.strip_suffix(".age")?;
    let number: u32 = digits.parse().ok()?;
    (number > 0 && number.to_string() == digits).then_some(number)
}

impl Place {
    pub(super) fn of(machine: &mut impl Machine, host: &str) -> Result<Self, String> {
        let home = machine.backups().ok_or(
            "Your home folder, where the keys file goes, is not known. Nothing was changed.",
        )?;
        let folder = format!("{home}/{host}");
        let names = match machine.names(&folder) {
            Ok(names) => names,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let files = Vec::new();
                return Ok(Self { folder, files });
            }
            Err(e) => {
                return Err(format!(
                    "{folder} cannot be read: {e}. Nothing was changed."
                ));
            }
        };
        let mut files: Vec<_> = names
            .into_iter()
            .filter_map(|name| Some((number(&name)?, name)))
            .collect();
        files.sort_unstable_by(|a, b| b.cmp(a));
        if files.is_empty() {
            return Err(format!(
                "The folder {folder} is there without its keys file {FILE}. Before a first deploy, move the folder away and run this again: it makes the folder itself, and what you had there, such as apps.json, can go back afterwards. If there was a keys file, put your copy of it into the folder. Nothing was changed."
            ));
        }
        let files = files.into_iter().map(|(_, name)| name).collect();
        Ok(Self { folder, files })
    }

    pub(super) const fn held(&self) -> bool {
        !self.files.is_empty()
    }

    pub(super) fn file(&self) -> String {
        let name = self.files.first().map_or(FILE, String::as_str);
        format!("{}/{name}", self.folder)
    }

    pub(super) fn is_of(&self, machine: &mut impl Machine, deployed: Option<&String>) -> bool {
        let here = machine.read(&format!("{}/{RECIPIENT}", self.folder)).ok();
        here.is_some_and(|here| deployed.is_some_and(|deployed| here.trim() == deployed))
    }
}

#[derive(Default)]
pub(super) struct Keys {
    pub(super) peppers: BTreeMap<u32, String>,
    pub(super) keks: BTreeMap<u32, String>,
    pub(super) made: BTreeMap<u32, String>,
    pub(super) recipient: String,
}

impl Keys {
    pub(super) const fn of(&self, kind: SecretKind) -> &BTreeMap<u32, String> {
        match kind {
            SecretKind::Pepper => &self.peppers,
            _ => &self.keks,
        }
    }

    fn join(&mut self, other: Self) -> Option<()> {
        for (mine, theirs) in [
            (&mut self.peppers, other.peppers),
            (&mut self.keks, other.keks),
        ] {
            for (version, value) in theirs {
                let held = mine.entry(version).or_insert_with(|| value.clone());
                (*held == value).then_some(())?;
            }
        }
        self.made.extend(other.made);
        (self.recipient == other.recipient).then_some(())
    }
}

pub(super) fn keys(machine: &mut impl Machine, place: &Place, host: &str) -> Result<Keys, String> {
    let keys = if place.held() {
        used(
            machine,
            place,
            host,
            "If the paper is lost and nobody uses this deployment, take away what is there of it as homelab/DEPLOY.md says, move that folder away and run this again.",
        )?
        .0
    } else {
        made(machine, place, host)?
    };
    machine.say(&format!(
        "
Your line opens the keys file {}. Keep the two sheets of paper, and a copy of the folder {} away from this computer: the one is of no use without the other. They keep the keys and not the accounts: homelab/DEPLOY.md says where those are backed up.
The secret line stands further up in this window. When this run is over, close the window, and the tmux or screen session if it is in one.
",
        place.file(),
        place.folder
    ));
    Ok(keys)
}

pub(super) fn used(
    machine: &mut impl Machine,
    place: &Place,
    host: &str,
    lost: &str,
) -> Result<(Keys, String), String> {
    let file = &place.file();
    let question = format!(
        "\nThe keys are in {file}. Type the secret line from your paper, which opens it (Enter alone stops):"
    );
    loop {
        let line = typed(machine, &question, lost)?;
        if let Some(mut keys) = opened(machine, file, host, &line)? {
            for older in place.files.iter().skip(1) {
                let older = format!("{}/{older}", place.folder);
                let held = opened(machine, &older, host, &line)?.ok_or_else(|| {
                    format!("Your line opens {file} and not {older}, so that one is damaged or of another deployment. Take your other copy of it. If you have none, move it out of the folder: the newest file has every key of the older ones. Nothing was changed.")
                })?;
                keys.join(held).ok_or_else(|| {
                    format!("{file} and {older} do not have the same keys, so they are not of one deployment. Nothing was changed.")
                })?;
            }
            return Ok((keys, line));
        }
        machine.say("That line does not open the file. It is mistyped or of another deployment, or the file is damaged: then take your other copy of it. Or the age program is older than version 1.3, or may not read the file.");
    }
}

fn made(machine: &mut impl Machine, place: &Place, host: &str) -> Result<Keys, String> {
    let answer = age(machine, "age-keygen", &["-pq"], "")?;
    if !answer.ok {
        return Err(format!(
            "The age program made no key. It has to be version 1.3 or later; ./setup.sh installs it. Nothing was changed. It says:\n\n{}",
            answer.err.trim()
        ));
    }
    let part = |start: &str| answer.out.lines().find_map(|text| text.strip_prefix(start));
    let (Some(secret), Some(recipient), Some(date)) =
        (part(LINE), part("# public key: "), part("# created: "))
    else {
        return Err("What age-keygen answered is not a key as age 1.4.0 writes it. ./setup.sh installs that version. Nothing was changed.".to_owned());
    };
    let line = format!("{LINE}{secret}");
    machine.say(&format!(
        "
This is the secret line of this deployment. It is shown this once, and this command keeps it nowhere:

    {line}

Write it down twice, on two sheets of paper: one stays at home, one goes to a second person. After {LINE} there is no letter B, I or O and no digit 1."
    ));
    loop {
        let back = typed(
            machine,
            "\nNow type the line from the paper, not from the screen (Enter alone stops):",
            "The line on the paper opens nothing: throw it away. The next run makes another.",
        )?;
        if back == line {
            break;
        }
        let right = back.chars().zip(line.chars()).take_while(|(a, b)| a == b);
        machine.say(&format!(
            "That is not the line. Its first {} characters are right. Correct the paper too, if it is wrong there.",
            right.count()
        ));
    }

    let keys = Keys {
        peppers: [(1, drawn())].into(),
        keks: [(1, drawn())].into(),
        recipient: recipient.to_owned(),
        ..Keys::default()
    };
    let text = written(&keys, host, date, &line);
    let sealed = age(machine, "age", &["-e", "-a", "-r", recipient], &text)?;
    if !sealed.ok {
        return Err(format!(
            "The age program did not seal the keys file. Nothing was changed. It says:\n\n{}",
            sealed.err.trim()
        ));
    }
    let part = format!("{}.part-{}", place.folder, std::process::id());
    let files = [(RECIPIENT, recipient), (FILE, sealed.out.as_str())];
    let proved = machine
        .create(&part, &files)
        .map_err(|e| format!("{part} cannot be written: {e}. Nothing was changed."))
        .and_then(|()| opened(machine, &format!("{part}/{FILE}"), host, &line))
        .and_then(|keys| {
            keys.ok_or_else(|| {
                "The keys file does not open again with your line. Nothing was changed.".to_owned()
            })
        })
        .and_then(|keys| {
            machine.rename(&part, &place.folder).map_err(|e| {
                format!("{} cannot be made: {e}. Nothing was changed.", place.folder)
            })?;
            Ok(keys)
        });
    if proved.as_ref().err().is_some() {
        machine.remove(&part);
    }
    proved
}

pub(super) fn add(
    machine: &mut impl Machine,
    place: &mut Place,
    host: &str,
    line: &str,
    keys: &mut Keys,
    kind: SecretKind,
    date: &str,
) -> Result<(), String> {
    let mut next = Keys {
        peppers: keys.peppers.clone(),
        keks: keys.keks.clone(),
        made: keys.made.clone(),
        recipient: keys.recipient.clone(),
    };
    let all = match kind {
        SecretKind::Pepper => &mut next.peppers,
        _ => &mut next.keks,
    };
    let version = all.last_key_value().map_or(0, |(version, _)| *version) + 1;
    all.insert(version, drawn());
    if kind == SecretKind::Kek {
        next.made.insert(version, date.to_owned());
    }
    let newest = place.files.first().and_then(|name| number(name));
    let name = format!("keys-{}.age", newest.unwrap_or_default() + 1);
    let text = written(&next, host, date, line);
    let sealed = age(machine, "age", &["-e", "-a", "-r", &next.recipient], &text)?;
    if !sealed.ok {
        return Err(format!(
            "The age program did not seal the keys file. Nothing was changed. It says:\n\n{}",
            sealed.err.trim()
        ));
    }
    let to = format!("{}/{name}", place.folder);
    let part = format!("{to}.part-{}", std::process::id());
    let failed = |e| format!("{to} cannot be written: {e}. Nothing was changed.");
    let made = machine
        .reserve(&part)
        .and_then(|()| machine.write(&part, &sealed.out))
        .map_err(failed)
        .and_then(|()| opened(machine, &part, host, line))
        .and_then(|read| {
            read.filter(|read| read.peppers == next.peppers && read.keks == next.keks)
                .ok_or_else(|| {
                    "The new keys file does not open again with your line. Nothing was changed."
                        .to_owned()
                })
        })
        .and_then(|_| machine.publish(&part, &to).map_err(failed));
    machine.discard(&part);
    made?;
    place.files.insert(0, name);
    *keys = next;
    Ok(())
}

fn typed(machine: &mut impl Machine, question: &str, lost: &str) -> Result<String, String> {
    let answer = machine.ask(question).unwrap_or_default();
    let line: String = answer.split_whitespace().collect();
    if line.is_empty() {
        return Err(format!("Stopped. Nothing was changed. {lost}"));
    }
    Ok(line.to_ascii_uppercase())
}

fn age(
    machine: &mut impl Machine,
    program: &str,
    args: &[&str],
    input: &str,
) -> Result<Answer, String> {
    machine.age(program, args, input).map_err(|e| {
        format!("{program} does not start ({e}). ./setup.sh installs it, and its last line says how to have it on your PATH. Nothing was changed.")
    })
}

fn opened(
    machine: &mut impl Machine,
    file: &str,
    host: &str,
    line: &str,
) -> Result<Option<Keys>, String> {
    let answer = age(
        machine,
        "age",
        &["-d", "-i", "-", file],
        &format!("{line}\n"),
    )?;
    if !answer.ok {
        return Ok(None);
    }
    read(&answer.out, host, line)
        .map(Some)
        .map_err(|wrong| format!("{file} {wrong} Nothing was changed."))
}

fn mac(line: &str, text: &str) -> Option<Hmac<Sha256>> {
    let mut key = [0; 32];
    Hkdf::<Sha256>::new(None, line.as_bytes())
        .expand(MAC_INFO, &mut key)
        .ok()?;
    let mut mac = Hmac::new_from_slice(&key).ok()?;
    mac.update(text.as_bytes());
    Some(mac)
}

pub(super) fn written(keys: &Keys, host: &str, date: &str, line: &str) -> String {
    let values: String = [
        (SecretKind::Pepper, &keys.peppers),
        (SecretKind::Kek, &keys.keks),
    ]
    .into_iter()
    .flat_map(|(kind, all)| {
        all.iter()
            .map(move |(version, value)| format!("{}{version} {value}\n", kind.prefix()))
    })
    .collect();
    let text = format!(
        "{TITLE}\naddress {host}\ndate {date}\nrecipient {}\n{values}",
        keys.recipient
    );
    let tag = mac(line, &text).map(|mac| b64url_encode(&mac.finalize().into_bytes()));
    format!("{text}mac {}\n", tag.unwrap_or_default())
}

fn read(text: &str, host: &str, line: &str) -> Result<Keys, String> {
    let end = text.rfind("mac ").unwrap_or_default();
    let (text, tag) = text.split_at(end);
    let tag = tag.strip_prefix("mac ").unwrap_or_default().trim_end();
    let genuine = b64url_decode(tag)
        .ok()
        .zip(mac(line, text))
        .is_some_and(|(tag, mac)| mac.verify_slice(&tag).ok().is_some());
    if !genuine {
        return Err("opens, but whoever made it did not have your secret line, or it was changed since. Do not use it: take your other copy.".to_owned());
    }
    let part = |name: &str| {
        text.lines()
            .find_map(|one| one.strip_prefix(name)?.strip_prefix(' '))
    };
    let at = part("address").unwrap_or_default();
    if at != host {
        return Err(format!(
            "holds the keys of {at} and not of {host}. A folder keeps the name of its own address."
        ));
    }
    values(text).ok_or_else(|| "is of another version than this command reads.".to_owned())
}

fn values(text: &str) -> Option<Keys> {
    let mut lines = text.lines();
    (lines.next()? == TITLE).then_some(())?;
    let mut keys = Keys::default();
    let mut date = "";
    for line in lines {
        let (name, value) = line.split_once(' ')?;
        let all = match name {
            "address" => continue,
            "date" => {
                date = value;
                continue;
            }
            "recipient" => {
                value.clone_into(&mut keys.recipient);
                continue;
            }
            _ => match parse_name(name)? {
                (SecretKind::Pepper, version) => (&mut keys.peppers, version),
                (SecretKind::Kek, version) => (&mut keys.keks, version),
                _ => return None,
            },
        };
        let twice = all.0.insert(all.1, value.to_owned());
        twice.is_none().then_some(())?;
    }
    let made = keys.keks.keys().map(|version| (*version, date.to_owned()));
    keys.made = made.collect();
    let whole = !keys.recipient.is_empty() && !keys.peppers.is_empty() && !keys.keks.is_empty();
    whole.then_some(keys)
}

fn drawn() -> String {
    let mut raw = [0; 32];
    source().fill(&mut raw);
    b64url_encode(&raw)
}
