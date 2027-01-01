use std::fmt;
use std::path::Path;

use serde::Deserialize;
use serde::de::{Deserializer, IgnoredAny, MapAccess, Visitor};

use super::cloudflare::PLATFORM;
use super::{Asked, LIFETIMES, NONE};
use crate::machine::Machine;

/// Of every platform, beside the lifetimes.
const COMMON: [&str; 5] = [
    "--address",
    "--name",
    "--mail-from",
    "--passwords",
    "--clients",
];

/// In the block of the platform.
const OWN: [&str; 2] = ["--account", "--near"];

/// Takes every form, since the words of serde for a wrong one show its value.
#[derive(Deserialize)]
#[serde(untagged)]
enum Member {
    Text(String),
    Number(u64),
    Block(Members),
    Other(IgnoredAny),
}

/// In their order, and one that is there twice is here twice.
struct Members(Vec<(String, Member)>);

impl<'de> Deserialize<'de> for Members {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct All;

        impl<'de> Visitor<'de> for All {
            type Value = Members;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Members, A::Error> {
                let mut all = Vec::new();
                while let Some(one) = map.next_entry()? {
                    all.push(one);
                }
                Ok(Members(all))
            }
        }

        from.deserialize_map(All)
    }
}

fn common() -> impl Iterator<Item = &'static str> {
    COMMON
        .into_iter()
        .chain(LIFETIMES.iter().map(|one| one.flag))
}

pub(super) fn member(flag: &str) -> String {
    flag.trim_start_matches('-').replace('-', "_")
}

fn members(flags: impl Iterator<Item = &'static str>) -> String {
    flags.map(member).collect::<Vec<_>>().join(", ")
}

/// What the file states, as the flags of its members would. Without a path it states nothing.
pub(super) fn read(machine: &mut impl Machine, path: Option<&str>) -> Result<Asked, String> {
    let mut asked = Asked::default();
    let Some(path) = path else { return Ok(asked) };
    let wrong = |what: String| format!("The settings file {path} {what} Nothing was changed.");
    let text = machine
        .read(path)
        .map_err(|e| wrong(format!("cannot be read: {e}.")))?;
    let all = serde_json::from_str(&text).map_err(|e| wrong(format!("is no JSON: {e}.")))?;
    let Member::Block(Members(all)) = all else {
        return Err(wrong("is no JSON object.".to_owned()));
    };
    let mut block = None;
    for (name, one) in all {
        match one {
            Member::Block(own) if name == PLATFORM && block.is_none() => block = Some(own),
            Member::Block(_) if name != PLATFORM && !common().any(|flag| member(flag) == name) => {
                return Err(wrong(format!(
                    "has the block {name:?}, and this command is for {PLATFORM}. A file has the block of one platform."
                )));
            }
            one => state(&mut asked, path, &name, one, common()).map_err(wrong)?,
        }
    }
    let Some(Members(own)) = block else {
        return Err(wrong(format!(
            "has no block {PLATFORM:?}. Without anything to say in it, it is {{}}."
        )));
    };
    for (name, one) in own {
        state(&mut asked, path, &name, one, OWN.into_iter()).map_err(wrong)?;
    }
    Ok(asked)
}

/// The words of a refusal show the name of a member, never what it holds.
fn state(
    asked: &mut Asked,
    path: &str,
    name: &str,
    one: Member,
    mut known: impl Iterator<Item = &'static str>,
) -> Result<(), String> {
    if name == PLATFORM {
        return Err(format!("needs {PLATFORM:?} once, as a block in braces."));
    }
    let flag = known.find(|flag| member(flag) == name);
    let slot = flag.and_then(|flag| Some((flag, asked.slot(flag)?)));
    let Some((flag, slot)) = slot else {
        return Err(format!(
            "has the member {name:?}, which is none there. It takes {}; and in the block {PLATFORM} {}.",
            members(common()),
            members(OWN.into_iter())
        ));
    };
    let lasts = LIFETIMES.iter().any(|one| one.flag == flag);
    let text = match one {
        Member::Text(text) if flag == "--clients" => beside(path, text),
        Member::Text(text) if !lasts || text == NONE => text,
        Member::Number(secs) if lasts => secs.to_string(),
        _ if lasts => {
            return Err(format!(
                "needs whole seconds or \"none\" for the member {name}."
            ));
        }
        _ => {
            return Err(format!("needs a text in quotes for the member {name}."));
        }
    };
    if slot.replace(text).is_some() {
        return Err(format!("has the member {name} twice."));
    }
    Ok(())
}

/// A path in the file counts from the folder of the file.
fn beside(path: &str, text: String) -> String {
    let folder = Path::new(path).parent();
    let whole = folder.and_then(|folder| folder.join(&text).to_str().map(str::to_owned));
    whole.unwrap_or(text)
}
