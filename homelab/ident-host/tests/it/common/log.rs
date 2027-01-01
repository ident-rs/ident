use std::collections::BTreeMap;

use ident_host::ProviderKey;
use serde::Deserialize;
use serde_json::value::RawValue;

use super::{Mem, ok};

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct Logged {
    pub(crate) act: String,
    pub(crate) at: u64,
    pub(crate) who: Named,
    pub(crate) on: Named,
    pub(crate) request: Option<String>,
    pub(crate) end: Option<End>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct Named {
    pub(crate) kind: String,
    pub(crate) id: Option<String>,
    pub(crate) name: Option<String>,
    pub(crate) username: Option<String>,
    pub(crate) session: Option<String>,
    pub(crate) browser: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub(crate) struct End {
    pub(crate) at: u64,
    pub(crate) how: String,
    pub(crate) why: Option<String>,
}

impl Logged {
    /// `done`, the word of the refusal, or `open`.
    pub(crate) fn how(&self) -> &str {
        match &self.end {
            Some(end) => end.why.as_deref().unwrap_or(&end.how),
            None => "open",
        }
    }
}

pub(crate) fn rows(mem: &Mem) -> BTreeMap<ProviderKey, Vec<u8>> {
    let mut rows = mem.store.borrow().contents(mem.clock());
    rows.retain(|key, _| matches!(key, ProviderKey::Log(_)));
    rows
}

/// The JSON of each entry, the newest first.
pub(crate) fn texts(mem: &Mem) -> Result<Vec<String>, String> {
    let text = |row: &Vec<u8>| {
        let json = row.strip_prefix(&[1]).ok_or("no format")?;
        ok(String::from_utf8(json.to_vec()))
    };
    rows(mem).values().rev().map(text).collect()
}

pub(crate) fn log(mem: &Mem) -> Result<Vec<Logged>, String> {
    let read = |text: &String| ok(serde_json::from_str(text));
    texts(mem)?.iter().map(read).collect()
}

/// What was changed, as the newest entry has it.
pub(crate) fn changes(mem: &Mem) -> Result<String, String> {
    let newest = texts(mem)?.into_iter().next().ok_or("no entry")?;
    let members: BTreeMap<String, Box<RawValue>> = ok(serde_json::from_str(&newest))?;
    Ok(members
        .get("changes")
        .map_or_else(String::new, |raw| raw.get().to_owned()))
}

/// Each act with what it was on and how it ended, the newest first.
pub(crate) fn acts(mem: &Mem) -> Result<Vec<(String, String, String)>, String> {
    let all = log(mem)?.into_iter().map(|one| {
        let how = one.how().to_owned();
        let on = one.on.name.or(one.on.id).unwrap_or_default();
        (one.act, on, how)
    });
    Ok(all.collect())
}
