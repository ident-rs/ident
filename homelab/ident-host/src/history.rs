use http::{Request, Response};
use ident_accounts::{AccountId, Core};
use ident_base::Slot;
use serde::Serialize;
use serde::de::value::{Error as ValueError, StrDeserializer};
use serde::de::{DeserializeOwned, IntoDeserializer as _};

use crate::audit::{Act, Acting, Deed, Entry, Head, Kind, On};
use crate::layer;
use crate::posted::Posted;
use crate::problem::refused;
use crate::services::{Answer, changed, load, shown};
use crate::{ProblemType, ProviderKey, Shell};

const PAGE: usize = 64;
const AT_ONCE: u64 = 128;
const LOADS: u8 = 16;
/// An entry has the time of its request, and its number that of its writing.
const APART: u64 = 3_600;
const MAX_QUERY: usize = 256;

#[derive(Debug, Default, PartialEq, Eq)]
struct Wanted {
    before: Option<u64>,
    since: Option<u64>,
    person: Option<String>,
    kind: Option<Kind>,
    thing: Option<String>,
    act: Option<Act>,
    from: Option<u64>,
    until: Option<u64>,
}

fn word<T: DeserializeOwned>(text: &str) -> Option<T> {
    let text: StrDeserializer<'_, ValueError> = text.into_deserializer();
    T::deserialize(text).ok()
}

fn number(text: &str) -> Option<u64> {
    let number: u64 = text.parse().ok()?;
    (number.to_string() == text).then_some(number)
}

fn once<T>(slot: &mut Option<T>, value: Option<T>) -> Option<()> {
    slot.is_none().then(|| *slot = value)?;
    slot.is_some().then_some(())
}

fn plain(text: &str) -> Option<String> {
    let id = |b: u8| b.is_ascii_alphanumeric() || b"-_".contains(&b);
    (!text.is_empty() && text.bytes().all(id)).then(|| text.to_owned())
}

impl Wanted {
    fn read(query: Option<&str>) -> Option<Self> {
        let mut wanted = Self::default();
        let Some(query) = query else {
            return Some(wanted);
        };
        if query.len() > MAX_QUERY {
            return None;
        }
        for pair in query.split('&') {
            let (name, value) = pair.split_once('=')?;
            match name {
                "before" => once(&mut wanted.before, number(value))?,
                "since" => once(&mut wanted.since, number(value))?,
                "person" => {
                    let id = AccountId::parse(value).ok();
                    once(&mut wanted.person, id.map(|id| id.to_string()))?;
                }
                "kind" => once(&mut wanted.kind, word(value))?,
                "thing" => once(&mut wanted.thing, plain(value))?,
                "act" => once(&mut wanted.act, word(value))?,
                "from" => once(&mut wanted.from, number(value))?,
                "until" => once(&mut wanted.until, number(value))?,
                _ => return None,
            }
        }
        Some(wanted)
    }

    fn takes(&self, entry: &Entry) -> bool {
        self.person.as_ref().is_none_or(|id| entry.names(id))
            && self.kind.is_none_or(|kind| entry.is_on(kind))
            && self.thing.as_ref().is_none_or(|one| entry.is_about(one))
            && self.act.is_none_or(|act| entry.is_of(act))
            && self.from.is_none_or(|from| entry.at() >= from)
            && self.until.is_none_or(|until| entry.at() <= until)
    }

    /// Whether no entry from here down can be late enough.
    fn is_past(&self, entry: &Entry) -> bool {
        self.from
            .is_some_and(|from| entry.at().saturating_add(APART) < from)
    }
}

#[derive(Serialize)]
pub(crate) struct Line {
    number: u64,
    #[serde(flatten)]
    entry: Option<Box<Entry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lost: Option<Lost>,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
enum Lost {
    /// There are older ones, so this one did not end by its age.
    Missing,
    Unread,
}

#[derive(Serialize)]
struct History {
    entries: Vec<Line>,
    /// What to ask for with `before`, where there can be more.
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<u64>,
}

enum Seen {
    Gone,
    Unread,
    Entry(Box<Entry>),
}

struct Walk<'a, S> {
    shell: &'a S,
    loads: u8,
}

impl<S: Shell> Walk<'_, S> {
    async fn load(&mut self, numbers: Vec<u64>) -> Answer<Vec<(u64, Seen)>> {
        self.loads += 1;
        let keys: Vec<_> = numbers.iter().copied().map(ProviderKey::Log).collect();
        let rows = load(self.shell, &keys).await?;
        let seen = numbers.into_iter().zip(&keys).map(|(number, key)| {
            let seen = match rows.get(key) {
                Some(Slot::Absent) => Seen::Gone,
                Some(Slot::Row(row)) => Entry::read(row.record())
                    .map_or(Seen::Unread, |entry| Seen::Entry(Box::new(entry))),
                _ => Seen::Unread,
            };
            (number, seen)
        });
        Ok(seen.collect())
    }

    /// A number at or above all entries that are not later than `until`, found by looking at
    /// numbers spread over the rest.
    async fn below(&mut self, high: u64, until: u64) -> Answer<u64> {
        let (mut low, mut high) = (0, high);
        while high - low > AT_ONCE {
            let step = (high - low).div_ceil(AT_ONCE);
            let spread = (low..high).step_by(usize::try_from(step).unwrap_or(usize::MAX));
            let late = |seen: &Seen| matches!(seen, Seen::Entry(entry) if entry.at() > until.saturating_add(APART));
            let mut seen = self.load(spread.collect()).await?.into_iter();
            if let Some((first, _)) = seen.find(|(_, seen)| late(seen)) {
                high = first;
            }
            low = low.max(high.saturating_sub(step));
        }
        Ok(high)
    }

    async fn down(&mut self, wanted: &Wanted, from: u64) -> Answer<History> {
        let mut entries = Vec::new();
        let mut gaps: Vec<u64> = Vec::new();
        let mut at = from;
        let least = wanted.since.unwrap_or(0);
        while at > least && self.loads < LOADS {
            let low = at.saturating_sub(AT_ONCE).max(least);
            let seen = self.load((low..at).rev().collect()).await?;
            if seen.iter().all(|(_, seen)| matches!(seen, Seen::Gone)) {
                return Ok(History {
                    entries,
                    next: None,
                });
            }
            for (number, seen) in seen {
                let lost = |number, lost| Line {
                    number,
                    entry: None,
                    lost: Some(lost),
                };
                let line = match seen {
                    Seen::Gone => {
                        gaps.push(number);
                        continue;
                    }
                    Seen::Entry(entry) if wanted.is_past(&entry) => {
                        return Ok(History {
                            entries,
                            next: None,
                        });
                    }
                    Seen::Entry(entry) => wanted.takes(&entry).then_some(Line {
                        number,
                        entry: Some(entry),
                        lost: None,
                    }),
                    Seen::Unread => Some(lost(number, Lost::Unread)),
                };
                let missing = gaps.drain(..).map(|gap| lost(gap, Lost::Missing));
                entries.extend(missing.chain(line));
                if entries.len() >= PAGE {
                    entries.truncate(PAGE);
                    let next = entries.last().map(|line| line.number);
                    return Ok(History {
                        entries,
                        next: next.filter(|next| *next > least),
                    });
                }
            }
            at = low;
        }
        // A gap at the end of what was read is looked at again with what is below it.
        let next = gaps.first().map_or(at, |gap| gap + 1);
        Ok(History {
            entries,
            next: (at > least).then_some(next),
        })
    }
}

/// Whoever makes a file of what the lists hold says so first: without this answer there is none.
pub(crate) async fn exported<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    if !layer::empty(posted.body()) {
        return refused(ProblemType::Malformed);
    }
    let noted = async {
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let deed = Deed::new(Act::Exported, On::all(Kind::Deployment), Vec::new());
        acting.recorded(deed, async { Ok(()) }).await
    };
    changed(noted.await)
}

/// What administrators did, the newest first. Nothing found is no end: `next` says that.
pub(crate) async fn history<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let wanted = Wanted::read(request.uri().query());
        let wanted = wanted.ok_or_else(|| refused(ProblemType::Malformed))?;
        Acting::admin(shell, core, request).await?;
        let rows = load(shell, &[ProviderKey::LogHead]).await?;
        let top = match rows.get(&ProviderKey::LogHead) {
            Some(Slot::Absent) => 0,
            Some(Slot::Row(row)) => Head::read(row.record())
                .ok_or_else(|| refused(ProblemType::Server))?
                .next(),
            _ => return Err(refused(ProblemType::Server)),
        };
        let mut walk = Walk { shell, loads: 0 };
        let mut from = wanted.before.map_or(top, |before| before.min(top));
        if let (Some(until), None) = (wanted.until, wanted.before) {
            from = walk.below(from, until).await?;
        }
        walk.down(&wanted, from).await
    };
    shown(seen.await)
}
