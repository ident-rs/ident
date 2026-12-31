use std::sync::Arc;

use ident_base::{Effect, REDECIDE, Rows, UnixTime, Version};

use super::{Deed, Unit, contended, deciding, placed, put, roster_of};
use crate::account::held_or_absent;
use crate::error::Refusal;
use crate::names::AccountId;
use crate::session::{Held, Read, done, finished, identity_of, read};
use crate::step::{Load, Next, Step};
use crate::store::{Domain, Key, MAX_WITHDRAWN, Record, Row};

type Entries = Vec<(AccountId, u64)>;
type Again = dyn Fn(u64) -> Load<Unit> + Send + Sync;

struct Leaving {
    deed: Arc<Deed>,
    epoch: u64,
    again: Arc<Again>,
}

#[derive(Clone)]
struct Listed {
    version: Option<Version>,
    entries: Entries,
    tries: u8,
}

pub(super) const fn withdrawn_of(row: &Row) -> Option<&Entries> {
    match row {
        Row::Withdrawn(entries) => Some(entries),
        _ => None,
    }
}

pub(super) fn start(deed: Arc<Deed>, epoch: u64, again: Arc<Again>) -> Load<Unit> {
    let leaving = Leaving { deed, epoch, again };
    reading(Arc::new(leaving), REDECIDE)
}

fn listed(rows: &Rows<Key, Record>) -> Option<Option<Held<'_, Entries>>> {
    held_or_absent(read(rows, &Key::Withdrawn, withdrawn_of))
}

fn directory(
    now: UnixTime,
    decide: impl Fn(&Rows<Key, Record>, &mut dyn ident_base::Entropy) -> Next<Unit>
    + Send
    + Sync
    + 'static,
) -> Load<Unit> {
    let keys = vec![Key::Withdrawn];
    Load::new(Domain::Directory, keys, now, contended, decide)
}

fn reading(leaving: Arc<Leaving>, tries: u8) -> Load<Unit> {
    directory(leaving.deed.now, move |rows, _| {
        let Some(held) = listed(rows) else {
            return done(Err(Refusal::Busy));
        };
        let entries = held.map_or_else(Vec::new, |(_, entries)| entries.clone());
        if entries.contains(&(leaving.deed.target.clone(), leaving.epoch)) {
            return Next::Load((leaving.again)(leaving.epoch));
        }
        let target = &leaving.deed.target;
        let newer =
            |(account, epoch): &(AccountId, u64)| account == target && *epoch > leaving.epoch;
        if entries.iter().any(newer) {
            return done(Err(Refusal::Busy));
        }
        let listed = Listed {
            version: held.map(|(row, _)| row.version()),
            entries,
            tries,
        };
        let first = vec![leaving.deed.actor.clone()];
        Next::Load(seeking(&leaving, listed, first, 0))
    })
}

fn seeking(
    leaving: &Arc<Leaving>,
    listed: Listed,
    mut queue: Vec<AccountId>,
    page: u32,
) -> Load<Unit> {
    let (leaving, now) = (Arc::clone(leaving), leaving.deed.now);
    queue.retain(|account| *account != leaving.deed.target);
    let Some(next) = queue.pop() else {
        let key = Key::Roster(page);
        let keys = vec![key.clone()];
        return Load::new(
            Domain::Directory,
            keys,
            now,
            contended,
            move |rows, _| match read(rows, &key, roster_of) {
                Read::Held((_, entries)) => {
                    let queue = entries.iter().map(|(account, _)| account.clone());
                    let (queue, after) = (queue.collect(), page.saturating_add(1));
                    Next::Load(seeking(&leaving, listed.clone(), queue, after))
                }
                Read::Absent => done(Err(Refusal::LastAdmin)),
                Read::Unreadable => done(Err(Refusal::Busy)),
            },
        );
    };
    let key = Key::Identity(next.clone());
    let (domain, keys) = (Domain::Account(next.clone()), vec![key.clone()]);
    Load::new(domain, keys, now, contended, move |rows, _| {
        let remains = match read(rows, &key, identity_of) {
            Read::Held((_, identity)) => {
                deciding::reigns(identity.role, identity.standing.at(now))
                    && !listed.entries.contains(&(next.clone(), identity.epoch))
            }
            Read::Absent | Read::Unreadable => false,
        };
        Next::Load(if remains {
            granting(Arc::clone(&leaving), listed.clone())
        } else {
            seeking(&leaving, listed.clone(), queue.clone(), page)
        })
    })
}

fn granting(leaving: Arc<Leaving>, was: Listed) -> Load<Unit> {
    directory(leaving.deed.now, move |rows, mut e| {
        let Some(held) = listed(rows) else {
            return done(Err(Refusal::Busy));
        };
        if held.map(|(row, _)| row.version()) != was.version {
            return match was.tries.checked_sub(1) {
                Some(tries) => Next::Load(reading(Arc::clone(&leaving), tries)),
                None => done(Err(Refusal::Busy)),
            };
        }
        let mut entries = was.entries.clone();
        entries.retain(|(account, _)| *account != leaving.deed.target);
        if entries.len() >= MAX_WITHDRAWN {
            return done(Err(Refusal::Full));
        }
        entries.push((leaving.deed.target.clone(), leaving.epoch));
        let next = Row::Withdrawn(entries);
        let builder = placed(Effect::builder(&mut e), Key::Withdrawn, held, next);
        let leaving = Arc::clone(&leaving);
        put(Domain::Directory, Some(builder), move || {
            Step::Load((leaving.again)(leaving.epoch))
        })
    })
}

pub(super) fn ending(account: AccountId, epoch: u64, now: UnixTime) -> Load<Unit> {
    let (keys, entry) = (vec![Key::Withdrawn], (account, epoch));
    let disabled = || finished(Ok(()));
    Load::new(
        Domain::Directory,
        keys,
        now,
        disabled,
        move |rows, mut e| {
            let Some(Some((row, entries))) = listed(rows) else {
                return done(Ok(()));
            };
            if !entries.contains(&entry) {
                return done(Ok(()));
            }
            let left = entries.iter().filter(|held| **held != entry).cloned();
            let left = Record::from_row(Row::Withdrawn(left.collect()));
            let builder = Effect::builder(&mut e).update(Key::Withdrawn, row, left, None);
            put(Domain::Directory, Some(builder), move || {
                Step::Done(disabled())
            })
        },
    )
}
