use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use ident_base::{Effect, Entropy, Rows, Slot, UnixTime, Version};

use crate::account::held_or_absent;
use crate::admin::{Verdict, contended, kept, loose_of, put};
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, Standing};
use crate::session::{Read, done, finished, identity_of, placed, read};
use crate::step::{Busy, Followup, Load, Mail, MailTemplate, Next, Outcome, Step};
use crate::store::{Domain, Hold, Identity, Key, Record, Row, ToldRow, UntoldRow};
use crate::untold::noted;
use crate::{DUE_PAGE, LAST_DAY_NOTICE_SECS, LAST_DAY_SETTLE_SECS, SWEEP};

const SPAN: u32 = 8;
const RETRY_SECS: u64 = 3_600;
const WAIT_SECS: u64 = 86_400;

#[derive(Clone, Debug)]
pub struct Due(Vec<Entry>);

#[derive(Clone, Debug)]
struct Entry {
    at: u64,
    page: u32,
    version: Version,
    account: AccountId,
}

impl Due {
    pub fn accounts(&self) -> BTreeSet<&AccountId> {
        self.0.iter().map(|entry| &entry.account).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Looked {
    account: AccountId,
    again: Option<u64>,
    found: Found,
    untold: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Found {
    Nothing,
    Near,
    Come,
}

impl Looked {
    /// A look that failed; a later sweep makes up for it.
    pub const fn failed(account: AccountId, now: UnixTime) -> Self {
        Self {
            account,
            again: Some(now.saturating_add(RETRY_SECS).secs()),
            found: Found::Nothing,
            untold: false,
        }
    }

    /// Whether the look left the mail of the last day.
    pub const fn told(&self) -> bool {
        matches!(self.found, Found::Near)
    }

    /// Whether the look handed on the account's end.
    pub const fn ended(&self) -> bool {
        matches!(self.found, Found::Come)
    }

    /// Whether the host has to ask `Core::untold`.
    pub const fn untold(&self) -> bool {
        self.untold
    }
}

impl Core {
    /// It asks for no session, so no route may reach it.
    pub fn due(now: UnixTime) -> Step<Verdict<Due>> {
        Step::Load(finding(0, Vec::new(), now))
    }

    /// It asks for no session, so no route may reach it.
    pub fn look_at(account: &AccountId, now: UnixTime) -> Step<Verdict<Looked>> {
        Step::Load(looking(account.clone(), now))
    }

    /// It asks for no session, so no route may reach it.
    pub fn settle_due(due: Due, looked: Vec<Looked>, now: UnixTime) -> Step<Verdict<()>> {
        let pages: BTreeMap<u32, Version> = due.0.iter().map(|e| (e.page, e.version)).collect();
        let again = looked.into_iter().map(|one| (one.account, one.again));
        settling(pages.into_iter().collect(), Arc::new(again.collect()), now)
            .map_or_else(|| Step::Done(finished(Ok(()))), Step::Load)
    }
}

const fn due_of(row: &Row) -> Option<&Vec<(AccountId, u64)>> {
    match row {
        Row::Due(entries) => Some(entries),
        _ => None,
    }
}

const fn told_of(row: &Row) -> Option<&ToldRow> {
    match row {
        Row::Told(told) => Some(told),
        _ => None,
    }
}

pub(crate) const fn near(end: u64) -> u64 {
    end.saturating_sub(LAST_DAY_NOTICE_SECS)
}

pub(crate) fn listing<T: 'static>(
    account: AccountId,
    at: u64,
    now: UnixTime,
    page: u32,
    busy: Busy<T>,
    then: Arc<dyn Fn() -> Step<T> + Send + Sync>,
) -> Load<T> {
    let key = Key::Due(page);
    let keys = vec![key.clone()];
    Load::new(
        Domain::Directory,
        keys,
        now,
        {
            let busy = Arc::clone(&busy);
            move || busy()
        },
        move |rows, mut e| {
            let Some(held) = held_or_absent(read(rows, &key, due_of)) else {
                return Next::Done(busy());
            };
            let mut entries = held.map_or_else(Vec::new, |(_, entries)| entries.clone());
            if let Some((_, listed)) = entries.iter_mut().find(|(id, _)| *id == account) {
                *listed = at.min(*listed);
            } else if entries.len() < DUE_PAGE {
                entries.push((account.clone(), at));
            } else {
                let next = page.saturating_add(1);
                let (busy, then) = (Arc::clone(&busy), Arc::clone(&then));
                return Next::Load(listing(account.clone(), at, now, next, busy, then));
            }
            let builder = placed(
                Effect::builder(&mut e),
                key.clone(),
                held,
                Row::Due(entries),
            );
            let then = Arc::clone(&then);
            match builder.build() {
                Ok(effect) => Next::commit(Domain::Directory, effect, move || then()),
                Err(_) => Next::Done(busy()),
            }
        },
    )
}

fn finding(first: u32, found: Vec<Entry>, now: UnixTime) -> Load<Verdict<Due>> {
    let after = first.saturating_add(SPAN);
    let keys = (first..after).map(Key::Due).collect();
    Load::new(Domain::Directory, keys, now, contended, move |rows, _| {
        let (mut found, mut more) = (found.clone(), true);
        for page in first..after {
            let Some(held) = held_or_absent(read(rows, &Key::Due(page), due_of)) else {
                return done(Err(Refusal::Busy));
            };
            let Some((row, entries)) = held else {
                more = false;
                break;
            };
            let due = entries.iter().filter(|(_, at)| *at <= now.secs());
            found.extend(due.map(|(account, at)| Entry {
                at: *at,
                page,
                version: row.version(),
                account: account.clone(),
            }));
        }
        found.sort_by_key(|entry| entry.at);
        found.truncate(SWEEP);
        if more {
            return Next::Load(finding(after, found, now));
        }
        done(Ok(Due(found)))
    })
}

fn judged(identity: &Identity, told: Option<&ToldRow>, now: UnixTime) -> (Found, Option<u64>) {
    let Some(end) = identity.standing.end() else {
        return (Found::Nothing, None);
    };
    let told = told.filter(|told| told.end == end);
    let disabled = matches!(
        identity.standing.at(now),
        Standing::Disabled | Standing::Held
    );
    let settled = end.saturating_add(LAST_DAY_SETTLE_SECS);
    if now.secs() >= end && now.secs() < settled {
        return (Found::Nothing, Some(settled));
    }
    if now.secs() >= end {
        let handed = told.is_some_and(|told| told.come == Some(identity.epoch));
        let found = if disabled || handed {
            Found::Nothing
        } else {
            Found::Come
        };
        return (found, None);
    }
    if now.secs() < near(end) {
        (Found::Nothing, Some(near(end)))
    } else if told.is_some() {
        (Found::Nothing, Some(settled))
    } else if disabled {
        (
            Found::Nothing,
            Some(settled.min(now.saturating_add(WAIT_SECS).secs())),
        )
    } else {
        (Found::Near, Some(settled))
    }
}

fn looking(account: AccountId, now: UnixTime) -> Load<Verdict<Looked>> {
    let (owner, told) = (Key::Identity(account.clone()), Key::Told(account.clone()));
    let (loose, untold) = (Key::Loose(account.clone()), Key::Untold(account.clone()));
    let keys = vec![owner.clone(), told.clone(), loose.clone(), untold.clone()];
    let domain = Domain::Account(account.clone());
    let load = Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        let (Some(identity), Some(before), Some(held)) = (
            held_or_absent(read(rows, &owner, identity_of)),
            held_or_absent(read(rows, &told, told_of)),
            held_or_absent(read(rows, &loose, loose_of)),
        ) else {
            return done(Err(Refusal::Busy));
        };
        let left = !matches!(rows.get(&untold), Some(Slot::Absent));
        let looked = |found, again: Option<u64>| {
            let untold = left || matches!(found, Found::Come);
            let retry = now.saturating_add(RETRY_SECS).secs();
            Looked {
                account: account.clone(),
                again: match again {
                    _ if !untold => again,
                    Some(at) => Some(at.min(retry)),
                    None => Some(retry),
                },
                found,
                untold,
            }
        };
        let Some((row, identity)) = identity else {
            let unborn = held.is_some_and(|(_, held)| held.hold == Hold::Invited);
            let later = now.saturating_add(WAIT_SECS).secs();
            return done(Ok(looked(Found::Nothing, unborn.then_some(later))));
        };
        let (found, again) = judged(identity, before.map(|(_, told)| told), now);
        let same = Record::from_row(Row::Identity(identity.clone()));
        let builder = Effect::builder(&mut e).update(owner.clone(), row, same, None);
        let builder = kept(builder, rows, &loose);
        let (builder, mail) = match (identity.standing.end(), found) {
            (None, _) | (_, Found::Nothing) => (kept(builder, rows, &told), None),
            (Some(end), Found::Come) => {
                let come = Some(identity.epoch);
                let handed = Row::Told(ToldRow { end, come });
                let builder = placed(builder, told.clone(), before, handed);
                (builder, None)
            }
            (Some(end), Found::Near) => {
                let (to, name) = (identity.email.clone(), identity.username.clone());
                let mail = Mail::new(MailTemplate::LastDay, to, account.clone(), name, None);
                let near = Row::Told(ToldRow { end, come: None });
                let builder = placed(builder, told.clone(), before, near);
                (builder, Some(mail.ending(UnixTime::new(end))))
            }
        };
        let lost = match found {
            Found::Come => UntoldRow::all(),
            Found::Nothing | Found::Near => UntoldRow::default(),
        };
        let Some(builder) = noted(builder, rows, &account, &lost) else {
            return done(Err(Refusal::Busy));
        };
        let looked = looked(found, again);
        put(domain.clone(), Some(builder), move || {
            let mails = mail.into_iter().map(Followup::Mail).collect();
            Step::Done(Outcome::new(Ok(looked), mails, Vec::new()))
        })
    });
    load.listed()
}

fn settling(
    mut pages: Vec<(u32, Version)>,
    again: Arc<BTreeMap<AccountId, Option<u64>>>,
    now: UnixTime,
) -> Option<Load<Verdict<()>>> {
    let (page, version) = pages.pop()?;
    let key = Key::Due(page);
    let keys = vec![key.clone()];
    let decide = move |rows: &Rows<Key, Record>, mut e: &mut dyn Entropy| {
        let rest = settling(pages.clone(), Arc::clone(&again), now);
        let (row, entries) = match read(rows, &key, due_of) {
            Read::Held(held) if held.0.version() == version => held,
            _ => return rest.map_or_else(|| done(Ok(())), Next::Load),
        };
        let moved = entries.iter().filter_map(|(account, at)| {
            let looked = again.get(account).filter(|_| *at <= now.secs());
            let next = looked.map_or(Some(*at), |again| *again);
            next.map(|at| (account.clone(), at))
        });
        let moved = Record::from_row(Row::Due(moved.collect()));
        let builder = Effect::builder(&mut e).update(key.clone(), row, moved, None);
        put(Domain::Directory, Some(builder), move || {
            rest.map_or_else(|| Step::Done(finished(Ok(()))), Step::Load)
        })
    };
    Some(Load::new(Domain::Directory, keys, now, contended, decide))
}
