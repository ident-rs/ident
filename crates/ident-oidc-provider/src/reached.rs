use core::fmt;

use ident_base::{Builder, Effect, Pending, Row, Rows, SecretBytes, Slot, UnixTime};

use crate::client::{client_key, registered};
use crate::error::{Error, ErrorCode, ErrorKind};
use crate::lifetimes::{MAX_REFRESH_SECS, MAX_TOKEN_SECS};
use crate::logout_token::LogoutNotice;
use crate::names::{ClientId, Subject};
use crate::profile::{Group, Sid};
use crate::provider::Provider;
use crate::record::{ClientRecord, Key, Record};
use crate::step::{After, Load, Next, Outcome, Step};
use crate::token::deny;

pub const MAX_REACHED_CLIENTS: usize = 96;

pub const MAX_REACHED_SESSIONS: usize = 96;

const KEPT_SECS: u64 = MAX_REFRESH_SECS;

const MARK_SECS: u64 = MAX_TOKEN_SECS;

#[derive(Clone, PartialEq, Eq)]
pub struct ReachedRecord {
    mark: Mark,
    clients: Vec<Reach>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Mark {
    pub(crate) count: u64,
    pub(crate) last: UnixTime,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Registered(pub(crate) [u8; 8]);

impl Registered {
    fn of(id: &ClientId, client: &ClientRecord) -> Self {
        let owner = client.owner(id);
        let [a, b, c, d, e, f, g, h, ..] = *owner.as_bytes();
        Self([a, b, c, d, e, f, g, h])
    }
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Reach {
    pub(crate) client: ClientId,
    pub(crate) of: Registered,
    pub(crate) last: UnixTime,
    pub(crate) more: bool,
    pub(crate) unnamed: bool,
    pub(crate) sessions: Vec<Sid>,
}

impl Mark {
    const NONE: Self = Self {
        count: 0,
        last: UnixTime::new(0),
    };
}

impl ReachedRecord {
    pub(crate) fn stored(mark: Mark, clients: Vec<Reach>) -> Result<Self, Error> {
        let named: usize = clients.iter().map(|reach| reach.sessions.len()).sum();
        if (clients.is_empty() && mark.count == 0)
            || clients.len() > MAX_REACHED_CLIENTS
            || named > MAX_REACHED_SESSIONS
            || twice(clients.iter().map(|reach| &reach.client))
            || clients.iter().any(|reach| twice(reach.sessions.iter()))
        {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(Self { mark, clients })
    }

    pub(crate) const fn mark(&self) -> Mark {
        self.mark
    }

    pub(crate) fn clients(&self) -> &[Reach] {
        &self.clients
    }

    pub(crate) fn expires(&self) -> UnixTime {
        let last = self.clients.iter().map(|reach| reach.last).max();
        let clients = last.map(|last| last.saturating_add(KEPT_SECS));
        let mark = (self.mark.count > 0).then(|| self.mark.last.saturating_add(MARK_SECS));
        clients.max(mark).unwrap_or(UnixTime::new(0))
    }

    fn reaching(
        held: Option<&Self>,
        (client, of): (&ClientId, Registered),
        session: Option<&Sid>,
        now: UnixTime,
    ) -> Self {
        let mut clients: Vec<Reach> = held
            .into_iter()
            .flat_map(|held| held.live(now))
            .cloned()
            .collect();
        clients.retain(|reach| reach.client != *client || reach.of == of);
        let at = clients.iter().position(|reach| reach.client == *client);
        let mut reach = at.map_or_else(
            || Reach {
                client: client.clone(),
                of,
                last: now,
                more: false,
                unnamed: false,
                sessions: Vec::new(),
            },
            |at| clients.remove(at),
        );
        reach.last = now;
        if let Some(session) = session {
            reach.sessions.retain(|named| named != session);
            reach.sessions.push(session.clone());
        } else {
            reach.unnamed = true;
        }
        clients.push(reach);
        let gone = clients.len().saturating_sub(MAX_REACHED_CLIENTS);
        clients.drain(..gone);
        while clients.iter().map(|r| r.sessions.len()).sum::<usize>() > MAX_REACHED_SESSIONS {
            if let Some(most) = clients.iter_mut().rev().max_by_key(|r| r.sessions.len()) {
                most.sessions.remove(0);
                most.more = true;
            }
        }
        let mark = held.map_or(Mark::NONE, |held| held.mark);
        Self { mark, clients }
    }

    fn marked(held: Option<&Self>, keep: bool, now: UnixTime) -> Self {
        let count = held.map_or(0, |held| held.mark.count).saturating_add(1);
        let live = held.into_iter().flat_map(|held| held.live(now));
        Self {
            mark: Mark { count, last: now },
            clients: live.filter(|_| keep).cloned().collect(),
        }
    }

    fn live(&self, now: UnixTime) -> impl Iterator<Item = &Reach> {
        let live = move |reach: &&Reach| reach.last.saturating_add(KEPT_SECS) > now;
        self.clients.iter().filter(live)
    }
}

fn twice<'a, T: PartialEq + 'a>(items: impl Iterator<Item = &'a T> + Clone) -> bool {
    let mut rest = items;
    while let Some(item) = rest.next() {
        if rest.clone().any(|other| other == item) {
            return true;
        }
    }
    false
}

impl fmt::Debug for ReachedRecord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReachedRecord")
            .field("clients", &self.clients.len())
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Seen {
    pub(crate) key: Key,
    mark: Mark,
}

pub(crate) fn needed(client: &ClientRecord, sub: &Subject) -> Option<Key> {
    client.backchannel_logout().map(|_| reached_key(sub))
}

pub(crate) fn seen(rows: &Rows<Key, Record>, key: Key) -> Result<Seen, Next> {
    let mark = held(rows, &key)?.map_or(Mark::NONE, |(_, held)| held.mark);
    Ok(Seen { key, mark })
}

pub(crate) fn stale(
    client: &ClientRecord,
    sub: &Subject,
    before: Option<Seen>,
    rows: &Rows<Key, Record>,
) -> Result<bool, Next> {
    let Some(before) = before else {
        return Ok(needed(client, sub).is_some());
    };
    Ok(seen(rows, before.key)?.mark != before.mark)
}

fn held<'a>(
    rows: &'a Rows<Key, Record>,
    key: &Key,
) -> Result<Option<(&'a Row<Record>, &'a ReachedRecord)>, Next> {
    match rows.get(key) {
        Some(Slot::Absent) => Ok(None),
        Some(Slot::Row(row)) => match row.record() {
            Record::Reached(held) => Ok(Some((row, held))),
            _ => Err(deny(ErrorCode::ServerError)),
        },
        _ => Err(deny(ErrorCode::ServerError)),
    }
}

fn stored(
    builder: Builder<Key, Record>,
    key: Key,
    row: Option<&Row<Record>>,
    record: ReachedRecord,
) -> Builder<Key, Record> {
    let record = Record::Reached(record);
    let expiry = record.expiry();
    match row {
        Some(row) => builder.update(key, row, record, expiry),
        None => builder.create(key, record, expiry),
    }
}

fn reached_key(sub: &Subject) -> Key {
    Key::Reached(SecretBytes::new(sub.as_str().as_bytes().to_vec()).digest())
}

/// OpenID Connect Back-Channel Logout 1.0, 2.3.
pub(crate) fn reach(
    builder: Builder<Key, Record>,
    rows: &Rows<Key, Record>,
    sub: &Subject,
    (client, registered): (&ClientId, &ClientRecord),
    session: Option<&Sid>,
    now: UnixTime,
) -> Result<Builder<Key, Record>, Next> {
    if registered.backchannel_logout().is_none() {
        return Ok(builder);
    }
    let key = reached_key(sub);
    let held = held(rows, &key)?;
    let record = ReachedRecord::reaching(
        held.map(|(_, held)| held),
        (client, Registered::of(client, registered)),
        session,
        now,
    );
    Ok(stored(builder, key, held.map(|(row, _)| row), record))
}

#[non_exhaustive]
#[derive(Clone, PartialEq, Eq)]
pub enum Ended {
    Session(Sid),
    All,
    /// The person is in these now.
    Groups(Vec<Group>),
}

impl fmt::Debug for Ended {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Session(_) => "Session",
            Self::All => "All",
            Self::Groups(_) => "Groups",
        })
    }
}

impl Ended {
    /// OpenID Connect Back-Channel Logout 1.0, 2.2 and 2.4.
    fn told(&self, reach: &Reach, client: &ClientRecord, required: bool) -> Vec<Option<Sid>> {
        match self {
            Self::Session(sid) if reach.more || reach.sessions.contains(sid) => {
                vec![Some(sid.clone())]
            }
            Self::Session(_) => vec![],
            Self::Groups(now) if client.admits(now) => vec![],
            Self::All | Self::Groups(_) if required => {
                let named = reach.sessions.iter().cloned().map(Some);
                named.chain([None]).collect()
            }
            Self::All | Self::Groups(_) => vec![None],
        }
    }
}

impl Provider {
    /// Ask after the account's own change is stored, and again
    /// after a failure: a sign-in at the same time may still go by the old state.
    pub fn signed_out(&self, sub: &Subject, ended: Ended, now: UnixTime) -> Step {
        let told = (sub.clone(), ended);
        marking(sub, true, now, move |reached| {
            let (told, reached) = (told.clone(), reached.to_vec());
            Box::new(move || telling(told, reached))
        })
    }

    /// Store the notices of `signed_out` first.
    pub fn forget_reached(&self, sub: &Subject, now: UnixTime) -> Step {
        marking(sub, false, now, |_| {
            Box::new(|| Step::Done(Outcome::Forgotten))
        })
    }
}

fn marking(
    sub: &Subject,
    keep: bool,
    now: UnixTime,
    after: impl Fn(&[Reach]) -> After + Send + Sync + 'static,
) -> Step {
    let key = reached_key(sub);
    Step::Load(Load::new(vec![key], move |rows, mut e| {
        let held = match held(rows, &key) {
            Ok(held) => held,
            Err(refusal) => return refusal,
        };
        let marked = ReachedRecord::marked(held.map(|(_, held)| held), keep, now);
        let after = after(&marked.clients);
        let row = held.map(|(row, _)| row);
        stored(Effect::builder(&mut e), key, row, marked)
            .build()
            .map_or_else(
                |_| deny(ErrorCode::ServerError),
                |effect| Next::Commit(Pending::new(after, effect)),
            )
    }))
}

fn telling((sub, ended): (Subject, Ended), reached: Vec<Reach>) -> Step {
    if reached.is_empty() {
        return Step::Done(Outcome::LogoutNotices(Vec::new()));
    }
    let keys = reached.iter().map(|r| client_key(&r.client)).collect();
    Step::Load(Load::new(keys, move |rows, _| {
        notices(&sub, &ended, &reached, rows)
            .map_or_else(deny, |told| Next::Done(Outcome::LogoutNotices(told)))
    }))
}

fn notices(
    sub: &Subject,
    ended: &Ended,
    reached: &[Reach],
    rows: &Rows<Key, Record>,
) -> Result<Vec<LogoutNotice>, ErrorCode> {
    let mut notices = Vec::new();
    for reach in reached {
        let Some((_, client)) = registered(rows, &client_key(&reach.client))? else {
            continue;
        };
        if Registered::of(&reach.client, client) != reach.of {
            continue;
        }
        let Some(address) = client.backchannel_logout() else {
            continue;
        };
        let told = ended.told(reach, client, address.session_required());
        let named = told.iter().any(Option::is_some) && !reach.more && !reach.unnamed;
        notices.extend(told.into_iter().map(|session| LogoutNotice {
            spare: named && session.is_none(),
            client: reach.client.clone(),
            uri: address.uri().to_owned(),
            alg: client.id_token_alg(),
            sub: sub.clone(),
            session,
        }));
    }
    Ok(notices)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixture::{NOW, Result};

    const OF: Registered = Registered([0; 8]);

    fn id(n: usize) -> Result<ClientId> {
        Ok(ClientId::parse(&format!("c{n}"))?)
    }

    fn sid(n: usize) -> Result<Sid> {
        Ok(Sid::parse(&format!("s{n}"))?)
    }

    fn names(record: &ReachedRecord) -> Vec<(String, bool, Vec<String>)> {
        let sids = |r: &Reach| r.sessions.iter().map(|s| s.as_str().to_owned()).collect();
        let reach = |r: &Reach| (r.client.as_str().to_owned(), r.more, sids(r));
        record.clients().iter().map(reach).collect()
    }

    #[test]
    fn past_the_bound_the_oldest_session_of_the_client_with_the_most_is_no_longer_named() -> Result
    {
        let mut held = ReachedRecord::reaching(None, (&id(1)?, OF), Some(&sid(1_000)?), NOW);
        for n in 0..MAX_REACHED_SESSIONS {
            held = ReachedRecord::reaching(Some(&held), (&id(0)?, OF), Some(&sid(n)?), NOW);
        }
        let rest = (1..MAX_REACHED_SESSIONS)
            .map(|n| format!("s{n}"))
            .collect::<Vec<_>>();
        let want = vec![
            ("c1".to_owned(), false, vec!["s1000".to_owned()]),
            ("c0".to_owned(), true, rest),
        ];
        assert_eq!(names(&held), want);
        ReachedRecord::stored(held.mark, held.clients)?;
        Ok(())
    }

    #[test]
    fn past_the_bound_the_client_reached_longest_ago_goes() -> Result {
        let mut held = ReachedRecord::reaching(None, (&id(0)?, OF), None, NOW);
        for n in 1..MAX_REACHED_CLIENTS {
            held = ReachedRecord::reaching(Some(&held), (&id(n)?, OF), None, NOW);
        }
        held = ReachedRecord::reaching(Some(&held), (&id(0)?, OF), None, NOW);
        held = ReachedRecord::reaching(Some(&held), (&id(MAX_REACHED_CLIENTS)?, OF), None, NOW);
        assert_eq!(held.clients.len(), MAX_REACHED_CLIENTS);
        assert!(held.clients.iter().all(|r| r.client.as_str() != "c1"));
        assert!(held.clients.iter().any(|r| r.client.as_str() == "c0"));
        ReachedRecord::stored(held.mark, held.clients)?;
        Ok(())
    }

    #[test]
    fn a_client_goes_a_year_after_it_was_last_reached_and_a_session_reached_again_is_named_once()
    -> Result {
        let year = 31_536_000;
        let first = ReachedRecord::reaching(None, (&id(0)?, OF), Some(&sid(0)?), NOW);
        let before = NOW.saturating_add(year - 1);
        let both = ReachedRecord::reaching(Some(&first), (&id(1)?, OF), Some(&sid(1)?), before);
        assert_eq!(both.clients.len(), 2);
        let twice = ReachedRecord::reaching(Some(&both), (&id(1)?, OF), Some(&sid(1)?), before);
        assert_eq!(names(&twice), names(&both));
        let at = NOW.saturating_add(year);
        let one = ReachedRecord::reaching(Some(&both), (&id(1)?, OF), Some(&sid(2)?), at);
        let sids = vec!["s1".to_owned(), "s2".to_owned()];
        assert_eq!(names(&one), vec![("c1".to_owned(), false, sids)]);
        assert_eq!(both.expires(), before.saturating_add(year));
        Ok(())
    }
}
