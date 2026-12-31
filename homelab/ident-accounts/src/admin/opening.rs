use ident_base::{Effect, UnixTime};

use super::{Roster, RosterPage, Verdict, contended, kept, listing, put, supported};
use crate::audit::{AuditEvent, By, append_by};
use crate::error::Refusal;
use crate::names::{AccountId, Standing};
use crate::session::{Read, done, finished, identity_of, read};
use crate::step::{Load, Step};
use crate::store::{Domain, Identity, Key, Record, Row};

/// The held accounts of one page, to be opened.
#[derive(Clone, Debug)]
pub struct Opening {
    roster: Roster,
    by: By,
}

impl Opening {
    /// Opens each of them, and says whether it was held.
    pub fn steps(&self) -> impl Iterator<Item = Step<Verdict<bool>>> {
        let open = |(account, _): &(AccountId, _)| {
            Step::Load(opening(
                account.clone(),
                self.by.clone(),
                self.roster.now,
                Ok(false),
            ))
        };
        self.roster.entries.iter().map(open)
    }

    pub const fn next(&self) -> Option<RosterPage> {
        self.roster.next()
    }
}

pub(super) fn paged(page: RosterPage, by: By, now: UnixTime) -> Load<Verdict<Opening>> {
    listing(page, now, move |roster| Opening {
        roster,
        by: by.clone(),
    })
}

pub(super) fn opening(
    target: AccountId,
    by: By,
    now: UnixTime,
    absent: Verdict<bool>,
) -> Load<Verdict<bool>> {
    let key = Key::Identity(target.clone());
    let methods = [Key::PasskeysOf(target.clone()), Key::Pair(target.clone())];
    let mut keys = vec![key.clone(), Key::AuditHead(target.clone())];
    keys.extend(methods.iter().cloned());
    let domain = Domain::Account(target.clone());
    Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        let (row, identity) = match read(rows, &key, identity_of) {
            Read::Held(held) => held,
            Read::Absent => return done(absent),
            Read::Unreadable => return done(Err(Refusal::Busy)),
        };
        if identity.standing.at(now) != Standing::Held {
            return done(Ok(false));
        }
        let Some(standing) = supported(rows, &target) else {
            return done(Err(Refusal::Busy));
        };
        let opened = Record::from_row(Row::Identity(Identity {
            standing: identity.standing.turned(standing),
            ..identity.clone()
        }));
        let builder = Effect::builder(&mut e).update(key.clone(), row, opened, None);
        let builder = methods.iter().fold(builder, |b, key| kept(b, rows, key));
        let builder = append_by(builder, rows, &target, by.clone(), now, AuditEvent::Opened);
        put(domain.clone(), builder, || Step::Done(finished(Ok(true))))
    })
}
