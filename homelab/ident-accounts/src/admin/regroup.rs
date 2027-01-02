use ident_base::{Effect, UnixTime, Version};

use super::{Verdict, contended, put};
use crate::audit::{AuditEvent, By, append_by};
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, Group, Groups};
use crate::session::{Read, done, finished, identity_of, read};
use crate::step::{Load, Step};
use crate::store::{Domain, Identity, Key, Record, Row, UntoldRow};

/// A group that is now another one, or none.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Regroup {
    from: Group,
    to: Option<Group>,
}

impl Regroup {
    pub const fn new(from: Group, to: Option<Group>) -> Self {
        Self { from, to }
    }

    pub const fn from(&self) -> &Group {
        &self.from
    }

    pub const fn to(&self) -> Option<&Group> {
        self.to.as_ref()
    }

    pub fn of(&self, groups: &Groups) -> Groups {
        groups.each(|group| {
            if *group == self.from {
                self.to.clone()
            } else {
                Some(group.clone())
            }
        })
    }
}

/// What an account's own row says of a group.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Membership {
    /// At this version of the row.
    Held(Version),
    Absent,
    /// The row does not read, and nobody is let in by it.
    Unread,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Regrouped {
    Followed,
    /// The history does not read, so the account is left as it is.
    Unread,
}

/// Neither asks for a session, so no route may reach them before the host has asked `administers`.
impl Core {
    pub fn membership(
        account: &AccountId,
        group: Group,
        now: UnixTime,
    ) -> Step<Verdict<Membership>> {
        let key = Key::Identity(account.clone());
        let (domain, keys) = (Domain::Account(account.clone()), vec![key.clone()]);
        Step::Load(Load::new(domain, keys, now, contended, move |rows, _| {
            done(match read(rows, &key, identity_of) {
                Read::Held((row, held)) if held.groups.iter().any(|one| *one == group) => {
                    Ok(Membership::Held(row.version()))
                }
                Read::Held(_) => Ok(Membership::Absent),
                Read::Absent => Err(Refusal::Missing),
                Read::Unreadable => Ok(Membership::Unread),
            })
        }))
    }

    /// Refuses an account that changed since it was seen to hold the group, so that a caller who
    /// looks in between whether the regroup still stands applies none that is over.
    pub fn regroup(
        account: &AccountId,
        seen: Version,
        regroup: Regroup,
        actor: Option<&AccountId>,
        now: UnixTime,
    ) -> Step<Verdict<Regrouped>> {
        let (owner, domain) = (account.clone(), Domain::Account(account.clone()));
        let key = Key::Identity(account.clone());
        let keys = vec![
            key.clone(),
            Key::AuditHead(account.clone()),
            Key::Untold(account.clone()),
        ];
        let by = By {
            actor: actor.cloned(),
            lost: Some(match regroup.to {
                Some(_) => UntoldRow::default(),
                None => UntoldRow::groups(),
            }),
            ..By::default()
        };
        Step::Load(Load::new(
            domain.clone(),
            keys,
            now,
            contended,
            move |rows, mut e| {
                let (row, identity) = match read(rows, &key, identity_of) {
                    Read::Held(held) if held.0.version() == seen => held,
                    Read::Absent => return done(Err(Refusal::Missing)),
                    Read::Held(_) | Read::Unreadable => return done(Err(Refusal::Changed)),
                };
                let changed = Record::from_row(Row::Identity(Identity {
                    groups: regroup.of(&identity.groups),
                    ..identity.clone()
                }));
                let builder = Effect::builder(&mut e).update(key.clone(), row, changed, None);
                let event = AuditEvent::GroupsChanged;
                let builder = append_by(builder, rows, &owner, by.clone(), now, event);
                if builder.is_none() {
                    return done(Ok(Regrouped::Unread));
                }
                put(domain.clone(), builder, || {
                    Step::Done(finished(Ok(Regrouped::Followed)))
                })
            },
        ))
    }

    /// Reads an account's groups without a session, for machine-scoped group sync only.
    pub fn account_groups(account: &AccountId, now: UnixTime) -> Step<Verdict<Groups>> {
        let key = Key::Identity(account.clone());
        let (domain, keys) = (Domain::Account(account.clone()), vec![key.clone()]);
        Step::Load(Load::new(domain, keys, now, contended, move |rows, _| {
            done(match read(rows, &key, identity_of) {
                Read::Held((_, held)) => Ok(held.groups.clone()),
                Read::Absent => Err(Refusal::Missing),
                Read::Unreadable => Err(Refusal::Unavailable),
            })
        }))
    }

    /// Sets an account's groups without a user session, guarded by `from`.
    /// No route may reach this before verifying a scoped machine token and auditing.
    pub fn set_account_groups(
        account: &AccountId,
        from: Groups,
        groups: Groups,
        now: UnixTime,
    ) -> Step<Verdict<()>> {
        let (owner, domain) = (account.clone(), Domain::Account(account.clone()));
        let key = Key::Identity(account.clone());
        let keys = vec![
            key.clone(),
            Key::AuditHead(account.clone()),
            Key::Untold(account.clone()),
        ];
        Step::Load(Load::new(
            domain.clone(),
            keys,
            now,
            contended,
            move |rows, mut e| {
                let (row, identity) = match read(rows, &key, identity_of) {
                    Read::Held(held) => held,
                    Read::Absent => return done(Err(Refusal::Missing)),
                    Read::Unreadable => return done(Err(Refusal::Unavailable)),
                };
                if identity.groups == groups {
                    return done(Ok(()));
                }
                if identity.groups != from {
                    return done(Err(Refusal::Changed));
                }
                let changed = Record::from_row(Row::Identity(Identity {
                    groups: groups.clone(),
                    ..identity.clone()
                }));
                let builder = Effect::builder(&mut e).update(key.clone(), row, changed, None);
                let lost = if identity
                    .groups
                    .iter()
                    .any(|g| !groups.iter().any(|kept| kept == g))
                {
                    UntoldRow::groups()
                } else {
                    UntoldRow::default()
                };
                let by = By {
                    lost: Some(lost),
                    ..By::default()
                };
                let builder = append_by(builder, rows, &owner, by, now, AuditEvent::GroupsChanged);
                let Some(builder) = builder else {
                    return done(Err(Refusal::Unavailable));
                };
                put(domain.clone(), Some(builder), || {
                    Step::Done(finished(Ok(())))
                })
            },
        ))
    }
}
