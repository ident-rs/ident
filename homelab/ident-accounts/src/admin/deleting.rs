use std::collections::BTreeSet;
use std::sync::Arc;

use ident_base::{Builder, Digest, Effect, Rows, UnixTime};
use ident_webauthn_rp::CredentialId;

use super::withdrawing::withdrawn_of;
use super::{Deed, Unit, contended, leave, loose_of, named, placed, put, roster_of, seen};
use crate::account::{held_or_absent, passkeys_of};
use crate::audit::{AuditEvent, append_by};
use crate::error::Refusal;
use crate::names::AccountId;
use crate::passkey::passkey_of;
use crate::session::{done, identity_of, read};
use crate::step::{Followup, Load, Next, Outcome, Step};
use crate::store::{Domain, Hold, Key, LooseRow, Record, Row, email_digest, username_digest};

pub(super) struct Remains {
    pub(super) account: AccountId,
    pub(super) username: Digest,
    pub(super) emails: Vec<Digest>,
    pub(super) credentials: Vec<CredentialId>,
    pub(super) now: UnixTime,
}

pub(super) fn start(deed: Arc<Deed>, withdrawn: Option<u64>) -> Load<Unit> {
    let target = &deed.target;
    let (owner, loose) = (Key::Identity(target.clone()), Key::Loose(target.clone()));
    let list = Key::PasskeysOf(target.clone());
    let keys = vec![
        owner.clone(),
        loose.clone(),
        list.clone(),
        Key::AuditHead(target.clone()),
        Key::Untold(target.clone()),
    ];
    let domain = Domain::Account(target.clone());
    Load::new(
        domain.clone(),
        keys,
        deed.now,
        contended,
        move |rows, mut e| {
            let (Some(identity), Some(held), Some(passkeys)) = (
                held_or_absent(read(rows, &owner, identity_of)),
                held_or_absent(read(rows, &loose, loose_of)),
                held_or_absent(read(rows, &list, passkeys_of)),
            ) else {
                return done(Err(Refusal::Busy));
            };
            let (username, emails) = match (identity, held) {
                (None, None) => return done(Err(Refusal::Missing)),
                (None, Some((_, held))) => (held.username, held.emails.clone()),
                (Some((_, identity)), held) => {
                    let again = Arc::clone(&deed);
                    let left = leave(&deed, identity, withdrawn, move |epoch| {
                        start(Arc::clone(&again), Some(epoch))
                    });
                    if let Err(first) = left {
                        return first;
                    }
                    let mut emails = held.map_or_else(Vec::new, |(_, held)| held.emails.clone());
                    emails.push(email_digest(&identity.email));
                    (username_digest(&identity.username), emails)
                }
            };
            let listed = passkeys.map_or(&[][..], |(_, listed)| listed);
            let remains = Arc::new(Remains {
                account: deed.target.clone(),
                username,
                emails: emails.clone(),
                credentials: listed.iter().map(|entry| entry.id.clone()).collect(),
                now: deed.now,
            });
            if identity.is_none() && held.is_some_and(|(_, held)| held.hold == Hold::Deleted) {
                return Next::Load(retiring(remains, 0, purged));
            }
            let builder = seen(Effect::builder(&mut e), list.clone(), passkeys);
            let builder = match identity {
                Some((row, _)) => builder.delete(owner.clone(), row),
                None => builder.expect_absent(owner.clone()),
            };
            let gone = Row::Loose(LooseRow {
                hold: Hold::Deleted,
                username,
                emails,
            });
            let builder = placed(builder, loose.clone(), held, gone);
            let (by, event) = (deed.by.clone(), AuditEvent::Deleted);
            let builder = append_by(builder, rows, &deed.target, by, deed.now, event);
            put(domain.clone(), builder, move || {
                Step::Load(retiring(remains, 0, purged))
            })
        },
    )
}

fn purged(account: AccountId) -> Outcome<Unit> {
    Outcome::new(Ok(()), vec![Followup::Purge(account)], Vec::new())
}

pub(crate) fn kept(
    builder: Builder<Key, Record>,
    rows: &Rows<Key, Record>,
    key: &Key,
) -> Builder<Key, Record> {
    match held_or_absent(read(rows, key, Some)) {
        Some(held) => seen(builder, key.clone(), held),
        None => builder,
    }
}

pub(super) fn retiring<T: 'static>(
    remains: Arc<Remains>,
    page: u32,
    end: fn(AccountId) -> Outcome<Result<T, Refusal>>,
) -> Load<Result<T, Refusal>> {
    let (username, roster) = (Key::Username(remains.username), Key::Roster(page));
    let emails: BTreeSet<Key> = remains.emails.iter().copied().map(Key::Email).collect();
    let mut keys = vec![username.clone(), roster.clone(), Key::Withdrawn];
    keys.extend(emails.iter().cloned());
    let now = remains.now;
    Load::new(
        Domain::Directory,
        keys,
        now,
        contended,
        move |rows, mut e| {
            let account = &remains.account;
            let (Some(entries), Some(withdrawn)) = (
                held_or_absent(read(rows, &roster, roster_of)),
                held_or_absent(read(rows, &Key::Withdrawn, withdrawn_of)),
            ) else {
                return done(Err(Refusal::Busy));
            };
            let mine = |key: &Key| {
                held_or_absent(read(rows, key, named))
                    .flatten()
                    .filter(|(_, owner)| *owner == account)
            };
            let listed = match entries {
                Some(held) if held.1.iter().any(|(id, _)| id == account) => Some(held),
                Some(_) => {
                    let next = page.saturating_add(1);
                    return Next::Load(retiring(Arc::clone(&remains), next, end));
                }
                None => None,
            };
            let mut builder = Effect::builder(&mut e);
            let mut writes = false;
            if let Some((row, _)) = mine(&username) {
                let retired = Record::from_row(Row::Username(None));
                builder = builder.update(username.clone(), row, retired, None);
                writes = true;
            } else {
                builder = kept(builder, rows, &username);
            }
            for key in &emails {
                if let Some((row, _)) = mine(key) {
                    builder = builder.delete(key.clone(), row);
                    writes = true;
                } else {
                    builder = kept(builder, rows, key);
                }
            }
            if let Some((row, entries)) = listed {
                let mut left = entries.clone();
                left.retain(|(id, _)| id != account);
                let left = Record::from_row(Row::Roster(left));
                builder = builder.update(roster.clone(), row, left, None);
                writes = true;
            } else {
                builder = kept(builder, rows, &roster);
            }
            if let Some((row, entries)) = withdrawn
                && entries.iter().any(|(id, _)| id == account)
            {
                let mut left = entries.clone();
                left.retain(|(id, _)| id != account);
                let left = Record::from_row(Row::Withdrawn(left));
                builder = builder.update(Key::Withdrawn, row, left, None);
                writes = true;
            } else {
                builder = kept(builder, rows, &Key::Withdrawn);
            }
            let remains = Arc::clone(&remains);
            if !writes {
                return match unreserving(&remains, end) {
                    Some(load) => Next::Load(load),
                    None => Next::Done(end(remains.account.clone())),
                };
            }
            put(
                Domain::Directory,
                Some(builder),
                move || match unreserving(&remains, end) {
                    Some(load) => Step::Load(load),
                    None => Step::Done(end(remains.account.clone())),
                },
            )
        },
    )
}

fn unreserving<T: 'static>(
    remains: &Arc<Remains>,
    end: fn(AccountId) -> Outcome<Result<T, Refusal>>,
) -> Option<Load<Result<T, Refusal>>> {
    let ids = remains.credentials.iter().cloned();
    let keys: Vec<Key> = ids
        .map(|id| Key::Passkey(ident_webauthn_rp::Key::Credential(id)))
        .collect();
    if keys.is_empty() {
        return None;
    }
    let (remains, now, mine) = (Arc::clone(remains), remains.now, keys.clone());
    Some(Load::new(
        Domain::Passkeys,
        keys,
        now,
        contended,
        move |rows, mut e| {
            let account = &remains.account;
            let own = |key: &Key| {
                let (row, record) = held_or_absent(read(rows, key, passkey_of)).flatten()?;
                match record {
                    ident_webauthn_rp::Record::Credential(credential)
                        if credential.user().as_bytes() == account.as_bytes() =>
                    {
                        Some(row)
                    }
                    _ => None,
                }
            };
            if !mine.iter().any(|key| own(key).is_some()) {
                return Next::Done(end(account.clone()));
            }
            let builder =
                mine.iter()
                    .fold(Effect::builder(&mut e), |builder, key| match own(key) {
                        Some(row) => builder.delete(key.clone(), row),
                        None => kept(builder, rows, key),
                    });
            let account = account.clone();
            put(Domain::Passkeys, Some(builder), move || {
                Step::Done(end(account))
            })
        },
    ))
}
