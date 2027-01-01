use std::sync::Arc;

use ident_base::{Builder, Digest, Effect, Entropy, Pending, Rows, Slot, UnixTime};
use ident_factor::{RecoveryCode, RecoveryCount};
use ident_webauthn_rp::CredentialId;

use super::door::{lapsed, link_of, standings};
use super::{Before, Cause, Completed, Enrolled, Older, Open, Opener, Seen, codes_of, opener};
use crate::RECOVERY_CODES;
use crate::account::{
    EmailProof, Unended, code_key, held_or_absent, others_ended, pair_of, passkeys_of,
};
use crate::admin::kept;
use crate::audit::{self, AuditEvent};
use crate::browsers::Browsers;
use crate::error::Refusal;
use crate::names::{AccountId, Email, Standing, Username};
use crate::passkey::passkey_of;
use crate::session::{Method, Read, attempts_key, done, entries_of, placed, read, session_of};
use crate::step::{Followup, Load, Mail, MailTemplate, Next, Outcome, Step};
use crate::store::{CodesRow, Domain, Identity, Key, Record, Row, UntoldRow};

fn completed(identity: &Identity, cause: Cause, mailed: bool) -> Option<Identity> {
    let mut next = identity.clone();
    match cause {
        Cause::Setup
        | Cause::Invite
        | Cause::RecoveryCode
        | Cause::AdminLink
        | Cause::EmailLink => {
            next.standing = identity.standing.turned(Standing::Active);
            next.epoch = identity.epoch.checked_add(1)?;
        }
        Cause::Session | Cause::Device => {}
    }
    if mailed || cause == Cause::EmailLink {
        next.email_proof = EmailProof::Verified;
    }
    Some(next)
}

pub(crate) type Issued = (Pending<Vec<RecoveryCode>, Key, Record>, Vec<Digest>);

pub(crate) fn issuing(account: &AccountId, mut e: &mut dyn Entropy) -> Option<Issued> {
    let count = RecoveryCount::new(RECOVERY_CODES).ok()?;
    let pending = ident_factor::recovery_generate(count, &mut e)
        .ok()?
        .lift(
            |k| Key::Factor(account.clone(), k),
            |r| Record::from_row(Row::Factor(r)),
        )
        .ok()?;
    let digests = pending
        .effect()
        .puts()
        .filter_map(|(key, _, _)| match key {
            Key::Factor(_, ident_factor::Key::Recovery(digest)) => Some(*digest),
            _ => None,
        })
        .collect();
    Some((pending, digests))
}

pub(crate) struct Grant<'a> {
    pub(crate) seen: &'a Seen,
    pub(crate) account: &'a AccountId,
    pub(crate) now: UnixTime,
    pub(crate) method: Method,
    pub(crate) added: AuditEvent,
    pub(crate) older: Older,
    pub(crate) beside: Vec<Key>,
}

pub(super) fn before(
    rows: &Rows<Key, Record>,
    grant: &Grant<'_>,
) -> Option<(Before, Vec<CredentialId>)> {
    let account = grant.account;
    let listed = held_or_absent(read(rows, &Key::PasskeysOf(account.clone()), passkeys_of))?;
    let pair = held_or_absent(read(rows, &Key::Pair(account.clone()), pair_of))?;
    let entries = listed.map_or(&[][..], |(_, entries)| entries);
    let replaced = grant.method == Method::PasswordTotp && grant.older == Older::Kept;
    let before = Before {
        older: grant.older,
        passkeys: entries.len(),
        pair: pair.is_some_and(|(_, pair)| pair.active) && !replaced,
    };
    let ids = entries.iter().map(|entry| entry.id.clone()).collect();
    Some((before, ids))
}

fn cleared(
    builder: Builder<Key, Record>,
    rows: &Rows<Key, Record>,
    key: &Key,
) -> Option<Builder<Key, Record>> {
    Some(match held_or_absent(read(rows, key, Some))? {
        Some((row, _)) => builder.delete(key.clone(), row),
        None => builder.expect_absent(key.clone()),
    })
}

pub(crate) fn granted(
    grant: &Grant<'_>,
    open: &Open<'_>,
    rows: &Rows<Key, Record>,
    credential: impl FnOnce(
        Builder<Key, Record>,
        &mut dyn Entropy,
    ) -> Result<Builder<Key, Record>, Refusal>,
    again: impl FnOnce(Vec<Key>) -> Load<Completed>,
    mut e: &mut dyn Entropy,
) -> Next<Completed> {
    let (seen, account, now) = (grant.seen, grant.account, grant.now);
    let (enrolment_row, row) = open.enrolment;
    let (identity_row, identity) = open.identity;
    let (recovers, removes) = (open.recovers(now), open.removes(grant.older, now));
    let sets_pair = grant.method == Method::PasswordTotp;
    let pair = read(rows, &Key::Pair(account.clone()), pair_of);
    let replaces = sets_pair && row.cause == Cause::Session && matches!(pair, Read::Held(_));
    let held_by = match opener(rows, open, account, seen, now) {
        Ok(Opener::Holds(held)) => held,
        Ok(Opener::Unread(keys)) => return Next::Load(again(keys)),
        Err(refusal) => return done(Err(refusal)),
    };
    let link = match row.opener {
        Some(digest) if row.cause != Cause::Session => {
            Some((Key::Link(account.clone(), digest), digest))
        }
        _ => None,
    };
    let Some(codes) = held_or_absent(read(rows, &seen.codes, codes_of)) else {
        return done(Err(Refusal::Busy));
    };
    let listed = codes.map_or(&[][..], |(_, listed)| listed.digests.as_slice());
    let replaced: Vec<Key> = listed
        .iter()
        .filter(|_| !matches!(row.cause, Cause::Session | Cause::Device))
        .map(|digest| code_key(account, *digest))
        .collect();
    let mut wanted = replaced.clone();
    if let Some((key, _)) = &link {
        wanted.push(key.clone());
        wanted.extend(standings(account, row.cause));
    }
    if recovers {
        wanted.extend(grant.beside.iter().cloned());
        wanted.push(attempts_key(account));
    }
    if wanted.iter().any(|key| rows.get(key).is_none()) {
        wanted.extend(held_by.into_iter().map(|(key, _)| key));
        return Next::Load(again(wanted));
    }
    let spent = match link {
        None => None,
        Some((key, digest)) => match read(rows, &key, link_of) {
            Read::Unreadable => return done(Err(Refusal::Busy)),
            Read::Absent => return done(Err(Refusal::Gone)),
            Read::Held((link_row, link)) => {
                if let Some(refusal) = lapsed(rows, account, &digest, link, identity, now) {
                    return done(Err(refusal));
                }
                Some((key, link_row, link.mailed))
            }
        },
    };
    let mailed = spent.as_ref().is_some_and(|(_, _, mailed)| *mailed);
    let found = match recovers.then(|| before(rows, grant)) {
        Some(None) => return done(Err(Refusal::Busy)),
        found => found.flatten(),
    };
    let Some(next) = completed(identity, row.cause, mailed) else {
        return done(Err(Refusal::Busy));
    };
    let epoch = next.epoch;
    let session = held_by
        .iter()
        .find_map(|(_, row)| session_of(row.record().row()));
    let session = session.map(|session| session.id.clone());
    let builder = Effect::builder(&mut e).delete(seen.enrolment.clone(), enrolment_row);
    let builder = match spent {
        Some((key, link_row, _)) => {
            let standings = standings(account, row.cause);
            let builder = standings
                .iter()
                .fold(builder, |builder, key| kept(builder, rows, key));
            builder.delete(key, link_row)
        }
        None => builder,
    };
    let (builder, lost) = if replaces {
        let ([(own_key, own_row), (_, index)], Some(own)) = (held_by.as_slice(), row.opener) else {
            return done(Err(Refusal::Busy));
        };
        let Some(entries) = entries_of(index.record().row()) else {
            return done(Err(Refusal::Busy));
        };
        let builder = builder.expect(own_key.clone(), own_row);
        let gone = crate::Opener::Pair;
        match others_ended(rows, builder, account, &own, (index, entries), &gone) {
            Ok(ending) => ending,
            Err(Unended::Unread(mut others)) => {
                others.extend(held_by.into_iter().map(|(key, _)| key));
                return Next::Load(again(others));
            }
            Err(Unended::Unreadable) => return done(Err(Refusal::Busy)),
        }
    } else {
        let builder = held_by
            .into_iter()
            .fold(builder, |builder, (key, row)| builder.expect(key, row));
        (builder, UntoldRow::default())
    };
    let builder = if next == *identity {
        builder.expect(seen.identity.clone(), identity_row)
    } else {
        let next = Record::from_row(Row::Identity(next));
        builder.update(seen.identity.clone(), identity_row, next, None)
    };
    let browsers = Key::Browsers(account.clone());
    let known = Browsers::of(rows, &browsers);
    let builder = if replaces {
        builder
    } else if matches!(row.cause, Cause::Session | Cause::Device) {
        known.kept(builder, browsers)
    } else {
        let left = known.enrolled(epoch, row.browser, now);
        known.placed(builder, browsers, left)
    };
    let beside = grant.beside.iter().filter(|_| recovers);
    let (gone, stays): (Vec<&Key>, Vec<&Key>) = beside.partition(|_| removes);
    let builder = stays
        .into_iter()
        .fold(builder, |builder, key| kept(builder, rows, key));
    // A count of wrong tries that does not read stops no recovery.
    let tries = recovers.then(|| attempts_key(account));
    let tries = tries.filter(|key| !matches!(rows.get(key), Some(Slot::Corrupt)));
    let cleared = gone
        .into_iter()
        .chain(&replaced)
        .chain(&tries)
        .try_fold(builder, |builder, key| cleared(builder, rows, key));
    let Some(builder) = cleared else {
        return done(Err(Refusal::Busy));
    };
    let builder = match credential(builder, &mut e) {
        Ok(builder) => builder,
        Err(refusal) => return done(Err(refusal)),
    };
    let (builder, fresh) = match codes {
        Some((codes_row, listed)) if row.cause == Cause::Session && !listed.digests.is_empty() => {
            (builder.expect(seen.codes.clone(), codes_row), None)
        }
        _ if row.cause == Cause::Device => (kept(builder, rows, &seen.codes), None),
        _ => {
            let Some((pending, digests)) = issuing(account, &mut e) else {
                return done(Err(Refusal::Busy));
            };
            let made = Some(now.secs());
            let issued = Row::Codes(CodesRow { digests, made });
            let builder = placed(builder, seen.codes.clone(), codes, issued);
            (builder, Some(pending))
        }
    };
    let mut events = vec![if recovers {
        AuditEvent::Recovered
    } else {
        grant.added.clone()
    }];
    let (found, dropped) = match found {
        Some((found, ids)) if removes => (Some(found), ids),
        Some((found, _)) => (Some(found), Vec::new()),
        None => (None, Vec::new()),
    };
    events.extend(dropped.iter().map(|_| AuditEvent::PasskeyRemoved));
    if removes && grant.method == Method::Passkey && found.is_some_and(|found| found.pair) {
        events.push(AuditEvent::PairRemoved);
    }
    let by = audit::By {
        actor: Some(account.clone()),
        session,
        client: None,
        lost: (recovers || sets_pair).then_some(lost),
    };
    let Some(builder) = audit::append_all(builder, rows, account, &by, now, events) else {
        return done(Err(Refusal::Busy));
    };
    let Ok(effect) = builder.build() else {
        return done(Err(Refusal::Busy));
    };
    let ending = Ending {
        account: account.clone(),
        method: grant.method,
        before: found,
        notice: match row.cause {
            Cause::Device => Some(MailTemplate::DeviceAdded),
            _ => recovers.then_some(MailTemplate::Notice),
        },
        person: (identity.email.clone(), identity.username.clone()),
        dropped,
        now,
    };
    let domain = Domain::Account(account.clone());
    match fresh {
        Some(pending) => match pending.join(Pending::new((), effect)) {
            Ok(joined) => Next::hold(domain, joined, move |(codes, ())| ending.with(Some(codes))),
            Err(_) => done(Err(Refusal::Busy)),
        },
        None => Next::commit(domain, effect, move || ending.with(None)),
    }
}

struct Ending {
    account: AccountId,
    method: Method,
    before: Option<Before>,
    notice: Option<MailTemplate>,
    person: (Email, Username),
    dropped: Vec<CredentialId>,
    now: UnixTime,
}

impl Ending {
    /// A reservation that no account names logs nobody in, so a failure here changes no answer.
    fn with(self, codes: Option<Vec<RecoveryCode>>) -> Step<Completed> {
        let (dropped, now, codes) = (self.dropped.clone(), self.now, codes.map(Arc::new));
        let end = move || self.answer(codes.clone());
        if dropped.is_empty() {
            return Step::Done(end());
        }
        Step::Load(unreserving(dropped, now, Arc::new(end)))
    }

    fn answer(&self, codes: Option<Arc<Vec<RecoveryCode>>>) -> Outcome<Completed> {
        let enrolled = Enrolled {
            account: self.account.clone(),
            method: self.method,
            codes,
            before: self.before,
        };
        let notice = self.notice.map(|kind| {
            let ((to, username), account) = (self.person.clone(), self.account.clone());
            Followup::Mail(Mail::new(kind, to, account, username, None))
        });
        Outcome::new(Ok(enrolled), notice.into_iter().collect(), Vec::new())
    }
}

type End = Arc<dyn Fn() -> Outcome<Completed> + Send + Sync>;

pub(super) fn unreserving(dropped: Vec<CredentialId>, now: UnixTime, end: End) -> Load<Completed> {
    let keys: Vec<Key> = dropped
        .into_iter()
        .map(|id| Key::Passkey(ident_webauthn_rp::Key::Credential(id)))
        .collect();
    let (mine, busy) = (keys.clone(), Arc::clone(&end));
    Load::new(
        Domain::Passkeys,
        keys,
        now,
        move || busy(),
        move |rows, mut e| {
            let held = |key: &&Key| matches!(read(rows, key, passkey_of), Read::Held(_));
            if !mine.iter().any(|key| held(&key)) {
                return Next::Done(end());
            }
            let builder = mine.iter().fold(Effect::builder(&mut e), |builder, key| {
                match read(rows, key, passkey_of) {
                    Read::Held((row, _)) => builder.delete(key.clone(), row),
                    Read::Absent | Read::Unreadable => kept(builder, rows, key),
                }
            });
            let Ok(effect) = builder.build() else {
                return Next::Done(end());
            };
            let end = Arc::clone(&end);
            Next::commit(Domain::Passkeys, effect, move || Step::Done(end()))
        },
    )
    .tidying()
}
