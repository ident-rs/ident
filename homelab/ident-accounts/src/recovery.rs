use std::sync::Arc;

use ident_base::{Digest, Effect, Entropy, Pending, Row as Seen, Rows, UnixTime};
use ident_factor::{Attempts, Permit, RecoveryCode, RecoveryHash, recovery_verify};

use crate::account::held_or_absent;
use crate::audit::{self, AuditEvent};
use crate::config::Core;
use crate::enrol::{Cause, Enrolment, codes_of, opening};
use crate::error::Refusal;
use crate::names::{AccountId, Email, Identifier, Role};
use crate::password::{attempted, named_by, permitted, raised};
use crate::session::{
    Held, Read, attempts_key, attempts_of, done, finished, identity_of, read, seen,
};
use crate::step::{Followup, Load, Mail, MailTemplate, Next, Outcome, Signal, Step};
use crate::store::{
    CodesRow, Domain, EnrolmentRow, Identity, Key, LinkRow, MailGateRow, Record, Row,
};
use crate::token::{BrowserToken, LinkToken};
use crate::{EMAIL_LINK_SECS, MAIL_PER_DAY, NOTICE_PER_DAY, RECOVERY_MAIL_PER_DAY};

mod deciding;

use deciding::{Addressee, Facts, Verdict};
pub(crate) use deciding::{Day, one_more};

const DAY_SECS: u64 = 86_400;

type Opened = Result<Enrolment, Refusal>;

/// The one answer to a request for a recovery mail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Accepted(());

impl Core {
    pub fn recover_with_code(
        &self,
        who: &Identifier,
        code: RecoveryCode,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Opened> {
        let (key, nobody) = (who.key(), who.nobody());
        let (code, browser) = (Arc::new(code), browser.binding().digest());
        Step::Load(Load::new(
            Domain::Directory,
            vec![key.clone()],
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, _| match named_by(rows, &key) {
                Some(found) => Next::Load(proving(Arc::new(Proof {
                    named: found.is_some(),
                    account: found.unwrap_or_else(|| nobody.clone()),
                    code: Arc::clone(&code),
                    browser,
                    now,
                }))),
                None => done(Err(Refusal::Busy)),
            },
        ))
    }

    /// Mails a recovery link to an active member. The host answers before it runs this, since the
    /// time it takes tells whose address it is.
    pub fn recover_by_email(&self, email: &Email, now: UnixTime) -> Step<Accepted> {
        let who = Identifier::of(email.clone());
        let (key, nobody, email) = (who.key(), who.nobody(), email.clone());
        Step::Load(Load::new(
            Domain::Directory,
            vec![key.clone()],
            now,
            silent,
            move |rows, _| {
                let found = named_by(rows, &key).flatten();
                Next::Load(addressing(Arc::new(Letter {
                    named: found.is_some(),
                    account: found.unwrap_or_else(|| nobody.clone()),
                    email: email.clone(),
                    now,
                })))
            },
        ))
    }

    /// Counts a notice, before the host mails it.
    pub fn count_notice(now: UnixTime) -> Step<Result<(), Refusal>> {
        let day = today(now).unwrap_or(u32::MAX);
        let busy = || finished(Err(Refusal::Busy));
        let full = || Outcome::new(Err(Refusal::Full), Vec::new(), vec![Signal::MailCapped]);
        Step::Load(daily(NOTICES, day, now, busy, full, || {
            Step::Done(finished(Ok(())))
        }))
    }

    /// Takes back one count, for a notice that the mailer says it did not send.
    pub fn uncount_notice(counted: UnixTime, now: UnixTime) -> Step<Result<(), Refusal>> {
        let day = today(counted).unwrap_or(u32::MAX);
        let key = Key::NoticeDay(day);
        let busy = || finished(Err(Refusal::Busy));
        Step::Load(Load::new(
            Domain::Provider,
            vec![key.clone()],
            now,
            busy,
            move |rows, mut e| {
                let Some(held) = held_or_absent(read(rows, &key, mail_day_of)) else {
                    return Next::Done(busy());
                };
                let Some((seen, fewer)) =
                    held.and_then(|(seen, sent)| Some((seen, sent.checked_sub(1)?)))
                else {
                    return Next::Done(finished(Ok(())));
                };
                let record = Record::from_row(Row::MailDay(fewer));
                let effect = Effect::updated(&mut e, key.clone(), seen, record, Some(dropped(day)));
                Next::commit(Domain::Provider, effect, || Step::Done(finished(Ok(()))))
            },
        ))
    }
}

struct Proof {
    account: AccountId,
    named: bool,
    code: Arc<RecoveryCode>,
    browser: Digest,
    now: UnixTime,
}

const fn recovery_of(row: &Row) -> Option<&RecoveryHash> {
    match row {
        Row::Factor(ident_factor::Record::Recovery(hash)) => Some(hash),
        _ => None,
    }
}

fn proving(proof: Arc<Proof>) -> Load<Opened> {
    let account = &proof.account;
    let keys = vec![
        Key::Identity(account.clone()),
        Key::Codes(account.clone()),
        Key::Factor(account.clone(), proof.code.key()),
        attempts_key(account),
        Key::AuditHead(account.clone()),
    ];
    Load::new(
        Domain::Account(account.clone()),
        keys,
        proof.now,
        || finished(Err(Refusal::Busy)),
        move |rows, e| proven(&proof, rows, e).unwrap_or_else(|| done(Err(Refusal::Busy))),
    )
}

struct Found<'a> {
    identity: Option<Held<'a, Identity>>,
    codes: Option<Held<'a, CodesRow>>,
    stored: Option<Held<'a, RecoveryHash>>,
    attempts: Option<Held<'a, Attempts>>,
}

fn proven(proof: &Proof, rows: &Rows<Key, Record>, e: &mut dyn Entropy) -> Option<Next<Opened>> {
    let account = &proof.account;
    let digest = match proof.code.key() {
        ident_factor::Key::Recovery(digest) => digest,
        _ => return None,
    };
    let code = Key::Factor(account.clone(), proof.code.key());
    let found = Found {
        identity: held_or_absent(read(rows, &Key::Identity(account.clone()), identity_of))?,
        codes: held_or_absent(read(rows, &Key::Codes(account.clone()), codes_of))?,
        stored: held_or_absent(read(rows, &code, recovery_of))?,
        attempts: held_or_absent(read(rows, &attempts_key(account), attempts_of))?,
    };
    let permit = permitted(found.attempts, proof.now)?.ok();
    let signals = match &permit {
        Some(permit) if proof.named => {
            raised(account, found.attempts, proof.now, permit.clock_fault())
        }
        _ => Vec::new(),
    };
    let verdict = deciding::decide(&Facts {
        permit: permit.is_some(),
        named: proof.named,
        active: found
            .identity
            .is_some_and(|(_, row)| row.standing.active(proof.now)),
        listed: found
            .codes
            .is_some_and(|(_, listed)| listed.digests.contains(&digest)),
        stored: found.stored.is_some(),
    });
    match (verdict, permit) {
        (Verdict::Open, Some(permit)) => spent(proof, &found, digest, permit, signals, rows, e),
        (_, permit) => refused(proof, &found, code, permit.as_ref(), signals, rows, e),
    }
}

fn refused(
    proof: &Proof,
    found: &Found<'_>,
    code: Key,
    permit: Option<&Permit>,
    raised: Vec<Signal>,
    rows: &Rows<Key, Record>,
    mut e: &mut dyn Entropy,
) -> Option<Next<Opened>> {
    let account = &proof.account;
    let head = Key::AuditHead(account.clone());
    let logged = held_or_absent(read(rows, &head, Some))?;
    let builder = Effect::builder(&mut e);
    let builder = seen(builder, Key::Identity(account.clone()), found.identity);
    let builder = seen(builder, Key::Codes(account.clone()), found.codes);
    let builder = seen(seen(builder, code, found.stored), head, logged);
    let nobody = !proof.named;
    let effect = attempted(builder, account, found.attempts, permit, nobody, proof.now)?
        .build()
        .ok()?;
    Some(Next::commit(
        Domain::Account(account.clone()),
        effect,
        move || Step::Done(rejected(raised)),
    ))
}

fn spent(
    proof: &Proof,
    found: &Found<'_>,
    digest: Digest,
    permit: Permit,
    raised: Vec<Signal>,
    rows: &Rows<Key, Record>,
    mut e: &mut dyn Entropy,
) -> Option<Next<Opened>> {
    let (account, now) = (&proof.account, proof.now);
    let ((identity_row, identity), (codes_row, listed)) = (found.identity?, found.codes?);
    let stored = found
        .stored
        .map(|(seen, hash)| Seen::new(hash, seen.version()));
    let verdict = recovery_verify(permit, &proof.code, stored, &mut e)
        .ok()?
        .lift(
            |key| Key::Factor(account.clone(), key),
            |record| Record::from_row(Row::Factor(record)),
        )
        .ok()?;
    verdict.effect().deletes().next()?;
    let left = listed
        .digests
        .iter()
        .copied()
        .filter(|other| *other != digest);
    let left: Vec<Digest> = left.collect();
    let row = EnrolmentRow {
        browser: proof.browser,
        cause: Cause::RecoveryCode,
        epoch: identity.epoch,
        opened: now.secs(),
        opener: None,
        rest: left.clone(),
        candidate: None,
    };
    let (enrolment, (key, record, end)) = opening(account, row, identity, now, e);
    let left = Record::from_row(Row::Codes(CodesRow {
        digests: left,
        made: listed.made,
    }));
    let builder = Effect::builder(&mut e)
        .expect(Key::Identity(account.clone()), identity_row)
        .update(Key::Codes(account.clone()), codes_row, left, None)
        .create(key, record, end);
    let event = AuditEvent::RecoveryCodeUsed;
    let opened = audit::append(builder, rows, account, account, now, event, None)?
        .build()
        .ok()?;
    let pending = verdict.join(Pending::new(enrolment, opened)).ok()?;
    Some(Next::hold(
        Domain::Account(account.clone()),
        pending,
        move |(verdict, enrolment)| {
            Step::Done(match verdict {
                Ok(_) => Outcome::new(Ok(enrolment), Vec::new(), raised),
                Err(_) => rejected(raised),
            })
        },
    ))
}

fn rejected(raised: Vec<Signal>) -> Outcome<Opened> {
    let signals = [Signal::Refused].into_iter().chain(raised).collect();
    Outcome::new(Err(Refusal::Rejected), Vec::new(), signals)
}

struct Letter {
    account: AccountId,
    named: bool,
    email: Email,
    now: UnixTime,
}

const fn silent() -> Outcome<Accepted> {
    Outcome::new(Accepted(()), Vec::new(), Vec::new())
}

fn capped() -> Outcome<Accepted> {
    Outcome::new(Accepted(()), Vec::new(), vec![Signal::MailCapped])
}

pub(crate) fn today(now: UnixTime) -> Option<u32> {
    u32::try_from(now.secs() / DAY_SECS).ok()
}

fn dropped(day: u32) -> UnixTime {
    UnixTime::new((u64::from(day).saturating_add(2)).saturating_mul(DAY_SECS))
}

const fn gate_of(row: &Row) -> Option<&MailGateRow> {
    match row {
        Row::MailGate(gate) => Some(gate),
        _ => None,
    }
}

const fn mail_day_of(row: &Row) -> Option<&u32> {
    match row {
        Row::MailDay(sent) => Some(sent),
        _ => None,
    }
}

fn receiving<'a>(letter: &Letter, rows: &'a Rows<Key, Record>) -> Option<Held<'a, Identity>> {
    let key = Key::Identity(letter.account.clone());
    let Read::Held(identity) = read(rows, &key, identity_of) else {
        return None;
    };
    let to = Addressee {
        holds: letter.named && identity.1.email.folded() == letter.email.folded(),
        active: identity.1.standing.active(letter.now),
        admin: identity.1.role == Role::Admin,
    };
    deciding::mailable(&to).then_some(identity)
}

fn addressing(letter: Arc<Letter>) -> Load<Accepted> {
    let account = letter.account.clone();
    let keys = vec![
        Key::Identity(account.clone()),
        Key::MailGate(account.clone()),
    ];
    Load::new(
        Domain::Account(account),
        keys,
        letter.now,
        silent,
        move |rows, e| admitted(&letter, rows, e).unwrap_or_else(Next::Done),
    )
}

fn admitted(
    letter: &Arc<Letter>,
    rows: &Rows<Key, Record>,
    mut e: &mut dyn Entropy,
) -> Result<Next<Accepted>, Outcome<Accepted>> {
    let account = &letter.account;
    let (identity, _) = receiving(letter, rows).ok_or_else(silent)?;
    let key = Key::MailGate(account.clone());
    let gate = held_or_absent(read(rows, &key, gate_of)).ok_or_else(silent)?;
    let had = gate.map(|(_, gate)| Day {
        day: gate.day,
        sent: gate.sent,
    });
    let today = today(letter.now).ok_or_else(silent)?;
    let Day { day, sent } = one_more(had, today, RECOVERY_MAIL_PER_DAY).ok_or_else(capped)?;
    let counted = Record::from_row(Row::MailGate(MailGateRow { day, sent }));
    let end = Some(dropped(day));
    let builder = Effect::builder(&mut e).expect(Key::Identity(account.clone()), identity);
    let builder = match gate {
        Some((seen, _)) => builder.update(key, seen, counted, end),
        None => builder.create(key, counted, end),
    };
    let effect = builder.build().map_err(|_| silent())?;
    let letter = Arc::clone(letter);
    Ok(Next::commit(
        Domain::Account(account.clone()),
        effect,
        move || Step::Load(counting(letter, today)),
    ))
}

fn counting(letter: Arc<Letter>, today: u32) -> Load<Accepted> {
    let now = letter.now;
    daily(MAILS, today, now, silent, capped, move || {
        Step::Load(mailing(Arc::clone(&letter)))
    })
}

type Daily = (fn(u32) -> Key, u32);

pub(crate) const MAILS: Daily = (Key::MailDay, MAIL_PER_DAY);
const NOTICES: Daily = (Key::NoticeDay, NOTICE_PER_DAY);

pub(crate) fn daily<T: 'static>(
    (row, bound): Daily,
    today: u32,
    now: UnixTime,
    busy: fn() -> Outcome<T>,
    full: fn() -> Outcome<T>,
    then: impl Fn() -> Step<T> + Send + Sync + 'static,
) -> Load<T> {
    let key = row(today);
    let then = Arc::new(then);
    Load::new(
        Domain::Provider,
        vec![key.clone()],
        now,
        busy,
        move |rows, mut e| {
            let Some(seen) = held_or_absent(read(rows, &key, mail_day_of)) else {
                return Next::Done(busy());
            };
            let day = seen.map(|(_, sent)| Day {
                day: today,
                sent: *sent,
            });
            let Some(counted) = one_more(day, today, bound) else {
                return Next::Done(full());
            };
            let record = Record::from_row(Row::MailDay(counted.sent));
            let (key, end) = (key.clone(), Some(dropped(today)));
            let effect = match seen {
                Some((seen, _)) => Effect::updated(&mut e, key, seen, record, end),
                None => Effect::created(&mut e, key, record, end),
            };
            let then = Arc::clone(&then);
            Next::commit(Domain::Provider, effect, move || then())
        },
    )
}

fn mailing(letter: Arc<Letter>) -> Load<Accepted> {
    let account = letter.account.clone();
    let keys = vec![
        Key::Identity(account.clone()),
        Key::AuditHead(account.clone()),
    ];
    Load::new(
        Domain::Account(account),
        keys,
        letter.now,
        silent,
        move |rows, e| mailed(&letter, rows, e).unwrap_or_else(|| Next::Done(silent())),
    )
}

fn mailed(
    letter: &Letter,
    rows: &Rows<Key, Record>,
    mut e: &mut dyn Entropy,
) -> Option<Next<Accepted>> {
    let (account, now) = (&letter.account, letter.now);
    let (identity_row, identity) = receiving(letter, rows)?;
    let link = LinkToken::mint(account.clone(), &mut e);
    let row = LinkRow {
        cause: Cause::EmailLink,
        epoch: identity.epoch,
        issued: now.secs(),
        mailed: false,
    };
    let builder = Effect::builder(&mut e)
        .expect(Key::Identity(account.clone()), identity_row)
        .create(
            link.key(),
            Record::from_row(Row::Link(row)),
            Some(now.saturating_add(EMAIL_LINK_SECS)),
        );
    let event = AuditEvent::RecoveryMailed;
    let effect = audit::append(builder, rows, account, account, now, event, None)?
        .build()
        .ok()?;
    let mail = Mail::new(
        MailTemplate::Recovery,
        identity.email.clone(),
        account.clone(),
        identity.username.clone(),
        Some(link),
    );
    Some(Next::commit(
        Domain::Account(account.clone()),
        effect,
        move || {
            Step::Done(Outcome::new(
                Accepted(()),
                vec![Followup::Mail(mail)],
                Vec::new(),
            ))
        },
    ))
}
