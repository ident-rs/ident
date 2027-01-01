use std::sync::Arc;

use ident_base::{Digest, Effect, Slot, UnixTime};

use super::deleting::{Remains, retiring};
use super::{
    Deed, Delivery, Invited, Invitee, Verdict, contended, loose_of, placed, put, roster_of,
    standing_on,
};
use crate::account::held_or_absent;
use crate::audit::{AuditEvent, append_all};
use crate::due::{listing, near};
use crate::enrol::Cause;
use crate::error::Refusal;
use crate::names::{AccountId, Standing};
use crate::recovery::{MAILS, daily, today};
use crate::session::{Read, done, finished, read};
use crate::step::{Followup, Load, Mail, MailTemplate, Next, Outcome, Signal, Step};
use crate::store::{
    Domain, Hold, Identity, Key, LinkRow, LooseRow, Record, Row, Stand, email_digest,
    username_digest,
};
use crate::token::LinkToken;
use crate::{INVITE_SECS, ROSTER_PAGE};

struct Birth {
    deed: Arc<Deed>,
    invitee: Arc<Invitee>,
    delivery: Delivery,
    username: Digest,
    email: Digest,
}

pub(super) fn capped<T>() -> Outcome<Verdict<T>> {
    Outcome::new(Err(Refusal::Full), Vec::new(), vec![Signal::MailCapped])
}

fn dropped(account: AccountId, refusal: Refusal) -> Outcome<Verdict<Invited>> {
    Outcome::new(Err(refusal), vec![Followup::Purge(account)], Vec::new())
}

pub(super) fn start(
    deed: Arc<Deed>,
    invitee: Arc<Invitee>,
    delivery: Delivery,
) -> Load<Verdict<Invited>> {
    let now = deed.now;
    let birth = Arc::new(Birth {
        username: username_digest(&invitee.username),
        email: email_digest(&invitee.email),
        deed,
        invitee,
        delivery,
    });
    match delivery {
        Delivery::Mail => {
            let day = today(now).unwrap_or(u32::MAX);
            daily(MAILS, day, now, contended, capped, move || {
                Step::Load(announcing(Arc::clone(&birth)))
            })
        }
        Delivery::Copy => announcing(birth),
    }
}

fn announcing(birth: Arc<Birth>) -> Load<Verdict<Invited>> {
    let account = birth.deed.target.clone();
    let (key, domain) = (Key::Loose(account.clone()), Domain::Account(account));
    let (keys, now) = (vec![key.clone()], birth.deed.now);
    Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        if !matches!(rows.get(&key), Some(Slot::Absent)) {
            return done(Err(Refusal::Busy));
        }
        let loose = Row::Loose(LooseRow {
            hold: Hold::Invited,
            username: birth.username,
            emails: vec![birth.email],
        });
        let builder = Effect::builder(&mut e);
        let builder = builder.create(key.clone(), Record::from_row(loose), None);
        let birth = Arc::clone(&birth);
        put(domain.clone(), Some(builder), move || {
            Step::Load(claiming(birth, 0))
        })
    })
}

fn claiming(birth: Arc<Birth>, page: u32) -> Load<Verdict<Invited>> {
    let roster = Key::Roster(page);
    let claims = [Key::Username(birth.username), Key::Email(birth.email)];
    let keys = claims.iter().chain([&roster]).cloned().collect();
    let now = birth.deed.now;
    Load::new(
        Domain::Directory,
        keys,
        now,
        contended,
        move |rows, mut e| {
            let account = &birth.deed.target;
            if claims
                .iter()
                .any(|key| matches!(rows.get(key), Some(Slot::Row(_))))
            {
                return Next::Done(dropped(account.clone(), Refusal::Taken));
            }
            let entries = held_or_absent(read(rows, &roster, roster_of));
            let (Some(entries), true) = (
                entries,
                claims
                    .iter()
                    .all(|key| matches!(rows.get(key), Some(Slot::Absent))),
            ) else {
                return done(Err(Refusal::Busy));
            };
            let mut listed = entries.map_or_else(Vec::new, |(_, entries)| entries.clone());
            let Some(1..) = ROSTER_PAGE.checked_sub(listed.len()) else {
                let next = page.saturating_add(1);
                return Next::Load(claiming(Arc::clone(&birth), next));
            };
            listed.push((account.clone(), birth.invitee.username.clone()));
            let username = Record::from_row(Row::Username(Some(account.clone())));
            let email = Record::from_row(Row::Email(account.clone()));
            let [username_claim, email_claim] = claims.clone();
            let builder = Effect::builder(&mut e)
                .create(username_claim, username, None)
                .create(email_claim, email, None);
            let builder = placed(builder, roster.clone(), entries, Row::Roster(listed));
            let birth = Arc::clone(&birth);
            put(Domain::Directory, Some(builder), move || {
                Step::Load(timing(birth))
            })
        },
    )
}

fn timing(birth: Arc<Birth>) -> Load<Verdict<Invited>> {
    let Some(end) = birth.invitee.end else {
        return creating(birth);
    };
    let (account, now) = (birth.deed.target.clone(), birth.deed.now);
    let then = move || Step::Load(creating(Arc::clone(&birth)));
    listing(
        account,
        near(end.secs()),
        now,
        0,
        Arc::new(contended),
        Arc::new(then),
    )
}

fn creating(birth: Arc<Birth>) -> Load<Verdict<Invited>> {
    let account = birth.deed.target.clone();
    let (owner, loose) = (Key::Identity(account.clone()), Key::Loose(account.clone()));
    let keys = vec![
        owner.clone(),
        loose.clone(),
        Key::AuditHead(account.clone()),
    ];
    let (domain, now) = (Domain::Account(account), birth.deed.now);
    Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        let (deed, invitee) = (&birth.deed, &birth.invitee);
        let account = &deed.target;
        let announced = match read(rows, &loose, loose_of) {
            Read::Held((row, held)) if held.hold == Hold::Invited => row,
            Read::Unreadable => return done(Err(Refusal::Busy)),
            _ => return Next::Load(undone(&birth)),
        };
        let (email_proof, events) = standing_on(invitee.vouched, AuditEvent::Invited);
        let identity = Row::Identity(Identity {
            username: invitee.username.clone(),
            email: invitee.email.clone(),
            name: invitee.name.clone(),
            groups: invitee.groups.clone(),
            role: invitee.role,
            standing: Stand::new(Standing::Pending).ending(invitee.end.map(UnixTime::secs)),
            epoch: 0,
            email_proof,
        });
        let link = LinkToken::mint(account.clone(), &mut e);
        let mailed = birth.delivery == Delivery::Mail;
        let row = Row::Link(LinkRow {
            cause: Cause::Invite,
            epoch: 0,
            issued: now.secs(),
            mailed,
        });
        let end = Some(now.saturating_add(INVITE_SECS));
        let newest = Record::from_row(Row::AdminLink(link.digest()));
        let builder = Effect::builder(&mut e)
            .create(owner.clone(), Record::from_row(identity), None)
            .delete(loose.clone(), announced)
            .create(link.key(), Record::from_row(row), end)
            .create(Key::AdminLink(account.clone()), newest, None);
        let builder = append_all(builder, rows, account, &deed.by, now, events);
        let (account, to) = (account.clone(), invitee.email.clone());
        let username = invitee.username.clone();
        put(domain.clone(), builder, move || {
            let invited = |link| Invited {
                account: account.clone(),
                link,
            };
            Step::Done(if mailed {
                let mail = Mail::new(
                    MailTemplate::Invite,
                    to,
                    account.clone(),
                    username,
                    Some(link),
                );
                let mail = vec![Followup::Mail(mail)];
                Outcome::new(Ok(invited(None)), mail, Vec::new())
            } else {
                finished(Ok(invited(Some(link))))
            })
        })
    })
}

fn undone(birth: &Birth) -> Load<Verdict<Invited>> {
    let remains = Remains {
        account: birth.deed.target.clone(),
        username: birth.username,
        emails: vec![birth.email],
        credentials: Vec::new(),
        now: birth.deed.now,
    };
    retiring(Arc::new(remains), 0, |account| {
        dropped(account, Refusal::Missing)
    })
}
