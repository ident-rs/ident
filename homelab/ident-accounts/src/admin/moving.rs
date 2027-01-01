use std::sync::Arc;

use ident_base::{Digest, Effect, Entropy, Rows, Version};

use super::{
    Deed, Unit, changing, contended, loose_of, named, placed, put, raised, standing_on, vouched,
};
use crate::audit::{AuditEvent, append_all};
use crate::error::Refusal;
use crate::names::Email;
use crate::session::{Read, done, finished, identity_of, read};
use crate::step::{Followup, Load, Mail, MailTemplate, Next, Outcome, Step};
use crate::store::{
    Domain, Hold, Identity, Key, LooseRow, Record, Row, email_digest, username_digest,
};

struct Move {
    deed: Arc<Deed>,
    from: Email,
    email: Email,
    vouched: bool,
    was: Identity,
}

impl Move {
    fn owner(&self) -> Key {
        Key::Identity(self.deed.target.clone())
    }

    fn loose(&self) -> Key {
        Key::Loose(self.deed.target.clone())
    }

    fn naming(&self, hold: Hold, email: Digest) -> Record {
        Record::from_row(Row::Loose(LooseRow {
            hold,
            username: username_digest(&self.was.username),
            emails: vec![email],
        }))
    }
}

type Then = Result<Load<Unit>, Outcome<Unit>>;

struct Spare {
    change: Arc<Move>,
    email: Digest,
    then: fn(&Move) -> Then,
}

fn again(change: &Move) -> Then {
    let (deed, from, email) = (&change.deed, change.from.clone(), change.email.clone());
    Ok(start(Arc::clone(deed), from, email, change.vouched, false))
}

fn ended(change: &Move) -> Then {
    let to = [&change.was.email, &change.email].into_iter();
    let mails = to.map(|to| {
        let (template, account) = (MailTemplate::EmailChanged, change.deed.target.clone());
        let username = change.was.username.clone();
        Followup::Mail(Mail::new(template, to.clone(), account, username, None))
    });
    Err(Outcome::new(Ok(()), mails.collect(), Vec::new()))
}

fn outrun(_: &Move) -> Then {
    Err(contended())
}

fn gone(_: &Move) -> Then {
    Err(finished(Err(Refusal::Missing)))
}

fn taken(_: &Move) -> Then {
    Err(finished(Err(Refusal::Taken)))
}

pub(super) fn start(
    deed: Arc<Deed>,
    from: Email,
    email: Email,
    vouches: bool,
    resumes: bool,
) -> Load<Unit> {
    let owner = Key::Identity(deed.target.clone());
    let loose = Key::Loose(deed.target.clone());
    let keys = vec![owner.clone(), loose.clone()];
    let (domain, now) = (Domain::Account(deed.target.clone()), deed.now);
    Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        let (row, was) = match read(rows, &owner, identity_of) {
            Read::Held((row, identity)) => (row, identity.clone()),
            Read::Absent => return done(Err(Refusal::Missing)),
            Read::Unreadable => return done(Err(Refusal::Busy)),
        };
        let (moves, new) = (was.email != email, email_digest(&email));
        if moves && was.email != from {
            return done(Err(Refusal::Changed));
        }
        let change = Arc::new(Move {
            deed: Arc::clone(&deed),
            from: from.clone(),
            email: email.clone(),
            vouched: vouches,
            was,
        });
        let builder = Effect::builder(&mut e).expect(owner.clone(), row);
        let (held, left) = match read(rows, &loose, loose_of) {
            Read::Absent if !moves && vouches => {
                let (deed, email) = (Arc::clone(&deed), email.clone());
                let next = Arc::new(move |identity: &Identity, _: &_| vouched(identity, &email));
                return Next::Load(changing(deed, Some(AuditEvent::EmailVouched), next, None));
            }
            Read::Absent if !moves => return done(Ok(())),
            Read::Absent if email_digest(&change.was.email) == new => {
                return Next::Load(settling(change, None));
            }
            Read::Absent => {
                let announced = change.naming(Hold::Moving, new);
                let builder = builder.create(loose.clone(), announced, None);
                return put(domain.clone(), Some(builder), move || {
                    Step::Load(marking(change))
                });
            }
            Read::Held((held, left)) => (held, left),
            Read::Unreadable => return done(Err(Refusal::Busy)),
        };
        let email = match (left.hold, &left.emails[..]) {
            (Hold::Moving | Hold::Moved, [email]) if resumes => *email,
            _ => return done(Err(Refusal::Busy)),
        };
        let spare = Arc::new(Spare {
            change: Arc::clone(&change),
            email,
            then: again,
        });
        if left.hold == Hold::Moved {
            return Next::Load(freeing(spare));
        }
        let dropped = change.naming(Hold::Moved, email);
        let builder = builder.update(loose.clone(), held, dropped, None);
        put(domain.clone(), Some(builder), move || {
            Step::Load(freeing(spare))
        })
    })
}

fn marking(change: Arc<Move>) -> Load<Unit> {
    let loose = change.loose();
    let domain = Domain::Account(change.deed.target.clone());
    let (keys, now) = (vec![loose.clone()], change.deed.now);
    let new = email_digest(&change.email);
    Load::new(domain, keys, now, contended, move |rows, _| {
        match read(rows, &loose, loose_of) {
            Read::Held((row, left)) if awaits(left, new) => {
                Next::Load(claiming(Arc::clone(&change), row.version()))
            }
            _ => Next::Done(contended()),
        }
    })
}

fn claiming(change: Arc<Move>, since: Version) -> Load<Unit> {
    let key = Key::Email(email_digest(&change.email));
    let (keys, now) = (vec![key.clone()], change.deed.now);
    Load::new(
        Domain::Directory,
        keys,
        now,
        contended,
        move |rows, mut e| {
            let target = &change.deed.target;
            let held = match read(rows, &key, named) {
                Read::Held((_, owner)) if owner != target => {
                    let spare = Spare {
                        change: Arc::clone(&change),
                        email: email_digest(&change.email),
                        then: taken,
                    };
                    return Next::Load(clearing(Arc::new(spare), Hold::Moving));
                }
                Read::Held(held) => Some(held),
                Read::Absent => None,
                Read::Unreadable => return done(Err(Refusal::Busy)),
            };
            let claim = Row::Email(target.clone());
            let builder = placed(Effect::builder(&mut e), key.clone(), held, claim);
            let change = Arc::clone(&change);
            put(Domain::Directory, Some(builder), move || {
                Step::Load(settling(change, Some(since)))
            })
        },
    )
}

fn settling(change: Arc<Move>, since: Option<Version>) -> Load<Unit> {
    let (owner, loose) = (change.owner(), change.loose());
    let target = change.deed.target.clone();
    let keys = vec![
        owner.clone(),
        loose.clone(),
        Key::AuditHead(target.clone()),
        Key::Untold(target.clone()),
    ];
    let (domain, now) = (Domain::Account(target), change.deed.now);
    let new = email_digest(&change.email);
    Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        let spare = |email, then| {
            let change = Arc::clone(&change);
            Arc::new(Spare {
                change,
                email,
                then,
            })
        };
        let (row, identity) = match read(rows, &owner, identity_of) {
            Read::Held(held) => held,
            Read::Absent => return Next::Load(freeing(spare(new, gone))),
            Read::Unreadable => return done(Err(Refusal::Busy)),
        };
        let announced = match read(rows, &loose, loose_of) {
            Read::Held((held, _)) if Some(held.version()) == since => Some(Some(held)),
            Read::Absent if since.is_none() => Some(None),
            Read::Unreadable => return done(Err(Refusal::Busy)),
            Read::Held(_) | Read::Absent => None,
        };
        let announced = announced.filter(|_| identity.epoch == change.was.epoch);
        let Some(announced) = announced else {
            return Next::Load(freeing(spare(new, outrun)));
        };
        let (email_proof, events) = standing_on(change.vouched, AuditEvent::EmailChanged);
        let moved = match raised(identity) {
            Ok(raised) => Identity {
                email: change.email.clone(),
                email_proof,
                ..raised
            },
            Err(refusal) => return done(Err(refusal)),
        };
        let old = email_digest(&identity.email);
        let moved = Record::from_row(Row::Identity(moved));
        let builder = Effect::builder(&mut e).update(owner.clone(), row, moved, None);
        let builder = match announced {
            Some(held) => {
                let left = change.naming(Hold::Moved, old);
                builder.update(loose.clone(), held, left, None)
            }
            None => builder.expect_absent(loose.clone()),
        };
        let deed = &change.deed;
        let builder = append_all(builder, rows, &deed.target, &deed.by, now, events);
        let spare = spare(old, ended);
        put(domain.clone(), builder, move || Step::Load(freeing(spare)))
    })
}

fn awaits(left: &LooseRow, email: Digest) -> bool {
    left.hold == Hold::Moving && left.emails == [email]
}

impl Spare {
    fn load(
        self: &Arc<Self>,
        domain: Domain,
        keys: Vec<Key>,
        decide: impl Fn(&Arc<Self>, &Rows<Key, Record>, &mut dyn Entropy) -> Next<Unit>
        + Send
        + Sync
        + 'static,
    ) -> Load<Unit> {
        let (late, spare) = (Arc::clone(self), Arc::clone(self));
        let busy = move || (late.then)(&late.change).err().unwrap_or_else(contended);
        let now = self.change.deed.now;
        Load::new(domain, keys, now, busy, move |rows, e| {
            decide(&spare, rows, e)
        })
    }

    fn after(&self) -> Next<Unit> {
        (self.then)(&self.change).map_or_else(Next::Done, Next::Load)
    }

    fn key(&self) -> Key {
        Key::Email(self.email)
    }
}

fn freeing(spare: Arc<Spare>) -> Load<Unit> {
    let key = spare.key();
    spare.load(
        Domain::Directory,
        vec![key.clone()],
        move |spare, rows, _| {
            let target = &spare.change.deed.target;
            Next::Load(match read(rows, &key, named) {
                Read::Held((row, owner)) if owner == target => {
                    judging(Arc::clone(spare), row.version())
                }
                _ => clearing(Arc::clone(spare), Hold::Moved),
            })
        },
    )
}

fn judging(spare: Arc<Spare>, version: Version) -> Load<Unit> {
    let (owner, loose) = (spare.change.owner(), spare.change.loose());
    let domain = Domain::Account(spare.change.deed.target.clone());
    let keys = vec![owner.clone(), loose.clone()];
    spare.load(domain, keys, move |spare, rows, _| {
        let email = spare.email;
        let has = match read(rows, &owner, identity_of) {
            Read::Held((_, identity)) => email_digest(&identity.email) == email,
            Read::Absent => false,
            Read::Unreadable => true,
        };
        let moves = match read(rows, &loose, loose_of) {
            Read::Held((_, left)) => awaits(left, email),
            Read::Absent => false,
            Read::Unreadable => true,
        };
        if has || moves {
            return spare.after();
        }
        Next::Load(erasing(Arc::clone(spare), version))
    })
}

fn erasing(spare: Arc<Spare>, version: Version) -> Load<Unit> {
    let key = spare.key();
    spare.load(
        Domain::Directory,
        vec![key.clone()],
        move |spare, rows, mut e| {
            let spare = Arc::clone(spare);
            match read(rows, &key, named) {
                Read::Held((row, _)) if row.version() == version => {
                    let builder = Effect::builder(&mut e).delete(key.clone(), row);
                    put(Domain::Directory, Some(builder), move || {
                        Step::Load(clearing(spare, Hold::Moved))
                    })
                }
                _ => Next::Load(clearing(spare, Hold::Moved)),
            }
        },
    )
}

fn clearing(spare: Arc<Spare>, hold: Hold) -> Load<Unit> {
    let loose = spare.change.loose();
    let domain = Domain::Account(spare.change.deed.target.clone());
    let keys = vec![loose.clone()];
    spare.load(domain.clone(), keys, move |spare, rows, mut e| {
        match read(rows, &loose, loose_of) {
            Read::Held((held, left)) if left.hold == hold && left.emails == [spare.email] => {
                let builder = Effect::builder(&mut e).delete(loose.clone(), held);
                let spare = Arc::clone(spare);
                put(domain.clone(), Some(builder), move || {
                    (spare.then)(&spare.change).map_or_else(Step::Done, Step::Load)
                })
            }
            _ => spare.after(),
        }
    })
}
