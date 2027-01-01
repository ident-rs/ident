use ident_base::{Effect, UnixTime};

use super::{Verdict, contended, kept, put, supported};
use crate::audit::{AuditEvent, By, append_by};
use crate::error::Refusal;
use crate::names::{AccountId, Standing};
use crate::session::{Read, done, finished, identity_of, read};
use crate::step::{Load, Step};
use crate::store::{Domain, Identity, Key, Record, Row};

pub(super) fn opening(target: AccountId, by: By, now: UnixTime) -> Load<Verdict<bool>> {
    let key = Key::Identity(target.clone());
    let methods = [Key::PasskeysOf(target.clone()), Key::Pair(target.clone())];
    let mut keys = vec![key.clone(), Key::AuditHead(target.clone())];
    keys.extend(methods.iter().cloned());
    let domain = Domain::Account(target.clone());
    Load::new(domain.clone(), keys, now, contended, move |rows, mut e| {
        let (row, identity) = match read(rows, &key, identity_of) {
            Read::Held(held) => held,
            Read::Absent => return done(Err(Refusal::Missing)),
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
