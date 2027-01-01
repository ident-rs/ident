use std::sync::Arc;

use super::{Change, Deed, Unit, changing, contended};
use crate::audit::AuditEvent;
use crate::due::{listing, near};
use crate::error::Refusal;
use crate::session::{Read, done, identity_of, read};
use crate::step::{Load, Next, Step};
use crate::store::{Domain, Identity, Key};

pub(super) fn start(deed: Arc<Deed>, end: u64, next: Arc<Change>) -> Load<Unit> {
    let owner = Key::Identity(deed.target.clone());
    let (domain, now) = (Domain::Account(deed.target.clone()), deed.now);
    Load::new(
        domain,
        vec![owner.clone()],
        now,
        contended,
        move |rows, _| {
            let (row, identity) = match read(rows, &owner, identity_of) {
                Read::Held(held) => held,
                Read::Absent => return done(Err(Refusal::Missing)),
                Read::Unreadable => return done(Err(Refusal::Busy)),
            };
            match next(identity, rows) {
                Ok(Some(_)) => {}
                Ok(None) => return done(Ok(())),
                Err(refusal) => return done(Err(refusal)),
            }
            let (owner, next, since) = (owner.clone(), Arc::clone(&next), row.version());
            let next: Arc<Change> = Arc::new(move |identity: &Identity, rows: &_| {
                match read(rows, &owner, identity_of) {
                    Read::Held((row, _)) if row.version() == since => next(identity, rows),
                    _ => Err(Refusal::Busy),
                }
            });
            let deed = Arc::clone(&deed);
            let target = deed.target.clone();
            let then = move || {
                let (deed, next) = (Arc::clone(&deed), Arc::clone(&next));
                Step::Load(changing(deed, Some(AuditEvent::EndChanged), next, None))
            };
            Next::Load(listing(
                target,
                near(end),
                now,
                0,
                Arc::new(contended),
                Arc::new(then),
            ))
        },
    )
}
