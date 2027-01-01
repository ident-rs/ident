use std::sync::{Arc, Mutex};

use ident_base::{BrowserBinding, Effect, Entropy, Rows, Slot, UnixTime};
use ident_webauthn_rp::{
    CoseAlgorithm, CreationOptions, CredentialDescriptor, CredentialId, DisplayName, Registered,
    RegistrationCeremony, RegistrationOptions, RegistrationResponse, RelyingParty, Requirement,
    ResidentKey, Timeout, TrustDecision, TrustQuery, TrustSource, UserEntity, UserHandle, UserName,
};

use super::grant::{Grant, granted, unreserving};
use super::{Completed, Older, Opener, PasskeyOffer, Seen, link_holds, open_list, opener};
use crate::MAX_PASSKEYS;
use crate::account::step_key;
use crate::audit::AuditEvent;
use crate::config::Core;
use crate::error::Refusal;
use crate::names::{AccountId, CredentialLabel};
use crate::passkey::{PASSKEY_CEREMONY_SECS, lifted, passkey_of, relying_party};
use crate::session::{Method, Read, done, finished, read};
use crate::step::{Load, Next, Outcome, Step};
use crate::store::{Domain, Identity, Key, PasskeyEntry, Record, Row};
use crate::token::{BrowserToken, EnrolToken};

pub(super) type Offered = Result<PasskeyOffer, Refusal>;

impl Core {
    pub fn enrol_passkey_start(
        &self,
        enrol: &EnrolToken,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Offered> {
        let Some(rp) = relying_party(self.config()) else {
            return Step::Done(finished(Err(Refusal::Busy)));
        };
        let ask = Arc::new(Ask {
            seen: Seen::of(enrol, self.config().sessions()),
            account: enrol.account().clone(),
            rp,
            binding: browser.binding(),
            now,
        });
        Step::Load(offering(&ask, Vec::new()))
    }

    pub fn enrol_passkey_finish(
        &self,
        enrol: &EnrolToken,
        response: RegistrationResponse,
        label: CredentialLabel,
        older: Older,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Completed> {
        let Some(rp) = relying_party(self.config()) else {
            return Step::Done(finished(Err(Refusal::Busy)));
        };
        let plan = Arc::new(Plan {
            seen: Seen::of(enrol, self.config().sessions()),
            account: enrol.account().clone(),
            label,
            older,
            binding: browser.binding(),
            now,
        });
        let proof = Arc::new(Completion {
            rp,
            ceremony: Key::Passkey(response.locate()),
            credential: Key::Passkey(ident_webauthn_rp::Key::Credential(response.id().clone())),
            response,
            plan,
        });
        Step::Load(foreseeing(&proof, Vec::new()))
    }
}

struct Ask {
    seen: Seen,
    account: AccountId,
    rp: RelyingParty,
    binding: BrowserBinding,
    now: UnixTime,
}

fn offering(ask: &Arc<Ask>, more: Vec<Key>) -> Load<Offered> {
    let mut keys = ask.seen.keys();
    keys.extend(more);
    let (now, ask) = (ask.now, Arc::clone(ask));
    Load::new(
        Domain::Account(ask.account.clone()),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, _| asking(rows, &ask),
    )
}

fn asking(rows: &Rows<Key, Record>, ask: &Arc<Ask>) -> Next<Offered> {
    let (open, (_, entries)) = match open_list(rows, &ask.seen, &ask.binding, ask.now) {
        Ok(open) => open,
        Err(refusal) => return done(Err(refusal)),
    };
    if entries.len() >= MAX_PASSKEYS && !open.recovers(ask.now) {
        return done(Err(Refusal::Full));
    }
    match opener(rows, &open, &ask.account, &ask.seen, ask.now) {
        Ok(Opener::Holds(_)) => {}
        Ok(Opener::Unread(keys)) => return Next::Load(offering(ask, keys)),
        Err(refusal) => return done(Err(refusal)),
    }
    match link_holds(rows, &open, &ask.account, ask.now) {
        Ok(keys) if keys.is_empty() => {}
        Ok(keys) => return Next::Load(offering(ask, keys)),
        Err(refusal) => return done(Err(refusal)),
    }
    let (_, identity) = open.identity;
    let Some(entity) = entity_of(&ask.account, identity) else {
        return done(Err(Refusal::Busy));
    };
    let ceremony = Ceremony {
        slot: Key::Passkey(ident_webauthn_rp::Key::Ceremony(ask.binding.digest())),
        rp: ask.rp.clone(),
        entity,
        exclude: entries
            .iter()
            .map(|entry| CredentialDescriptor::new(entry.id.clone(), &[]))
            .collect(),
        binding: ask.binding,
        now: ask.now,
    };
    Next::Load(Load::new(
        Domain::Passkeys,
        vec![ceremony.slot.clone()],
        ask.now,
        || finished(Err(Refusal::Busy)),
        move |rows, e| registering(rows, &ceremony, e),
    ))
}

fn entity_of(account: &AccountId, identity: &Identity) -> Option<UserEntity> {
    Some(UserEntity::new(
        UserHandle::from_stored(account.as_bytes()).ok()?,
        UserName::parse(identity.username.as_str()).ok()?,
        DisplayName::parse(identity.name.as_str()).ok()?,
    ))
}

struct Ceremony {
    slot: Key,
    rp: RelyingParty,
    entity: UserEntity,
    exclude: Vec<CredentialDescriptor>,
    binding: BrowserBinding,
    now: UnixTime,
}

fn registering(
    rows: &Rows<Key, Record>,
    ceremony: &Ceremony,
    e: &mut dyn Entropy,
) -> Next<Offered> {
    if !matches!(rows.get(&ceremony.slot), Some(Slot::Absent)) {
        return done(Err(Refusal::Busy));
    }
    match registered(ceremony, e) {
        Some((options, effect)) => Next::commit(Domain::Passkeys, effect, move || {
            Step::Done(finished(Ok(PasskeyOffer(options))))
        }),
        None => done(Err(Refusal::Busy)),
    }
}

fn registered(
    ceremony: &Ceremony,
    mut e: &mut dyn Entropy,
) -> Option<(CreationOptions, Effect<Key, Record>)> {
    let options = RegistrationOptions::new(
        Requirement::Required,
        ResidentKey::Required,
        Timeout::from_secs(PASSKEY_CEREMONY_SECS).ok()?,
    )
    .algorithm(CoseAlgorithm::Es256)
    .algorithm(CoseAlgorithm::Rs256);
    let (creation, effect) = ceremony
        .rp
        .start_registration(
            &ceremony.entity,
            &ceremony.exclude,
            &options,
            &ceremony.binding,
            ceremony.now,
            &mut e,
        )
        .ok()?;
    let guard = Effect::builder(&mut e)
        .expect_absent(ceremony.slot.clone())
        .build()
        .ok()?;
    Some((creation, lifted(effect)?.merge(guard).ok()?))
}

pub(super) struct Plan {
    pub(super) seen: Seen,
    pub(super) account: AccountId,
    pub(super) label: CredentialLabel,
    pub(super) older: Older,
    pub(super) binding: BrowserBinding,
    pub(super) now: UnixTime,
}

struct Completion {
    rp: RelyingParty,
    response: RegistrationResponse,
    ceremony: Key,
    credential: Key,
    plan: Arc<Plan>,
}

struct Unattested;

impl TrustSource for Unattested {
    fn decide(&self, _: &TrustQuery<'_>) -> TrustDecision<'_> {
        TrustDecision::Unknown
    }
}

fn rejected() -> Outcome<Completed> {
    finished(Err(Refusal::Rejected))
}

struct Foreseen {
    refusal: Option<Refusal>,
    next: Mutex<Option<Next<Completed>>>,
    more: Vec<Key>,
}

fn foreseeing(proof: &Arc<Completion>, more: Vec<Key>) -> Load<Completed> {
    let (mine, keys) = (Arc::clone(proof), more.clone());
    on_account(&proof.plan, more, move |rows, e| {
        let again = |keys| foreseeing(&mine, keys);
        let next = sealed(&mine.plan, mine.response.id(), rows, again, e);
        let refusal = match &next {
            Next::Load(_) => return next,
            Next::Done(outcome) => outcome.verdict().as_ref().err().copied(),
            Next::Fetch(..) | Next::Hash(..) | Next::Hold(..) => None,
        };
        let foreseen = Foreseen {
            refusal,
            next: Mutex::new(Some(next)),
            more: keys.clone(),
        };
        Next::Load(reserving(&mine, Arc::new(foreseen)))
    })
}

fn reserving(proof: &Arc<Completion>, foreseen: Arc<Foreseen>) -> Load<Completed> {
    let proof = Arc::clone(proof);
    Load::new(
        Domain::Passkeys,
        vec![proof.ceremony.clone(), proof.credential.clone()],
        proof.plan.now,
        || finished(Err(Refusal::Busy)),
        move |rows, e| completing(&proof, &foreseen, rows, e),
    )
}

fn completing(
    proof: &Completion,
    foreseen: &Arc<Foreseen>,
    rows: &Rows<Key, Record>,
    e: &mut dyn Entropy,
) -> Next<Completed> {
    let ceremony = read(rows, &proof.ceremony, passkey_of);
    let credential = read(rows, &proof.credential, passkey_of);
    match (ceremony, credential) {
        (Read::Unreadable, _) | (_, Read::Unreadable) => done(Err(Refusal::Busy)),
        (Read::Absent, _) => Next::Done(rejected()),
        (Read::Held((ceremony, _)), Read::Absent) => closing(proof, foreseen, ceremony, e),
        (Read::Held(_), Read::Held(_)) => Next::Done(rejected()),
    }
}

fn closing(
    proof: &Completion,
    foreseen: &Arc<Foreseen>,
    ceremony: &ident_base::Row<Record>,
    mut e: &mut dyn Entropy,
) -> Next<Completed> {
    let Ok(state) = RegistrationCeremony::from_row(ceremony, |r| passkey_of(r.row())) else {
        return done(Err(Refusal::Busy));
    };
    let verdict = proof.rp.finish_registration(
        state,
        &proof.response,
        &proof.plan.binding,
        &Unattested,
        proof.plan.now,
        &mut e,
    );
    let Ok(verdict) = verdict.lift(Key::Passkey, |r| Record::from_row(Row::Passkey(r))) else {
        return done(Err(Refusal::Busy));
    };
    let accepted = verdict.effect().puts().any(|(key, record, _)| {
        *key == proof.credential && reserved_for(record.row(), &proof.plan.account)
    });
    let refusal = if accepted {
        foreseen.refusal
    } else {
        Some(Refusal::Rejected)
    };
    if let Some(refusal) = refusal {
        let spent = Effect::builder(&mut e)
            .delete(proof.ceremony.clone(), ceremony)
            .expect_absent(proof.credential.clone())
            .build();
        return match spent {
            Ok(effect) => Next::commit(Domain::Passkeys, effect, move || {
                Step::Done(finished(Err(refusal)))
            }),
            Err(_) => done(Err(Refusal::Busy)),
        };
    }
    let (plan, foreseen) = (Arc::clone(&proof.plan), Arc::clone(foreseen));
    Next::hold(Domain::Passkeys, verdict, move |settled| {
        credited(settled, &plan, &foreseen)
    })
}

fn reserved_for(row: &Row, account: &AccountId) -> bool {
    matches!(
        row,
        Row::Passkey(ident_webauthn_rp::Record::Credential(credential))
            if credential.user().as_bytes() == account.as_bytes()
    )
}

fn credited(
    settled: Result<Registered, ident_webauthn_rp::Error>,
    plan: &Arc<Plan>,
    foreseen: &Foreseen,
) -> Step<Completed> {
    let Ok(registered) = settled else {
        return Step::Done(rejected());
    };
    let credential = registered.credential().id().clone();
    let load = sealing(plan, credential, foreseen.more.clone());
    match foreseen.next.lock().ok().and_then(|mut next| next.take()) {
        Some(next) => load.advance(next),
        None => Step::Load(load),
    }
}

pub(super) fn sealing(
    plan: &Arc<Plan>,
    credential: CredentialId,
    more: Vec<Key>,
) -> Load<Completed> {
    let (mine, id, now) = (Arc::clone(plan), credential.clone(), plan.now);
    on_account(plan, more, move |rows, e| {
        let again = |keys| sealing(&mine, id.clone(), keys);
        sealed(&mine, &id, rows, again, e)
    })
    .undoing(move |outcome| match outcome.verdict() {
        Err(refusal) => {
            let refusal = *refusal;
            let end = Arc::new(move || finished(Err(refusal)));
            Step::Load(unreserving(vec![credential.clone()], now, end))
        }
        Ok(_) => Step::Done(outcome),
    })
}

fn on_account(
    plan: &Plan,
    more: Vec<Key>,
    decide: impl Fn(&Rows<Key, Record>, &mut dyn Entropy) -> Next<Completed> + Send + Sync + 'static,
) -> Load<Completed> {
    let account = plan.account.clone();
    let mut keys = plan.seen.keys();
    keys.extend([
        Key::Browsers(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account.clone()),
    ]);
    keys.extend(more);
    let busy = || finished(Err(Refusal::Busy));
    Load::new(Domain::Account(account), keys, plan.now, busy, decide)
}

fn sealed(
    plan: &Arc<Plan>,
    credential: &CredentialId,
    rows: &Rows<Key, Record>,
    again: impl FnOnce(Vec<Key>) -> Load<Completed>,
    e: &mut dyn Entropy,
) -> Next<Completed> {
    let opened = open_list(rows, &plan.seen, &plan.binding, plan.now);
    let (open, (listed, entries)) = match opened {
        Ok(opened) => opened,
        Err(refusal) => return done(Err(refusal)),
    };
    let removes = open.removes(plan.older, plan.now);
    if entries.len() >= MAX_PASSKEYS && !removes {
        return done(Err(Refusal::Full));
    }
    let mut listing = if removes {
        Vec::new()
    } else {
        entries.to_vec()
    };
    listing.push(PasskeyEntry {
        id: credential.clone(),
        label: plan.label.clone(),
        added: plan.now.secs(),
    });
    let listing = Record::from_row(Row::PasskeysOf(listing));
    let list = plan.seen.listed.clone();
    let grant = Grant {
        seen: &plan.seen,
        account: &plan.account,
        now: plan.now,
        method: Method::Passkey,
        added: AuditEvent::PasskeyAdded,
        older: plan.older,
        beside: vec![Key::Pair(plan.account.clone()), step_key(&plan.account)],
    };
    granted(
        &grant,
        &open,
        rows,
        |builder, _| {
            Ok(match listed {
                Some(listed_row) => builder.update(list, listed_row, listing, None),
                None => builder.create(list, listing, None),
            })
        },
        again,
        e,
    )
}
