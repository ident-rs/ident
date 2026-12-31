use std::sync::Arc;

use ident_base::{BrowserBinding, Digest, Effect, Entropy, Pending, Rows, Slot, UnixTime};
use ident_webauthn_rp::{
    Allow, Assertion, AssertionVerification, AuthenticationCeremony, AuthenticationOptions,
    AuthenticationResponse, CounterPolicy, Credential, CredentialId, DisplayName, RelyingParty,
    RequestOptions, Requirement, Timeout,
};

use crate::account::passkeys_of;
use crate::bounds::SessionBounds;
use crate::config::{Config, Core};
use crate::error::Refusal;
use crate::names::{AccountId, BrowserName};
use crate::session::{
    Caller, Entrance, LoggedIn, Method, Opener, Read, attempts_key, begin, done, finished, read,
    renew,
};
use crate::step::{Load, Next, Outcome, Signal, Step};
use crate::store::{Domain, Key, Made, Record, Row};
use crate::token::{BrowserToken, SessionToken};

pub(crate) const PASSKEY_CEREMONY_SECS: u32 = 300;

type Login = Result<LoggedIn, Refusal>;

#[derive(Debug)]
pub struct PasskeyChallenge(RequestOptions);

impl PasskeyChallenge {
    pub const fn options(&self) -> &RequestOptions {
        &self.0
    }
}

struct Proof {
    rp: RelyingParty,
    response: AuthenticationResponse,
    binding: BrowserBinding,
    ceremony: Key,
    credential: Key,
    caller: Option<Caller>,
    name: Option<BrowserName>,
    bounds: SessionBounds,
    now: UnixTime,
}

impl Core {
    pub fn passkey_start(
        &self,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Result<PasskeyChallenge, Refusal>> {
        let Some(rp) = relying_party(self.config()) else {
            return Step::Done(finished(Err(Refusal::Busy)));
        };
        let binding = browser.binding();
        let slot = Key::Passkey(ident_webauthn_rp::Key::Ceremony(binding.digest()));
        Step::Load(Load::new(
            Domain::Passkeys,
            vec![slot.clone()],
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, mut e| {
                if !matches!(rows.get(&slot), Some(Slot::Absent)) {
                    return done(Err(Refusal::Busy));
                }
                match started(&rp, &binding, &slot, now, &mut e) {
                    Some((options, effect)) => Next::commit(Domain::Passkeys, effect, move || {
                        Step::Done(finished(Ok(PasskeyChallenge(options))))
                    }),
                    None => done(Err(Refusal::Busy)),
                }
            },
        ))
    }

    pub fn login_passkey(
        &self,
        response: AuthenticationResponse,
        browser: &BrowserToken,
        name: Option<BrowserName>,
        now: UnixTime,
    ) -> Step<Login> {
        self.passkey_proof(response, browser, now, None, name)
    }

    pub fn step_up_passkey(
        &self,
        token: &SessionToken,
        response: AuthenticationResponse,
        browser: &BrowserToken,
        now: UnixTime,
    ) -> Step<Login> {
        let caller = Caller::of(token, self.config().sessions());
        self.passkey_proof(response, browser, now, Some(caller), None)
    }

    fn passkey_proof(
        &self,
        response: AuthenticationResponse,
        browser: &BrowserToken,
        now: UnixTime,
        caller: Option<Caller>,
        name: Option<BrowserName>,
    ) -> Step<Login> {
        let Some(rp) = relying_party(self.config()) else {
            return Step::Done(finished(Err(Refusal::Busy)));
        };
        let lookup = response.locate();
        let proof = Arc::new(Proof {
            rp,
            ceremony: Key::Passkey(lookup.ceremony().clone()),
            credential: Key::Passkey(lookup.credential().clone()),
            response,
            binding: browser.binding(),
            caller,
            name,
            bounds: self.config().sessions(),
            now,
        });
        let keys = vec![proof.ceremony.clone(), proof.credential.clone()];
        Step::Load(Load::new(
            Domain::Passkeys,
            keys,
            now,
            || finished(Err(Refusal::Busy)),
            move |rows, e| proving(&proof, rows, e),
        ))
    }
}

pub(crate) fn relying_party(config: &Config) -> Option<RelyingParty> {
    let name = DisplayName::parse(config.service().as_str()).ok()?;
    RelyingParty::builder(
        config.rp().clone(),
        name,
        config.origin().clone(),
        CounterPolicy::Reject,
    )
    .build()
    .ok()
}

pub(crate) fn lifted(effect: ident_webauthn_rp::Effect) -> Option<Effect<Key, Record>> {
    effect
        .lift(Key::Passkey, |r| Record::from_row(Row::Passkey(r)))
        .ok()
}

fn started(
    rp: &RelyingParty,
    binding: &BrowserBinding,
    slot: &Key,
    now: UnixTime,
    mut e: &mut dyn Entropy,
) -> Option<(RequestOptions, Effect<Key, Record>)> {
    let options = AuthenticationOptions::new(
        Requirement::Required,
        Timeout::from_secs(PASSKEY_CEREMONY_SECS).ok()?,
    );
    let (request, effect) = rp
        .start_authentication(Allow::Discoverable, &options, binding, now, &mut e)
        .ok()?;
    let guard = Effect::builder(&mut e)
        .expect_absent(slot.clone())
        .build()
        .ok()?;
    Some((request, lifted(effect)?.merge(guard).ok()?))
}

pub(crate) const fn passkey_of(row: &Row) -> Option<&ident_webauthn_rp::Record> {
    match row {
        Row::Passkey(record) => Some(record),
        _ => None,
    }
}

fn rejected() -> Outcome<Login> {
    Outcome::new(Err(Refusal::Rejected), Vec::new(), vec![Signal::Refused])
}

fn refused(refusal: Refusal) -> Outcome<Login> {
    match refusal {
        Refusal::Rejected => rejected(),
        other => finished(Err(other)),
    }
}

fn proving(proof: &Proof, rows: &Rows<Key, Record>, e: &mut dyn Entropy) -> Next<Login> {
    let ceremony = read(rows, &proof.ceremony, passkey_of);
    let credential = read(rows, &proof.credential, passkey_of);
    match (ceremony, credential) {
        (Read::Unreadable, _) | (_, Read::Unreadable) => done(Err(Refusal::Busy)),
        (Read::Absent, _) => Next::Done(rejected()),
        (Read::Held((seen, _)), Read::Absent) => unknown(proof, seen, e),
        (Read::Held((ceremony, _)), Read::Held((credential, _))) => {
            finishing(proof, ceremony, credential, e)
        }
    }
}

fn unknown(
    proof: &Proof,
    ceremony: &ident_base::Row<Record>,
    mut e: &mut dyn Entropy,
) -> Next<Login> {
    let Ok(_) = AuthenticationCeremony::from_row(ceremony, |r| passkey_of(r.row())) else {
        return done(Err(Refusal::Busy));
    };
    let effect = Effect::builder(&mut e)
        .delete(proof.ceremony.clone(), ceremony)
        .expect_absent(proof.credential.clone())
        .build();
    match effect {
        Ok(effect) => Next::commit(Domain::Passkeys, effect, || Step::Done(rejected())),
        Err(_) => done(Err(Refusal::Busy)),
    }
}

fn finishing(
    proof: &Proof,
    ceremony: &ident_base::Row<Record>,
    credential: &ident_base::Row<Record>,
    mut e: &mut dyn Entropy,
) -> Next<Login> {
    let (Ok(state), Ok(stored)) = (
        AuthenticationCeremony::from_row(ceremony, |r| passkey_of(r.row())),
        Credential::from_row(credential, |r| passkey_of(r.row())),
    ) else {
        return done(Err(Refusal::Busy));
    };
    let verdict = proof.rp.finish_authentication(
        state,
        stored,
        &proof.response,
        &proof.binding,
        proof.now,
        &mut e,
    );
    let Ok(verdict) = verdict.lift(Key::Passkey, |r| Record::from_row(Row::Passkey(r))) else {
        return done(Err(Refusal::Busy));
    };
    let name = proof.name.clone();
    let (caller, bounds) = (proof.caller.clone(), proof.bounds);
    let (browser, now) = (proof.binding.digest(), proof.now);
    if verdict
        .effect()
        .guards()
        .any(|guard| **guard.key() == proof.credential)
    {
        return Next::hold(Domain::Passkeys, verdict, move |settled| {
            proven(settled, caller, browser, name, bounds, now)
        });
    }
    let guard = Effect::builder(&mut e)
        .expect(proof.credential.clone(), credential)
        .build();
    match guard.and_then(|guard| verdict.join(Pending::new((), guard))) {
        Ok(joined) => Next::hold(Domain::Passkeys, joined, move |(settled, ())| {
            proven(settled, caller, browser, name, bounds, now)
        }),
        Err(_) => done(Err(Refusal::Busy)),
    }
}

fn proven(
    settled: Result<Assertion, ident_webauthn_rp::Error>,
    caller: Option<Caller>,
    browser: Digest,
    name: Option<BrowserName>,
    bounds: SessionBounds,
    now: UnixTime,
) -> Step<Login> {
    let named = settled
        .ok()
        .filter(|assertion| {
            matches!(
                assertion.user_verification(),
                AssertionVerification::Verified
            )
        })
        .and_then(|assertion| {
            let bytes = <[u8; 16]>::try_from(assertion.user().as_bytes()).ok()?;
            Some((
                AccountId::from_bytes(bytes),
                assertion.credential_id().clone(),
            ))
        });
    match named {
        Some((account, _)) if caller.as_ref().is_some_and(|own| own.account != account) => {
            Step::Done(rejected())
        }
        Some((account, credential)) => Step::Load(account_step(
            account, credential, caller, browser, name, bounds, now,
        )),
        None => Step::Done(rejected()),
    }
}

pub(crate) fn account_step(
    account: AccountId,
    credential: CredentialId,
    caller: Option<Caller>,
    browser: Digest,
    name: Option<BrowserName>,
    bounds: SessionBounds,
    now: UnixTime,
) -> Load<Login> {
    let mut keys = vec![
        Key::Identity(account.clone()),
        Key::PasskeysOf(account.clone()),
        Key::Sessions(account.clone()),
        Key::AuditHead(account.clone()),
        Key::Untold(account.clone()),
        attempts_key(&account),
    ];
    match &caller {
        Some(own) => keys.insert(0, own.row.clone()),
        None => keys.push(Key::Browsers(account.clone())),
    }
    Load::new(
        Domain::Account(account.clone()),
        keys,
        now,
        || finished(Err(Refusal::Busy)),
        move |rows, mut e| {
            let listed = Key::PasskeysOf(account.clone());
            let seen = match read(rows, &listed, passkeys_of) {
                Read::Held((seen, entries))
                    if entries.iter().any(|entry| entry.id == credential) =>
                {
                    seen
                }
                Read::Unreadable => return done(Err(Refusal::Busy)),
                _ => return Next::Done(rejected()),
            };
            let begun = match &caller {
                None => {
                    let made = Made {
                        opener: Opener::Passkey(credential.clone()),
                        browser: name.clone(),
                    };
                    let entrance = Entrance {
                        account: &account,
                        made,
                        browser,
                        bounds: &bounds,
                        now,
                    };
                    begin(rows, entrance, &mut e, |login, told| (login, told))
                }
                Some(own) => renew(rows, own, Method::Passkey, now, &mut e, |login, told| {
                    (login, told)
                }),
            };
            let pending = match begun {
                Ok(pending) => pending,
                Err(refusal) => return Next::Done(refused(refusal)),
            };
            let guard = Effect::builder(&mut e).expect(listed, seen).build();
            match guard.and_then(|guard| pending.join(Pending::new((), guard))) {
                Ok(joined) => {
                    let domain = Domain::Account(account.clone());
                    Next::hold(domain, joined, |((login, told), ())| {
                        Step::Done(Outcome::new(
                            Ok(login),
                            told,
                            vec![Signal::Login(Method::Passkey)],
                        ))
                    })
                }
                Err(_) => done(Err(Refusal::Busy)),
            }
        },
    )
}

#[cfg(test)]
pub(crate) mod tests;
