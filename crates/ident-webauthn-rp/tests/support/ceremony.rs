use std::collections::BTreeMap;

use ident_base::{BrowserBinding, Digest, Slot, Store, UnixTime};
use ident_store_memory::MemStore;
use ident_webauthn_rp::{
    Allow, Assertion, AuthenticationCeremony, AuthenticationOptions, AuthenticationResponse,
    CoseAlgorithm, Credential, CredentialId, DisplayName, Error, Key, Record, Registered,
    RegistrationCeremony, RegistrationOptions, RegistrationResponse, RelyingParty, Requirement,
    ResidentKey, Timeout, TrustSource, UserEntity, UserHandle, UserName,
};
use sha2::{Digest as _, Sha256};

use crate::rig::{Fixed, NOW, USER, binding};

pub(crate) struct Registration<'a> {
    pub(crate) challenge: &'a [u8],
    pub(crate) client_data_json: &'a [u8],
    pub(crate) attestation_object: &'a [u8],
    pub(crate) requirement: Requirement,
    pub(crate) algorithms: &'a [CoseAlgorithm],
    pub(crate) raw_id: Option<&'a [u8]>,
    pub(crate) browsers: Option<(&'a BrowserBinding, &'a BrowserBinding)>,
    pub(crate) trust: &'a dyn TrustSource,
    pub(crate) now: u64,
}

pub(crate) struct Registering {
    pub(crate) result: Result<Registered, Error>,
    pub(crate) left: BTreeMap<Key, Record>,
    pub(crate) finished: bool,
}

pub(crate) fn attested_id(object: &[u8]) -> Vec<u8> {
    let marker = b"authData";
    let Some(at) = object.windows(marker.len()).position(|w| w == marker) else {
        return Vec::new();
    };
    let tail = object.get(at + marker.len()..).unwrap_or(&[]);
    let skip = match tail.first() {
        Some(0x58) => 2,
        Some(0x59) => 3,
        _ => return Vec::new(),
    };
    let body = tail.get(skip + 53..).unwrap_or(&[]);
    let len = body
        .get(..2)
        .and_then(|l| <[u8; 2]>::try_from(l).ok())
        .map_or(0, |l| usize::from(u16::from_be_bytes(l)));
    body.get(2..2 + len).unwrap_or(&[]).to_vec()
}

pub(crate) fn start_registration(
    store: &mut MemStore<Key, Record>,
    rp: &RelyingParty,
    options: &RegistrationOptions,
    browser: &BrowserBinding,
    now: UnixTime,
    ent: &mut Fixed,
) -> Result<(), &'static str> {
    let entity = UserEntity::new(
        UserHandle::from_stored(USER).map_err(|_| "handle")?,
        UserName::parse("ada").map_err(|_| "name")?,
        DisplayName::parse("Ada").map_err(|_| "display")?,
    );
    let (_, start) = rp
        .start_registration(&entity, &[], options, browser, now, ent)
        .map_err(|_| "start")?;
    store
        .apply(&start, now)
        .map_err(|_| "start")?
        .map_err(|_| "start")?;
    Ok(())
}

pub(crate) struct Finish<'a> {
    pub(crate) browser: &'a BrowserBinding,
    pub(crate) trust: &'a dyn TrustSource,
    pub(crate) now: UnixTime,
}

pub(crate) fn finish_registration(
    store: &mut MemStore<Key, Record>,
    rp: &RelyingParty,
    started: &Key,
    response: &RegistrationResponse,
    with: &Finish<'_>,
    ent: &mut Fixed,
) -> Result<Result<Registered, Error>, &'static str> {
    let now = with.now;
    let rows = store
        .load(core::slice::from_ref(started), now)
        .map_err(|_| "load")?;
    let Some(Slot::Row(row)) = rows.get(started) else {
        return Err("rows");
    };
    let state = RegistrationCeremony::from_row(row, |r| Some(r)).map_err(|_| "ceremony")?;
    let verdict = rp.finish_registration(state, response, with.browser, with.trust, now, ent);
    let receipt = store
        .apply(verdict.effect(), now)
        .map_err(|_| "apply")?
        .map_err(|_| "apply")?;
    verdict.settle(receipt).map_err(|_| "settle")
}

pub(crate) fn register(
    store: &mut MemStore<Key, Record>,
    rp: &RelyingParty,
    r: &Registration<'_>,
) -> Result<Registering, &'static str> {
    let now = UnixTime::new(r.now);
    let mut ent = Fixed(r.challenge.to_vec(), ident_testkit::seeded(1));
    let fixed = binding();
    let timeout = Timeout::from_secs(60).map_err(|_| "timeout")?;
    let options = r.algorithms.iter().fold(
        RegistrationOptions::new(r.requirement, ResidentKey::Preferred, timeout),
        |o, a| o.algorithm(*a),
    );
    let (started, finished) = r.browsers.unwrap_or((&fixed, &fixed));
    start_registration(store, rp, &options, started, now, &mut ent)?;
    let attested = attested_id(r.attestation_object);
    let raw_id = r.raw_id.unwrap_or(&attested);
    let response =
        match RegistrationResponse::new(raw_id, r.client_data_json, r.attestation_object, &[]) {
            Ok(response) => response,
            Err(result) => {
                return Ok(Registering {
                    result: Err(result),
                    left: store.contents(now),
                    finished: false,
                });
            }
        };
    let started = Key::Ceremony(Digest::from_bytes(Sha256::digest(r.challenge).into()));
    let with = Finish {
        browser: finished,
        trust: r.trust,
        now,
    };
    let result = finish_registration(store, rp, &started, &response, &with, &mut ent)?;
    Ok(Registering {
        result,
        left: store.contents(now),
        finished: true,
    })
}

pub(crate) struct Authentication<'a> {
    pub(crate) id: &'a CredentialId,
    pub(crate) user: &'a UserHandle,
    pub(crate) challenge: &'a [u8],
    pub(crate) client_data_json: &'a [u8],
    pub(crate) authenticator_data: &'a [u8],
    pub(crate) signature: &'a [u8],
}

pub(crate) fn authenticate(
    store: &mut MemStore<Key, Record>,
    rp: &RelyingParty,
    a: &Authentication<'_>,
) -> Result<Result<Assertion, Error>, &'static str> {
    let now = UnixTime::new(NOW);
    let seed = 100 + u64::from(a.challenge.first().copied().unwrap_or(0));
    let mut ent = Fixed(a.challenge.to_vec(), ident_testkit::seeded(seed));
    let options = AuthenticationOptions::new(
        Requirement::Preferred,
        Timeout::from_secs(60).map_err(|_| "timeout")?,
    );
    let (_, start) = rp
        .start_authentication(
            Allow::User {
                user: a.user,
                credentials: &[],
            },
            &options,
            &binding(),
            now,
            &mut ent,
        )
        .map_err(|_| "start")?;
    store
        .apply(&start, now)
        .map_err(|_| "start")?
        .map_err(|_| "start")?;
    let response = match AuthenticationResponse::new(
        a.id.as_bytes(),
        a.client_data_json,
        a.authenticator_data,
        a.signature,
        Some(a.user.as_bytes()),
    ) {
        Ok(response) => response,
        Err(e) => return Ok(Err(e)),
    };
    let started = Key::Ceremony(Digest::from_bytes(Sha256::digest(a.challenge).into()));
    finish_authentication(store, rp, &started, a.id, &response, &binding(), &mut ent)
}

pub(crate) fn finish_authentication(
    store: &mut MemStore<Key, Record>,
    rp: &RelyingParty,
    started: &Key,
    id: &CredentialId,
    response: &AuthenticationResponse,
    browser: &BrowserBinding,
    ent: &mut Fixed,
) -> Result<Result<Assertion, Error>, &'static str> {
    let now = UnixTime::new(NOW);
    let credential = Key::Credential(id.clone());
    let rows = store
        .load(&[started.clone(), credential.clone()], now)
        .map_err(|_| "load")?;
    let (Some(Slot::Row(c)), Some(Slot::Row(s))) = (rows.get(started), rows.get(&credential))
    else {
        return Err("rows");
    };
    let state = AuthenticationCeremony::from_row(c, |r| Some(r)).map_err(|_| "ceremony")?;
    let stored = Credential::from_row(s, |r| Some(r)).map_err(|_| "stored")?;
    let verdict = rp.finish_authentication(state, stored, response, browser, now, ent);
    let receipt = store
        .apply(verdict.effect(), now)
        .map_err(|_| "apply")?
        .map_err(|_| "apply")?;
    verdict.settle(receipt).map_err(|_| "settle")
}
