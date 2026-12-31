use ident_base::{Digest, Effect, Entropy, Row, Scope, Slot, Store, StoreKey, UnixTime};
use ident_store_memory::MemStore;
use ident_testkit::{Asserted, Authenticator};
use ident_webauthn_rp::{
    Allow, Assertion, AssertionVerification, AuthenticationCeremony, AuthenticationOptions,
    AuthenticationResponse, Counter, CreationOptions, Credential, CredentialId, DisplayName, Error,
    Key, Record, Registered, RegistrationCeremony, RegistrationOptions, RegistrationResponse,
    RequestOptions, Requirement, ResidentKey, Timeout, UserEntity, UserHandle, UserName,
};

#[cfg(feature = "serde")]
use ident_webauthn_rp::Transport;

use crate::rig;
use rig::{Fixed, ID, NOW, USER, Unknown, binding, client_data, device, rp, sha};

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum AppKey {
    Passkey(Key),
}

#[derive(Clone, Debug, PartialEq)]
enum AppRecord {
    Passkey(Record),
}

impl StoreKey for AppKey {
    fn scope(&self) -> Scope {
        let Self::Passkey(key) = self;
        key.scope()
    }
}

fn passkey(record: &AppRecord) -> Option<&Record> {
    let AppRecord::Passkey(record) = record;
    Some(record)
}

type Consumer = MemStore<AppKey, AppRecord>;

fn apply(
    store: &mut Consumer,
    effect: &Effect<AppKey, AppRecord>,
) -> Result<ident_base::Receipt, &'static str> {
    store
        .apply(effect, UnixTime::new(NOW))
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")
}

fn row<T>(
    store: &mut Consumer,
    key: &Key,
    narrow: impl Fn(&Row<AppRecord>) -> Result<Row<T>, Error>,
) -> Result<Row<T>, &'static str> {
    let key = AppKey::Passkey(key.clone());
    let rows = store
        .load(core::slice::from_ref(&key), UnixTime::new(NOW))
        .map_err(|_| "load")?;
    let Some(Slot::Row(found)) = rows.get(&key) else {
        return Err("row");
    };
    narrow(found).map_err(|_| "narrow")
}

type Flow<T> = Result<Result<T, Error>, &'static str>;

fn registration(
    store: &mut Consumer,
    mut ent: impl Entropy,
    (verification, resident): (Requirement, ResidentKey),
    respond: impl FnOnce(&CreationOptions) -> Flow<(Key, RegistrationResponse)>,
) -> Flow<Registered> {
    let now = UnixTime::new(NOW);
    let entity = UserEntity::new(
        UserHandle::from_stored(USER).map_err(|_| "handle")?,
        UserName::parse("ada").map_err(|_| "user")?,
        DisplayName::parse("Ada").map_err(|_| "display")?,
    );
    let options = RegistrationOptions::new(
        verification,
        resident,
        Timeout::from_secs(60).map_err(|_| "timeout")?,
    );
    let rp = rp()?;
    let (creation, start) = rp
        .start_registration(&entity, &[], &options, &binding(), now, &mut ent)
        .map_err(|_| "start")?;
    apply(
        store,
        &start
            .lift(AppKey::Passkey, AppRecord::Passkey)
            .map_err(|_| "lift")?,
    )?;
    let (started, response) = match respond(&creation)? {
        Ok(found) => found,
        Err(e) => return Ok(Err(e)),
    };
    let state = row(store, &started, |r| {
        RegistrationCeremony::from_row(r, passkey)
    })?;
    let verdict = rp
        .finish_registration(state, &response, &binding(), &Unknown, now, &mut ent)
        .lift(AppKey::Passkey, AppRecord::Passkey)
        .map_err(|_| "lift")?;
    let receipt = apply(store, verdict.effect())?;
    verdict.settle(receipt).map_err(|_| "settle")
}

fn authentication(
    store: &mut Consumer,
    mut ent: impl Entropy,
    allow: Allow<'_>,
    respond: impl FnOnce(&RequestOptions) -> Flow<([Key; 2], AuthenticationResponse)>,
) -> Flow<Assertion> {
    let now = UnixTime::new(NOW);
    let options = AuthenticationOptions::new(
        Requirement::Preferred,
        Timeout::from_secs(60).map_err(|_| "timeout")?,
    );
    let rp = rp()?;
    let (request, start) = rp
        .start_authentication(allow, &options, &binding(), now, &mut ent)
        .map_err(|_| "start")?;
    apply(
        store,
        &start
            .lift(AppKey::Passkey, AppRecord::Passkey)
            .map_err(|_| "lift")?,
    )?;
    let ([started, credential], response) = match respond(&request)? {
        Ok(found) => found,
        Err(e) => return Ok(Err(e)),
    };
    let state = row(store, &started, |r| {
        AuthenticationCeremony::from_row(r, passkey)
    })?;
    let stored = row(store, &credential, |r| Credential::from_row(r, passkey))?;
    let verdict = rp
        .finish_authentication(state, stored, &response, &binding(), now, &mut ent)
        .lift(AppKey::Passkey, AppRecord::Passkey)
        .map_err(|_| "lift")?;
    let receipt = apply(store, verdict.effect())?;
    verdict.settle(receipt).map_err(|_| "settle")
}

#[cfg(feature = "serde")]
fn located(response: AuthenticationResponse) -> ([Key; 2], AuthenticationResponse) {
    let found = response.locate();
    let keys = [found.ceremony().clone(), found.credential().clone()];
    (keys, response)
}

fn register(
    store: &mut Consumer,
    who: &Authenticator,
    challenge: &[u8],
    flip: Option<usize>,
) -> Flow<()> {
    let ent = Fixed(challenge.to_vec(), ident_testkit::seeded(1));
    let asked = (Requirement::Preferred, ResidentKey::Preferred);
    let made = registration(store, ent, asked, |_| {
        let made = who.create(challenge, true);
        let (mut json, object) = (made.client_data, made.attestation_object);
        if let Some(b) = flip.and_then(|at| json.get_mut(at)) {
            *b ^= 1;
        }
        let started = Key::Ceremony(Digest::from_bytes(sha(challenge)));
        Ok(RegistrationResponse::new(ID, &json, &object, &[]).map(|r| (started, r)))
    })?;
    Ok(made.map(|_| ()))
}

fn login(
    store: &mut Consumer,
    who: &mut Authenticator,
    challenge: &[u8],
    flip: Option<(usize, usize)>,
) -> Flow<Assertion> {
    let seed = 100 + u64::from(challenge.first().copied().unwrap_or(0));
    let ent = Fixed(challenge.to_vec(), ident_testkit::seeded(seed));
    let user = UserHandle::from_stored(USER).map_err(|_| "handle")?;
    let allow = Allow::User {
        user: &user,
        credentials: &[],
    };
    authentication(store, ent, allow, |_| {
        let mut parts = parts(who.get(challenge, true));
        if let Some(b) = flip.and_then(|(part, at)| parts.get_mut(part)?.get_mut(at)) {
            *b ^= 1;
        }
        let [json, data, signature] = parts;
        let keys = [
            Key::Ceremony(Digest::from_bytes(sha(challenge))),
            Key::Credential(CredentialId::from_bytes(ID).map_err(|_| "id")?),
        ];
        Ok(
            AuthenticationResponse::new(ID, &json, &data, &signature, Some(USER))
                .map(|r| (keys, r)),
        )
    })
}

fn parts(said: Asserted) -> [Vec<u8>; 3] {
    [said.client_data, said.authenticator_data, said.signature]
}

fn enrolled() -> Result<(Consumer, Authenticator), &'static str> {
    let (mut store, authenticator) = (Consumer::default(), device(0));
    assert_eq!(
        register(&mut store, &authenticator, &[1; 32], None),
        Ok(Ok(()))
    );
    Ok((store, authenticator))
}

#[cfg(feature = "serde")]
fn seen(done: Flow<Assertion>) -> Option<(Counter, Vec<u8>)> {
    done.ok()
        .and_then(Result::ok)
        .map(|a| (a.counter(), a.user().as_bytes().to_vec()))
}

#[test]
fn a_registered_credential_authenticates_with_an_advancing_counter() -> Result<(), &'static str> {
    let (mut store, mut authenticator) = enrolled()?;
    for round in 1..=3u8 {
        let done = login(&mut store, &mut authenticator, &[10 + round; 32], None);
        let counter = done
            .ok()
            .and_then(Result::ok)
            .map(|a| (a.counter(), a.user_verification()));
        assert_eq!(
            counter,
            Some((
                Counter::Advanced(u32::from(round)),
                AssertionVerification::Verified
            )),
            "round {round}"
        );
    }
    Ok(())
}

#[test]
fn any_one_byte_change_to_a_response_fails() {
    let authenticator = device(0);
    let length = client_data("webauthn.create", &[1; 32]).len();
    for at in 0..length {
        let mut store = Consumer::default();
        let done = register(&mut store, &authenticator, &[1; 32], Some(at));
        assert!(
            matches!(done, Ok(Err(_))),
            "registration byte {at}: {done:?}"
        );
    }
    let mut store = Consumer::default();
    assert_eq!(
        register(&mut store, &authenticator, &[1; 32], None),
        Ok(Ok(()))
    );
    let signed = parts(device(0).get(&[2; 32], true));
    for (part, size) in signed.iter().map(Vec::len).enumerate() {
        for at in 0..size {
            let mut copy = store.clone();
            let mut again = device(0);
            let done = login(&mut copy, &mut again, &[2; 32], Some((part, at)));
            assert!(
                matches!(done, Ok(Err(_))),
                "part {part} byte {at}: {done:?}"
            );
        }
    }
}

#[cfg(feature = "serde")]
fn login_as_json(
    store: &mut Consumer,
    who: &mut Authenticator,
    challenge: &[u8],
) -> Flow<Assertion> {
    let ent = Fixed(challenge.to_vec(), ident_testkit::seeded(200));
    authentication(store, ent, Allow::Discoverable, |_| {
        let [json, data, signature] = parts(who.get(challenge, true));
        let [id, json, data, signature, user] = [
            ID,
            json.as_slice(),
            data.as_slice(),
            signature.as_slice(),
            USER,
        ]
        .map(ident_base::b64url_encode);
        let body = format!(
            r#"{{"authenticatorAttachment":"platform","id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{json}","authenticatorData":"{data}","signature":"{signature}","userHandle":"{user}"}},"clientExtensionResults":{{}}}}"#
        );
        let response = serde_json::from_str::<AuthenticationResponse>(&body).map_err(|_| "read")?;
        Ok(Ok(located(response)))
    })
}

#[cfg(feature = "serde")]
#[test]
fn a_response_carried_as_json_authenticates() -> Result<(), &'static str> {
    let (mut store, mut authenticator) = enrolled()?;
    let done = login_as_json(&mut store, &mut authenticator, &[21; 32]);
    assert_eq!(seen(done), Some((Counter::Advanced(1), USER.to_vec())));
    Ok(())
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct Written {
    challenge: String,
}

#[cfg(feature = "serde")]
fn login_from_written_options(store: &mut Consumer, who: &mut Authenticator) -> Flow<Assertion> {
    let ent = ident_testkit::seeded(300);
    authentication(store, ent, Allow::Discoverable, |request| {
        let text = serde_json::to_string(request).map_err(|_| "write")?;
        let written = serde_json::from_str::<Written>(&text).map_err(|_| "read")?;
        let challenge = ident_base::b64url_decode(&written.challenge).map_err(|_| "challenge")?;
        let [json, data, signature] = parts(who.get(&challenge, true));
        let response = AuthenticationResponse::new(ID, &json, &data, &signature, Some(USER))
            .map_err(|_| "response")?;
        Ok(Ok(located(response)))
    })
}

#[cfg(feature = "serde")]
#[test]
fn a_login_started_from_the_written_options_authenticates() -> Result<(), &'static str> {
    let (mut store, mut authenticator) = enrolled()?;
    let done = login_from_written_options(&mut store, &mut authenticator);
    assert_eq!(seen(done), Some((Counter::Advanced(1), USER.to_vec())));
    Ok(())
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct Holder {
    id: String,
}

#[cfg(feature = "serde")]
#[derive(serde::Deserialize)]
struct Creation {
    rp: Holder,
    user: Holder,
    challenge: String,
}

#[cfg(feature = "serde")]
type Made = (Vec<u8>, Vec<Transport>);

#[cfg(feature = "serde")]
fn register_as_json(store: &mut Consumer, who: &Authenticator) -> Flow<Made> {
    let mut user = Vec::new();
    let asked = (Requirement::Required, ResidentKey::Required);
    let made = registration(store, ident_testkit::seeded(400), asked, |creation| {
        let text = serde_json::to_string(creation).map_err(|_| "write")?;
        let written = serde_json::from_str::<Creation>(&text).map_err(|_| "read")?;
        if written.rp.id != "example.org" {
            return Err("rp id");
        }
        user = ident_base::b64url_decode(&written.user.id).map_err(|_| "user id")?;
        let challenge = ident_base::b64url_decode(&written.challenge).map_err(|_| "challenge")?;
        let made = who.create(&challenge, true);
        let (json, object) = (made.client_data, made.attestation_object);
        let [id, json, object] =
            [ID, json.as_slice(), object.as_slice()].map(ident_base::b64url_encode);
        let body = format!(
            r#"{{"authenticatorAttachment":"platform","id":"{id}","rawId":"{id}","type":"public-key","response":{{"clientDataJSON":"{json}","attestationObject":"{object}","transports":["hybrid","internal"],"publicKeyAlgorithm":-7}},"clientExtensionResults":{{}}}}"#
        );
        let response =
            serde_json::from_str::<RegistrationResponse>(&body).map_err(|_| "response")?;
        Ok(Ok((response.locate(), response)))
    })?;
    Ok(made.map(|made| (user, made.credential().transports().to_vec())))
}

#[cfg(feature = "serde")]
#[test]
fn a_registration_carried_as_json_both_ways_authenticates() -> Result<(), &'static str> {
    let (mut store, mut authenticator) = (Consumer::default(), device(0));
    assert_eq!(
        register_as_json(&mut store, &authenticator),
        Ok(Ok((
            USER.to_vec(),
            vec![Transport::Hybrid, Transport::Internal]
        )))
    );
    let done = login_as_json(&mut store, &mut authenticator, &[22; 32]);
    assert_eq!(seen(done), Some((Counter::Advanced(1), USER.to_vec())));
    Ok(())
}
