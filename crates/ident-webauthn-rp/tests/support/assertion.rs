use std::collections::BTreeMap;

use ident_base::{Effect, Store, UnixTime};
use ident_store_memory::MemStore;
use ident_testkit::vectors::{Outcome, Vector, run};
use ident_webauthn_rp::{
    Allow, Assertion, AssertionVerification, AuthenticationOptions, AuthenticationResponse,
    Counter, CounterPolicy, CredentialDescriptor, CredentialId, CrossOrigin, Error, Key, Origin,
    Record, Requirement, SpecStep, Timeout, UserHandle,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::browser::browser;
use crate::ceremony::finish_authentication;
use crate::hex::{hex, hex_list, hex_opt};
use crate::refusal::Refusal;
use crate::rig::{Fixed, NOW, USER, binding, party};

#[derive(Deserialize)]
#[serde(untagged)]
enum Cross {
    Mode(String),
    Listed { top_origins: Vec<String> },
}

#[derive(Deserialize)]
struct Pair {
    stored: u32,
    seen: u32,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Count {
    Advanced(u32),
    Regressed { regressed: Pair },
}

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    #[serde(flatten)]
    refusal: Refusal,
    user_verified: Option<bool>,
    counter: Option<Count>,
}

pub(crate) type Refusals = BTreeMap<String, Refusal>;

#[derive(Deserialize)]
struct Row {
    id: String,
    expect: Refusal,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Allowed {
    Discoverable(String),
    Listed {
        #[serde(deserialize_with = "hex_list")]
        credentials: Vec<Vec<u8>>,
        #[serde(default, deserialize_with = "hex_opt")]
        identified_user: Option<Vec<u8>>,
    },
}

#[derive(Deserialize)]
struct Key2 {
    #[serde(deserialize_with = "hex")]
    x: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    y: Vec<u8>,
}

#[derive(Deserialize)]
pub(crate) struct Case {
    id: String,
    #[serde(rename = "pub")]
    key: Key2,
    #[serde(deserialize_with = "hex")]
    authenticator_data: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    client_data_json: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    signature: Vec<u8>,
    rp_id: String,
    origin: String,
    challenge: String,
    user_verification: Option<String>,
    counter_policy: Option<String>,
    stored_counter: Option<u32>,
    stored_backup_eligible: Option<bool>,
    cross_origin: Option<Cross>,
    #[serde(default, deserialize_with = "hex_opt")]
    raw_id: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    stored_credential_id: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    stored_user_handle: Option<Vec<u8>>,
    allow: Option<Allowed>,
    #[serde(default, deserialize_with = "hex_opt")]
    user_handle: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    binding: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    finish_binding: Option<Vec<u8>>,
    expect: Expect,
}

const ID: &[u8] = b"credential-id";

fn len4(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&u32::try_from(bytes.len()).unwrap_or(0).to_be_bytes());
    out.extend_from_slice(bytes);
}

impl Case {
    fn stored_id(&self) -> &[u8] {
        self.stored_credential_id.as_deref().unwrap_or(ID)
    }

    fn stored_user(&self) -> &[u8] {
        self.stored_user_handle.as_deref().unwrap_or(USER)
    }
}

fn credential_record(case: &Case, sign_count: u32, backup: u8) -> Vec<u8> {
    let mut r = vec![1, 2];
    len4(&mut r, case.stored_id());
    r.push(0);
    r.extend_from_slice(&case.key.x);
    r.extend_from_slice(&case.key.y);
    r.extend_from_slice(&sign_count.to_be_bytes());
    r.extend_from_slice(&[0, 0, backup]);
    len4(&mut r, case.stored_user());
    r.extend_from_slice(&[0; 16]);
    r.extend_from_slice(&[0, 0, 1, 0, 0]);
    r
}

pub(crate) struct Flow {
    pub(crate) result: Result<Assertion, Error>,
    pub(crate) left: BTreeMap<Key, Record>,
    pub(crate) before: BTreeMap<Key, Record>,
    pub(crate) finished: bool,
}

fn flow(c: &Case, apart: bool) -> Result<Flow, &'static str> {
    let now = UnixTime::new(NOW);
    let mut ent = Fixed(
        ident_base::b64url_decode(&c.challenge).map_err(|_| "challenge")?,
        ident_testkit::seeded(1),
    );
    let tops = match &c.cross_origin {
        Some(Cross::Listed { top_origins }) => CrossOrigin::Listed(
            top_origins
                .iter()
                .filter_map(|o| Origin::parse(o).ok())
                .collect(),
        ),
        Some(Cross::Mode(mode)) if mode != "deny" => CrossOrigin::AnyTop,
        _ => CrossOrigin::Deny,
    };
    let policy = if c.counter_policy.as_deref() == Some("tolerate") {
        CounterPolicy::Tolerate
    } else {
        CounterPolicy::Reject
    };
    let rp = party(&c.rp_id, "Example", &c.origin, policy)
        .and_then(|builder| builder.cross_origin(tops).build())
        .map_err(|_| "rp")?;
    let requirement = match c.user_verification.as_deref() {
        Some("required") => Requirement::Required,
        Some("discouraged") => Requirement::Discouraged,
        _ => Requirement::Preferred,
    };
    let eligible = c.stored_backup_eligible.unwrap_or(apart);
    let bytes = credential_record(c, c.stored_counter.unwrap_or(0), u8::from(eligible));
    let credential = Record::decode(&bytes).map_err(|_| "record")?;
    let id = CredentialId::from_bytes(c.stored_id()).map_err(|_| "id")?;
    let mut store: MemStore<Key, Record> = MemStore::default();
    let seed = Effect::created(
        &mut ident_testkit::seeded(2),
        Key::Credential(id.clone()),
        credential,
        None,
    );
    store
        .apply(&seed, now)
        .map_err(|_| "seed")?
        .map_err(|_| "seed")?;
    let before = store.contents(now);
    let timeout = Timeout::from_secs(60).map_err(|_| "timeout")?;
    let (started_in, finished_in) = match (&c.binding, &c.finish_binding) {
        (Some(started), Some(finished)) => (browser(started)?, browser(finished)?),
        _ => (binding(), binding()),
    };
    let (user, listed, discoverable) = match &c.allow {
        None => (c.stored_user(), &[][..], false),
        Some(Allowed::Discoverable(mode)) => {
            if mode != "discoverable" {
                return Err("allow");
            }
            (c.stored_user(), &[][..], true)
        }
        Some(Allowed::Listed {
            credentials,
            identified_user,
        }) => (
            identified_user.as_deref().unwrap_or(c.stored_user()),
            credentials.as_slice(),
            false,
        ),
    };
    let user = UserHandle::from_stored(user).map_err(|_| "user")?;
    let listed = listed
        .iter()
        .map(|id| CredentialId::from_bytes(id).map(|id| CredentialDescriptor::new(id, &[])))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "allow")?;
    let allow = if discoverable {
        Allow::Discoverable
    } else {
        Allow::User {
            user: &user,
            credentials: &listed,
        }
    };
    let (_, start) = rp
        .start_authentication(
            allow,
            &AuthenticationOptions::new(requirement, timeout),
            &started_in,
            now,
            &mut ent,
        )
        .map_err(|_| "start")?;
    store
        .apply(&start, now)
        .map_err(|_| "start")?
        .map_err(|_| "start")?;
    let handle = if c.allow.is_some() {
        c.user_handle.as_deref()
    } else {
        Some(USER)
    };
    let response = AuthenticationResponse::new(
        c.raw_id.as_deref().unwrap_or(ID),
        &c.client_data_json,
        &c.authenticator_data,
        &c.signature,
        handle,
    );
    let response = match response {
        Ok(response) => response,
        Err(result) => {
            return Ok(Flow {
                result: Err(result),
                left: store.contents(now),
                before,
                finished: false,
            });
        }
    };
    let started = Key::Ceremony(ident_base::Digest::from_bytes(
        Sha256::digest(&ent.0).into(),
    ));
    let result = finish_authentication(
        &mut store,
        &rp,
        &started,
        &id,
        &response,
        &finished_in,
        &mut ent,
    )?;
    Ok(Flow {
        result,
        left: store.contents(now),
        before,
        finished: true,
    })
}

pub(crate) fn check(c: &Case, apart: Option<&Refusals>) -> Outcome {
    let done = flow(c, apart.is_some());
    assert_eq!(done.as_ref().err(), None, "{}", c.id);
    let Ok(done) = done else {
        return Outcome::NotApplicable;
    };
    let refused = done.result.as_ref().err().map(|e| e.kind());
    if c.expect.ok {
        assert_eq!(refused, None, "{}", c.id);
    } else {
        assert_ne!(refused, None, "{}", c.id);
    }
    let ceremonies = done
        .left
        .keys()
        .filter(|k| matches!(k, Key::Ceremony(_)))
        .count();
    assert_eq!(
        ceremonies,
        usize::from(!done.finished),
        "{}: the finish deletes the ceremony row",
        c.id
    );
    match &done.result {
        Ok(assertion) => {
            let verified = !matches!(
                assertion.user_verification(),
                AssertionVerification::PresenceOnly
            );
            assert!(
                c.expect.user_verified.is_none_or(|v| v == verified),
                "{}",
                c.id
            );
            let want = match c.expect.counter {
                Some(Count::Advanced(0)) => Counter::Unsupported,
                Some(Count::Advanced(n)) => Counter::Advanced(n),
                Some(Count::Regressed {
                    regressed: Pair { stored, seen },
                }) => Counter::Regressed { stored, seen },
                None => assertion.counter(),
            };
            assert_eq!(assertion.counter(), want, "{}", c.id);
            let flags = c.authenticator_data.get(32).copied().unwrap_or(0);
            let backup = if flags & 0x08 == 0 {
                0
            } else {
                1 + u8::from(flags & 0x10 != 0)
            };
            let count = match assertion.counter() {
                Counter::Advanced(n) => n,
                _ => c.stored_counter.unwrap_or(0),
            };
            let want = Record::decode(&credential_record(c, count, backup)).ok();
            let key = CredentialId::from_bytes(c.stored_id()).map(Key::Credential);
            assert_eq!(
                key.ok().and_then(|k| done.left.get(&k).cloned()),
                want,
                "{}: the credential row is updated",
                c.id
            );
        }
        Err(err) => {
            apart
                .and_then(|table| table.get(&c.id))
                .unwrap_or(&c.expect.refusal)
                .check(
                    &c.id,
                    Some(SpecStep::Authentication),
                    err.kind(),
                    err.spec_step(),
                );
            let credentials = |m: &BTreeMap<Key, Record>| {
                m.iter()
                    .filter(|(k, _)| matches!(k, Key::Credential(_)))
                    .map(|(_, r)| r.clone())
                    .collect::<Vec<_>>()
            };
            assert_eq!(
                credentials(&done.left),
                credentials(&done.before),
                "{}: the credential row is untouched",
                c.id
            );
        }
    }
    Outcome::Checked
}

pub(crate) fn cases(vector: Vector, floor: usize, apart: bool) {
    let mut table = Refusals::new();
    let refusals = run::<Row>(
        ident_testkit::vector!("webauthn-rp-derived/exam-spike-refusals.json"),
        7,
        |row| {
            table.insert(row.id.clone(), row.expect.clone());
            Outcome::Checked
        },
    );
    assert_eq!(refusals.checked(), refusals.total());
    let table = apart.then_some(&table);
    let tally = run::<Case>(vector, floor, |c| check(c, table));
    assert_eq!(tally.checked(), tally.total());
}
