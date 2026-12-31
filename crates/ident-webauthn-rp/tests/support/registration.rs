use ident_store_memory::MemStore;
use ident_testkit::vectors::{Outcome, Vector, run};
use ident_webauthn_rp::{
    CoseAlgorithm, CounterPolicy, CredentialId, CrossOrigin, Key, KeyEnforcement, Origin, Record,
    Requirement, SpecStep, TrustAnchor, TrustDecision, TrustPolicy,
};
use serde::Deserialize;

use crate::browser::browser;
use crate::ceremony::{Registration, register};
use crate::hex::{hex, hex_list, hex_opt};
use crate::refusal::Refusal;
use crate::rig::{Asked, NOW, party};

#[derive(Deserialize)]
#[serde(untagged)]
enum Cross {
    Listed { top_origins: Vec<String> },
    Mode(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
struct Point {
    #[serde(deserialize_with = "hex")]
    x: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    y: Vec<u8>,
}

#[derive(Deserialize)]
struct Attested {
    fmt: String,
    r#type: String,
    trust: String,
}

#[derive(Deserialize)]
enum Policy {
    #[serde(rename = "require_trusted")]
    RequireTrusted,
}

#[derive(Deserialize)]
enum Enforcement {
    #[serde(rename = "any_list")]
    AnyList,
}

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    #[serde(flatten)]
    refusal: Refusal,
    user_verified: Option<bool>,
    #[serde(default, deserialize_with = "hex")]
    credential_id: Vec<u8>,
    public_key: Option<Point>,
    attestation: Option<Attested>,
}

#[derive(Deserialize)]
pub(crate) struct Case {
    id: String,
    #[serde(deserialize_with = "hex")]
    attestation_object: Vec<u8>,
    #[serde(deserialize_with = "hex")]
    client_data_json: Vec<u8>,
    rp_id: String,
    origin: String,
    challenge: String,
    user_verification: String,
    pub_key_cred_params: Vec<i64>,
    cross_origin: Cross,
    #[serde(default, deserialize_with = "hex_opt")]
    raw_id: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    binding: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    finish_binding: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_list")]
    trust_anchors: Vec<Vec<u8>>,
    trust_policy: Option<Policy>,
    key_enforcement: Option<Enforcement>,
    now: Option<u64>,
    expect: Expect,
}

pub(crate) fn algorithm(cose: i64) -> Option<CoseAlgorithm> {
    match cose {
        -7 => Some(CoseAlgorithm::Es256),
        -35 => Some(CoseAlgorithm::Es384),
        -8 => Some(CoseAlgorithm::EdDsa),
        -257 => Some(CoseAlgorithm::Rs256),
        _ => None,
    }
}

pub(crate) fn check(c: &Case) -> Outcome {
    let cross = match &c.cross_origin {
        Cross::Listed { top_origins } => CrossOrigin::Listed(
            top_origins
                .iter()
                .filter_map(|o| Origin::parse(o).ok())
                .collect(),
        ),
        Cross::Mode(_) => CrossOrigin::Deny,
    };
    let requirement = if c.user_verification == "required" {
        Requirement::Required
    } else {
        Requirement::Preferred
    };
    let algorithms: Vec<_> = c
        .pub_key_cred_params
        .iter()
        .filter_map(|a| algorithm(*a))
        .collect();
    let policy = match c.trust_policy {
        Some(Policy::RequireTrusted) => TrustPolicy::RequireTrusted,
        None => TrustPolicy::AcceptUntrusted,
    };
    let enforcement = match c.key_enforcement {
        Some(Enforcement::AnyList) => KeyEnforcement::AnyList,
        None => KeyEnforcement::TrustedEnvironment,
    };
    let rp = party(&c.rp_id, "Example", &c.origin, CounterPolicy::Reject).and_then(|b| {
        b.cross_origin(cross)
            .trust(policy)
            .android_key(enforcement)
            .build()
    });
    let anchors = c.trust_anchors.iter().map(|der| TrustAnchor::from_der(der));
    let anchors = anchors.collect::<Result<Vec<_>, _>>();
    let challenge = ident_base::b64url_decode(&c.challenge);
    let mut store: MemStore<Key, Record> = MemStore::default();
    let (Ok(rp), Ok(challenge), Ok(anchors)) = (rp, challenge, anchors) else {
        assert_eq!(c.id, "", "the case sets up");
        return Outcome::NotApplicable;
    };
    let browsers = match (&c.binding, &c.finish_binding) {
        (Some(started), Some(finished)) => browser(started).ok().zip(browser(finished).ok()),
        _ => None,
    };
    assert_eq!(
        browsers.is_some(),
        c.binding.is_some(),
        "{}: the browsers set up",
        c.id
    );
    let parts = Registration {
        challenge: &challenge,
        client_data_json: &c.client_data_json,
        attestation_object: &c.attestation_object,
        requirement,
        algorithms: &algorithms,
        raw_id: c.raw_id.as_deref(),
        browsers: browsers.as_ref().map(|(a, b)| (a, b)),
        trust: &Asked::new(TrustDecision::Anchors(&anchors)),
        now: c.now.unwrap_or(NOW),
    };
    let done = register(&mut store, &rp, &parts);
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
        Ok(registered) => {
            let id = registered.credential().id().as_bytes();
            assert_eq!(id, c.expect.credential_id.as_slice(), "{}", c.id);
            let verified = c.expect.user_verified == Some(true);
            assert_eq!(
                registered.user_verification() == ident_webauthn_rp::UserVerification::Verified,
                verified,
                "{}",
                c.id
            );
            if let Some(want) = &c.expect.attestation {
                let seen = registered.credential().attestation();
                assert_eq!(
                    (
                        format!("{:?}", seen.format()).to_lowercase(),
                        format!("{:?}", seen.kind()),
                        format!("{:?}", seen.trust()),
                    ),
                    (want.fmt.clone(), want.r#type.clone(), want.trust.clone()),
                    "{}: the attestation",
                    c.id
                );
            }
            let key = CredentialId::from_bytes(id).map(Key::Credential);
            let stored = key
                .ok()
                .and_then(|k| done.left.get(&k).cloned())
                .and_then(|r| r.encode().ok());
            assert_eq!(
                done.left.len(),
                1,
                "{}: one row is left, the credential",
                c.id
            );
            let bytes = stored.unwrap_or_default();
            if let Some(p) = &c.expect.public_key {
                let xy = [p.x.as_slice(), &p.y].concat();
                assert!(
                    bytes.windows(xy.len()).any(|w| w == xy.as_slice()),
                    "{}: the stored key",
                    c.id
                );
            }
        }
        Err(err) => {
            assert_eq!(
                done.left.len(),
                usize::from(!done.finished),
                "{}: a refusal registers nothing",
                c.id
            );
            c.expect.refusal.check(
                &c.id,
                Some(SpecStep::Registration),
                err.kind(),
                err.spec_step(),
            );
        }
    }
    Outcome::Checked
}

pub(crate) fn cases(vector: Vector, floor: usize) {
    let tally = run::<Case>(vector, floor, check);
    assert_eq!(tally.checked(), tally.total());
}
