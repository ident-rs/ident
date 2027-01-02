use ident_base::{Digest, Slot, Store, UnixTime};
use ident_store_memory::MemStore;
use ident_testkit::vectors::{Outcome, run};
use ident_webauthn_rp::{
    Allow, AuthenticationCeremony, AuthenticationOptions, AuthenticationResponse, CounterPolicy,
    Credential, CredentialId, Discoverability, ErrorKind, Key, LargeBlobOp, LargeBlobOutcome,
    LargeBlobRequest, LargeBlobSupport, PrfEval, PrfResult, RegistrationOptions,
    RegistrationResponse, Requirement, ResidentKey, SpecStep, Timeout, Transport,
    UnsolicitedExtensions, UserHandle,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::ceremony::{Finish, finish_registration, start_registration};
use crate::finish::finish;
use crate::hex::hex_opt;
use crate::rig::{Fixed, NOW, Unknown, binding, party};

#[derive(Deserialize)]
struct CredPropsExpect {
    rk: Option<bool>,
}

#[derive(Deserialize)]
struct LargeBlobExpect {
    supported: Option<bool>,
    written: Option<bool>,
}

#[derive(Deserialize)]
struct PrfExpect {
    #[serde(default, deserialize_with = "hex_opt")]
    first: Option<Vec<u8>>,
}

#[derive(Deserialize)]
struct ExtExpect {
    #[serde(rename = "credProps")]
    cred_props: Option<CredPropsExpect>,
    #[serde(rename = "largeBlob")]
    large_blob: Option<LargeBlobExpect>,
    appid: Option<bool>,
    prf: Option<PrfExpect>,
}

#[derive(Deserialize)]
struct Expect {
    ok: bool,
    kind: Option<String>,
    #[serde(default, deserialize_with = "hex_opt")]
    credential_id: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "hex_opt")]
    user_handle: Option<Vec<u8>>,
    #[serde(default)]
    transports: Vec<String>,
    extensions: Option<ExtExpect>,
    #[serde(default)]
    unsolicited: Vec<String>,
}

#[derive(Deserialize)]
struct Case {
    id: String,
    op: String,
    input_text: String,
    expect: Expect,
}

const WORDS: [(&str, &str); 2] = [
    ("Malformed", "input is not well-formed"),
    ("TooLarge", "input exceeds a size bound"),
];

const REG_VALID: &str = r#"{"id":"cxeVPnOZLwWxRDtCtno7RJHUOKCyaP6a9LA8u29qNII","rawId":"cxeVPnOZLwWxRDtCtno7RJHUOKCyaP6a9LA8u29qNII","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uY3JlYXRlIiwiY2hhbGxlbmdlIjoiRWlqZG1xclBOdFBDU0NSNGFVQl95LWN6V0UzUTdmWXVpYWtFMTBuNU1kYyIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmciLCJjcm9zc09yaWdpbiI6ZmFsc2V9","attestationObject":"o2NmbXRkbm9uZWdhdHRTdG10oGhhdXRoRGF0YVikv6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LVFAAAAAAARIjNEVWZ3iJmqu8zd7v8AIHMXlT5zmS8FsUQ7QrZ6O0SR1Digsmj-mvSwPLtvajSCpQECAyYgASFYIGalIfoeUtX7yOMal3HUcx9gen82bRH2TZhZ_Uwh6-tcIlggBZE4Eld2UL57zhBZ6J_qwBGnc4eAJcsjdOZxcxdbqhA"},"clientExtensionResults":{}}"#;

fn refused(c: &Case, text: &str) {
    assert!(!c.expect.ok, "{}: refused: {text}", c.id);
    let said = WORDS
        .iter()
        .find(|(_, start)| text.starts_with(start))
        .map(|(kind, _)| *kind);
    assert!(
        said.is_some(),
        "{}: not in this crate's words: {text}",
        c.id
    );
    if let Some(kind) = c.expect.kind.as_deref() {
        assert_eq!(said, Some(kind), "{}: kind", c.id);
    }
}

fn verify_auth_extensions(c: &Case, response: &AuthenticationResponse) -> Result<(), String> {
    let reg = serde_json::from_str::<RegistrationResponse>(REG_VALID).map_err(|e| e.to_string())?;
    let challenge = challenge(&c.input_text)?;
    let policy = if !c.expect.unsolicited.is_empty() {
        UnsolicitedExtensions::Reject
    } else {
        UnsolicitedExtensions::Ignore
    };
    let rp = party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Reject,
    )
    .and_then(|b| b.unsolicited(policy).build())
    .map_err(|e| e.to_string())?;
    let (browser, now) = (binding(), UnixTime::new(NOW));
    let mut store = MemStore::default();
    let reg_opts = RegistrationOptions::new(
        Requirement::Required,
        ResidentKey::Required,
        Timeout::from_secs(60).map_err(|e| e.to_string())?,
    );
    let user = UserHandle::from_stored(&[1; 32]).map_err(|e| e.to_string())?;
    let mut reg_ent = Fixed(challenge.clone(), ident_testkit::seeded(1));
    let user_entity = ident_webauthn_rp::UserEntity::new(
        user,
        ident_webauthn_rp::UserName::parse("ada").map_err(|e| e.to_string())?,
        ident_webauthn_rp::DisplayName::parse("Ada").map_err(|e| e.to_string())?,
    );
    let (_, effect) = rp
        .start_registration(&user_entity, &[], &reg_opts, &browser, now, &mut reg_ent)
        .map_err(|e| e.to_string())?;
    store
        .apply(&effect, now)
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;
    let with = Finish {
        browser: &browser,
        trust: &Unknown,
        now,
    };
    finish_registration(&mut store, &rp, &reg.locate(), &reg, &with, &mut reg_ent)?
        .map_err(|e| e.to_string())?;

    let mut auth_opts = AuthenticationOptions::new(
        Requirement::Required,
        Timeout::from_secs(60).map_err(|e| e.to_string())?,
    );
    if let Some(ext) = &c.expect.extensions {
        if ext.large_blob.as_ref().and_then(|l| l.written).is_some() {
            auth_opts = auth_opts.large_blob(LargeBlobOp::Write(b"blob".to_vec()));
        }
        if ext.prf.is_some() {
            auth_opts = auth_opts.prf(PrfEval::new(b"salt").map_err(|e| e.to_string())?);
        }
    }
    let mut auth_ent = Fixed(challenge, ident_testkit::seeded(2));
    let (_, start) = rp
        .start_authentication(
            Allow::Discoverable,
            &auth_opts,
            &browser,
            now,
            &mut auth_ent,
        )
        .map_err(|e| e.to_string())?;
    store
        .apply(&start, now)
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;
    let lookup = response.locate();
    let rows = store
        .load(
            &[lookup.ceremony().clone(), lookup.credential().clone()],
            now,
        )
        .map_err(|_| "load")?;
    let (Some(Slot::Row(c_row)), Some(Slot::Row(s_row))) =
        (rows.get(lookup.ceremony()), rows.get(lookup.credential()))
    else {
        return Err("missing rows".to_owned());
    };
    let state = AuthenticationCeremony::from_row(c_row, |r| Some(r)).map_err(|e| e.to_string())?;
    let cred = Credential::from_row(s_row, |r| Some(r)).map_err(|e| e.to_string())?;
    let verdict = rp.finish_authentication(state, cred, response, &browser, now, &mut auth_ent);
    let receipt = store
        .apply(verdict.effect(), now)
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;
    let result = verdict.settle(receipt).map_err(|_| "settle")?;

    if !c.expect.unsolicited.is_empty()
        || c.expect.extensions.as_ref().and_then(|e| e.appid) == Some(true)
    {
        let err = result.err().ok_or("expected extension refusal")?;
        assert_eq!(
            (err.kind(), err.spec_step()),
            (ErrorKind::Extension, Some(SpecStep::Authentication(23))),
            "{}: extension refused",
            c.id
        );
        return Ok(());
    }
    let assertion = result.map_err(|e| e.to_string())?;
    if let Some(ext) = &c.expect.extensions {
        if let Some(lb) = &ext.large_blob
            && let Some(written) = lb.written
        {
            let want = if written {
                matches!(assertion.large_blob(), LargeBlobOutcome::Written)
            } else {
                matches!(assertion.large_blob(), LargeBlobOutcome::NotDone)
            };
            assert!(want, "{}: largeBlob {:?}", c.id, assertion.large_blob());
        }
        if let Some(prf) = &ext.prf
            && let Some(first) = &prf.first
        {
            let want = Digest::from_bytes(Sha256::digest(first).into());
            match assertion.prf() {
                PrfResult::Evaluated(out) => {
                    assert_eq!(out.first().digest(), want, "{}: prf first", c.id);
                    assert!(out.second().is_none(), "{}: prf second", c.id);
                }
                other => return Err(format!("{}: expected Evaluated, got {other:?}", c.id)),
            }
        }
    }
    Ok(())
}

pub(crate) fn cases() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/response-json.json"),
        16,
        |c| {
            if c.op != "authentication_response_json" {
                return Outcome::NotApplicable;
            }
            match serde_json::from_str::<AuthenticationResponse>(&c.input_text) {
                Ok(response) => {
                    assert!(c.expect.ok, "{}: read, the oracle refuses it", c.id);
                    let want = c
                        .expect
                        .credential_id
                        .as_deref()
                        .ok_or("the oracle names no credential id")
                        .and_then(|id| CredentialId::from_bytes(id).map_err(|_| "no such id"))
                        .map(Key::Credential);
                    let found = response.locate();
                    assert_eq!(Ok(found.credential().clone()), want, "{}: credential", c.id);
                    assert_eq!(
                        found.user().map(|user| user.as_bytes()),
                        c.expect.user_handle.as_deref(),
                        "{}: user handle",
                        c.id
                    );
                    if c.expect.extensions.is_some() || !c.expect.unsolicited.is_empty() {
                        assert_eq!(
                            verify_auth_extensions(c, &response),
                            Ok(()),
                            "{}: extensions",
                            c.id
                        );
                    }
                }
                Err(err) => refused(c, &err.to_string()),
            }
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (43, 16));
}

const NO_JSON: [&str; 2] = ["registration-not-json", "registration-empty-text"];

#[derive(Deserialize)]
struct Signed {
    challenge: String,
}

#[derive(Deserialize)]
struct Inner {
    #[serde(rename = "clientDataJSON")]
    client_data: String,
}

#[derive(Deserialize)]
struct Outer {
    response: Inner,
}

fn challenge(text: &str) -> Result<Vec<u8>, String> {
    let outer = serde_json::from_str::<Outer>(text).map_err(|e| e.to_string())?;
    let json = ident_base::b64url_decode(&outer.response.client_data).map_err(|e| e.to_string())?;
    let signed = serde_json::from_slice::<Signed>(&json).map_err(|e| e.to_string())?;
    ident_base::b64url_decode(&signed.challenge).map_err(|e| e.to_string())
}

fn registered(c: &Case, response: &RegistrationResponse) -> Result<(Vec<u8>, Vec<String>), String> {
    let done = finish(response, &challenge(&c.input_text)?)?;
    let names = done.credential().transports().iter().map(Transport::as_str);
    Ok((
        done.credential().id().as_bytes().to_vec(),
        names.map(str::to_string).collect(),
    ))
}

fn verify_registration_extensions(c: &Case, response: &RegistrationResponse) -> Result<(), String> {
    let challenge = challenge(&c.input_text)?;
    let mut options = RegistrationOptions::new(
        Requirement::Required,
        ResidentKey::Required,
        Timeout::from_secs(60).map_err(|e| e.to_string())?,
    );
    if let Some(ext) = &c.expect.extensions {
        if ext.cred_props.is_some() {
            options = options.cred_props();
        }
        if ext.large_blob.is_some() {
            options = options.large_blob(LargeBlobRequest::Preferred);
        }
    }
    let policy = if !c.expect.unsolicited.is_empty() {
        UnsolicitedExtensions::Reject
    } else {
        UnsolicitedExtensions::Ignore
    };
    let rp = party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Reject,
    )
    .and_then(|b| b.unsolicited(policy).build())
    .map_err(|e| e.to_string())?;
    let (browser, now) = (binding(), UnixTime::new(NOW));
    let mut ent = Fixed(challenge, ident_testkit::seeded(1));
    let mut store = MemStore::default();
    start_registration(&mut store, &rp, &options, &browser, now, &mut ent)?;
    let started = response.locate();
    let with = Finish {
        browser: &browser,
        trust: &Unknown,
        now,
    };
    let verdict = finish_registration(&mut store, &rp, &started, response, &with, &mut ent)?;
    if !c.expect.unsolicited.is_empty() {
        let err = verdict.err().ok_or("expected unsolicited refusal")?;
        assert_eq!(
            (err.kind(), err.spec_step()),
            (ErrorKind::Extension, Some(SpecStep::Registration(28))),
            "{}: unsolicited rejected",
            c.id
        );
        return Ok(());
    }
    let done = verdict.map_err(|e| e.to_string())?;
    if let Some(ext) = &c.expect.extensions {
        if let Some(cp) = &ext.cred_props {
            let want = match cp.rk {
                Some(true) => Discoverability::Discoverable,
                Some(false) => Discoverability::NonDiscoverable,
                None => Discoverability::Unreported,
            };
            assert_eq!(done.discoverability(), want, "{}: credProps", c.id);
        }
        if let Some(lb) = &ext.large_blob {
            let want = match lb.supported {
                Some(true) => LargeBlobSupport::Supported,
                Some(false) => LargeBlobSupport::Unsupported,
                None => LargeBlobSupport::Unreported,
            };
            assert_eq!(done.large_blob(), want, "{}: largeBlob", c.id);
        }
    }
    Ok(())
}

pub(crate) fn registrations() {
    let tally = run::<Case>(
        ident_testkit::vector!("webauthn-rp-derived/response-json.json"),
        27,
        |c| {
            if c.op != "registration_response_json" {
                return Outcome::NotApplicable;
            }
            match serde_json::from_str::<RegistrationResponse>(&c.input_text) {
                Ok(response) => {
                    assert!(c.expect.ok, "{}: read, the oracle refuses it", c.id);
                    let want = c.expect.credential_id.clone().unwrap_or_default();
                    assert_eq!(response.id().as_bytes(), want, "{}: credential", c.id);
                    assert_eq!(
                        registered(c, &response),
                        Ok((want, c.expect.transports.clone())),
                        "{}: finished",
                        c.id
                    );
                    if c.expect.extensions.is_some() || !c.expect.unsolicited.is_empty() {
                        assert_eq!(
                            verify_registration_extensions(c, &response),
                            Ok(()),
                            "{}: extensions",
                            c.id
                        );
                    }
                }
                Err(err) if NO_JSON.contains(&c.id.as_str()) => {
                    assert!(!c.expect.ok, "{}: refused: {err}", c.id);
                    assert!(!err.is_data(), "{}: the format's own refusal: {err}", c.id);
                }
                Err(err) => refused(c, &err.to_string()),
            }
            Outcome::Checked
        },
    );
    assert_eq!((tally.total(), tally.checked()), (43, 27));
}
