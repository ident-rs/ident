//! Offline FIDO2 / WebAuthn Level 3 server conformance checks covering the
//! Server-RegReq, Server-RegResp, Server-AuthReq, and Server-AuthResp matrices
//! (flags, backup state transitions, counter policies, UV initialization,
//! cross-origin and multi-origin policies, tokenBinding/extra clientData fields,
//! algorithm enforcement, conditional mediation, and single-use ceremony consumption).

use ident_base::{Slot, Store, UnixTime};
use ident_store_memory::MemStore;
use ident_webauthn_rp::{
    Allow, Assertion, AssertionVerification, AuthenticationCeremony, AuthenticationOptions,
    AuthenticationResponse, Backup, BackupState, CoseAlgorithm, Counter, CounterPolicy, Credential,
    CredentialDescriptor, CredentialId, CrossOrigin, DisplayName, Error, ErrorKind, Key, Mediation,
    Origin, Record, Registered, RegistrationCeremony, RegistrationOptions, RegistrationResponse,
    RelyingParty, Requirement, ResidentKey, SpecStep, Timeout, UserEntity, UserHandle, UserName,
    UserVerification,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

use crate::rig::{Fixed, ID, NOW, USER, Unknown, binding, party, sha};

fn p256_cose(key: &SigningKey) -> Result<Vec<u8>, String> {
    let point = key.verifying_key().to_sec1_point(false);
    let (x, y) = (
        point.x().ok_or("x")?.as_slice(),
        point.y().ok_or("y")?.as_slice(),
    );
    Ok([
        &b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20"[..],
        x,
        b"\x22\x58\x20",
        y,
    ]
    .concat())
}

fn attestation_none(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    cred_id: &[u8],
    cose: &[u8],
) -> Result<Vec<u8>, String> {
    let id_len = u16::try_from(cred_id.len())
        .map_err(|_| "id len")?
        .to_be_bytes();
    let auth = [
        &sha(rp_id.as_bytes())[..],
        &[flags],
        &sign_count.to_be_bytes(),
        &[0; 16],
        &id_len,
        cred_id,
        cose,
    ]
    .concat();
    let mut out = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData".to_vec();
    if auth.len() < 256 {
        out.push(0x58);
        out.push(u8::try_from(auth.len()).map_err(|_| "len")?);
    } else {
        out.push(0x59);
        out.extend_from_slice(&u16::try_from(auth.len()).map_err(|_| "len")?.to_be_bytes());
    }
    out.extend_from_slice(&auth);
    Ok(out)
}

fn signed_assertion_raw(
    key: &SigningKey,
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    client_data_json: &[u8],
    user_handle: Option<&[u8]>,
) -> Result<AuthenticationResponse, String> {
    let auth_data = [
        &sha(rp_id.as_bytes())[..],
        &[flags],
        &sign_count.to_be_bytes(),
    ]
    .concat();
    let signed = [auth_data.as_slice(), &sha(client_data_json)].concat();
    let sig: Signature = key.sign(&signed);
    AuthenticationResponse::new(
        ID,
        client_data_json,
        &auth_data,
        sig.to_der().as_bytes(),
        user_handle,
    )
    .map_err(|e| e.to_string())
}

fn register_raw(
    rp: &RelyingParty,
    store: &mut MemStore<Key, Record>,
    opts: &RegistrationOptions,
    challenge: [u8; 32],
    client_data_json: &[u8],
    attestation_object: &[u8],
) -> Result<Result<Registered, Error>, String> {
    let now = UnixTime::new(NOW);
    let seed = 10 + u64::from(challenge.first().copied().unwrap_or(0));
    let mut ent = Fixed(challenge.to_vec(), ident_testkit::seeded(seed));
    let user = UserEntity::new(
        UserHandle::from_stored(USER).map_err(|e| e.to_string())?,
        UserName::parse("ada").map_err(|e| e.to_string())?,
        DisplayName::parse("Ada").map_err(|e| e.to_string())?,
    );
    let (_, start) = rp
        .start_registration(&user, &[], opts, &binding(), now, &mut ent)
        .map_err(|e| e.to_string())?;
    store
        .apply(&start, now)
        .map_err(|e| format!("start apply: {e:?}"))?
        .map_err(|e| format!("start conflict: {e:?}"))?;
    let response = RegistrationResponse::new(ID, client_data_json, attestation_object, &[])
        .map_err(|e| e.to_string())?;
    let started = response.locate();
    let rows = store
        .load(core::slice::from_ref(&started), now)
        .map_err(|_| "load")?;
    let Some(Slot::Row(row)) = rows.get(&started) else {
        return Err("missing ceremony".to_owned());
    };
    let state = RegistrationCeremony::from_row(row, |r| Some(r)).map_err(|e| e.to_string())?;
    let verdict = rp.finish_registration(state, &response, &binding(), &Unknown, now, &mut ent);
    let receipt = store
        .apply(verdict.effect(), now)
        .map_err(|e| format!("finish apply: {e:?}"))?
        .map_err(|e| format!("finish conflict: {e:?}"))?;
    verdict.settle(receipt).map_err(|_| "settle".to_owned())
}

fn authenticate_raw(
    rp: &RelyingParty,
    store: &mut MemStore<Key, Record>,
    opts: &AuthenticationOptions,
    allow: Allow<'_>,
    challenge: [u8; 32],
    response: &AuthenticationResponse,
) -> Result<Result<Assertion, Error>, String> {
    let now = UnixTime::new(NOW);
    let seed = 100 + u64::from(challenge.first().copied().unwrap_or(0));
    let mut ent = Fixed(challenge.to_vec(), ident_testkit::seeded(seed));
    let (_, start) = rp
        .start_authentication(allow, opts, &binding(), now, &mut ent)
        .map_err(|e| e.to_string())?;
    store
        .apply(&start, now)
        .map_err(|e| format!("start apply: {e:?}"))?
        .map_err(|e| format!("start conflict: {e:?}"))?;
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
    let verdict = rp.finish_authentication(state, cred, response, &binding(), now, &mut ent);
    let receipt = store
        .apply(verdict.effect(), now)
        .map_err(|e| format!("finish apply: {e:?}"))?
        .map_err(|e| format!("finish conflict: {e:?}"))?;
    verdict.settle(receipt).map_err(|_| "settle".to_owned())
}

fn client_data_custom(kind: &str, challenge: &[u8], origin: &str, extra: &str) -> Vec<u8> {
    let ch = ident_base::b64url_encode(challenge);
    format!(r#"{{"type":"{kind}","challenge":"{ch}","origin":"{origin}"{extra}}}"#).into_bytes()
}

#[test]
fn fido_server_backup_state_transitions_and_reserved_flags() -> Result<(), String> {
    let timeout = Timeout::from_secs(60).map_err(|e| e.to_string())?;
    let rp = party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Reject,
    )
    .and_then(|b| b.build())
    .map_err(|e| e.to_string())?;
    let key = SigningKey::from_slice(&[9; 32]).map_err(|_| "key")?;
    let cose = p256_cose(&key)?;

    // Register multi-device not-yet-backed-up (UP|UV|BE|AT = 0x4d) plus reserved bits (0x02|0x20 = 0x22)
    let mut store = MemStore::default();
    let opts = RegistrationOptions::new(Requirement::Required, ResidentKey::Required, timeout);
    let ch0 = [1; 32];
    let cd0 = client_data_custom(
        "webauthn.create",
        &ch0,
        "https://example.org",
        r#","tokenBinding":{"status":"supported"},"extraField":42"#,
    );
    let obj = attestation_none("example.org", 0x4d | 0x22, 0, ID, &cose)?;
    let reg = register_raw(&rp, &mut store, &opts, ch0, &cd0, &obj)?.map_err(|e| e.to_string())?;
    assert_eq!(
        reg.credential().backup(),
        Backup::MultiDevice(BackupState::NotBackedUp)
    );

    // BE=0, BS=1 on registration is refused at step 17
    let bad_obj = attestation_none("example.org", 0x45 | 0x10, 0, ID, &cose)?;
    let refused = register_raw(
        &rp,
        &mut MemStore::default(),
        &opts,
        [2; 32],
        &client_data_custom("webauthn.create", &[2; 32], "https://example.org", ""),
        &bad_obj,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((
            ErrorKind::BackupStateWithoutEligibility,
            Some(SpecStep::Registration(17))
        ))
    );

    let auth_opts = AuthenticationOptions::new(Requirement::Required, timeout);

    // Authenticate with BS transitioning 0 -> 1 (UP|UV|BE|BS = 0x1d) + reserved bits + tokenBinding
    let ch1 = [3; 32];
    let cd1 = client_data_custom(
        "webauthn.get",
        &ch1,
        "https://example.org",
        r#","tokenBinding":{"status":"present","id":"abc"}"#,
    );
    let resp1 = signed_assertion_raw(&key, "example.org", 0x1d | 0x22, 0, &cd1, Some(USER))?;
    let a1 = authenticate_raw(
        &rp,
        &mut store,
        &auth_opts,
        Allow::Discoverable,
        ch1,
        &resp1,
    )?
    .map_err(|e| e.to_string())?;
    assert_eq!(a1.backup(), Backup::MultiDevice(BackupState::BackedUp));
    assert_eq!(a1.counter(), Counter::Unsupported);

    // Authenticate with BS transitioning 1 -> 0 (UP|UV|BE = 0x0d)
    let ch2 = [4; 32];
    let cd2 = client_data_custom("webauthn.get", &ch2, "https://example.org", "");
    let resp2 = signed_assertion_raw(&key, "example.org", 0x0d, 1, &cd2, Some(USER))?;
    let a2 = authenticate_raw(
        &rp,
        &mut store,
        &auth_opts,
        Allow::Discoverable,
        ch2,
        &resp2,
    )?
    .map_err(|e| e.to_string())?;
    assert_eq!(a2.backup(), Backup::MultiDevice(BackupState::NotBackedUp));
    assert_eq!(a2.counter(), Counter::Advanced(1));

    // Authenticate changing BE 1 -> 0 (UP|UV = 0x05) MUST be refused at step 19
    let ch3 = [5; 32];
    let cd3 = client_data_custom("webauthn.get", &ch3, "https://example.org", "");
    let resp3 = signed_assertion_raw(&key, "example.org", 0x05, 2, &cd3, Some(USER))?;
    let refused = authenticate_raw(
        &rp,
        &mut store,
        &auth_opts,
        Allow::Discoverable,
        ch3,
        &resp3,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((
            ErrorKind::BackupEligibilityChanged,
            Some(SpecStep::Authentication(19))
        ))
    );

    // Authenticate with BE=0, BS=1 MUST be refused at step 18
    let ch4 = [6; 32];
    let cd4 = client_data_custom("webauthn.get", &ch4, "https://example.org", "");
    let resp4 = signed_assertion_raw(&key, "example.org", 0x15, 3, &cd4, Some(USER))?;
    let refused = authenticate_raw(
        &rp,
        &mut store,
        &auth_opts,
        Allow::Discoverable,
        ch4,
        &resp4,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((
            ErrorKind::BackupStateWithoutEligibility,
            Some(SpecStep::Authentication(18))
        ))
    );
    Ok(())
}

#[test]
fn fido_server_counter_policies_and_uv_initialization() -> Result<(), String> {
    let timeout = Timeout::from_secs(60).map_err(|e| e.to_string())?;
    let rp_report = party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Tolerate,
    )
    .and_then(|b| b.build())
    .map_err(|e| e.to_string())?;
    let key = SigningKey::from_slice(&[11; 32]).map_err(|_| "key")?;
    let cose = p256_cose(&key)?;

    // Register with PresenceOnly (UV=0, UP|AT = 0x41) and initial signCount = 5
    let mut store = MemStore::default();
    let reg_opts =
        RegistrationOptions::new(Requirement::Discouraged, ResidentKey::Preferred, timeout);
    let ch0 = [10; 32];
    let cd0 = client_data_custom("webauthn.create", &ch0, "https://example.org", "");
    let obj = attestation_none("example.org", 0x41, 5, ID, &cose)?;
    let reg = register_raw(&rp_report, &mut store, &reg_opts, ch0, &cd0, &obj)?
        .map_err(|e| e.to_string())?;
    assert_eq!(reg.user_verification(), UserVerification::PresenceOnly);
    assert_eq!(reg.credential().sign_count(), 5);

    let auth_opts = AuthenticationOptions::new(Requirement::Preferred, timeout);
    let user = UserHandle::from_stored(USER).map_err(|e| e.to_string())?;
    let listed = [CredentialDescriptor::new(
        CredentialId::from_bytes(ID).map_err(|e| e.to_string())?,
        &[],
    )];
    let allow = Allow::User {
        user: &user,
        credentials: &listed,
    };

    // First UV=1 assertion on PresenceOnly credential reports FirstUse, not Verified (L3 7.2 step 24)
    // Also empty userHandle (Some(b"")) normalizes to None and succeeds under Allow::User
    let ch1 = [11; 32];
    let cd1 = client_data_custom("webauthn.get", &ch1, "https://example.org", "");
    let resp1 = signed_assertion_raw(&key, "example.org", 0x05, 5, &cd1, Some(b""))?;
    let a1 = authenticate_raw(&rp_report, &mut store, &auth_opts, allow, ch1, &resp1)?
        .map_err(|e| e.to_string())?;
    assert_eq!(a1.user_verification(), AssertionVerification::FirstUse);
    assert_eq!(a1.counter(), Counter::Regressed { stored: 5, seen: 5 });

    // Lower counter (3 < 5) under CounterPolicy::Tolerate keeps stored=5
    let ch2 = [12; 32];
    let cd2 = client_data_custom("webauthn.get", &ch2, "https://example.org", "");
    let resp2 = signed_assertion_raw(&key, "example.org", 0x05, 3, &cd2, None)?;
    let a2 = authenticate_raw(&rp_report, &mut store, &auth_opts, allow, ch2, &resp2)?
        .map_err(|e| e.to_string())?;
    assert_eq!(a2.counter(), Counter::Regressed { stored: 5, seen: 3 });
    assert_eq!(a2.user_verification(), AssertionVerification::FirstUse);

    // Confirm user verification, then next UV=1 assertion reports Verified and advancing count updates
    let cred_key = Key::Credential(CredentialId::from_bytes(ID).map_err(|e| e.to_string())?);
    let rows = store
        .load(core::slice::from_ref(&cred_key), UnixTime::new(NOW))
        .map_err(|_| "load")?;
    let Some(Slot::Row(s_row)) = rows.get(&cred_key) else {
        return Err("missing cred".to_owned());
    };
    let stored = Credential::from_row(s_row, |r| Some(r)).map_err(|e| e.to_string())?;
    let confirm = rp_report.confirm_user_verification(&stored, &mut ident_testkit::seeded(77));
    store
        .apply(&confirm, UnixTime::new(NOW))
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;

    let ch3 = [13; 32];
    let cd3 = client_data_custom("webauthn.get", &ch3, "https://example.org", "");
    let resp3 = signed_assertion_raw(&key, "example.org", 0x05, 6, &cd3, Some(USER))?;
    let a3 = authenticate_raw(&rp_report, &mut store, &auth_opts, allow, ch3, &resp3)?
        .map_err(|e| e.to_string())?;
    assert_eq!(a3.user_verification(), AssertionVerification::Verified);
    assert_eq!(a3.counter(), Counter::Advanced(6));

    // Under CounterPolicy::Reject, signCount=0 after stored=6 is refused at step 22
    let rp_reject = party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Reject,
    )
    .and_then(|b| b.build())
    .map_err(|e| e.to_string())?;
    let ch4 = [14; 32];
    let cd4 = client_data_custom("webauthn.get", &ch4, "https://example.org", "");
    let resp4 = signed_assertion_raw(&key, "example.org", 0x05, 0, &cd4, Some(USER))?;
    let refused = authenticate_raw(&rp_reject, &mut store, &auth_opts, allow, ch4, &resp4)?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((
            ErrorKind::CounterRegressed,
            Some(SpecStep::Authentication(22))
        ))
    );
    Ok(())
}

#[test]
fn fido_server_conditional_mediation_algorithm_and_origin_policies() -> Result<(), String> {
    let timeout = Timeout::from_secs(60).map_err(|e| e.to_string())?;
    let rp = party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Reject,
    )
    .and_then(|b| {
        b.origin(Origin::parse("https://app.example.org")?)
            .cross_origin(CrossOrigin::Listed(vec![Origin::parse(
                "https://embed.partner.test",
            )?]))
            .build()
    })
    .map_err(|e| e.to_string())?;
    let key = SigningKey::from_slice(&[13; 32]).map_err(|_| "key")?;
    let cose = p256_cose(&key)?;

    // Conditional mediation permits UP=0 on registration (L3 7.1 step 15) and multi-origin + listed crossOrigin
    let mut store = MemStore::default();
    let cond_opts =
        RegistrationOptions::new(Requirement::Discouraged, ResidentKey::Required, timeout)
            .mediation(Mediation::Conditional);
    let ch0 = [20; 32];
    let cd0 = client_data_custom(
        "webauthn.create",
        &ch0,
        "https://app.example.org",
        r#","crossOrigin":true,"topOrigin":"https://embed.partner.test""#,
    );
    let obj_no_up = attestation_none("example.org", 0x40, 0, ID, &cose)?;
    let reg = register_raw(&rp, &mut store, &cond_opts, ch0, &cd0, &obj_no_up)?;
    assert!(reg.err().is_none(), "conditional registration allows UP=0");

    // Non-conditional registration refuses UP=0 at step 15
    let std_opts =
        RegistrationOptions::new(Requirement::Discouraged, ResidentKey::Required, timeout);
    let ch1 = [21; 32];
    let cd1 = client_data_custom("webauthn.create", &ch1, "https://example.org", "");
    let refused = register_raw(
        &rp,
        &mut MemStore::default(),
        &std_opts,
        ch1,
        &cd1,
        &obj_no_up,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::UserNotPresent, Some(SpecStep::Registration(15))))
    );

    // Registration with algorithm not in pubKeyCredParams (ES256 key when only EdDSA offered) -> step 20
    let ed_only = std_opts.clone().algorithm(CoseAlgorithm::EdDsa);
    let obj_up = attestation_none("example.org", 0x41, 0, ID, &cose)?;
    let ch2 = [22; 32];
    let cd2 = client_data_custom("webauthn.create", &ch2, "https://example.org", "");
    let refused = register_raw(&rp, &mut MemStore::default(), &ed_only, ch2, &cd2, &obj_up)?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Algorithm, Some(SpecStep::Registration(20))))
    );

    // Authentication ALWAYS refuses UP=0 at step 16 (even with Requirement::Discouraged)
    let auth_opts = AuthenticationOptions::new(Requirement::Discouraged, timeout);
    let ch3 = [23; 32];
    let cd3 = client_data_custom("webauthn.get", &ch3, "https://app.example.org", "");
    let resp_no_up = signed_assertion_raw(&key, "example.org", 0x00, 1, &cd3, Some(USER))?;
    let refused = authenticate_raw(
        &rp,
        &mut store,
        &auth_opts,
        Allow::Discoverable,
        ch3,
        &resp_no_up,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((
            ErrorKind::UserNotPresent,
            Some(SpecStep::Authentication(16))
        ))
    );

    // Cross-origin with unlisted topOrigin refused at step 14; listed topOrigin accepted
    let ch4 = [24; 32];
    let cd4_bad = client_data_custom(
        "webauthn.get",
        &ch4,
        "https://app.example.org",
        r#","crossOrigin":true,"topOrigin":"https://evil.example""#,
    );
    let resp_bad_top = signed_assertion_raw(&key, "example.org", 0x01, 1, &cd4_bad, Some(USER))?;
    let refused = authenticate_raw(
        &rp,
        &mut store,
        &auth_opts,
        Allow::Discoverable,
        ch4,
        &resp_bad_top,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((
            ErrorKind::TopOriginDenied,
            Some(SpecStep::Authentication(14))
        ))
    );

    let ch5 = [25; 32];
    let cd5_ok = client_data_custom(
        "webauthn.get",
        &ch5,
        "https://app.example.org",
        r#","crossOrigin":true,"topOrigin":"https://embed.partner.test""#,
    );
    let resp_ok_top = signed_assertion_raw(&key, "example.org", 0x01, 1, &cd5_ok, Some(USER))?;
    let done = authenticate_raw(
        &rp,
        &mut store,
        &auth_opts,
        Allow::Discoverable,
        ch5,
        &resp_ok_top,
    )?;
    assert!(
        done.err().is_none(),
        "listed cross-origin topOrigin accepted"
    );

    // A failed ceremony attempt consumes the ceremony row so it cannot be replayed
    let lookup = resp_bad_top.locate();
    let rows = store
        .load(core::slice::from_ref(lookup.ceremony()), UnixTime::new(NOW))
        .map_err(|_| "load")?;
    assert!(
        !matches!(rows.get(lookup.ceremony()), Some(Slot::Row(_))),
        "failed verification must delete the ceremony"
    );
    Ok(())
}
