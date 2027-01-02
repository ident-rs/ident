use ident_base::{Digest, Slot, Store, UnixTime};
use ident_store_memory::MemStore;
use ident_webauthn_rp::{
    Allow, AppId, AppIdUsed, Assertion, AuthenticationCeremony, AuthenticationOptions,
    AuthenticationResponse, CounterPolicy, Credential, CredentialDescriptor, CredentialId,
    Discoverability, DisplayName, Error, ErrorKind, Key, LargeBlobOp, LargeBlobOutcome,
    LargeBlobRequest, LargeBlobSupport, PrfEval, PrfRequest, PrfResult, Record, Registered,
    RegistrationCeremony, RegistrationOptions, RegistrationResponse, RelyingParty, Requirement,
    ResidentKey, SpecStep, Timeout, UnsolicitedExtensions, UserEntity, UserHandle, UserName,
};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use sha2::{Digest as _, Sha256};

use crate::rig::{Fixed, ID, NOW, USER, Unknown, binding, client_data, device, party, sha};

fn build_rp(unsolicited: UnsolicitedExtensions) -> Result<RelyingParty, Error> {
    party(
        "example.org",
        "Example",
        "https://example.org",
        CounterPolicy::Reject,
    )?
    .unsolicited(unsolicited)
    .build()
}

fn register_with(
    rp: &RelyingParty,
    options: &RegistrationOptions,
    store: &mut MemStore<Key, Record>,
    auth_ext: Option<&[u8]>,
    mutate: impl FnOnce(RegistrationResponse) -> Result<RegistrationResponse, Error>,
) -> Result<Result<Registered, Error>, String> {
    let now = UnixTime::new(NOW);
    let challenge = [1; 32];
    let mut ent = Fixed(challenge.to_vec(), ident_testkit::seeded(1));
    let user = UserEntity::new(
        UserHandle::from_stored(USER).map_err(|e| e.to_string())?,
        UserName::parse("ada").map_err(|e| e.to_string())?,
        DisplayName::parse("Ada").map_err(|e| e.to_string())?,
    );
    let (_, start) = rp
        .start_registration(&user, &[], options, &binding(), now, &mut ent)
        .map_err(|e| e.to_string())?;
    store
        .apply(&start, now)
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;

    let made = device(0).create(&challenge, true);
    let object = match auth_ext {
        None => made.attestation_object,
        Some(ext) => with_auth_extensions(&made.attestation_object, ext)?,
    };
    let response = RegistrationResponse::new(ID, &made.client_data, &object, &[])
        .and_then(mutate)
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
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;
    verdict.settle(receipt).map_err(|_| "settle".to_owned())
}

fn with_auth_extensions(object: &[u8], ext: &[u8]) -> Result<Vec<u8>, String> {
    let marker = b"authData";
    let at = object
        .windows(marker.len())
        .position(|w| w == marker)
        .ok_or("no authData")?;
    let after = at + marker.len();
    let (prefix, len_bytes) = match object.get(after) {
        Some(0x58) => (after + 2, 1usize),
        Some(0x59) => (after + 3, 2usize),
        _ => return Err("unexpected authData length".to_owned()),
    };
    let mut auth = object.get(prefix..).ok_or("short")?.to_vec();
    if let Some(flags) = auth.get_mut(32) {
        *flags |= 0x80;
    }
    auth.extend_from_slice(ext);
    let mut out = object.get(..after).ok_or("head")?.to_vec();
    if auth.len() < 256 && len_bytes == 1 {
        out.push(0x58);
        out.push(u8::try_from(auth.len()).map_err(|_| "len")?);
    } else {
        out.push(0x59);
        out.extend_from_slice(&u16::try_from(auth.len()).map_err(|_| "len")?.to_be_bytes());
    }
    out.extend_from_slice(&auth);
    Ok(out)
}

fn signed_assertion(
    rp_id_or_app_id: &str,
    challenge: &[u8],
    count: u32,
    auth_ext: Option<&[u8]>,
) -> Result<AuthenticationResponse, String> {
    let json = client_data("webauthn.get", challenge);
    let flags = 0x05 | if auth_ext.is_some() { 0x80 } else { 0 };
    let mut auth_data = [
        &sha(rp_id_or_app_id.as_bytes())[..],
        &[flags],
        &count.to_be_bytes(),
    ]
    .concat();
    if let Some(ext) = auth_ext {
        auth_data.extend_from_slice(ext);
    }
    let key = SigningKey::from_slice(&[7; 32]).map_err(|_| "key")?;
    let signed = [auth_data.as_slice(), &sha(&json)].concat();
    let signature: Signature = key.sign(&signed);
    AuthenticationResponse::new(
        ID,
        &json,
        &auth_data,
        signature.to_der().as_bytes(),
        Some(USER),
    )
    .map_err(|e| e.to_string())
}

fn enrolled_with_key(
    rp: &RelyingParty,
    store: &mut MemStore<Key, Record>,
) -> Result<CredentialId, String> {
    let now = UnixTime::new(NOW);
    let challenge = [1; 32];
    let mut ent = Fixed(challenge.to_vec(), ident_testkit::seeded(1));
    let key = SigningKey::from_slice(&[7; 32]).map_err(|_| "key")?;
    let point = key.verifying_key().to_sec1_point(false);
    let (x, y) = (
        point.x().ok_or("x")?.as_slice(),
        point.y().ok_or("y")?.as_slice(),
    );
    let cose = [
        &b"\xa5\x01\x02\x03\x26\x20\x01\x21\x58\x20"[..],
        x,
        b"\x22\x58\x20",
        y,
    ]
    .concat();
    let id_len = u16::try_from(ID.len()).map_err(|_| "len")?.to_be_bytes();
    let auth = [
        &sha(b"example.org")[..],
        &[0x45, 0, 0, 0, 0],
        &[0; 16],
        &id_len,
        ID,
        &cose,
    ]
    .concat();
    let auth_len = u8::try_from(auth.len()).map_err(|_| "len")?;
    let object = [
        &b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData\x58"[..],
        &[auth_len],
        &auth,
    ]
    .concat();
    let json = client_data("webauthn.create", &challenge);
    let user = UserEntity::new(
        UserHandle::from_stored(USER).map_err(|e| e.to_string())?,
        UserName::parse("ada").map_err(|e| e.to_string())?,
        DisplayName::parse("Ada").map_err(|e| e.to_string())?,
    );
    let opts = RegistrationOptions::new(
        Requirement::Required,
        ResidentKey::Required,
        Timeout::from_secs(60).map_err(|e| e.to_string())?,
    );
    let (_, start) = rp
        .start_registration(&user, &[], &opts, &binding(), now, &mut ent)
        .map_err(|e| e.to_string())?;
    store
        .apply(&start, now)
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;
    let response = RegistrationResponse::new(ID, &json, &object, &[]).map_err(|e| e.to_string())?;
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
        .map_err(|_| "apply")?
        .map_err(|_| "conflict")?;
    let reg = verdict
        .settle(receipt)
        .map_err(|_| "settle")?
        .map_err(|e| e.to_string())?;
    Ok(reg.credential().id().clone())
}

fn authenticate_with(
    rp: &RelyingParty,
    store: &mut MemStore<Key, Record>,
    options: &AuthenticationOptions,
    allow: Allow<'_>,
    challenge: [u8; 32],
    response: &AuthenticationResponse,
) -> Result<Result<Assertion, Error>, String> {
    let now = UnixTime::new(NOW);
    let seed = 100 + u64::from(challenge.first().copied().unwrap_or(0));
    let mut ent = Fixed(challenge.to_vec(), ident_testkit::seeded(seed));
    let (_, start) = rp
        .start_authentication(allow, options, &binding(), now, &mut ent)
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

#[test]
fn registration_extensions_report_outputs_and_refuse_contradictions() -> Result<(), String> {
    let timeout = Timeout::from_secs(60).map_err(|e| e.to_string())?;
    let rp_reject = build_rp(UnsolicitedExtensions::Reject).map_err(|e| e.to_string())?;
    let rp_ignore = build_rp(UnsolicitedExtensions::Ignore).map_err(|e| e.to_string())?;

    // credProps: Discoverable, NonDiscoverable, Unreported, and unsolicited rejection
    let opts = RegistrationOptions::new(Requirement::Preferred, ResidentKey::Preferred, timeout)
        .cred_props();
    for (rk, want) in [
        (Some(true), Discoverability::Discoverable),
        (Some(false), Discoverability::NonDiscoverable),
        (None, Discoverability::Unreported),
    ] {
        let mut store = MemStore::default();
        let done = register_with(&rp_reject, &opts, &mut store, None, |r| {
            Ok(r.with_cred_props(rk))
        })?
        .map_err(|e| e.to_string())?;
        assert_eq!(done.discoverability(), want);
    }

    let plain = RegistrationOptions::new(Requirement::Preferred, ResidentKey::Preferred, timeout);
    let refused = register_with(&rp_reject, &plain, &mut MemStore::default(), None, |r| {
        Ok(r.with_cred_props(Some(true)))
    })?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Registration(28))))
    );
    let ignored = register_with(&rp_ignore, &plain, &mut MemStore::default(), None, |r| {
        Ok(r.with_cred_props(Some(true)))
    })?
    .map_err(|e| e.to_string())?;
    assert_eq!(ignored.discoverability(), Discoverability::NotRequested);

    // PRF: Enable vs Eval(1 salt) vs Eval(2 salts) + hmac-secret authData extension
    let enable = plain.clone().prf(PrfRequest::Enable);
    // CBOR {"hmac-secret": true}
    let hmac_secret = b"\xa1\x6bhmac-secret\xf5";
    let done = register_with(
        &rp_reject,
        &enable,
        &mut MemStore::default(),
        Some(hmac_secret),
        |r| Ok(r.with_prf(Some(true), None, None)),
    )?
    .map_err(|e| e.to_string())?;
    assert!(matches!(done.prf(), PrfResult::Enabled));

    // Unknown authenticator extension key still rejected when PRF requested
    let bogus_auth_ext = b"\xa1\x65bogus\xf5";
    let refused = register_with(
        &rp_reject,
        &enable,
        &mut MemStore::default(),
        Some(bogus_auth_ext),
        |r| Ok(r.with_prf(Some(true), None, None)),
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Registration(28))))
    );

    // Enable rejects evaluated outputs
    let refused = register_with(&rp_reject, &enable, &mut MemStore::default(), None, |r| {
        Ok(r.with_prf(Some(true), Some([0x11; 32]), None))
    })?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Registration(28))))
    );

    // Eval with one salt rejects second output; with two salts returns both
    let one_salt = plain.clone().prf(PrfRequest::Eval(
        PrfEval::new(b"first").map_err(|e| e.to_string())?,
    ));
    let refused = register_with(&rp_reject, &one_salt, &mut MemStore::default(), None, |r| {
        Ok(r.with_prf(Some(true), Some([0x11; 32]), Some([0x22; 32])))
    })?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Registration(28))))
    );
    let two_salts = plain.clone().prf(PrfRequest::Eval(
        PrfEval::new(b"first")
            .and_then(|e| e.with_second(b"second"))
            .map_err(|e| e.to_string())?,
    ));
    let done = register_with(
        &rp_reject,
        &two_salts,
        &mut MemStore::default(),
        None,
        |r| Ok(r.with_prf(Some(true), Some([0x11; 32]), Some([0x22; 32]))),
    )?
    .map_err(|e| e.to_string())?;
    match done.prf() {
        PrfResult::Evaluated(out) => {
            assert_eq!(
                out.first().digest(),
                Digest::from_bytes(Sha256::digest([0x11; 32]).into())
            );
            assert_eq!(
                out.second().map(|s| s.digest()),
                Some(Digest::from_bytes(Sha256::digest([0x22; 32]).into()))
            );
        }
        other => return Err(format!("expected Evaluated, got {other:?}")),
    }

    // largeBlob: Preferred accepts Supported/Unsupported; Required rejects Unsupported
    let lb_pref = plain.clone().large_blob(LargeBlobRequest::Preferred);
    let done = register_with(&rp_reject, &lb_pref, &mut MemStore::default(), None, |r| {
        Ok(r.with_large_blob(Some(false)))
    })?
    .map_err(|e| e.to_string())?;
    assert_eq!(done.large_blob(), LargeBlobSupport::Unsupported);

    let lb_req = plain.clone().large_blob(LargeBlobRequest::Required);
    let refused = register_with(&rp_reject, &lb_req, &mut MemStore::default(), None, |r| {
        Ok(r.with_large_blob(Some(false)))
    })?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Registration(28))))
    );
    let done = register_with(&rp_reject, &lb_req, &mut MemStore::default(), None, |r| {
        Ok(r.with_large_blob(Some(true)))
    })?
    .map_err(|e| e.to_string())?;
    assert_eq!(done.large_blob(), LargeBlobSupport::Supported);

    // appidExclude allowed when requested, refused when unrequested under Reject
    let app_id = AppId::parse("https://example.org/app-id.json").map_err(|e| e.to_string())?;
    let with_excl = plain.clone().app_id_exclude(app_id);
    let done = register_with(
        &rp_reject,
        &with_excl,
        &mut MemStore::default(),
        None,
        |r| Ok(r.with_app_id_exclude(false)),
    )?;
    assert!(done.err().is_none());
    let refused = register_with(&rp_reject, &plain, &mut MemStore::default(), None, |r| {
        Ok(r.with_app_id_exclude(false))
    })?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Registration(28))))
    );
    Ok(())
}

#[test]
fn app_id_switches_rp_id_hash_only_when_requested_and_reported() -> Result<(), String> {
    let app_id_text = "https://example.org/app-id.json";
    let app_id = AppId::parse(app_id_text).map_err(|e| e.to_string())?;
    let timeout = Timeout::from_secs(60).map_err(|e| e.to_string())?;
    let rp_ignore = build_rp(UnsolicitedExtensions::Ignore).map_err(|e| e.to_string())?;

    let mut store = MemStore::default();
    enrolled_with_key(&rp_ignore, &mut store)?;

    // 1. Requested + appid:true + rpIdHash=SHA-256(app_id) -> Used
    let opts = AuthenticationOptions::new(Requirement::Required, timeout).app_id(app_id.clone());
    let resp = signed_assertion(app_id_text, &[10; 32], 1, None)?.with_app_id(true);
    let assertion = authenticate_with(
        &rp_ignore,
        &mut store,
        &opts,
        Allow::Discoverable,
        [10; 32],
        &resp,
    )?
    .map_err(|e| e.to_string())?;
    assert_eq!(assertion.app_id(), AppIdUsed::Used);

    // 2. Requested + appid:true + rpIdHash=SHA-256(rp_id) -> RpIdHash at step 15
    let wrong_hash = signed_assertion("example.org", &[11; 32], 2, None)?.with_app_id(true);
    let refused = authenticate_with(
        &rp_ignore,
        &mut store,
        &opts,
        Allow::Discoverable,
        [11; 32],
        &wrong_hash,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::RpIdHash, Some(SpecStep::Authentication(15))))
    );

    // 3. Requested + appid:false + rpIdHash=SHA-256(rp_id) -> NotUsed
    let not_used = signed_assertion("example.org", &[12; 32], 3, None)?.with_app_id(false);
    let assertion = authenticate_with(
        &rp_ignore,
        &mut store,
        &opts,
        Allow::Discoverable,
        [12; 32],
        &not_used,
    )?
    .map_err(|e| e.to_string())?;
    assert_eq!(assertion.app_id(), AppIdUsed::NotUsed);

    // 4. Requested + appid:false + rpIdHash=SHA-256(app_id) -> RpIdHash at step 15
    let mismatched = signed_assertion(app_id_text, &[13; 32], 4, None)?.with_app_id(false);
    let refused = authenticate_with(
        &rp_ignore,
        &mut store,
        &opts,
        Allow::Discoverable,
        [13; 32],
        &mismatched,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::RpIdHash, Some(SpecStep::Authentication(15))))
    );

    // 5. NOT requested + appid:true -> Extension at step 23 even under Ignore
    let plain = AuthenticationOptions::new(Requirement::Required, timeout);
    let unsolicited = signed_assertion("example.org", &[14; 32], 5, None)?.with_app_id(true);
    let refused = authenticate_with(
        &rp_ignore,
        &mut store,
        &plain,
        Allow::Discoverable,
        [14; 32],
        &unsolicited,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Authentication(23))))
    );
    Ok(())
}

#[test]
fn authentication_prf_and_large_blob_verify_and_refuse_contradictions() -> Result<(), String> {
    let timeout = Timeout::from_secs(60).map_err(|e| e.to_string())?;
    let rp = build_rp(UnsolicitedExtensions::Reject).map_err(|e| e.to_string())?;
    let mut store = MemStore::default();
    let id = enrolled_with_key(&rp, &mut store)?;
    let user = UserHandle::from_stored(USER).map_err(|e| e.to_string())?;
    let listed = [CredentialDescriptor::new(id.clone(), &[])];
    let allow = Allow::User {
        user: &user,
        credentials: &listed,
    };

    // prf_for overrides default single-salt prf with two-salt eval
    let single = PrfEval::new(b"default").map_err(|e| e.to_string())?;
    let pair = PrfEval::new(b"one")
        .and_then(|e| e.with_second(b"two"))
        .map_err(|e| e.to_string())?;
    let opts = AuthenticationOptions::new(Requirement::Required, timeout)
        .prf(single.clone())
        .prf_for(id.clone(), single)
        .prf_for(id, pair)
        .large_blob(LargeBlobOp::Read);

    let payload = vec![0xab; 1024];
    let resp = signed_assertion("example.org", &[20; 32], 1, None)?
        .with_prf(Some([0x33; 32]), Some([0x44; 32]))
        .with_large_blob_read(Some(&payload))
        .map_err(|e| e.to_string())?;
    let assertion = authenticate_with(&rp, &mut store, &opts, allow, [20; 32], &resp)?
        .map_err(|e| e.to_string())?;
    match assertion.prf() {
        PrfResult::Evaluated(out) => {
            assert_eq!(
                out.first().digest(),
                Digest::from_bytes(Sha256::digest([0x33; 32]).into())
            );
            assert_eq!(
                out.second().map(|s| s.digest()),
                Some(Digest::from_bytes(Sha256::digest([0x44; 32]).into()))
            );
        }
        other => return Err(format!("expected Evaluated, got {other:?}")),
    }
    match assertion.large_blob() {
        LargeBlobOutcome::Read(secret) => {
            assert_eq!(
                secret.digest(),
                Digest::from_bytes(Sha256::digest(&payload).into())
            );
        }
        other => return Err(format!("expected Read, got {other:?}")),
    }

    // Contradiction: written reported on a Read request
    let read_opts =
        AuthenticationOptions::new(Requirement::Required, timeout).large_blob(LargeBlobOp::Read);
    let contradiction =
        signed_assertion("example.org", &[21; 32], 2, None)?.with_large_blob_written(true);
    let refused = authenticate_with(&rp, &mut store, &read_opts, allow, [21; 32], &contradiction)?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Authentication(23))))
    );

    // Contradiction: blob reported on a Write request
    let write_opts = AuthenticationOptions::new(Requirement::Required, timeout)
        .large_blob(LargeBlobOp::Write(b"hi".to_vec()));
    let contradiction = signed_assertion("example.org", &[22; 32], 3, None)?
        .with_large_blob_read(Some(b"hi"))
        .map_err(|e| e.to_string())?;
    let refused = authenticate_with(
        &rp,
        &mut store,
        &write_opts,
        allow,
        [22; 32],
        &contradiction,
    )?;
    assert_eq!(
        refused.err().map(|e| (e.kind(), e.spec_step())),
        Some((ErrorKind::Extension, Some(SpecStep::Authentication(23))))
    );

    // Write -> NotDone when written: false
    let not_written =
        signed_assertion("example.org", &[23; 32], 4, None)?.with_large_blob_written(false);
    let assertion = authenticate_with(&rp, &mut store, &write_opts, allow, [23; 32], &not_written)?
        .map_err(|e| e.to_string())?;
    assert!(matches!(assertion.large_blob(), LargeBlobOutcome::NotDone));
    Ok(())
}

#[cfg(feature = "serde")]
#[test]
fn json_large_blob_handles_full_bound_and_rejects_duplicate_extension_keys() -> Result<(), String> {
    let base = r#"{"id":"dmlydHVhbC1jcmVkZW50aWFs","rawId":"dmlydHVhbC1jcmVkZW50aWFs","type":"public-key","response":{"clientDataJSON":"eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRa0pDUWtKQ1FrSkNRayIsIm9yaWdpbiI6Imh0dHBzOi8vZXhhbXBsZS5vcmcifQ","authenticatorData":"v6vDdDKViwYzYNOtZGHJxHNa5_jt1GWSpeDwFFKy5LUFAAAAAQ","signature":"MAYCAQECAQE","userHandle":"dXNlci1oYW5kbGU"},"clientExtensionResults":"#;
    let max_blob = ident_base::b64url_encode(&vec![0x42; ident_webauthn_rp::MAX_LARGE_BLOB]);
    let at_bound = format!(r#"{base}{{"largeBlob":{{"blob":"{max_blob}"}}}}}}"#);
    assert_eq!(
        serde_json::from_str::<AuthenticationResponse>(&at_bound)
            .err()
            .map(|e| e.to_string()),
        None
    );

    let over_blob = ident_base::b64url_encode(&vec![0x42; ident_webauthn_rp::MAX_LARGE_BLOB + 1]);
    let over = format!(r#"{base}{{"largeBlob":{{"blob":"{over_blob}"}}}}}}"#);
    let err = serde_json::from_str::<AuthenticationResponse>(&over)
        .err()
        .map(|e| e.to_string())
        .unwrap_or_default();
    assert!(err.starts_with("input exceeds a size bound"), "{err}");

    for bad_ext in [
        r#"{"appid":true,"appid":false}"#,
        r#"{"credProps":{"rk":true},"credProps":{}}"#,
        r#"{"credProps":{"rk":true,"rk":false}}"#,
        r#"{"prf":{},"prf":{}}"#,
        r#"{"prf":{"results":{}}}"#,
        r#"{"largeBlob":{},"largeBlob":{}}"#,
        r#"{"largeBlob":{"written":true,"written":false}}"#,
    ] {
        let body = format!("{base}{bad_ext}}}");
        let err = serde_json::from_str::<AuthenticationResponse>(&body)
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default();
        assert!(
            err.starts_with("input is not well-formed"),
            "{bad_ext}: {err}"
        );
    }
    Ok(())
}
