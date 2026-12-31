use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use ident_base::{
    BrowserBinding, Digest, Effect as BaseEffect, Entropy, Secret, Slot, Store, UnixTime,
};
use ident_store_memory::MemStore;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};

use super::{
    Assertion, AssertionVerification, Backup, BackupState, Counter, Registered, UserVerification,
};
use crate::error::{Error, ErrorKind, SpecStep};
use crate::extensions::{AppId, LargeBlobOp};
use crate::options::{
    Allow, AuthenticationOptions, CredentialDescriptor, DisplayName, Mediation,
    RegistrationOptions, Requirement, ResidentKey, Timeout, Transport, UserEntity, UserHandle,
    UserName,
};
use crate::policy::{
    CounterPolicy, CrossOrigin, Origin, RelyingParty, RpId, TrustPolicy, UnsolicitedExtensions,
};
use crate::record::{
    Aaguid, AuthenticationCeremony, Credential, CredentialId, Key, Record, RegistrationCeremony,
};
use crate::response::{AuthenticationResponse, RegistrationResponse, sha256};
use crate::testing::{attestation, auth_data, bad, key};
use crate::trust::{Attestation, AttestationType, Format, Trust, TrustSource};
use crate::{MAX_LISTED_CREDENTIALS, MAX_RECORD};

const NOW: u64 = 100;
const DEADLINE: u64 = 160;
const ID: &[u8] = b"id";
const USER: &[u8] = b"user";

fn shape(effect: &BaseEffect<Key, Record>) -> (usize, usize) {
    (
        effect.guards().count(),
        effect.puts().count() + effect.deletes().count(),
    )
}

struct Fx {
    key: SigningKey,
    rp: RelyingParty,
    ceremony: AuthenticationCeremony,
    stored: Credential,
    browser: BrowserBinding,
    now: u64,
    flags: u8,
    count: u32,
    rp_hash: Digest,
    kind: String,
    origin: String,
    cross: String,
    challenge: [u8; 32],
    raw_id: Vec<u8>,
    handle: Option<Vec<u8>>,
    extensions: bool,
}

struct Done {
    result: Result<Assertion, Error>,
    left: BTreeMap<Key, Record>,
    before: BTreeMap<Key, Record>,
    shape: (usize, usize),
}

impl Fx {
    fn new() -> Result<Self, Error> {
        let (key, _, public_key) = key()?;
        let rp = RelyingParty::builder(
            RpId::parse("example.org")?,
            DisplayName::parse("Example")?,
            Origin::parse("https://example.org")?,
            CounterPolicy::Reject,
        )
        .build()?;
        let browser = BrowserBinding::from(&Secret::new([5; 32]));
        let challenge = [9; 32];
        let user = UserHandle::from_stored(USER)?;
        let ceremony = AuthenticationCeremony {
            challenge: sha256(&challenge),
            browser: browser.digest(),
            deadline: UnixTime::new(DEADLINE),
            user: Some(user.clone()),
            allowed: vec![],
            options: AuthenticationOptions::new(Requirement::Preferred, Timeout::from_secs(60)?),
        };
        let stored = Credential {
            id: CredentialId::from_bytes(ID)?,
            public_key,
            sign_count: 5,
            uv_initialized: UserVerification::Verified,
            transports: vec![],
            backup: Backup::SingleDevice,
            user,
            aaguid: Aaguid::from_bytes([0; 16]),
            attestation: Attestation {
                format: Format::None,
                kind: AttestationType::None,
                trust: Trust::Unanchored,
                chain: vec![],
                anchor: None,
            },
        };
        Ok(Self {
            key,
            rp,
            ceremony,
            stored,
            browser,
            now: NOW,
            flags: 0x01,
            count: 6,
            rp_hash: sha256(b"example.org"),
            kind: "webauthn.get".into(),
            origin: "https://example.org".into(),
            cross: String::new(),
            challenge,
            raw_id: ID.to_vec(),
            handle: Some(USER.to_vec()),
            extensions: false,
        })
    }

    fn response(&self) -> Result<AuthenticationResponse, Error> {
        let challenge = ident_base::b64url_encode(&self.challenge);
        let json = format!(
            r#"{{"type":"{}","challenge":"{challenge}","origin":"{}"{}}}"#,
            self.kind, self.origin, self.cross
        );
        let mut data = [
            self.rp_hash.as_bytes().as_slice(),
            &[self.flags | if self.extensions { 0x80 } else { 0 }],
            &self.count.to_be_bytes(),
        ]
        .concat();
        if self.extensions {
            data.push(0xa0);
        }
        let signed = [data.as_slice(), sha256(json.as_bytes()).as_bytes()].concat();
        let signature: Signature = self.key.sign(&signed);
        AuthenticationResponse::new(
            &self.raw_id,
            json.as_bytes(),
            &data,
            signature.to_der().as_bytes(),
            self.handle.as_deref(),
        )
    }

    fn run(&self) -> Result<Done, Error> {
        let start = UnixTime::new(0);
        let mut store: MemStore<Key, Record> = MemStore::default();
        let ceremony = Key::Ceremony(self.ceremony.challenge);
        let credential = Key::Credential(self.stored.id.clone());
        let rows = [
            (&ceremony, Record::Authentication(self.ceremony.clone())),
            (&credential, Record::Credential(self.stored.clone())),
        ];
        for (seed, (key, record)) in (11..).zip(rows) {
            let seed =
                BaseEffect::created(&mut ident_testkit::seeded(seed), key.clone(), record, None);
            store.apply(&seed, start).map_err(bad)?.map_err(bad)?;
        }
        let before = store.contents(start);
        let rows = store
            .load(&[ceremony.clone(), credential.clone()], start)
            .map_err(bad)?;
        let (Some(Slot::Row(c)), Some(Slot::Row(s))) = (rows.get(&ceremony), rows.get(&credential))
        else {
            return Err(bad(()));
        };
        let state = AuthenticationCeremony::from_row(c, |r| Some(r))?;
        let stored = Credential::from_row(s, |r| Some(r))?;
        let verdict = self.rp.finish_authentication(
            state,
            stored,
            &self.response()?,
            &self.browser,
            UnixTime::new(self.now),
            &mut ident_testkit::seeded(20),
        );
        let shape = shape(verdict.effect());
        let receipt = store
            .apply(verdict.effect(), start)
            .map_err(bad)?
            .map_err(bad)?;
        Ok(Done {
            result: verdict.settle(receipt).map_err(bad)?,
            left: store.contents(start),
            before,
            shape,
        })
    }

    fn refused(&self) -> Result<Refusal, Error> {
        let done = self.run()?;
        let err = done.result.err().ok_or(bad(()))?;
        assert_eq!(
            done.left.keys().collect::<Vec<_>>(),
            vec![&Key::Credential(self.stored.id.clone())],
            "a refusal deletes the ceremony alone"
        );
        assert_eq!(
            done.left.get(&Key::Credential(self.stored.id.clone())),
            done.before.get(&Key::Credential(self.stored.id.clone()))
        );
        Ok((err.kind(), err.spec_step()))
    }
}

fn step(n: u8) -> Option<SpecStep> {
    Some(SpecStep::Authentication(n))
}

#[test]
fn a_valid_assertion_updates_the_credential_and_deletes_the_ceremony() -> Result<(), Error> {
    let done = Fx::new()?.run()?;
    let assertion = done.result?;
    assert_eq!(
        (
            assertion.credential_id().as_bytes(),
            assertion.user().as_bytes()
        ),
        (ID, USER)
    );
    assert_eq!(assertion.counter(), Counter::Advanced(6));
    assert_eq!(
        assertion.user_verification(),
        AssertionVerification::PresenceOnly
    );
    assert_eq!(assertion.backup(), Backup::SingleDevice);
    let key = Key::Credential(CredentialId::from_bytes(ID)?);
    assert_eq!(done.left.keys().collect::<Vec<_>>(), vec![&key]);
    let Some(Record::Credential(c)) = done.left.get(&key) else {
        return Err(bad(()));
    };
    assert_eq!(
        (c.sign_count(), c.uv_initialized(), c.backup()),
        (6, UserVerification::Verified, Backup::SingleDevice)
    );
    Ok(())
}

type Case<'a, T> = (&'a str, &'a dyn Fn(&mut T), ErrorKind, Option<SpecStep>);

type Refusal = (ErrorKind, Option<SpecStep>);

fn each_refuses<T>(
    new: fn() -> Result<T, Error>,
    refused: fn(&T) -> Result<Refusal, Error>,
    cases: &[Case<'_, T>],
) -> Result<(), Error> {
    for (name, change, kind, step) in cases {
        let mut fx = new()?;
        change(&mut fx);
        assert_eq!(refused(&fx)?, (*kind, *step), "{name}");
    }
    Ok(())
}

fn stranger() -> BrowserBinding {
    BrowserBinding::from(&Secret::new([6; 32]))
}

#[test]
fn each_check_names_its_kind_and_step() -> Result<(), Error> {
    let other_id = CredentialId::from_bytes(b"other")?;
    let other_user = UserHandle::from_stored(b"other")?;
    let other_key = SigningKey::from_slice(&[8; 32]).map_err(bad)?;
    let cases: &[Case<'_, Fx>] = &[
        (
            "another browser",
            &|f| f.browser = stranger(),
            ErrorKind::BrowserMismatch,
            None,
        ),
        (
            "at the deadline",
            &|f| f.now = DEADLINE,
            ErrorKind::Expired,
            None,
        ),
        (
            "another browser, at the deadline",
            &|f| (f.browser, f.now) = (stranger(), DEADLINE),
            ErrorKind::BrowserMismatch,
            None,
        ),
        (
            "not in the allow list",
            &|f| f.ceremony.allowed = vec![sha256(b"other")],
            ErrorKind::NotAllowed,
            step(5),
        ),
        (
            "another stored id",
            &|f| f.stored.id = other_id.clone(),
            ErrorKind::CredentialMismatch,
            step(6),
        ),
        (
            "another stored user",
            &|f| f.stored.user = other_user.clone(),
            ErrorKind::UserHandleMismatch,
            step(6),
        ),
        (
            "another user handle",
            &|f| f.handle = Some(b"other".to_vec()),
            ErrorKind::UserHandleMismatch,
            step(6),
        ),
        (
            "type",
            &|f| f.kind = "webauthn.create".into(),
            ErrorKind::Type,
            step(10),
        ),
        (
            "challenge",
            &|f| f.challenge = [8; 32],
            ErrorKind::ChallengeMismatch,
            step(11),
        ),
        (
            "origin",
            &|f| f.origin = "https://evil.example".into(),
            ErrorKind::OriginMismatch,
            step(12),
        ),
        (
            "crossOrigin",
            &|f| f.cross = r#","crossOrigin":true"#.into(),
            ErrorKind::CrossOriginDenied,
            step(13),
        ),
        (
            "topOrigin",
            &|f| f.cross = r#","topOrigin":"https://a.example""#.into(),
            ErrorKind::TopOriginDenied,
            step(14),
        ),
        (
            "RP ID hash",
            &|f| f.rp_hash = sha256(b"evil.example"),
            ErrorKind::RpIdHash,
            step(15),
        ),
        (
            "no UP",
            &|f| f.flags = 0,
            ErrorKind::UserNotPresent,
            step(16),
        ),
        (
            "UV required, not set",
            &|f| f.ceremony.options.user_verification = Requirement::Required,
            ErrorKind::UserNotVerified,
            step(17),
        ),
        (
            "BS without BE",
            &|f| f.flags = 0x11,
            ErrorKind::BackupStateWithoutEligibility,
            step(18),
        ),
        (
            "BE set, stored without",
            &|f| f.flags = 0x09,
            ErrorKind::BackupEligibilityChanged,
            step(19),
        ),
        (
            "BE clear, stored with",
            &|f| f.stored.backup = Backup::MultiDevice(BackupState::BackedUp),
            ErrorKind::BackupEligibilityChanged,
            step(19),
        ),
        (
            "count equal to the stored",
            &|f| f.count = 5,
            ErrorKind::CounterRegressed,
            step(22),
        ),
        (
            "stored count above",
            &|f| f.stored.sign_count = 7,
            ErrorKind::CounterRegressed,
            step(22),
        ),
        (
            "extensions",
            &|f| {
                f.extensions = true;
                f.rp.unsolicited = UnsolicitedExtensions::Reject;
            },
            ErrorKind::Extension,
            step(23),
        ),
        (
            "another signing key",
            &|f| f.key = other_key.clone(),
            ErrorKind::Signature,
            step(21),
        ),
    ];
    each_refuses(Fx::new, Fx::refused, cases)
}

#[test]
fn the_deadline_is_exclusive() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.now = DEADLINE - 1;
    assert_eq!(fx.run()?.result.map(reported), Ok(accepted()));
    Ok(())
}

#[test]
fn a_wrong_browser_fails_before_anything_else_is_read() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.browser = BrowserBinding::from(&Secret::new([6; 32]));
    fx.kind = "webauthn.create".into();
    assert_eq!(fx.refused()?.0, ErrorKind::BrowserMismatch);
    Ok(())
}

#[test]
fn users_are_matched_by_the_allow_mode() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.handle = None;
    assert_eq!(
        fx.run()?.result.map(reported),
        Ok(accepted()),
        "a user handle is optional when the user is named"
    );
    fx.ceremony.user = None;
    assert_eq!(
        fx.refused()?,
        (ErrorKind::UserHandleMismatch, step(6)),
        "discoverable needs the handle"
    );
    fx.handle = Some(USER.to_vec());
    assert_eq!(fx.run()?.result.map(reported), Ok(accepted()));
    fx.handle = Some(b"other".to_vec());
    assert_eq!(fx.refused()?.0, ErrorKind::UserHandleMismatch);
    fx.handle = Some(USER.to_vec());
    fx.stored.user = UserHandle::from_stored(b"other")?;
    assert_eq!(fx.refused()?.0, ErrorKind::UserHandleMismatch);
    Ok(())
}

#[test]
fn an_allow_list_admits_its_members() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.ceremony.allowed = vec![sha256(b"other"), sha256(ID)];
    assert_eq!(fx.run()?.result.map(reported), Ok(accepted()));
    Ok(())
}

#[test]
fn cross_origin_follows_the_policy() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    let top = Origin::parse("https://top.example")?;
    let listed = |tops: Vec<Origin>| CrossOrigin::Listed(tops);
    let cross = r#","crossOrigin":true"#;
    let with_top = r#","crossOrigin":true,"topOrigin":"https://top.example""#;
    for (policy, json, want) in [
        (CrossOrigin::AnyTop, cross, None),
        (CrossOrigin::AnyTop, with_top, None),
        (
            CrossOrigin::Deny,
            with_top,
            Some(ErrorKind::CrossOriginDenied),
        ),
        (listed(vec![top.clone()]), with_top, None),
        (
            listed(vec![top.clone()]),
            cross,
            Some(ErrorKind::TopOriginDenied),
        ),
        (
            listed(vec![Origin::parse("https://other.example")?, top.clone()]),
            with_top,
            None,
        ),
        (
            listed(vec![Origin::parse("https://other.example")?]),
            with_top,
            Some(ErrorKind::TopOriginDenied),
        ),
        (
            CrossOrigin::AnyTop,
            r#","crossOrigin":false,"topOrigin":"https://top.example""#,
            Some(ErrorKind::TopOriginDenied),
        ),
        (CrossOrigin::AnyTop, r#","crossOrigin":false"#, None),
    ] {
        fx.rp.cross_origin = policy;
        fx.cross = json.into();
        assert_eq!(fx.run()?.result.err().map(|e| e.kind()), want, "{json}");
    }
    let mut fx = Fx::new()?;
    fx.rp.origins.push(Origin::parse("https://second.example")?);
    fx.origin = "https://second.example".into();
    assert_eq!(
        fx.run()?.result.map(reported),
        Ok(accepted()),
        "any configured origin matches"
    );
    Ok(())
}

#[test]
fn counters_follow_the_policy() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.stored.sign_count = 0;
    fx.count = 0;
    assert_eq!(fx.run()?.result?.counter(), Counter::Unsupported);
    fx.count = 1;
    assert_eq!(fx.run()?.result?.counter(), Counter::Advanced(1));
    fx.stored.sign_count = 5;
    fx.count = 5;
    fx.rp.counter = CounterPolicy::Tolerate;
    let done = fx.run()?;
    assert_eq!(
        done.result?.counter(),
        Counter::Regressed { stored: 5, seen: 5 }
    );
    let Some(Record::Credential(c)) = done.left.get(&Key::Credential(fx.stored.id.clone())) else {
        return Err(bad(()));
    };
    assert_eq!(c.sign_count(), 5, "a regressed count is not stored");
    fx.count = 0;
    assert_eq!(
        fx.run()?.result?.counter(),
        Counter::Regressed { stored: 5, seen: 0 }
    );
    Ok(())
}

#[test]
fn user_verification_and_backup_are_reported() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.flags = 0x05;
    assert_eq!(
        fx.run()?.result?.user_verification(),
        AssertionVerification::Verified
    );
    fx.stored.uv_initialized = UserVerification::PresenceOnly;
    assert_eq!(
        fx.run()?.result?.user_verification(),
        AssertionVerification::FirstUse
    );
    fx.stored.backup = Backup::MultiDevice(BackupState::NotBackedUp);
    fx.flags = 0x1d;
    let done = fx.run()?;
    assert_eq!(
        done.result?.backup(),
        Backup::MultiDevice(BackupState::BackedUp)
    );
    let Some(Record::Credential(c)) = done.left.get(&Key::Credential(fx.stored.id.clone())) else {
        return Err(bad(()));
    };
    assert_eq!(
        (c.backup(), c.uv_initialized()),
        (
            Backup::MultiDevice(BackupState::BackedUp),
            UserVerification::PresenceOnly
        ),
        "finishing never raises uvInitialized"
    );
    fx.flags = 0x0d;
    assert_eq!(
        fx.run()?.result?.backup(),
        Backup::MultiDevice(BackupState::NotBackedUp)
    );
    fx.ceremony.options.user_verification = Requirement::Required;
    assert_eq!(
        fx.run()?.result.map(reported),
        Ok((
            ID.to_vec(),
            USER.to_vec(),
            AssertionVerification::FirstUse,
            Backup::MultiDevice(BackupState::NotBackedUp),
            Counter::Advanced(6)
        ))
    );
    fx.rp.unsolicited = UnsolicitedExtensions::Ignore;
    fx.extensions = true;
    assert_eq!(
        fx.run()?.result.map(reported),
        Ok((
            ID.to_vec(),
            USER.to_vec(),
            AssertionVerification::FirstUse,
            Backup::MultiDevice(BackupState::NotBackedUp),
            Counter::Advanced(6)
        ))
    );
    Ok(())
}

#[test]
fn confirming_raises_uv_initialized_alone() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.stored.uv_initialized = UserVerification::PresenceOnly;
    let mut store: MemStore<Key, Record> = MemStore::default();
    let key = Key::Credential(fx.stored.id.clone());
    let seed = BaseEffect::created(
        &mut ident_testkit::seeded(11),
        key.clone(),
        Record::Credential(fx.stored.clone()),
        None,
    );
    store
        .apply(&seed, UnixTime::new(0))
        .map_err(bad)?
        .map_err(bad)?;
    let rows = store
        .load(core::slice::from_ref(&key), UnixTime::new(0))
        .map_err(bad)?;
    let Some(Slot::Row(row)) = rows.get(&key) else {
        return Err(bad(()));
    };
    let row = Credential::from_row(row, |r| Some(r))?;
    let effect = fx
        .rp
        .confirm_user_verification(&row, &mut ident_testkit::seeded(13));
    store
        .apply(&effect, UnixTime::new(0))
        .map_err(bad)?
        .map_err(bad)?;
    let want = Credential {
        uv_initialized: UserVerification::Verified,
        ..fx.stored.clone()
    };
    assert_eq!(
        store.contents(UnixTime::new(0)).get(&key),
        Some(&Record::Credential(want))
    );
    Ok(())
}

#[test]
fn start_authentication_emits_the_row_and_the_options() -> Result<(), Error> {
    let fx = Fx::new()?;
    let user = UserHandle::from_stored(USER)?;
    let listed = [
        CredentialDescriptor::new(CredentialId::from_bytes(ID)?, &[]),
        CredentialDescriptor::new(CredentialId::from_bytes(b"two")?, &[]),
    ];
    let options = AuthenticationOptions::new(Requirement::Required, Timeout::from_secs(30)?);
    let (request, effect) = fx.rp.start_authentication(
        Allow::User {
            user: &user,
            credentials: &listed,
        },
        &options,
        &fx.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    let puts: Vec<_> = effect.puts().collect();
    let [(key, Record::Authentication(c), Some(expiry))] = puts.as_slice() else {
        return Err(bad(()));
    };
    assert_eq!(**key, Key::Ceremony(sha256(&request.challenge)));
    assert_eq!(
        (*expiry, c.deadline),
        (UnixTime::new(NOW + 30), UnixTime::new(NOW + 30))
    );
    assert_eq!(c.challenge, sha256(&request.challenge));
    assert_eq!(c.browser, fx.browser.digest());
    assert_eq!((c.user.as_ref(), c.options.clone()), (Some(&user), options));
    assert_eq!(c.allowed, vec![sha256(ID), sha256(b"two")]);
    assert_eq!(request.allow, listed);
    assert_eq!(request.rp_id, *fx.rp.id());
    assert_eq!(effect.guards().count() + effect.deletes().count(), 1);
    let again = fx.rp.start_authentication(
        Allow::Discoverable,
        &AuthenticationOptions::new(Requirement::Required, Timeout::from_secs(30)?),
        &fx.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    assert_eq!(
        again.0.challenge, request.challenge,
        "the challenge is the entropy's 32 bytes"
    );
    let puts: Vec<_> = again.1.puts().collect();
    let [(_, Record::Authentication(d), _)] = puts.as_slice() else {
        return Err(bad(()));
    };
    assert_eq!((d.user.clone(), d.allowed.clone()), (None, vec![]));
    Ok(())
}

#[test]
fn start_authentication_is_bounded() -> Result<(), Error> {
    let fx = Fx::new()?;
    let user = UserHandle::from_stored(USER)?;
    let descriptor = CredentialDescriptor::new(CredentialId::from_bytes(ID)?, &[]);
    let options = AuthenticationOptions::new(Requirement::Preferred, Timeout::from_secs(30)?);
    let start = |n: usize, options: &AuthenticationOptions| {
        let listed = vec![descriptor.clone(); n];
        fx.rp
            .start_authentication(
                Allow::User {
                    user: &user,
                    credentials: &listed,
                },
                options,
                &fx.browser,
                UnixTime::new(NOW),
                &mut ident_testkit::seeded(5),
            )
            .map(|_| ())
    };
    assert_eq!(start(MAX_LISTED_CREDENTIALS, &options), Ok(()));
    assert_eq!(
        start(MAX_LISTED_CREDENTIALS + 1, &options)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    let mut big = options.clone();
    big.extensions.large_blob = Some(LargeBlobOp::Write(vec![0; MAX_RECORD]));
    assert_eq!(
        start(0, &big).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    let blob = |n: usize| {
        let mut o = options.clone();
        o.extensions.large_blob = Some(LargeBlobOp::Write(vec![0; n]));
        o
    };
    let (_, effect) = fx.rp.start_authentication(
        Allow::User {
            user: &user,
            credentials: &[],
        },
        &blob(0),
        &fx.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    let Some((_, empty, _)) = effect.puts().next() else {
        return Err(bad(()));
    };
    let room = MAX_RECORD - empty.encode()?.len();
    assert_eq!(start(0, &blob(room)), Ok(()), "a row of exactly MAX_RECORD");
    assert_eq!(
        start(0, &blob(room + 1)).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

struct Reg {
    rp: RelyingParty,
    ceremony: RegistrationCeremony,
    browser: BrowserBinding,
    extensions: bool,
    now: u64,
    flags: u8,
    count: u32,
    rp_hash: Digest,
    kind: String,
    origin: String,
    cross: String,
    challenge: [u8; 32],
    fmt: String,
    stmt: Vec<u8>,
    transports: Vec<Transport>,
}

struct Registering {
    result: Result<Registered, Error>,
    left: BTreeMap<Key, Record>,
    shape: (usize, usize),
}

struct Unknown;

impl TrustSource for Unknown {
    fn decide(&self, _: &crate::trust::TrustQuery<'_>) -> crate::trust::TrustDecision<'_> {
        crate::trust::TrustDecision::Unknown
    }
}

type Reported = (Vec<u8>, Vec<u8>, AssertionVerification, Backup, Counter);

fn reported(a: Assertion) -> Reported {
    (
        a.credential_id().as_bytes().to_vec(),
        a.user().as_bytes().to_vec(),
        a.user_verification(),
        a.backup(),
        a.counter(),
    )
}

fn accepted() -> Reported {
    (
        ID.to_vec(),
        USER.to_vec(),
        AssertionVerification::PresenceOnly,
        Backup::SingleDevice,
        Counter::Advanced(6),
    )
}

fn enrolled() -> (Vec<u8>, UserVerification, Backup) {
    (
        ID.to_vec(),
        UserVerification::PresenceOnly,
        Backup::SingleDevice,
    )
}

fn registered(r: Registered) -> (Vec<u8>, UserVerification, Backup) {
    (
        r.credential().id().as_bytes().to_vec(),
        r.user_verification(),
        r.credential().backup(),
    )
}

impl Reg {
    fn new() -> Result<Self, Error> {
        let browser = BrowserBinding::from(&Secret::new([5; 32]));
        let challenge = [9; 32];
        let options = RegistrationOptions::new(
            Requirement::Preferred,
            ResidentKey::Preferred,
            Timeout::from_secs(60)?,
        );
        Ok(Self {
            rp: Fx::new()?.rp,
            ceremony: RegistrationCeremony {
                challenge: sha256(&challenge),
                browser: browser.digest(),
                deadline: UnixTime::new(DEADLINE),
                user: UserHandle::from_stored(USER)?,
                options,
            },
            browser,
            extensions: false,
            now: NOW,
            flags: 0x41,
            count: 3,
            rp_hash: sha256(b"example.org"),
            kind: "webauthn.create".into(),
            origin: "https://example.org".into(),
            cross: String::new(),
            challenge,
            fmt: "none".into(),
            stmt: vec![0xa0],
            transports: vec![Transport::Usb, Transport::Usb, Transport::Nfc],
        })
    }

    fn response(&self) -> Result<RegistrationResponse, Error> {
        let json = format!(
            r#"{{"type":"{}","challenge":"{}","origin":"{}"{}}}"#,
            self.kind,
            ident_base::b64url_encode(&self.challenge),
            self.origin,
            self.cross
        );
        let (_, cose, _) = key()?;
        let cose = [cose, if self.extensions { vec![0xa0] } else { vec![] }].concat();
        let data = auth_data(
            self.rp_hash.as_bytes(),
            self.flags | if self.extensions { 0x80 } else { 0 },
            self.count,
            ID,
            &cose,
        );
        RegistrationResponse::new(
            ID,
            json.as_bytes(),
            &attestation(&self.fmt, &self.stmt, &data),
            &self.transports,
        )
    }

    fn run(&self) -> Result<Registering, Error> {
        let start = UnixTime::new(0);
        let mut store: MemStore<Key, Record> = MemStore::default();
        let ceremony = Key::Ceremony(self.ceremony.challenge);
        let seed = BaseEffect::created(
            &mut ident_testkit::seeded(11),
            ceremony.clone(),
            Record::Registration(self.ceremony.clone()),
            None,
        );
        store.apply(&seed, start).map_err(bad)?.map_err(bad)?;
        let rows = store
            .load(core::slice::from_ref(&ceremony), start)
            .map_err(bad)?;
        let Some(Slot::Row(row)) = rows.get(&ceremony) else {
            return Err(bad(()));
        };
        let state = RegistrationCeremony::from_row(row, |r| Some(r))?;
        let verdict = self.rp.finish_registration(
            state,
            &self.response()?,
            &self.browser,
            &Unknown,
            UnixTime::new(self.now),
            &mut ident_testkit::seeded(20),
        );
        let shape = shape(verdict.effect());
        let receipt = store
            .apply(verdict.effect(), start)
            .map_err(bad)?
            .map_err(bad)?;
        Ok(Registering {
            result: verdict.settle(receipt).map_err(bad)?,
            left: store.contents(start),
            shape,
        })
    }

    fn refused(&self) -> Result<Refusal, Error> {
        if let Err(e) = self.response() {
            return Ok((e.kind(), e.spec_step()));
        }
        let done = self.run()?;
        let err = done.result.err().ok_or(bad(()))?;
        assert!(
            done.left.is_empty(),
            "a refusal deletes the ceremony and registers nothing"
        );
        Ok((err.kind(), err.spec_step()))
    }
}

fn at(n: u8) -> Option<SpecStep> {
    Some(SpecStep::Registration(n))
}

#[test]
fn a_valid_registration_reserves_the_credential_and_deletes_the_ceremony() -> Result<(), Error> {
    let done = Reg::new()?.run()?;
    let registered = done.result?;
    assert_eq!(
        registered.user_verification(),
        UserVerification::PresenceOnly
    );
    let c = registered.credential();
    assert_eq!(
        (c.id().as_bytes(), c.user().as_bytes(), c.sign_count()),
        (ID, USER, 3)
    );
    assert_eq!(
        (c.uv_initialized(), c.backup(), c.aaguid(), c.transports()),
        (
            UserVerification::PresenceOnly,
            Backup::SingleDevice,
            Aaguid::from_bytes([8; 16]),
            &[Transport::Usb, Transport::Nfc][..]
        )
    );
    assert_eq!(
        (
            c.attestation().format(),
            c.attestation().kind(),
            c.attestation().trust()
        ),
        (Format::None, AttestationType::None, Trust::Unanchored)
    );
    assert_eq!(
        (c.attestation().chain(), c.attestation().anchor()),
        (&[][..], None)
    );
    assert_eq!(c.algorithm(), crate::cose::CoseAlgorithm::Es256);
    assert_eq!(
        done.left.keys().collect::<Vec<_>>(),
        vec![&Key::Credential(CredentialId::from_bytes(ID)?)]
    );
    assert_eq!(
        done.left.values().next(),
        Some(&Record::Credential(c.clone()))
    );
    Ok(())
}

#[test]
fn a_credential_row_past_the_record_bound_is_refused_at_finish() -> Result<(), Error> {
    let mut credential = Reg::new()?.run()?.result?.credential().clone();
    assert_eq!(super::credential_fits(&credential), Ok(()));
    credential.attestation.chain = vec![sha256(b"c"); 255];
    let row = Record::Credential(credential.clone());
    assert_eq!(
        row.encode().err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        super::credential_fits(&credential).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn each_registration_check_names_its_kind_and_step() -> Result<(), Error> {
    let rs256 = crate::cose::CoseAlgorithm::Rs256;
    let cases: &[Case<'_, Reg>] = &[
        (
            "another browser",
            &|f| f.browser = stranger(),
            ErrorKind::BrowserMismatch,
            None,
        ),
        (
            "at the deadline",
            &|f| f.now = DEADLINE,
            ErrorKind::Expired,
            None,
        ),
        (
            "another browser, at the deadline",
            &|f| (f.browser, f.now) = (stranger(), DEADLINE),
            ErrorKind::BrowserMismatch,
            None,
        ),
        (
            "type",
            &|f| f.kind = "webauthn.get".into(),
            ErrorKind::Type,
            at(7),
        ),
        (
            "challenge",
            &|f| f.challenge = [8; 32],
            ErrorKind::ChallengeMismatch,
            at(8),
        ),
        (
            "origin",
            &|f| f.origin = "https://evil.example".into(),
            ErrorKind::OriginMismatch,
            at(9),
        ),
        (
            "crossOrigin",
            &|f| f.cross = r#","crossOrigin":true"#.into(),
            ErrorKind::CrossOriginDenied,
            at(10),
        ),
        (
            "topOrigin",
            &|f| f.cross = r#","topOrigin":"https://a.example""#.into(),
            ErrorKind::TopOriginDenied,
            at(11),
        ),
        (
            "RP ID hash",
            &|f| f.rp_hash = sha256(b"evil.example"),
            ErrorKind::RpIdHash,
            at(14),
        ),
        (
            "no UP",
            &|f| f.flags = 0x40,
            ErrorKind::UserNotPresent,
            at(15),
        ),
        (
            "UV required, not set",
            &|f| f.ceremony.options.user_verification = Requirement::Required,
            ErrorKind::UserNotVerified,
            at(16),
        ),
        (
            "BS without BE",
            &|f| f.flags = 0x51,
            ErrorKind::BackupStateWithoutEligibility,
            at(17),
        ),
        (
            "RS256 alone offered",
            &|f| f.ceremony.options = f.ceremony.options.clone().algorithm(rs256),
            ErrorKind::Algorithm,
            at(20),
        ),
        (
            "fmt None",
            &|f| f.fmt = "None".into(),
            ErrorKind::UnknownFormat,
            at(21),
        ),
        (
            "fmt compound",
            &|f| f.fmt = "compound".into(),
            ErrorKind::UnknownFormat,
            at(21),
        ),
        (
            "a statement with a member",
            &|f| f.stmt = vec![0xa1, 0x01, 0x02],
            ErrorKind::AttestationInvalid,
            at(22),
        ),
        (
            "a statement that is no map",
            &|f| f.stmt = vec![0x80],
            ErrorKind::Malformed,
            at(13),
        ),
        (
            "trust required",
            &|f| f.rp.trust = TrustPolicy::RequireTrusted,
            ErrorKind::Untrusted,
            at(24),
        ),
    ];
    each_refuses(Reg::new, Reg::refused, cases)
}

#[test]
fn the_default_algorithms_are_es256_only() -> Result<(), Error> {
    assert_eq!(
        Reg::new()?.ceremony.options.offered(),
        [crate::cose::CoseAlgorithm::Es256]
    );
    Ok(())
}

#[test]
fn registration_options_choose_flags_and_algorithms() -> Result<(), Error> {
    let mut fx = Reg::new()?;
    fx.flags = 0x40;
    fx.ceremony.options = fx
        .ceremony
        .options
        .clone()
        .mediation(Mediation::Conditional);
    assert_eq!(
        fx.run()?.result.map(registered),
        Ok(enrolled()),
        "a conditional registration needs no UP"
    );
    let mut fx = Reg::new()?;
    fx.flags = 0x45;
    fx.ceremony.options.user_verification = Requirement::Required;
    let done = fx.run()?;
    assert_eq!(done.result?.user_verification(), UserVerification::Verified);
    let mut fx = Reg::new()?;
    fx.flags = 0x59;
    let done = fx.run()?;
    assert_eq!(
        done.result?.credential().backup(),
        Backup::MultiDevice(BackupState::BackedUp)
    );
    fx.flags = 0x49;
    assert_eq!(
        fx.run()?.result?.credential().backup(),
        Backup::MultiDevice(BackupState::NotBackedUp)
    );
    let mut fx = Reg::new()?;
    fx.ceremony.options = fx
        .ceremony
        .options
        .clone()
        .algorithm(crate::cose::CoseAlgorithm::Rs256)
        .algorithm(crate::cose::CoseAlgorithm::Es256);
    assert_eq!(fx.run()?.result.map(registered), Ok(enrolled()));
    let mut fx = Reg::new()?;
    fx.cross = r#","crossOrigin":true"#.into();
    fx.rp.cross_origin = CrossOrigin::AnyTop;
    assert_eq!(fx.run()?.result.map(registered), Ok(enrolled()));
    Ok(())
}

#[test]
fn unsolicited_extensions_follow_the_policy() -> Result<(), Error> {
    let mut fx = Reg::new()?;
    fx.extensions = true;
    assert_eq!(fx.run()?.result.map(registered), Ok(enrolled()));
    fx.rp.unsolicited = UnsolicitedExtensions::Reject;
    assert_eq!(fx.refused()?, (ErrorKind::Extension, at(28)));
    Ok(())
}

#[test]
fn start_registration_emits_the_row_and_the_options() -> Result<(), Error> {
    let fx = Reg::new()?;
    let user = UserEntity::new(
        UserHandle::from_stored(USER)?,
        UserName::parse("ada")?,
        DisplayName::parse("Ada")?,
    );
    let excluded = [CredentialDescriptor::new(
        CredentialId::from_bytes(ID)?,
        &[Transport::Usb],
    )];
    let options = fx.ceremony.options.clone();
    let (creation, effect) = fx.rp.start_registration(
        &user,
        &excluded,
        &options,
        &fx.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    let puts: Vec<_> = effect.puts().collect();
    let [(key, Record::Registration(c), Some(expiry))] = puts.as_slice() else {
        return Err(bad(()));
    };
    assert_eq!(**key, Key::Ceremony(sha256(&creation.challenge)));
    assert_eq!(
        (*expiry, c.deadline, c.challenge),
        (
            UnixTime::new(NOW + 60),
            UnixTime::new(NOW + 60),
            sha256(&creation.challenge)
        )
    );
    assert_eq!(
        (c.browser, c.user.clone(), c.options.clone()),
        (fx.browser.digest(), UserHandle::from_stored(USER)?, options)
    );
    assert_eq!(
        (
            creation.rp_id.as_str(),
            creation.exclude.clone(),
            creation.user == user
        ),
        ("example.org", excluded.to_vec(), true)
    );
    assert_eq!(creation.rp_name, DisplayName::parse("Example")?);
    let mut drawn = [0; 32];
    ident_testkit::seeded(5).fill(&mut drawn);
    assert_eq!(creation.challenge, drawn);
    Ok(())
}

#[test]
fn start_registration_is_bounded() -> Result<(), Error> {
    let fx = Reg::new()?;
    let user = UserEntity::new(
        UserHandle::from_stored(USER)?,
        UserName::parse("ada")?,
        DisplayName::parse("Ada")?,
    );
    let descriptor = CredentialDescriptor::new(CredentialId::from_bytes(ID)?, &[]);
    let start = |n: usize, options: &RegistrationOptions| {
        let listed = vec![descriptor.clone(); n];
        fx.rp
            .start_registration(
                &user,
                &listed,
                options,
                &fx.browser,
                UnixTime::new(NOW),
                &mut ident_testkit::seeded(5),
            )
            .map(|(_, e)| e)
    };
    let options = fx.ceremony.options.clone();
    assert_eq!(
        start(MAX_LISTED_CREDENTIALS, &options).map(|e| e.puts().count()),
        Ok(1)
    );
    assert_eq!(
        start(MAX_LISTED_CREDENTIALS + 1, &options)
            .err()
            .map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    let sized = |n: usize| {
        let mut o = options.clone();
        o.extensions.app_id_exclude = Some(AppId("a".repeat(n)));
        o
    };
    let effect = start(0, &sized(0))?;
    let Some((_, record, _)) = effect.puts().next() else {
        return Err(bad(()));
    };
    let room = MAX_RECORD - record.encode()?.len();
    assert_eq!(
        start(0, &sized(room)).map(|e| e
            .puts()
            .map(|(_, r, _)| r.encode().map(|b| b.len()))
            .collect::<Vec<_>>()),
        Ok(vec![Ok(MAX_RECORD)]),
        "a row of exactly MAX_RECORD"
    );
    assert_eq!(
        start(0, &sized(room + 1)).err().map(|e| e.kind()),
        Some(ErrorKind::TooLarge)
    );
    for lists in 0..3 {
        let mut o = options.clone();
        match lists {
            0 => o.hints = vec![crate::options::Hint::Hybrid; 256],
            1 => o.algorithms = vec![crate::cose::CoseAlgorithm::Es256; 256],
            _ => o.formats = vec![Format::None; 261],
        }
        assert_eq!(
            start(0, &o).err().map(|e| e.kind()),
            Some(ErrorKind::TooLarge)
        );
    }
    Ok(())
}

#[test]
fn every_effect_is_one_transaction_of_at_most_two_guards_and_two_writes() -> Result<(), Error> {
    let fx = Fx::new()?;
    let ok = fx.run()?;
    assert_eq!(ok.result.map(reported), Ok(accepted()));
    assert_eq!(
        ok.shape,
        (2, 2),
        "assertion: consume the ceremony, update the credential"
    );
    let mut late = Fx::new()?;
    late.now = DEADLINE;
    let refused = late.run()?;
    assert_eq!(
        refused.result.err().map(|e| e.kind()),
        Some(ErrorKind::Expired)
    );
    assert_eq!(
        refused.shape,
        (1, 1),
        "a refusal deletes the ceremony alone"
    );
    let reg = Reg::new()?;
    let ok = reg.run()?;
    assert_eq!(ok.result.map(registered), Ok(enrolled()));
    assert_eq!(
        ok.shape,
        (2, 2),
        "registration: consume the ceremony, reserve the credential"
    );
    let mut wrong = Reg::new()?;
    wrong.kind = "webauthn.get".into();
    let refused = wrong.run()?;
    assert_eq!(
        refused.result.err().map(|e| e.kind()),
        Some(ErrorKind::Type)
    );
    assert_eq!(refused.shape, (1, 1));
    let user = UserHandle::from_stored(USER)?;
    let (_, start) = fx.rp.start_authentication(
        Allow::User {
            user: &user,
            credentials: &[],
        },
        &AuthenticationOptions::new(Requirement::Required, Timeout::from_secs(30)?),
        &fx.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    assert_eq!(shape(&start), (1, 1));
    let entity = UserEntity::new(user, UserName::parse("ada")?, DisplayName::parse("Ada")?);
    let (_, start) = reg.rp.start_registration(
        &entity,
        &[],
        &reg.ceremony.options,
        &reg.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    assert_eq!(shape(&start), (1, 1));
    assert!(
        start
            .puts()
            .map(|(k, ..)| k)
            .chain(start.deletes())
            .all(|k| matches!(k, Key::Ceremony(_) | Key::Credential(_)))
    );
    Ok(())
}

#[test]
fn the_ceremony_row_holds_the_challenge_digest_and_never_the_challenge() -> Result<(), Error> {
    let has = |hay: &[u8], needle: &[u8]| hay.windows(needle.len()).any(|w| w == needle);
    assert!(has(&[1, 2, 3, 4], &[2, 3]) && !has(&[1, 2, 4], &[2, 3]));
    let fx = Fx::new()?;
    let (request, effect) = fx.rp.start_authentication(
        Allow::Discoverable,
        &AuthenticationOptions::new(Requirement::Required, Timeout::from_secs(30)?),
        &fx.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    let puts: Vec<_> = effect.puts().collect();
    let [(_, record, _)] = puts.as_slice() else {
        return Err(bad(()));
    };
    let row = record.encode()?;
    assert!(has(&row, sha256(&request.challenge).as_bytes()));
    assert!(!has(&row, &request.challenge));
    Ok(())
}

#[test]
fn an_assertion_past_its_deadline_is_expired() -> Result<(), Error> {
    let mut fx = Fx::new()?;
    fx.now = DEADLINE + 1;
    assert_eq!(fx.refused()?, (ErrorKind::Expired, None));
    Ok(())
}

#[test]
fn a_registration_past_its_deadline_is_expired() -> Result<(), Error> {
    let mut fx = Reg::new()?;
    fx.now = DEADLINE + 1;
    assert_eq!(fx.refused()?, (ErrorKind::Expired, None));
    Ok(())
}

#[test]
fn the_registration_row_holds_the_challenge_digest_and_never_the_challenge() -> Result<(), Error> {
    let fx = Reg::new()?;
    let entity = UserEntity::new(
        UserHandle::from_stored(USER)?,
        UserName::parse("ada")?,
        DisplayName::parse("Ada")?,
    );
    let (creation, effect) = fx.rp.start_registration(
        &entity,
        &[],
        &fx.ceremony.options,
        &fx.browser,
        UnixTime::new(NOW),
        &mut ident_testkit::seeded(5),
    )?;
    let puts: Vec<_> = effect.puts().collect();
    let [(_, record, _)] = puts.as_slice() else {
        return Err(bad(()));
    };
    let row = record.encode()?;
    let has = |needle: &[u8]| row.windows(needle.len()).any(|w| w == needle);
    assert!(has(sha256(&creation.challenge).as_bytes()));
    assert!(!has(&creation.challenge));
    Ok(())
}
