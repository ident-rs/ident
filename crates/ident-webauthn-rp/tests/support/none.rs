use ident_store_memory::MemStore;
use ident_webauthn_rp::{
    Backup, BackupState, Counter, CredentialId, CrossOrigin, ErrorKind, Key, Record, Requirement,
    SpecStep, UserHandle,
};

use crate::ceremony::{Authentication, Registration, authenticate, register};
use crate::rig::{NOW, Unknown, relying_party};
use crate::w3c::{Section, field, sections};

const FILE: &str = include_str!("../../../../vectors/w3c-webauthn-3/none.json");

pub(crate) fn cases() {
    let all = sections(FILE);
    assert_eq!(all.len(), 4);
    let checked: Vec<&str> = all
        .iter()
        .filter(|s| check(s))
        .map(|s| s.section.as_str())
        .collect();
    assert_eq!(checked.len(), 4);
    assert!(checked.contains(&"16.2"), "section 16.2 was not checked");
}

fn check(s: &Section) -> bool {
    {
        let (Some(reg), Some(auth)) = (s.block("registration"), s.block("authentication")) else {
            return false;
        };
        let cross_origin = matches!(s.section.as_str(), "16.4" | "16.5");
        let registration = Registration {
            challenge: &field(reg, "challenge"),
            client_data_json: &field(reg, "clientDataJSON"),
            attestation_object: &field(reg, "attestationObject"),
            requirement: Requirement::Preferred,
            algorithms: &[],
            raw_id: None,
            browsers: None,
            trust: &Unknown,
            now: NOW,
        };
        let mut denied: MemStore<Key, Record> = MemStore::default();
        let strict = relying_party("example.org", "https://example.org", CrossOrigin::Deny);
        let Ok(strict) = strict else {
            return false;
        };
        let refused = register(&mut denied, &strict, &registration);
        let refusal = refused.as_ref().ok().and_then(|r| r.result.as_ref().err());
        let nothing = refused
            .as_ref()
            .is_ok_and(|r| r.finished && r.left.is_empty());
        assert!(
            refusal.is_none() || nothing,
            "{}: a refusal registers nothing",
            s.section
        );
        assert_eq!(
            refusal.map(|e| (e.kind(), e.spec_step())),
            cross_origin.then_some((
                ErrorKind::CrossOriginDenied,
                Some(SpecStep::Registration(10))
            )),
            "{}",
            s.section
        );
        let permissive = relying_party("example.org", "https://example.org", CrossOrigin::AnyTop);
        let Ok(permissive) = permissive else {
            return false;
        };
        let mut store: MemStore<Key, Record> = MemStore::default();
        let done = register(&mut store, &permissive, &registration);
        assert_eq!(done.as_ref().err(), None, "{}", s.section);
        let Ok(done) = done else {
            return false;
        };
        let registered = done.result;
        assert_eq!(registered.as_ref().err(), None, "{}", s.section);
        let Ok(registered) = registered else {
            return false;
        };
        assert_eq!(
            registered.credential().id().as_bytes(),
            field(reg, "credential_id").as_slice(),
            "{}",
            s.section
        );
        assert_eq!(
            registered.credential().aaguid().as_bytes().as_slice(),
            field(reg, "aaguid").as_slice(),
            "{}",
            s.section
        );
        if s.section == "16.2" {
            assert_eq!(
                registered.credential().backup(),
                Backup::MultiDevice(BackupState::BackedUp)
            );
        }
        let id = CredentialId::from_bytes(registered.credential().id().as_bytes());
        let user = UserHandle::from_stored(b"user-handle");
        let (Ok(id), Ok(user)) = (id, user) else {
            return false;
        };
        let authentication = Authentication {
            id: &id,
            user: &user,
            challenge: &field(auth, "challenge"),
            client_data_json: &field(auth, "clientDataJSON"),
            authenticator_data: &field(auth, "authenticatorData"),
            signature: &field(auth, "signature"),
        };
        let verified = authenticate(&mut store, &permissive, &authentication);
        assert_eq!(verified.as_ref().err(), None, "{}", s.section);
        let Ok(verified) = verified else {
            return false;
        };
        assert_eq!(verified.as_ref().err(), None, "{}", s.section);
        assert_eq!(
            verified.map(|a| a.counter()),
            Ok(Counter::Unsupported),
            "{}",
            s.section
        );
        let mut store: MemStore<Key, Record> = MemStore::default();
        let (Ok(_), Ok(_)) = (
            register(&mut store, &permissive, &registration),
            Ok::<(), ()>(()),
        ) else {
            return false;
        };
        let again = authenticate(&mut store, &strict, &authentication);
        let again = again.ok().and_then(Result::err);
        let want = cross_origin.then_some((
            ErrorKind::CrossOriginDenied,
            Some(SpecStep::Authentication(13)),
        ));
        assert_eq!(
            again.map(|e| (e.kind(), e.spec_step())),
            want,
            "{}",
            s.section
        );
    }
    true
}
