use std::error::Error as StdError;

use http::StatusCode;
use ident_base::{UnixTime, b64url_decode};
use ident_jose::{AnyVerifyKey, Header, Jwk, Rs256, SigningAlg, Unsigned};
use serde::Deserialize;

use super::{Outcome, SignRequest, Step, released};
use crate::alg::{KeyPurpose, TokenAlg};
use crate::error::{Error, ErrorKind};

type Result<T = ()> = core::result::Result<T, Box<dyn StdError>>;

const KID: &str = "bilbo.baggins@hobbiton.example";

#[derive(Deserialize)]
struct File {
    figures: Vec<Figure>,
}

#[derive(Deserialize)]
struct Figure {
    figure: u32,
    joined: String,
    json: Option<Members>,
}

#[derive(Deserialize)]
struct Members {
    n: Option<String>,
}

fn figure(file: &str, n: u32) -> Result<Figure> {
    let file: File = serde_json::from_str(file)?;
    Ok(file
        .figures
        .into_iter()
        .find(|f| f.figure == n)
        .ok_or("no such figure")?)
}

fn jws(n: u32) -> Result<String> {
    Ok(figure(include_str!("../../../../vectors/rfc7520/jws.json"), n)?.joined)
}

/// RFC 7520 3.3.
fn verifier() -> Result<AnyVerifyKey> {
    let n = figure(include_str!("../../../../vectors/rfc7520/jwk.json"), 3)?
        .json
        .and_then(|m| m.n)
        .ok_or("figure 3 has no modulus")?;
    let text =
        format!(r#"{{"kty":"RSA","kid":"{KID}","use":"sig","alg":"RS256","n":"{n}","e":"AQAB"}}"#);
    Ok(AnyVerifyKey::from_jwk_for(
        &Jwk::decode(text.as_bytes())?,
        SigningAlg::Rs256,
    )?)
}

fn unsigned(kid: Option<&str>) -> Result<ident_jose::AnyUnsigned> {
    let header = match kid {
        Some(kid) => Header::<Rs256>::new().with_kid(ident_jose::Kid::new(kid)?),
        None => Header::new(),
    };
    Ok(Unsigned::jws(header, &b64url_decode(&jws(8)?)?)?.into())
}

/// RFC 7520 4.1.
fn request() -> Result<SignRequest> {
    Ok(SignRequest::over(
        ident_jose::Kid::new(KID)?,
        KeyPurpose::IdToken,
        TokenAlg::Rs256,
        verifier()?,
        unsigned(Some(KID))?,
        |token| {
            Step::Done(Outcome::Respond(http::Response::new(
                token.as_str().as_bytes().to_vec(),
            )))
        },
    )?)
}

fn answer(step: Step) -> Result<(StatusCode, Vec<u8>)> {
    match step {
        Step::Done(Outcome::Respond(r)) => Ok((r.status(), r.into_body())),
        other => Err(format!("not an answer: {other:?}").into()),
    }
}

#[test]
fn the_request_names_the_key_and_the_input() -> Result {
    let request = request()?;
    assert_eq!(request.kid().as_str(), KID);
    assert_eq!(request.purpose(), KeyPurpose::IdToken);
    assert_eq!(request.alg(), TokenAlg::Rs256);
    assert_eq!(request.signing_input(), jws(11)?.as_bytes());
    Ok(())
}

#[test]
fn rfc_7520_4_1_signature_verifies_under_its_key_as_rs256_and_one_flipped_bit_does_not() -> Result {
    let good = b64url_decode(&jws(12)?)?;
    let token = released(&verifier()?, unsigned(Some(KID))?, &good)?;
    assert_eq!(token.as_str(), jws(13)?);
    let mut flipped = good.clone();
    *flipped.last_mut().ok_or("empty signature")? ^= 1;
    let refused = released(&verifier()?, unsigned(Some(KID))?, &flipped).err();
    assert_eq!(
        refused.map(|e| e.kind()),
        Some(ident_jose::ErrorKind::BadSignature)
    );
    assert_eq!(
        answer(request()?.resume(&good))?,
        (StatusCode::OK, jws(13)?.into_bytes())
    );
    Ok(())
}

#[test]
fn a_changed_signature_is_server_error_and_releases_nothing() -> Result {
    let good = b64url_decode(&jws(12)?)?;
    let mut flipped = good.clone();
    *flipped.last_mut().ok_or("empty signature")? ^= 1;
    let short = good
        .get(..good.len() - 1)
        .ok_or("empty signature")?
        .to_vec();
    for bad in [flipped, short, Vec::new()] {
        let step = request()?.resume(&bad);
        assert_eq!(
            answer(step)?,
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                br#"{"error":"server_error"}"#.to_vec()
            )
        );
    }
    Ok(())
}

#[test]
fn a_request_over_another_algorithm_or_kid_than_its_input_names_is_refused() -> Result {
    let refused = |kid: &str, alg| {
        SignRequest::over(
            ident_jose::Kid::new(kid).ok()?,
            KeyPurpose::IdToken,
            alg,
            verifier().ok()?,
            unsigned(Some(KID)).ok()?,
            |token| {
                Step::Done(Outcome::Respond(http::Response::new(
                    token.as_str().as_bytes().to_vec(),
                )))
            },
        )
        .err()
    };
    assert_eq!(refused(KID, TokenAlg::Rs256), None);
    let missing = Some(Error::new(ErrorKind::Missing));
    assert_eq!(refused(KID, TokenAlg::Es256), missing);
    assert_eq!(refused("frodo", TokenAlg::Rs256), missing);
    Ok(())
}

#[test]
fn only_a_published_kid_is_signed_for() -> Result {
    let keys = crate::fixture::keys()?;
    let kids = keys.kids().map(str::to_owned).collect::<Vec<_>>();
    let (access, id) = (kids.first().ok_or("no key")?, kids.get(1).ok_or("one key")?);
    let ask = |kid: Option<&str>, purpose, now| -> Result<core::result::Result<(), Error>> {
        Ok(SignRequest::new(&keys, purpose, now, unsigned(kid)?, |_| {
            Step::Done(Outcome::Respond(http::Response::new(Vec::new())))
        })
        .map(|_| ()))
    };
    let now = UnixTime::new(crate::fixture::NOW.secs());
    assert_eq!(ask(Some(id.as_str()), KeyPurpose::IdToken, now)?, Ok(()));
    assert_eq!(
        ask(Some(access.as_str()), KeyPurpose::AccessToken, now)?,
        Ok(())
    );
    let missing = Err(Error::new(ErrorKind::Missing));
    assert_eq!(
        ask(Some(id.as_str()), KeyPurpose::AccessToken, now)?,
        missing
    );
    assert_eq!(
        ask(Some(access.as_str()), KeyPurpose::IdToken, now)?,
        missing
    );
    assert_eq!(ask(Some(KID), KeyPurpose::IdToken, now)?, missing);
    assert_eq!(ask(Some("frodo"), KeyPurpose::IdToken, now)?, missing);
    assert_eq!(ask(None, KeyPurpose::IdToken, now)?, missing);
    let lead = crate::alg::STANDARD_LEAD_SECS;
    let before = UnixTime::new(lead - 1);
    assert_eq!(
        ask(Some(id.as_str()), KeyPurpose::IdToken, before)?,
        missing
    );
    let from = UnixTime::new(lead);
    assert_eq!(ask(Some(id.as_str()), KeyPurpose::IdToken, from)?, Ok(()));
    Ok(())
}

#[test]
fn debug_shows_the_kid_and_lengths_only() -> Result {
    let request = request()?;
    let len = jws(11)?.len();
    assert_eq!(
        format!("{:?}", Step::Sign(request)),
        format!(
            r#"Sign(SignRequest {{ purpose: IdToken, alg: Rs256, kid: "{KID}", input_len: {len}, .. }})"#
        )
    );
    let answer = Step::Done(Outcome::Respond(http::Response::new(b"secret".to_vec())));
    assert_eq!(format!("{answer:?}"), "Done(Respond(200))");
    Ok(())
}

mod flow {
    use http::StatusCode;
    use ident_base::{
        Conflict, Digest, Effect, EffectId, Entropy, Pending, REDECIDE, Receipt, Rows, Slot, Store,
        UnixTime, b64url_decode,
    };
    use ident_jose::{AnySigner, Kid, SigningAlg};
    use ident_testkit::{Fault, MemStore, seeded};

    use super::super::{After, Load, NeedConsent, NeedLogin, Next, Outcome, Step, drive};
    use super::{KID, Result, answer, jws, request};
    use crate::authorize::Freshness;
    use crate::error::ErrorCode;
    use crate::names::{ClientId, Scopes, Subject, Ticket};
    use crate::record::{Key, Reauth, Record, SpentRecord};
    use crate::subject::SubjectWait;
    use core::cell::RefCell;

    const NOW: UnixTime = UnixTime::new(1_000);
    const TICKET: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

    type Applied = core::result::Result<core::result::Result<Receipt, Conflict<Key>>, Fault>;

    fn key() -> Key {
        Key::Code(Digest::from_bytes([1; 32]))
    }

    fn record() -> Record {
        Record::CodeSpent(SpentRecord {
            client: Digest::from_bytes([2; 32]),
            access: Some(Digest::from_bytes([3; 32])),
            successor: None,
            expires: UnixTime::new(2_000),
        })
    }

    fn done() -> After {
        Box::new(|| Step::Done(Outcome::Respond(http::Response::new(b"done".to_vec()))))
    }

    fn create(mut e: &mut dyn Entropy) -> Next {
        let effect = Effect::created(&mut e, key(), record(), record().expiry());
        Next::Commit(Pending::new(done(), effect))
    }

    fn always_create() -> Load {
        Load::new(vec![key()], |_, e| create(e))
    }

    fn create_if_absent() -> Load {
        Load::new(vec![key()], |rows, e| match rows.get(&key()) {
            Some(Slot::Absent) => create(e),
            _ => Next::Done(Outcome::Respond(ErrorCode::InvalidGrant.response())),
        })
    }

    fn error_answer(code: ErrorCode) -> (StatusCode, Vec<u8>) {
        (code.status(), code.body())
    }

    fn answered(outcome: Outcome) -> Result<(StatusCode, Vec<u8>)> {
        answer(Step::Done(outcome))
    }

    struct Spy {
        inner: MemStore<Key, Record>,
        loads: usize,
        applies: Vec<EffectId>,
        asked: Vec<Vec<Key>>,
        rival: Option<Effect<Key, Record>>,
        fail: usize,
    }

    impl Spy {
        fn new() -> Self {
            Self {
                inner: MemStore::new(),
                loads: 0,
                applies: Vec::new(),
                asked: Vec::new(),
                rival: None,
                fail: 0,
            }
        }

        fn rival() -> Effect<Key, Record> {
            Effect::created(&mut seeded(9), key(), record(), record().expiry())
        }
    }

    impl Store<Key, Record> for Spy {
        type Error = Fault;

        fn load(
            &mut self,
            keys: &[Key],
            now: UnixTime,
        ) -> core::result::Result<Rows<Key, Record>, Fault> {
            self.loads += 1;
            self.asked.push(keys.to_vec());
            if self.loads > 10 {
                return Err(Fault::Unguarded);
            }
            self.inner.load(keys, now)
        }

        fn apply(&mut self, effect: &Effect<Key, Record>, now: UnixTime) -> Applied {
            self.applies.push(effect.id());
            if self.fail > 0 {
                self.fail -= 1;
                return Err(Fault::Lost);
            }
            if let Some(rival) = self.rival.take()
                && let Err(c) = self.inner.apply(&rival, now)?
            {
                return Ok(Err(c));
            }
            self.inner.apply(effect, now)
        }
    }

    struct Fixed(Option<Vec<u8>>, RefCell<Vec<(SigningAlg, Option<Kid>)>>);

    impl Fixed {
        fn new(signature: Option<Vec<u8>>) -> Self {
            Self(signature, RefCell::new(Vec::new()))
        }
    }

    impl AnySigner for Fixed {
        fn sign(
            &self,
            alg: SigningAlg,
            kid: Option<&Kid>,
            _: &[u8],
            _: &mut dyn Entropy,
        ) -> core::result::Result<Vec<u8>, ident_jose::Error> {
            self.1.borrow_mut().push((alg, kid.cloned()));
            self.0
                .clone()
                .ok_or_else(|| ident_jose::ErrorKind::Signer.into())
        }
    }

    /// RFC 7520 4.1.
    fn signing() -> Load {
        Load::new(Vec::new(), |_, _| {
            match (request(), Subject::parse("alice")) {
                (Ok(request), Ok(subject)) => {
                    Next::Subject(SubjectWait::new(subject, move |_| Step::Sign(request)))
                }
                _ => Next::Done(Outcome::Respond(ErrorCode::ServerError.response())),
            }
        })
    }

    fn run(step: Step, store: &mut Spy, signer: &Fixed) -> Result<(StatusCode, Vec<u8>)> {
        let outcome = drive(step, store, signer, &mut |_| None, NOW, &mut seeded(1))
            .map_err(|f| format!("{f:?}"))?;
        answered(outcome)
    }

    #[test]
    fn a_conflict_loads_again_redecide_times_and_then_is_server_error() -> Result {
        let mut store = Spy::new();
        store
            .inner
            .apply(&Spy::rival(), NOW)
            .map_err(|f| format!("{f:?}"))?
            .map_err(|c| format!("{c:?}"))?;
        let got = run(Step::Load(always_create()), &mut store, &Fixed::new(None))?;
        assert_eq!(got, error_answer(ErrorCode::ServerError));
        let tries = usize::from(REDECIDE) + 1;
        assert_eq!((store.loads, store.applies.len()), (tries, tries));
        let mut ids = store.applies.clone();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), tries, "each decision is a new effect");
        Ok(())
    }

    #[test]
    fn a_decision_may_ask_for_more_rows() -> Result {
        let first = Load::new(vec![key()], |_, _| Next::Load(create_if_absent()));
        let mut store = Spy::new();
        let got = run(Step::Load(first), &mut store, &Fixed::new(None))?;
        assert_eq!(got, (StatusCode::OK, b"done".to_vec()));
        assert_eq!((store.loads, store.applies.len()), (2, 1));
        Ok(())
    }

    #[test]
    fn a_conflict_after_a_chained_load_loads_the_inner_keys_again_redecide_times() -> Result {
        let outer = Key::Code(Digest::from_bytes([3; 32]));
        let first = Load::new(vec![outer], |_, _| Next::Load(always_create()));
        let mut store = Spy::new();
        store
            .inner
            .apply(&Spy::rival(), NOW)
            .map_err(|f| format!("{f:?}"))?
            .map_err(|c| format!("{c:?}"))?;
        let got = run(Step::Load(first), &mut store, &Fixed::new(None))?;
        assert_eq!(got, error_answer(ErrorCode::ServerError));
        let mut want = vec![vec![outer]];
        want.extend(vec![vec![key()]; usize::from(REDECIDE) + 1]);
        assert_eq!(
            store.asked, want,
            "the outer load is read once and the inner one on every attempt"
        );
        assert_eq!(store.applies.len(), usize::from(REDECIDE) + 1);
        Ok(())
    }

    #[test]
    fn a_conflict_is_decided_again_on_fresh_rows() -> Result {
        let mut store = Spy::new();
        store.rival = Some(Spy::rival());
        let got = run(
            Step::Load(create_if_absent()),
            &mut store,
            &Fixed::new(None),
        )?;
        assert_eq!(got, error_answer(ErrorCode::InvalidGrant));
        assert_eq!((store.loads, store.applies.len()), (2, 1));
        Ok(())
    }

    #[test]
    fn an_applied_effect_runs_what_follows() -> Result {
        let mut store = Spy::new();
        let got = run(
            Step::Load(create_if_absent()),
            &mut store,
            &Fixed::new(None),
        )?;
        assert_eq!(got, (StatusCode::OK, b"done".to_vec()));
        assert_eq!((store.loads, store.applies.len()), (1, 1));
        assert_eq!(store.inner.contents(NOW).get(&key()), Some(&record()));
        Ok(())
    }

    #[test]
    fn a_lost_result_applies_the_same_effect_again_and_does_not_decide_again() -> Result {
        let mut store = Spy::new();
        store.inner.lose_next_result();
        let got = run(
            Step::Load(create_if_absent()),
            &mut store,
            &Fixed::new(None),
        )?;
        assert_eq!(got, (StatusCode::OK, b"done".to_vec()));
        assert_eq!(store.loads, 1);
        let [first, second] = store.applies[..] else {
            return Err(format!("{} applies", store.applies.len()).into());
        };
        assert_eq!(first, second);
        Ok(())
    }

    #[test]
    fn an_error_is_applied_again_twice_and_the_third_is_the_stores() -> Result {
        let mut store = Spy::new();
        store.fail = 2;
        let got = run(
            Step::Load(create_if_absent()),
            &mut store,
            &Fixed::new(None),
        )?;
        assert_eq!(got, (StatusCode::OK, b"done".to_vec()));
        assert_eq!(store.applies.len(), 3);
        let mut store = Spy::new();
        store.fail = 3;
        let got = drive(
            Step::Load(create_if_absent()),
            &mut store,
            &Fixed::new(None),
            &mut |_| None,
            NOW,
            &mut seeded(1),
        );
        assert_eq!(got.err(), Some(Fault::Lost));
        assert_eq!(store.applies.len(), 3);
        assert_eq!(store.inner.contents(NOW).get(&key()), None);
        Ok(())
    }

    #[test]
    fn a_receipt_for_another_effect_is_server_error() -> Result {
        let mut store = Spy::new();
        let Step::Load(load) = Step::Load(create_if_absent()) else {
            return Err("not a load".into());
        };
        let rows = store.load(load.keys(), NOW).map_err(|f| format!("{f:?}"))?;
        let Step::Commit(commit) = load.resume(rows, &mut seeded(1)) else {
            return Err("not a commit".into());
        };
        let other = Effect::created(
            &mut seeded(2),
            Key::Client(Digest::from_bytes([3; 32])),
            record(),
            None,
        );
        let receipt = store
            .inner
            .apply(&other, NOW)
            .map_err(|f| format!("{f:?}"))?
            .map_err(|c| format!("{c:?}"))?;
        assert_eq!(
            answer(commit.resume(Ok(receipt)))?,
            error_answer(ErrorCode::ServerError)
        );
        Ok(())
    }

    #[test]
    fn a_load_names_its_keys() {
        assert_eq!(always_create().keys(), [key()]);
    }

    #[test]
    fn a_signature_the_signer_makes_releases_the_token() -> Result {
        let signature = b64url_decode(&jws(12)?)?;
        let mut store = Spy::new();
        let signer = Fixed::new(Some(signature));
        let got = run(Step::Load(signing()), &mut store, &signer)?;
        assert_eq!(got, (StatusCode::OK, jws(13)?.into_bytes()));
        assert_eq!((store.loads, store.applies.len()), (1, 0));
        assert_eq!(
            *signer.1.borrow(),
            [(SigningAlg::Rs256, Some(Kid::new(KID)?))]
        );
        Ok(())
    }

    #[test]
    fn a_signer_that_fails_and_one_that_is_wrong_release_nothing() -> Result {
        let mut wrong = b64url_decode(&jws(12)?)?;
        *wrong.last_mut().ok_or("empty signature")? ^= 1;
        for signer in [Fixed::new(None), Fixed::new(Some(wrong))] {
            let got = run(Step::Load(signing()), &mut Spy::new(), &signer)?;
            assert_eq!(got, error_answer(ErrorCode::ServerError));
        }
        Ok(())
    }

    #[test]
    fn a_finished_step_touches_no_store() -> Result {
        let mut store = Spy::new();
        let step = Step::Done(Outcome::Respond(ErrorCode::AccessDenied.response()));
        assert_eq!(
            run(step, &mut store, &Fixed::new(None))?,
            error_answer(ErrorCode::AccessDenied)
        );
        assert_eq!((store.loads, store.applies.len()), (0, 0));
        Ok(())
    }

    #[test]
    fn a_login_and_a_consent_show_what_the_host_needs() -> Result {
        let login = NeedLogin {
            ticket: Ticket::parse(TICKET)?,
            reauth: Reauth::Required,
            fresh: Freshness::new(Reauth::Required, UnixTime::new(940), Some(60)),
            login_hint: Some(crate::names::Opaque::parse("a@example.com")?),
        };
        assert_eq!(login.ticket().as_str(), TICKET);
        assert_eq!(login.reauth(), Reauth::Required);
        assert!(login.fresh_enough(UnixTime::new(940), UnixTime::new(1_000)));
        assert!(!login.fresh_enough(UnixTime::new(939), UnixTime::new(1_000)));
        assert!(!login.fresh_enough(UnixTime::new(940), UnixTime::new(1_001)));
        assert_eq!(login.login_hint(), Some("a@example.com"));
        assert_eq!(
            format!("{:?}", Step::Done(Outcome::NeedLogin(login))),
            "Done(NeedLogin(NeedLogin { ticket: Ticket { len: 43, .. }, reauth: Required, fresh: Freshness { since: Some(UnixTime(940)), max_age: Some(60) }, login_hint: true }))"
        );
        let consent = NeedConsent {
            ticket: Ticket::parse(TICKET)?,
            client: ClientId::parse("c1")?,
            scopes: Scopes::parse("openid email")?,
            more: Box::new(super::super::More {
                name: None,
                resource: None,
                rememberable: true,
                device: None,
            }),
        };
        assert_eq!(consent.ticket().as_str(), TICKET);
        assert_eq!(consent.client().as_str(), "c1");
        assert_eq!(consent.scopes(), &Scopes::parse("email openid")?);
        assert_eq!(
            format!("{:?}", Outcome::NeedConsent(consent)),
            r#"NeedConsent(NeedConsent { ticket: Ticket { len: 43, .. }, client: ClientId("c1"), scopes: Scopes({Scope("email"), Scope("openid")}), more: More { name: None, resource: None, rememberable: true, device: None } })"#
        );
        Ok(())
    }

    #[test]
    fn a_load_and_a_commit_show_their_attempt_and_no_record() -> Result {
        let mut store = Spy::new();
        let load = always_create();
        assert_eq!(
            format!("{:?}", Step::Load(load)),
            "Load(Load { keys: 1, attempt: 0, .. })"
        );
        let Step::Load(load) = Step::Load(always_create()) else {
            return Err("not a load".into());
        };
        let rows = store.load(load.keys(), NOW).map_err(|f| format!("{f:?}"))?;
        let step = load.resume(rows, &mut seeded(1));
        assert_eq!(format!("{step:?}"), "Commit(Commit { attempt: 0, .. })");
        Ok(())
    }
}
