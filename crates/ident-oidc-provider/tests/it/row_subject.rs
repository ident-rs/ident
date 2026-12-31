use crate::common;
use crate::token_rig;

use common::rig::{CB, CLIENT, GENERATION, NOW, browser_under, claim_under, query, state};
use common::{Host, Result};
use http::{Request, Response};
use ident_base::{Digest, Store, UnixTime};
use ident_oidc_provider::{
    Decision, Generation, Grant, Key, Outcome, Record, Sid, Step, SubjectState, SubjectWait, drive,
};
use token_rig::{
    AUTH_TIME, Fixture, OPEN, PUBLIC, Walk, basic, digest_of, error_of, gone, guards, redemption,
    redemption_with, request, verifier,
};

const BEFORE: &str = "ZquHd7lnOdbktdior3OKYoY0YQZ-JcF3xMwyfcJhkO4";

fn redeem(f: &Fixture, code: &str) -> Result<Request<Vec<u8>>> {
    redemption(CLIENT, &f.secret, code)
}

fn run(
    f: &mut Fixture,
    request: &Request<Vec<u8>>,
    now: UnixTime,
    subjects: &mut impl FnMut(&SubjectWait) -> Option<SubjectState>,
) -> Result<Response<Vec<u8>>> {
    let step = f.rig.provider.token(request, now);
    match drive(
        step,
        &mut f.rig.store,
        &Host::new()?,
        subjects,
        now,
        &mut f.rig.entropy,
    )
    .map_err(|e| format!("{e:?}"))?
    {
        Outcome::Respond(response) => Ok(response),
        other => Err(format!("not a response: {other:?}").into()),
    }
}

fn until_asked(f: &mut Fixture, request: &Request<Vec<u8>>, now: UnixTime) -> Result<Step> {
    let rig = &mut f.rig;
    let step = rig.provider.token(request, now);
    Walk::new(now)?.until(step, &mut rig.store, &mut rig.entropy, |step| {
        !matches!(step, Step::Load(_))
    })
}

fn access_rows(f: &Fixture, now: UnixTime) -> usize {
    f.rows(now)
        .keys()
        .filter(|key| matches!(key, Key::Access(_)))
        .count()
}

fn refused_bytes(expires: u64) -> Vec<u8> {
    let mut out = vec![1, 4];
    out.extend_from_slice(digest_of(CLIENT).as_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&expires.to_be_bytes());
    out
}

fn code_row(f: &Fixture, code: &str, now: UnixTime) -> Option<Vec<u8>> {
    f.rows(now)
        .get(&Key::Code(token_rig::secret_digest(code)))
        .map(Record::encode)
}

#[test]
fn the_wait_names_the_session_the_code_was_made_in() -> Result {
    for (session, sid) in [(true, Some("sid-1")), (false, None)] {
        let mut f = Fixture::new()?;
        f.session = session;
        let code = f.code(&[])?;
        let req = redeem(&f, &code)?;
        let Step::Subject(wait) = until_asked(&mut f, &req, NOW)? else {
            return Err("not a subject wait".into());
        };
        assert_eq!(wait.session().map(Sid::as_str), sid);
    }
    Ok(())
}

fn exchanged(
    generation: Generation,
    answer: Option<SubjectState>,
) -> Result<((u16, String), usize, Fixture, String)> {
    let mut f = Fixture::new()?;
    let code = f.code_under(&[], &[], generation)?;
    let req = redeem(&f, &code)?;
    let mut asked = 0;
    let response = run(&mut f, &req, NOW, &mut |_| {
        asked += 1;
        answer.clone()
    })?;
    Ok((error_of(&response), asked, f, code))
}

#[test]
fn a_generation_is_its_number_and_a_claim_names_the_one_it_was_made_under() -> Result {
    for n in [0, 1, 7, u64::MAX] {
        assert_eq!(Generation::new(n).get(), n);
    }
    assert_ne!(Generation::new(7), Generation::new(8));
    assert_eq!(GENERATION.get(), 7);
    assert!(claim_under(Some(("alice", 1)), Generation::new(9))?.is_some());
    Ok(())
}

#[test]
fn the_wait_names_the_codes_subject_and_shows_no_subject_or_profile() -> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let req = redeem(&f, &code)?;
    let step = until_asked(&mut f, &req, NOW)?;
    assert_eq!(format!("{step:?}"), "Subject(SubjectWait { .. })");
    let Step::Subject(wait) = step else {
        return Err(format!("not a subject wait: {step:?}").into());
    };
    assert_eq!(wait.subject().as_str(), "alice");
    assert_eq!(
        format!("{:?}", state(Generation::new(7), true)?),
        "SubjectState { generation: Generation(7), active: true, .. }"
    );
    let step = wait.resume(Some(state(GENERATION, true)?));
    assert!(matches!(step, Step::Sign(_)), "{step:?}");
    Ok(())
}

#[test]
fn an_account_the_host_does_not_know_is_invalid_grant_and_spends_the_code_naming_no_access_token()
-> Result {
    let (answer, asked, mut f, code) = exchanged(GENERATION, None)?;
    assert_eq!((answer, asked), (gone(), 1));
    assert_eq!(access_rows(&f, NOW), 0);
    assert_eq!(
        code_row(&f, &code, NOW),
        Some(refused_bytes(NOW.secs() + 60))
    );
    let before = f.rows(NOW);
    let mut asked_again = 0;
    let req = redeem(&f, &code)?;
    let retry = run(&mut f, &req, NOW, &mut |_| {
        asked_again += 1;
        state(GENERATION, true).ok()
    })?;
    assert_eq!(
        (error_of(&retry), asked_again, f.rows(NOW) == before),
        (gone(), 0, true),
        "the retry is invalid_grant, asks no one and writes nothing"
    );
    Ok(())
}

#[test]
fn an_inactive_account_and_a_generation_that_is_not_the_grants_are_each_invalid_grant() -> Result {
    let cases = [
        ("inactive", GENERATION, state(GENERATION, false)?),
        (
            "state 8 against grant 7",
            GENERATION,
            state(Generation::new(8), true)?,
        ),
        (
            "state 7 against grant 8",
            Generation::new(8),
            state(GENERATION, true)?,
        ),
        (
            "state 6 against grant 7",
            GENERATION,
            state(Generation::new(6), true)?,
        ),
    ];
    for (name, grant, answer) in cases {
        let (answer, asked, f, code) = exchanged(grant, Some(answer))?;
        assert_eq!((answer, asked), (gone(), 1), "{name}");
        assert_eq!(access_rows(&f, NOW), 0, "{name}");
        assert_eq!(
            code_row(&f, &code, NOW),
            Some(refused_bytes(NOW.secs() + 60)),
            "{name}"
        );
    }
    Ok(())
}

#[test]
fn equal_generations_give_the_response_the_endpoint_gave_before_the_wait() -> Result {
    for grant in [GENERATION, Generation::new(8)] {
        let mut f = Fixture::new()?;
        let code = f.code_under(&[], &[], grant)?;
        let req = redeem(&f, &code)?;
        let mut asked = Vec::new();
        let response = run(&mut f, &req, NOW, &mut |wait| {
            asked.push(wait.subject().as_str().to_owned());
            state(grant, true).ok()
        })?;
        assert_eq!(response.status(), 200);
        assert_eq!(asked, ["alice"]);
        assert_eq!(access_rows(&f, NOW), 1);
        if grant == GENERATION {
            let body = ident_base::SecretBytes::new(response.body().clone()).digest();
            assert_eq!(body, Digest::from_b64url(BEFORE)?);
        }
    }
    Ok(())
}

#[test]
fn drive_asks_once_per_wait_and_keeps_no_answer_for_the_next() -> Result {
    let mut f = Fixture::new()?;
    let first = f.code(&[])?;
    let second = f.code(&[])?;
    let mut answers = vec![Some(state(GENERATION, true)?), None].into_iter();
    let mut asked = 0;
    let mut subjects = |_: &SubjectWait| {
        asked += 1;
        answers.next().flatten()
    };
    let req = redeem(&f, &first)?;
    let one = run(&mut f, &req, NOW, &mut subjects)?;
    assert_eq!(one.status(), 200);
    let req = redeem(&f, &second)?;
    let two = run(&mut f, &req, NOW, &mut subjects)?;
    assert_eq!(error_of(&two), gone());
    assert_eq!(asked, 2);
    Ok(())
}

#[test]
fn a_wait_is_asked_only_after_the_client_authenticates_and_the_code_is_one_it_would_answer()
-> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let v = verifier();
    let form = |code: &str, verifier: &str, uri: &str| {
        request(
            Some(&basic(CLIENT, &f.secret)),
            &[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", uri),
                ("code_verifier", verifier),
            ],
        )
    };
    let wrong_secret = redemption(CLIENT, "not-the-secret", &code)?;
    let wrong_verifier = form(&code, &"a".repeat(43), CB)?;
    let wrong_uri = form(&code, &v, "https://app.example/other")?;
    let unknown = form(&"x".repeat(43), &v, CB)?;
    let other_client = redemption(OPEN, &f.open_secret, &code)?;
    let mut asked = 0;
    let mut subjects = |_: &SubjectWait| {
        asked += 1;
        None
    };
    let mut got = Vec::new();
    for req in [
        &wrong_secret,
        &wrong_verifier,
        &wrong_uri,
        &unknown,
        &other_client,
    ] {
        got.push(error_of(&run(&mut f, req, NOW, &mut subjects)?));
    }
    let late = redeem(&f, &code)?;
    got.push(error_of(&run(
        &mut f,
        &late,
        UnixTime::new(NOW.secs() + 61),
        &mut subjects,
    )?));
    assert_eq!(
        got,
        [
            (401, r#"{"error":"invalid_client"}"#.to_owned()),
            gone(),
            gone(),
            gone(),
            gone(),
            gone(),
        ]
    );
    assert_eq!(asked, 0);
    assert!(matches!(
        code_row(&f, &code, NOW).as_deref().and_then(|b| b.get(1)),
        Some(3)
    ));
    Ok(())
}

#[test]
fn the_refusal_is_one_effect_that_spends_the_code_guarded_on_it_and_the_client_and_creates_no_access_row()
-> Result {
    let mut f = Fixture::new()?;
    let code = f.code(&[])?;
    let req = redeem(&f, &code)?;
    let Step::Subject(wait) = until_asked(&mut f, &req, NOW)? else {
        return Err("not a subject wait".into());
    };
    let Step::Load(load) = wait.resume(None) else {
        return Err("a refusal does not decide again on fresh rows".into());
    };
    let rows = f
        .rig
        .store
        .load(load.keys(), NOW)
        .map_err(|e| format!("{e:?}"))?;
    let Step::Commit(commit) = load.resume(rows, &mut f.rig.entropy) else {
        return Err("not a commit".into());
    };
    let puts: Vec<_> = commit
        .effect()
        .puts()
        .map(|(key, record, expiry)| (*key, record.encode(), expiry))
        .collect();
    assert_eq!(
        puts,
        [(
            Key::Code(token_rig::secret_digest(&code)),
            refused_bytes(NOW.secs() + 60),
            Some(UnixTime::new(NOW.secs() + 60))
        )]
    );
    assert_eq!(commit.effect().deletes().count(), 0);
    assert_eq!(
        guards(&commit),
        [
            (Key::Client(digest_of(CLIENT)), "unchanged"),
            (Key::Code(token_rig::secret_digest(&code)), "unchanged"),
        ]
    );
    Ok(())
}

#[test]
fn a_login_made_through_a_ticket_carries_its_generation_to_the_code() -> Result {
    let mut answers = Vec::new();
    for (login, answer) in [(8, 8), (8, 7), (7, 8)] {
        let mut f = Fixture::new()?;
        let login = Generation::new(login);
        let b = browser_under(None, login)?;
        let outcome = f.rig.get(&query(&[("client_id", PUBLIC)], &[])?, &b, NOW)?;
        let Outcome::NeedLogin(ask) = outcome else {
            return Err(format!("not a login: {outcome:?}").into());
        };
        let claim = claim_under(Some(("alice", AUTH_TIME)), login)?.ok_or("no claim")?;
        let outcome = f
            .rig
            .resume(ask.ticket(), &b, Decision::LoggedIn(claim), NOW)?;
        let Outcome::NeedConsent(ask) = outcome else {
            return Err(format!("not a consent: {outcome:?}").into());
        };
        let b = browser_under(Some(("alice", AUTH_TIME)), login)?;
        let grant = Grant::new(ask.scopes().clone(), None);
        let outcome = f
            .rig
            .resume(ask.ticket(), &b, Decision::Consented(grant), NOW)?;
        let code = common::rig::redirect(outcome)?
            .param("code")
            .map(str::to_owned)
            .ok_or("no code")?;
        let req = redemption_with(None, &code, &[("client_id", PUBLIC)])?;
        let response = run(&mut f, &req, NOW, &mut |_| {
            state(Generation::new(answer), true).ok()
        })?;
        answers.push((login.get(), answer, response.status().as_u16()));
    }
    assert_eq!(answers, [(8, 8, 200), (8, 7, 400), (7, 8, 400)]);
    Ok(())
}

#[test]
fn a_spent_code_naming_no_access_token_is_invalid_grant_and_writes_nothing_until_the_codes_expiry()
-> Result {
    let (_, _, mut f, code) = exchanged(GENERATION, None)?;
    let before = f.rows(NOW);
    for (name, req) in [
        ("the client that spent it", redeem(&f, &code)?),
        ("another client", redemption(OPEN, &f.open_secret, &code)?),
    ] {
        let mut asked = 0;
        let response = run(&mut f, &req, NOW, &mut |_| {
            asked += 1;
            state(GENERATION, true).ok()
        })?;
        assert_eq!(
            (error_of(&response), asked, f.rows(NOW) == before),
            (gone(), 0, true),
            "{name}"
        );
    }
    let live = UnixTime::new(NOW.secs() + 59);
    let lapsed = UnixTime::new(NOW.secs() + 61);
    assert_eq!(
        code_row(&f, &code, live),
        Some(refused_bytes(NOW.secs() + 60))
    );
    assert_eq!(code_row(&f, &code, lapsed), None);
    Ok(())
}
