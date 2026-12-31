use crate::common;

use common::answer::{lines, same, stated, unanswered};
use common::login::{Fixture, fixture, logged as oracle, rows_of_twin, welcomed};
use common::passkey::{Assertion, core_with, started, twin};
use common::setup::{post, served};
use common::{COOKIE_NAME, Check, Mem, Script, browser_cookie, ok};
use http::header::SET_COOKIE;
use http::{Request, Response, StatusCode};
use ident_accounts::SessionBounds;
use ident_host::{LOGIN_PASSKEY_PATH, Object, ProblemType, RpcError};

const LIFE: u64 = 2_592_000;
const COOKIELESS: &str = r#"{"type":"https://ident.rs/problem/cookieless","title":"The browser sent no cookie","status":400}"#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;

fn ceremony(f: &mut Fixture, round: u8, seed: u64) -> Result<(Assertion, Mem), String> {
    let t = f.rig.mem.now.get();
    let challenge = started(&f.rig.mem, &f.rig.core, &f.browser, round, t)?;
    let assertion = f.device.assert(&challenge, &f.account);
    f.rig.mem.seed.set(seed);
    let twin = twin(&f.rig.mem);
    Ok((assertion, twin))
}

fn good(body: &[u8]) -> Result<Request<Vec<u8>>, String> {
    post(LOGIN_PASSKEY_PATH, body, &[browser_cookie(7)])
}

fn send(f: &Fixture, req: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
    served(&f.rig.mem, &f.rig.core, req)
}

fn problem(got: &Response<Vec<u8>>, kind: ProblemType, status: u16, body: &str) {
    stated(got, kind, status, body, &format!("{kind:?}"));
}

fn edit(body: &str, from: &str, to: &str) -> Result<String, String> {
    if body.contains(from) {
        Ok(body.replacen(from, to, 1))
    } else {
        Err(format!("the body holds no {from:?}"))
    }
}

#[test]
fn a_passkey_login_sets_the_session_cookie() -> Check {
    assert_eq!(LOGIN_PASSKEY_PATH, "/api/v1/login/passkey");
    let mut f = fixture()?;
    let (assertion, twin) = ceremony(&mut f, 3, 9)?;
    let want = oracle(&f, &twin, &assertion, 9)?;
    let got = send(&f, good(assertion.body().as_bytes())?)?;
    welcomed(&got, &want, LIFE);
    let account = f.object();
    assert_eq!(
        f.rig.mem.calls(),
        vec![
            (Object::Passkeys, "load"),
            (Object::Passkeys, "apply"),
            (account.clone(), "load"),
            (account.clone(), "apply"),
        ]
    );
    let applies = f
        .rig
        .mem
        .calls()
        .iter()
        .filter(|(_, kind)| *kind == "apply")
        .count();
    assert_eq!(f.rig.mem.minted().len(), applies);
    assert_eq!(f.rig.mem.minted(), f.rig.mem.named());
    rows_of_twin(&f, &twin);
    Ok(())
}

#[test]
fn the_session_cookie_lasts_to_the_absolute_deadline() -> Check {
    let mut f = fixture()?;
    let mut tokens = Vec::new();
    for (round, seed, later) in [(3_u8, 9_u64, 0_u64), (4, 10, 86_400)] {
        f.rig.mem.now.set(f.rig.mem.now.get().saturating_add(later));
        let (assertion, twin) = ceremony(&mut f, round, seed)?;
        let want = oracle(&f, &twin, &assertion, seed)?;
        assert_eq!(want.context().auth_time().secs(), f.rig.mem.now.get());
        let got = send(&f, good(assertion.body().as_bytes())?)?;
        welcomed(&got, &want, LIFE);
        let line = lines(&got, SET_COOKIE).join("");
        assert!(!line.contains("Domain"), "{line}");
        assert!(!line.contains("Expires"), "{line}");
        tokens.push(format!("{}", want.token().display()));
    }
    assert_ne!(tokens.first(), tokens.get(1));
    Ok(())
}

#[test]
fn the_session_cookie_lasts_as_long_as_the_deployment_set() -> Check {
    for days in [1_u64, 90, 365] {
        let life = days * 86_400;
        let mut f = fixture()?;
        let bounds = ok(SessionBounds::builder().passkey_absolute(life).build())?;
        (f.rig.core, _) = core_with(bounds)?;
        let (assertion, twin) = ceremony(&mut f, 3, 9)?;
        let want = oracle(&f, &twin, &assertion, 9)?;
        let got = send(&f, good(assertion.body().as_bytes())?)?;
        welcomed(&got, &want, life);
    }
    Ok(())
}

#[test]
fn only_an_assertion_from_one_browser_reaches_the_operation() -> Check {
    let mut f = fixture()?;
    let (assertion, _) = ceremony(&mut f, 3, 9)?;
    let body = assertion.body();
    let id = ident_base::b64url_encode(&assertion.id);
    let signature = ident_base::b64url_encode(&assertion.signature);
    let refused = |f: &Fixture, req: Request<Vec<u8>>| -> Result<Response<Vec<u8>>, String> {
        let got = send(f, req)?;
        assert!(f.rig.mem.calls().is_empty());
        assert!(got.headers().get(SET_COOKIE).is_none());
        Ok(got)
    };
    let malformed = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
    let long_signature = edit(&body, &signature, &"A".repeat(6_172))?;
    let unreadable = [
        String::new(),
        "{}".to_owned(),
        "[]".to_owned(),
        "this is not json".to_owned(),
        edit(&body, &format!(r#""signature":"{signature}","#), "")?,
        edit(&body, &format!(r#""id":"{id}""#), r#""id":"AAAA""#)?,
        edit(&body, r#""type":"public-key""#, r#""type":"password""#)?,
        edit(
            &body,
            r#""type":"public-key""#,
            &format!(r#""type":"public-key","rawId":"{id}""#),
        )?,
        long_signature,
    ];
    for text in &unreadable {
        assert_ne!(text, &body);
        problem(
            &refused(&f, good(text.as_bytes())?)?,
            ProblemType::Malformed,
            400,
            malformed,
        );
    }
    let cookieless: [&[String]; 3] = [
        &[],
        &[browser_cookie(7), browser_cookie(7)],
        &[format!("{COOKIE_NAME}=not-a-token")],
    ];
    for held in cookieless {
        let req = post(LOGIN_PASSKEY_PATH, body.as_bytes(), held)?;
        let got = refused(&f, req)?;
        problem(&got, ProblemType::Cookieless, 400, COOKIELESS);
    }
    Ok(())
}

#[test]
fn a_refused_login_is_one_problem_whatever_led_to_it() -> Check {
    let mut answers: Vec<Response<Vec<u8>>> = Vec::new();
    for case in 0..5_u8 {
        let mut f = fixture()?;
        let started_at = f.rig.mem.now.get();
        let mut given = browser_cookie(7);
        let challenge = if case == 3 {
            [3_u8; 32]
        } else {
            started(&f.rig.mem, &f.rig.core, &f.browser, 3, started_at)?
        };
        let assertion = f.device.assert(&challenge, &f.account);
        let valid = assertion.body();
        let body = match case {
            0 => {
                let mut bytes = assertion.signature.clone();
                let last = bytes.last_mut().ok_or("an empty signature")?;
                *last ^= 1;
                Assertion {
                    signature: bytes,
                    ..assertion
                }
                .body()
            }
            1 => Assertion {
                id: b"another-credential".to_vec(),
                ..assertion
            }
            .body(),
            _ => valid.clone(),
        };
        f.rig.mem.seed.set(9);
        if case == 2 {
            let first = send(&f, good(body.as_bytes())?)?;
            assert_eq!(first.status(), StatusCode::OK);
        }
        if case == 4 {
            given = browser_cookie(8);
        }
        let before = f.rig.mem.core_contents(&f.object());
        let req = post(LOGIN_PASSKEY_PATH, body.as_bytes(), &[given])?;
        let got = send(&f, req)?;
        problem(&got, ProblemType::Rejected, 400, REJECTED);
        assert!(got.headers().get(SET_COOKIE).is_none());
        assert_eq!(f.rig.mem.core_contents(&f.object()), before, "case {case}");
        if case == 0 {
            let again = send(&f, good(valid.as_bytes())?)?;
            problem(&again, ProblemType::Rejected, 400, REJECTED);
            assert_eq!(f.rig.mem.core_contents(&f.object()), before);
        }
        answers.push(got);
    }
    let first = answers.first().ok_or("no first answer")?;
    for other in &answers {
        same(other, first);
    }
    Ok(())
}

#[test]
fn a_login_whose_round_trip_failed_sets_no_cookie() -> Check {
    let mut f = fixture()?;
    let (assertion, twin) = ceremony(&mut f, 3, 9)?;
    let want = oracle(&f, &twin, &assertion, 9)?;
    let body = assertion.body();
    let got = send(&f, good(body.as_bytes())?)?;
    welcomed(&got, &want, LIFE);
    let calls = f.rig.mem.calls();
    let n = calls.len();
    let account = f.object();
    assert_eq!(n, 4);
    let first_account = calls
        .iter()
        .position(|(object, _)| *object == account)
        .ok_or("no call to the account's object")?;
    for i in 0..n {
        let mut f = fixture()?;
        let (assertion, _) = ceremony(&mut f, 3, 9)?;
        let body = assertion.body();
        f.rig.mem.script(i, Script::Fail(RpcError::Transport));
        let got = send(&f, good(body.as_bytes())?)?;
        unanswered(&got, &format!("transport failure at call {i}"));
        assert!(got.headers().get(SET_COOKIE).is_none());
        if i >= first_account {
            f.rig.mem.forget();
            let again = send(&f, good(body.as_bytes())?)?;
            problem(&again, ProblemType::Rejected, 400, REJECTED);
        }
    }
    let mut f = fixture()?;
    let (assertion, _) = ceremony(&mut f, 3, 9)?;
    f.rig.mem.script(0, Script::Fail(RpcError::Frame));
    let got = send(&f, good(assertion.body().as_bytes())?)?;
    unanswered(&got, "a frame that cannot be written");
    assert_eq!(f.rig.mem.calls().len(), 1);
    for at in [0, first_account] {
        let mut f = fixture()?;
        let (assertion, twin) = ceremony(&mut f, 3, 9)?;
        let want = oracle(&f, &twin, &assertion, 9)?;
        f.rig.mem.script(at, Script::Once(RpcError::Store));
        let got = send(&f, good(assertion.body().as_bytes())?)?;
        welcomed(&got, &want, LIFE);
        let sent = f.rig.mem.frames();
        assert_eq!(sent.len(), n.saturating_add(1));
        assert_eq!(sent.get(at), sent.get(at.saturating_add(1)));
        rows_of_twin(&f, &twin);
    }
    let mut f = fixture()?;
    let (assertion, twin) = ceremony(&mut f, 3, 9)?;
    let want = oracle(&f, &twin, &assertion, 9)?;
    f.rig.mem.script(n.saturating_sub(1), Script::Lose);
    let got = send(&f, good(assertion.body().as_bytes())?)?;
    welcomed(&got, &want, LIFE);
    rows_of_twin(&f, &twin);
    Ok(())
}
