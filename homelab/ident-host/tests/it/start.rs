use crate::common;

use common::answer::{lines, stated as problem, unanswered};
use common::login::{Fixture, fixture, logged, rows_of_twin, welcomed};
use common::padded;
use common::passkey::{Assertion, run, twin};
use common::ring::{full, seeded_ring};
use common::setup::{JSON, OWN, post, sent as request, served as answered};
use common::{
    COOKIE_NAME, Check, CoreObject, Mem, Script, T0, at, authorize_request, binding, block_on,
    browser_cookie, browser_line, deployed, ok, redirected_to, respond, resumed_to, ticket_body,
};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION, RETRY_AFTER, SET_COOKIE};
use http::{Request, Response, StatusCode};
use ident_accounts::{BrowserToken, Key};
use ident_base::{Effect, Store};
use ident_host::{
    LOGIN_PASSKEY_PATH, MAX_API_BODY, Object, PASSKEY_START_PATH, Problem, ProblemType,
    RESUME_PATH, RpcError, authorize,
};
use ident_oidc_provider::Outcome;
use ident_testkit::{Seeded, seeded};

const LIFE: u64 = 2_592_000;
const PREFIX: &str = r#"{"challenge":""#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const BUSY: &str =
    r#"{"type":"https://ident.rs/problem/busy","title":"Busy, try again","status":503}"#;
const ORIGIN_P: &str = r#"{"type":"https://ident.rs/problem/origin","title":"The request came from another origin","status":403}"#;
const MEDIA_P: &str = r#"{"type":"https://ident.rs/problem/media-type","title":"The request is not JSON","status":415}"#;
const MALFORMED_P: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;

fn oracle(
    f: &Fixture,
    twin: &Mem,
    browser: &BrowserToken,
    e: &mut Seeded,
) -> Result<Vec<u8>, String> {
    let challenge = ok(run(
        twin,
        f.rig.core.passkey_start(browser, f.rig.mem.clock()),
        e,
    )?)?;
    ok(serde_json::to_vec(challenge.options()))
}

fn good(cookies: &[String]) -> Result<Request<Vec<u8>>, String> {
    post(PASSKEY_START_PATH, b"{}", cookies)
}

fn start(f: &Fixture, req: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
    answered(&f.rig.mem, &f.rig.core, req)
}

fn finish(
    f: &Fixture,
    assertion: &Assertion,
    cookies: &[String],
) -> Result<Response<Vec<u8>>, String> {
    let req = post(LOGIN_PASSKEY_PATH, assertion.body().as_bytes(), cookies)?;
    answered(&f.rig.mem, &f.rig.core, req)
}

fn options(c: &str) -> String {
    format!(
        r#"{{"challenge":"{c}","timeout":300000,"rpId":"example.org","allowCredentials":[],"userVerification":"required"}}"#
    )
}

fn challenge_of(body: &[u8]) -> Result<(String, Vec<u8>), String> {
    let text = ok(core::str::from_utf8(body))?;
    let rest = text
        .strip_prefix(PREFIX)
        .ok_or("the body has no challenge first")?;
    let digits = rest.get(..43).ok_or("the challenge is short")?;
    let bytes = ok(ident_base::b64url_decode(digits))?;
    assert_eq!(bytes.len(), 32);
    Ok((digits.to_owned(), bytes))
}

fn served(
    f: &mut Fixture,
    seed: u64,
    cookies: &[String],
) -> Result<(Assertion, Response<Vec<u8>>), String> {
    f.rig.mem.seed.set(seed);
    let got = start(f, good(cookies)?)?;
    assert_eq!(got.status(), StatusCode::OK);
    let (_, challenge) = challenge_of(got.body())?;
    Ok((f.device.assert(&challenge, &f.account), got))
}

fn rejected(got: &Response<Vec<u8>>, why: &str) {
    problem(got, ProblemType::Rejected, 400, REJECTED, why);
}

#[test]
fn a_served_start_answers_the_options_of_its_ceremony() -> Check {
    assert_eq!(PASSKEY_START_PATH, "/api/v1/login/passkey/start");
    let f = fixture()?;
    f.rig.mem.seed.set(21);
    let twin = twin(&f.rig.mem);
    let want = oracle(&f, &twin, &f.browser, &mut seeded(21))?;
    let before = f.rows();
    let got = start(&f, good(&[browser_cookie(7)])?)?;
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.headers().len(), 2);
    assert_eq!(lines(&got, CONTENT_TYPE), [JSON]);
    assert_eq!(lines(&got, CACHE_CONTROL), ["no-store"]);
    assert!(got.headers().get(SET_COOKIE).is_none());
    assert_eq!(got.body(), &want);
    let (digits, bytes) = challenge_of(got.body())?;
    assert_eq!(bytes.len(), 32);
    assert_eq!(got.body().as_slice(), options(&digits).as_bytes());
    assert_eq!(
        f.rig.mem.calls(),
        vec![(Object::Passkeys, "load"), (Object::Passkeys, "apply")]
    );
    assert_eq!(f.rig.mem.minted().len(), 1);
    rows_of_twin(&f, &twin);
    assert_eq!(f.rows(), before.saturating_add(1));
    Ok(())
}

#[test]
fn only_an_empty_json_object_starts_a_ceremony() -> Check {
    let f = fixture()?;
    let before = f.rows();
    let held = f.rig.mem.core_contents(&Object::Passkeys);
    let malformed = (ProblemType::Malformed, 400, MALFORMED_P);
    let bodies: [&[u8]; 9] = [
        b"",
        b"{ }",
        b"{} ",
        b"\n{}",
        b"{}\n",
        b"[]",
        b"null",
        br#"{"a":1}"#,
        b"{}{}",
    ];
    let mut cases = bodies.map(|body| (OWN, JSON, body, malformed)).to_vec();
    let long = padded("{}", MAX_API_BODY.saturating_add(1));
    let origin = (ProblemType::Origin, 403, ORIGIN_P);
    let media = (ProblemType::MediaType, 415, MEDIA_P);
    cases.push(("https://evil.example", "text/plain", b"x", origin));
    cases.push((OWN, "text/plain", &long, media));
    for (from, kind, sent, (refusal, status, text)) in cases {
        for cookies in [vec![browser_cookie(7)], Vec::new()] {
            let why = format!("{from} {kind} {} {}", sent.len(), cookies.len());
            let req = request("POST", PASSKEY_START_PATH, &[from], &[kind], sent, &cookies)?;
            let got = start(&f, req)?;
            problem(&got, refusal, status, text, &why);
            assert!(f.rig.mem.calls().is_empty(), "{why}");
            assert!(got.headers().get(SET_COOKIE).is_none(), "{why}");
            assert_eq!(f.rows(), before, "{why}");
            assert_eq!(f.rig.mem.core_contents(&Object::Passkeys), held, "{why}");
        }
    }
    let got = start(&f, good(&[browser_cookie(7)])?)?;
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(f.rows(), before.saturating_add(1));
    Ok(())
}

#[test]
fn a_browser_without_a_cookie_is_given_one_with_its_ceremony() -> Check {
    let unread = format!("{COOKIE_NAME}=not-a-token");
    let sets: [Vec<String>; 3] = [
        Vec::new(),
        vec![browser_cookie(7), browser_cookie(8)],
        vec![unread],
    ];
    for cookies in sets {
        let why = format!("{cookies:?}");
        let f = fixture()?;
        f.rig.mem.seed.set(31);
        let twin = twin(&f.rig.mem);
        let mut e = seeded(31);
        let token = BrowserToken::generate(&mut e);
        let want = oracle(&f, &twin, &token, &mut e)?;
        let got = start(&f, good(&cookies)?)?;
        assert_eq!(got.status(), StatusCode::OK, "{why}");
        assert_eq!(got.headers().len(), 3, "{why}");
        assert_eq!(lines(&got, SET_COOKIE), [browser_line(&token)], "{why}");
        assert_eq!(lines(&got, CACHE_CONTROL), ["no-store"], "{why}");
        assert_eq!(lines(&got, CONTENT_TYPE), [JSON], "{why}");
        assert_eq!(got.body(), &want, "{why}");
        rows_of_twin(&f, &twin);
    }
    let mut f = fixture()?;
    let (assertion, got) = served(&mut f, 31, &[])?;
    let line = lines(&got, SET_COOKIE).join("");
    let pair = line
        .split(';')
        .next()
        .ok_or("an empty Set-Cookie line")?
        .to_owned();
    f.rig.mem.seed.set(32);
    let done = finish(&f, &assertion, &[pair])?;
    assert_eq!(done.status(), StatusCode::OK);
    assert_eq!(done.headers().len(), 3);
    assert_eq!(done.body().as_slice(), b"{}");
    let session = lines(&done, SET_COOKIE);
    assert_eq!(session.len(), 1);
    assert!(
        session.iter().all(|line| line.starts_with("__Host-ident=")),
        "{session:?}"
    );
    let mut f = fixture()?;
    let (assertion, _) = served(&mut f, 31, &[])?;
    f.rig.mem.seed.set(32);
    let other = finish(&f, &assertion, &[browser_cookie(7)])?;
    rejected(&other, "another browser's cookie");
    Ok(())
}

#[test]
fn a_served_start_is_finished_once_within_its_life() -> Check {
    let cookie = [browser_cookie(7)];
    let mut f = fixture()?;
    let t = f.rig.mem.now.get();
    let (assertion, _) = served(&mut f, 41, &cookie)?;
    f.rig.mem.now.set(t.saturating_add(299));
    f.rig.mem.seed.set(42);
    let twin = twin(&f.rig.mem);
    let want = logged(&f, &twin, &assertion, 42)?;
    let got = finish(&f, &assertion, &cookie)?;
    welcomed(&got, &want, LIFE);
    f.rig.mem.seed.set(43);
    rejected(
        &finish(&f, &assertion, &cookie)?,
        "the same assertion again",
    );

    let mut f = fixture()?;
    let t = f.rig.mem.now.get();
    let (assertion, _) = served(&mut f, 41, &cookie)?;
    f.rig.mem.now.set(t.saturating_add(300));
    f.rig.mem.seed.set(42);
    rejected(&finish(&f, &assertion, &cookie)?, "at the end of its life");

    let mut f = fixture()?;
    let before = f.rows();
    f.rig.mem.seed.set(51);
    let first = start(&f, good(&cookie)?)?;
    f.rig.mem.seed.set(52);
    let second = start(&f, good(&cookie)?)?;
    let (one, first_challenge) = challenge_of(first.body())?;
    let (two, second_challenge) = challenge_of(second.body())?;
    assert_ne!(one, two);
    assert_eq!(f.rows(), before.saturating_add(2));
    let for_second = f.device.assert(&second_challenge, &f.account);
    let for_first = f.device.assert(&first_challenge, &f.account);
    f.rig.mem.seed.set(53);
    let a = finish(&f, &for_second, &cookie)?;
    f.rig.mem.seed.set(54);
    let b = finish(&f, &for_first, &cookie)?;
    let (a, b) = (lines(&a, SET_COOKIE), lines(&b, SET_COOKIE));
    assert_eq!((a.len(), b.len()), (1, 1));
    assert!(
        a.iter()
            .chain(b.iter())
            .all(|line| line.starts_with("__Host-ident="))
    );
    assert_ne!(a, b);

    let mut f = fixture()?;
    let (assertion, _) = served(&mut f, 41, &cookie)?;
    f.rig.mem.seed.set(42);
    rejected(
        &finish(&f, &assertion, &[browser_cookie(8)])?,
        "another browser first",
    );
    f.rig.mem.seed.set(43);
    rejected(&finish(&f, &assertion, &cookie)?, "the right browser after");
    Ok(())
}

#[test]
fn a_served_start_and_login_reach_a_code() -> Check {
    let mut f = fixture()?;
    f.rig.mem.seed.set(5);
    let asked = authorize_request(&[], &[browser_cookie(7)])?;
    let sent = block_on(authorize(
        &f.rig.mem,
        &f.rig.core,
        &deployed()?,
        &f.rig.provider,
        asked.clone(),
    ))?;
    let ticket = match f.rig.oracle_outcome(&asked, binding(7), 5)? {
        Outcome::NeedLogin(need) => need.ticket().as_str().to_owned(),
        _ => return Err("the oracle did not ask for a login".to_owned()),
    };
    let to = sent
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or("no Location")?;
    assert_eq!(to, format!("/login#ticket={ticket}"));
    f.rig.same_rows()?;
    let (assertion, _) = served(&mut f, 8, &[browser_cookie(7)])?;
    f.rig.mem.seed.set(9);
    let twin = twin(&f.rig.mem);
    let want = logged(&f, &twin, &assertion, 9)?;
    let got = finish(&f, &assertion, &[browser_cookie(7)])?;
    welcomed(&got, &want, LIFE);
    let line = lines(&got, SET_COOKIE).join("");
    let pair = line
        .split(';')
        .next()
        .ok_or("an empty Set-Cookie line")?
        .to_owned();
    f.rig.mem.forget();
    f.rig.mem.seed.set(6);
    seeded_ring(&f.rig.mem, &full()?)?;
    let held = [browser_cookie(7), pair];
    let posted = post(RESUME_PATH, ticket_body(&ticket).as_bytes(), &held)?;
    let resumed = answered(&f.rig.mem, &f.rig.core, posted)?;
    let want = f.rig.oracle_resume(
        &ticket,
        binding(7),
        6,
        want.token(),
        twin.core_store(&f.object()),
    )?;
    let back = resumed_to(&resumed)?;
    assert_eq!(back, redirected_to(&respond(want.outcome)?)?);
    assert!(back.starts_with("https://app.example/cb?"), "{back}");
    assert!(back.contains("code="), "{back}");
    f.rig.same_rows()?;
    Ok(())
}

fn contended(cookies: &[String], fresh: bool) -> Check {
    let f = fixture()?;
    f.rig.mem.seed.set(61);
    let drive = twin(&f.rig.mem);
    let mut e = seeded(61);
    let browser = if fresh {
        BrowserToken::generate(&mut e)
    } else {
        BrowserToken::generate(&mut seeded(7))
    };
    oracle(&f, &drive, &browser, &mut e)?;
    let (_, row) = drive
        .core_contents(&Object::Passkeys)
        .into_iter()
        .find(|(key, _)| matches!(key, Key::Passkey(ident_webauthn_rp::Key::Ceremony(_))))
        .ok_or("the oracle wrote no ceremony")?;
    let slot = Key::Passkey(ident_webauthn_rp::Key::Ceremony(browser.binding().digest()));
    f.rig.mem.script(
        1,
        Script::CoreHook(Box::new(move |store: &mut CoreObject| {
            let moved = Effect::created(&mut seeded(900), slot, row, None);
            ok(ok(store.apply(&moved, at(T0 + 5)))?)?;
            Ok(())
        })),
    );
    let got = start(&f, good(cookies)?)?;
    assert_eq!(got.status().as_u16(), 503);
    assert_eq!(got.headers().len(), 3);
    assert_eq!(lines(&got, CONTENT_TYPE), ["application/problem+json"]);
    assert_eq!(lines(&got, CACHE_CONTROL), ["no-store"]);
    assert_eq!(lines(&got, RETRY_AFTER), ["1"]);
    assert!(got.headers().get(SET_COOKIE).is_none());
    assert_eq!(got.body().as_slice(), BUSY.as_bytes());
    assert_eq!(got.body(), &Problem::new(ProblemType::Busy).body());
    assert_eq!(
        f.rig.mem.calls(),
        vec![
            (Object::Passkeys, "load"),
            (Object::Passkeys, "apply"),
            (Object::Passkeys, "load"),
        ]
    );
    Ok(())
}

#[test]
fn a_start_that_contends_is_busy_and_one_that_failed_is_unanswered() -> Check {
    contended(&[browser_cookie(7)], false)?;
    contended(&[], true)?;
    for cookies in [vec![browser_cookie(7)], Vec::new()] {
        for at in [0, 1] {
            let f = fixture()?;
            let before = f.rows();
            f.rig.mem.script(at, Script::Fail(RpcError::Transport));
            let got = start(&f, good(&cookies)?)?;
            unanswered(&got, "a failed round trip");
            assert!(got.headers().get(SET_COOKIE).is_none());
            assert_eq!(f.rows(), before);
        }
        let f = fixture()?;
        f.rig.mem.script(0, Script::Fail(RpcError::Frame));
        let got = start(&f, good(&cookies)?)?;
        unanswered(&got, "a refused frame");
        assert_eq!(f.rig.mem.calls().len(), 1);
    }
    for at in [0, 1] {
        let f = fixture()?;
        f.rig.mem.seed.set(71);
        let twin = twin(&f.rig.mem);
        let want = oracle(&f, &twin, &f.browser, &mut seeded(71))?;
        f.rig.mem.script(at, Script::Once(RpcError::Store));
        let got = start(&f, good(&[browser_cookie(7)])?)?;
        assert_eq!(got.status(), StatusCode::OK);
        assert_eq!(got.body(), &want);
        let sent = f.rig.mem.frames();
        assert_eq!(sent.len(), 3);
        assert_eq!(sent.get(at), sent.get(at.saturating_add(1)));
        rows_of_twin(&f, &twin);
    }
    let f = fixture()?;
    f.rig.mem.seed.set(71);
    let twin = twin(&f.rig.mem);
    let want = oracle(&f, &twin, &f.browser, &mut seeded(71))?;
    f.rig.mem.script(1, Script::Lose);
    let got = start(&f, good(&[browser_cookie(7)])?)?;
    assert_eq!(got.status(), StatusCode::OK);
    assert_eq!(got.body(), &want);
    rows_of_twin(&f, &twin);
    Ok(())
}
