use crate::common;

use common::answer::{location, refused, unstored as bare};
use common::passkey::{Authenticator, login, run, staff_in};
use common::ring::{full, loads, with_ring};
use common::setup::{self, JSON, OWN, sent, served};
use common::{
    Check, Rig, Script, T0, address, authorize_request, binding, block_on, browser_cookie,
    deployed, ok, pages, problem, redirected_to, respond, resumed_to, shape, ticket_body,
    undressed,
};
use http::{Response, StatusCode};
use ident_accounts::{BrowserToken, LoggedIn};
use ident_host::{Deployment, Object, ProblemType, RESUME_PATH, RpcError, authorize, serve};
use ident_oidc_provider::{MAX_TICKET_SECS, Outcome};
use ident_testkit::seeded;

const RING_AND_LIST: usize = 3;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const ORIGIN_P: &str = r#"{"type":"https://ident.rs/problem/origin","title":"The request came from another origin","status":403}"#;

struct Fixture {
    rig: Rig,
    browser: BrowserToken,
    device: Authenticator,
    session: LoggedIn,
    account: Object,
    ticket: String,
}

fn fixture(set: &[(&str, &str)]) -> Result<Fixture, String> {
    let mut rig = with_ring(&full()?)?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let session = staff_in(&rig, &browser, &mut device, T0)?;
    let account = Object::Account(session.context().account().clone());
    rig.mem.seed.set(5);
    let req = authorize_request(set, &[browser_cookie(7)])?;
    let to_login = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let ticket = match rig.oracle_outcome(&req, binding(7), 5)? {
        Outcome::NeedLogin(need) => need.ticket().as_str().to_owned(),
        _ => return Err("the oracle did not ask for a login".to_owned()),
    };
    if location(&to_login)? != format!("/login#ticket={ticket}") {
        return Err(
            "the browser was not sent to the login page with the oracle's ticket".to_owned(),
        );
    }
    rig.same_rows()?;
    rig.mem.forget();
    rig.mem.seed.set(6);
    Ok(Fixture {
        rig,
        browser,
        device,
        session,
        account,
        ticket,
    })
}

fn cookies(f: &Fixture) -> Vec<String> {
    vec![browser_cookie(7), f.rig.session_cookie(f.session.token())]
}

fn post(f: &Fixture, body: &str, cookies: &[String]) -> Result<Response<Vec<u8>>, String> {
    post_to(f, RESUME_PATH, body, cookies)
}

fn post_to(
    f: &Fixture,
    path: &str,
    body: &str,
    cookies: &[String],
) -> Result<Response<Vec<u8>>, String> {
    f.rig.mem.forget();
    let request = setup::post(path, body.as_bytes(), cookies)?;
    served(&f.rig.mem, &f.rig.core, request)
}

fn reached(f: &Fixture) -> Vec<(Object, &'static str)> {
    let mut calls = f.rig.mem.calls();
    let after = calls.split_off(RING_AND_LIST.min(calls.len()));
    assert_eq!(calls, loads(RING_AND_LIST));
    after
}

#[test]
fn a_ticket_posted_with_a_session_is_resumed_with_that_sessions_claim() -> Check {
    assert_eq!(RESUME_PATH, "/login/resume");
    let mut f = fixture(&[])?;
    let id = f.session.context().account().clone();
    let second = login(
        &f.rig.mem,
        &f.rig.core,
        &f.browser,
        &mut f.device,
        &id,
        3,
        T0,
    )?;
    let untouched = f.rig.oracle.clone();
    let before = f.rig.mem.core_store(&f.account);
    let rows_before = f.rig.mem.core_contents(&f.account);
    let body = ticket_body(&f.ticket);
    let got = post(&f, &body, &cookies(&f))?;
    let want = f
        .rig
        .oracle_resume(&f.ticket, binding(7), 6, f.session.token(), before.clone())?;
    let at = resumed_to(&got)?;
    assert_eq!(at, redirected_to(&respond(want.outcome)?)?);
    assert_eq!(
        String::from_utf8_lossy(got.body()),
        format!(r#"{{"location":"{at}"}}"#)
    );
    assert!(at.starts_with("https://app.example/cb?"), "{at}");
    assert!(at.contains("code="), "{at}");
    assert!(at.contains("state=xyz"), "{at}");
    assert!(!at.contains("error"), "{at}");
    assert_eq!(
        reached(&f),
        vec![
            (f.account.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (f.account.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
        ]
    );
    assert_eq!(f.rig.mem.minted().len(), 1);
    assert_eq!(f.rig.mem.minted(), f.rig.mem.named());
    f.rig.same_rows()?;
    assert_eq!(f.rig.object_rows(), 2);
    assert_eq!(f.rig.mem.core_contents(&f.account), rows_before);
    assert_eq!(rows_before, want.account);

    let mut other = untouched;
    let wrong =
        f.rig
            .resume_oracle(&mut other, before, &f.ticket, binding(7), 6, second.token())?;
    assert_eq!(location(&respond(wrong.outcome)?)?, at);
    assert_ne!(f.rig.wrapped(&other), f.rig.provider_rows());
    Ok(())
}

fn rejected(f: &mut Fixture, ticket: &str, seed: u64, why: &str) -> Check {
    let rows = f.rig.object_contents();
    let before = f.rig.mem.core_store(&f.account);
    let given = [
        browser_cookie(seed),
        f.rig.session_cookie(f.session.token()),
    ];
    let got = post(f, &ticket_body(ticket), &given)?;
    let drawn = f.rig.mem.seed.get();
    let want = f
        .rig
        .oracle_resume(ticket, binding(seed), drawn, f.session.token(), before)?;
    assert_eq!(respond(want.outcome)?.status().as_u16(), 400, "{why}");
    assert_eq!(shape(&got), problem(400, REJECTED), "{why}");
    let calls = reached(f);
    assert!(calls.contains(&(Object::Provider, "load")), "{why}");
    assert!(!calls.contains(&(Object::Provider, "apply")), "{why}");
    assert_eq!(f.rig.object_contents(), rows, "{why}");
    f.rig.same_rows()
}

#[test]
fn a_ticket_that_is_another_browsers_or_spent_is_rejected() -> Check {
    let mut f = fixture(&[])?;
    let ticket = f.ticket.clone();
    rejected(&mut f, &ticket, 8, "another browser's")?;
    let unknown = ident_base::b64url_encode(&[0xab; 32]);
    rejected(&mut f, &unknown, 7, "unknown")?;
    let session = f.rig.session_cookie(f.session.token());
    let got = post(&f, &ticket_body(&ticket), &[session])?;
    assert_eq!(shape(&got), problem(400, REJECTED), "no browser cookie");
    assert_eq!(reached(&f), Vec::new());

    let rows = f.rig.object_contents();
    let before = f.rig.mem.core_store(&f.account);
    f.rig.mem.seed.set(7);
    let got = post(&f, &ticket_body(&ticket), &cookies(&f))?;
    let want = f
        .rig
        .oracle_resume(&ticket, binding(7), 7, f.session.token(), before)?;
    assert_eq!(resumed_to(&got)?, redirected_to(&respond(want.outcome)?)?);
    f.rig.same_rows()?;
    assert_ne!(f.rig.object_contents(), rows);
    f.rig.mem.seed.set(8);
    rejected(&mut f, &ticket, 7, "spent")?;

    let mut f = fixture(&[])?;
    let ticket = f.ticket.clone();
    f.rig.mem.now.set(f.rig.mem.now.get() + MAX_TICKET_SECS);
    rejected(&mut f, &ticket, 7, "expired")
}

#[test]
fn a_resume_without_a_session_is_anonymous_and_keeps_its_ticket() -> Check {
    for case in 0..4_u8 {
        let mut f = fixture(&[])?;
        let pair = f.rig.session_cookie(f.session.token());
        let (why, given) = match case {
            0 => ("no session cookie", vec![browser_cookie(7)]),
            1 => (
                "the session cookie twice",
                vec![browser_cookie(7), pair.clone(), pair.clone()],
            ),
            2 => (
                "a value parse refuses",
                vec![browser_cookie(7), "__Host-ident=not-a-token".to_owned()],
            ),
            _ => ("after the logout", vec![browser_cookie(7), pair.clone()]),
        };
        if case == 3 {
            let step = f.rig.core.logout(f.session.token(), f.rig.mem.clock());
            ok(run(&f.rig.mem, step, &mut seeded(50))?)?;
        }
        let rows = f.rig.object_contents();
        let got = post(&f, &ticket_body(&f.ticket), &given)?;
        assert_eq!(shape(&got), problem(403, ANONYMOUS), "{why}");
        let mut calls = Vec::new();
        if case == 3 {
            calls.push((f.account.clone(), "load"));
        }
        assert_eq!(reached(&f), calls, "{why}");
        assert_eq!(f.rig.mem.minted(), Vec::new(), "{why}");
        assert_eq!(f.rig.object_contents(), rows, "{why}");
        let signed = if case == 3 {
            let id = f.session.context().account().clone();
            let (mem, core) = (&f.rig.mem, &f.rig.core);
            let again = login(mem, core, &f.browser, &mut f.device, &id, 3, T0)?;
            f.rig.session_cookie(again.token())
        } else {
            pair
        };
        let got = post(&f, &ticket_body(&f.ticket), &[browser_cookie(7), signed])?;
        let to = resumed_to(&got)?;
        assert!(to.starts_with("https://app.example/cb?"), "{why}: {to}");
        assert!(to.contains("code="), "{why}: {to}");
    }
    Ok(())
}

#[test]
fn a_session_or_a_round_trip_that_failed_ends_the_resume_unanswered() -> Check {
    for case in 0..3_u8 {
        let f = fixture(&[])?;
        let rows = f.rig.object_contents();
        let (why, script, sends) = match case {
            0 => ("a frame error", Script::Fail(RpcError::Frame), 1),
            1 => ("a store error", Script::Fail(RpcError::Store), 3),
            _ => ("three arbitrary bytes", Script::Reply(vec![1, 2, 3]), 3),
        };
        f.rig.mem.script(RING_AND_LIST, script);
        let got = post(&f, &ticket_body(&f.ticket), &cookies(&f))?;
        bare(&got, StatusCode::SERVICE_UNAVAILABLE, why);
        assert_eq!(
            reached(&f),
            vec![(f.account.clone(), "load"); sends],
            "{why}"
        );
        assert_eq!(f.rig.mem.minted(), Vec::new(), "{why}");
        assert_eq!(f.rig.object_contents(), rows, "{why}");
    }
    for (why, nth, calls) in [
        ("the ticket's load", 1_usize, 2_usize),
        ("the decision's load", 2, 3),
        ("the apply", 3, 4),
    ] {
        let f = fixture(&[])?;
        let rows = f.rig.object_contents();
        f.rig
            .mem
            .script(RING_AND_LIST + nth, Script::Fail(RpcError::Frame));
        let got = post(&f, &ticket_body(&f.ticket), &cookies(&f))?;
        bare(&got, StatusCode::SERVICE_UNAVAILABLE, why);
        assert_eq!(reached(&f).len(), calls, "{why}");
        assert_eq!(f.rig.mem.minted(), Vec::new(), "{why}");
        assert_eq!(f.rig.object_contents(), rows, "{why}");
    }
    Ok(())
}

#[test]
fn a_body_that_is_not_one_ticket_is_read_for_nothing_else() -> Check {
    let f = fixture(&[])?;
    let held = cookies(&f);
    let ticket = f.ticket.as_str();
    let body = ticket_body(ticket);
    let rows = f.rig.object_contents();
    let short = ticket.get(1..).ok_or("an empty ticket")?;
    assert_eq!(ticket.len(), 43);
    let bodies = [
        String::new(),
        "{}".to_owned(),
        "[]".to_owned(),
        "null".to_owned(),
        format!(r#"["{ticket}"]"#),
        format!(r#""{ticket}""#),
        format!("ticket={ticket}"),
        format!(" {body}"),
        format!("{body}{body}"),
        format!(r#"{{"ticket":"{ticket}","ticket":"{ticket}"}}"#),
        format!(r#"{{"ticket":"{ticket}","x":1}}"#),
        format!(r#"{{"x":1,"ticket":"{ticket}"}}"#),
        format!(r#"{{"Ticket":"{ticket}"}}"#),
        r#"{"ticket":1}"#.to_owned(),
        r#"{"ticket":null}"#.to_owned(),
        format!(r#"{{"ticket":["{ticket}"]}}"#),
        ticket_body(""),
        ticket_body(short),
        ticket_body(&format!("{ticket}A")),
        ticket_body(&format!("{short}*")),
    ];
    for given in &bodies {
        for with in [held.as_slice(), &[]] {
            let got = post(&f, given, with)?;
            refused(&got, ProblemType::Malformed, 400, given);
            assert_eq!(reached(&f), Vec::new(), "{given}");
        }
    }
    let asked = format!("{RESUME_PATH}?ticket={ticket}");
    let got = post_to(&f, &asked, "{}", &held)?;
    refused(&got, ProblemType::Malformed, 400, "the ticket in the query");
    assert_eq!(reached(&f), Vec::new());
    let session = f.rig.session_cookie(f.session.token());
    let browsers = [
        vec![session.clone()],
        vec![browser_cookie(7), browser_cookie(7), session.clone()],
        vec!["__Host-ident-browser=not-a-token".to_owned(), session],
    ];
    for given in &browsers {
        let got = post(&f, &body, given)?;
        assert_eq!(shape(&got), problem(400, REJECTED), "no one browser cookie");
        assert_eq!(reached(&f), Vec::new());
    }
    assert_eq!(f.rig.object_contents(), rows);
    Ok(())
}

#[test]
fn a_consent_the_provider_asks_for_sends_the_page_on_with_its_ticket() -> Check {
    let mut f = fixture(&[("prompt", "consent")])?;
    let before = f.rig.mem.core_store(&f.account);
    let got = post(&f, &ticket_body(&f.ticket), &cookies(&f))?;
    let want = f
        .rig
        .oracle_resume(&f.ticket, binding(7), 6, f.session.token(), before)?;
    let Outcome::NeedConsent(need) = want.outcome else {
        return Err("the provider asked for no consent".to_owned());
    };
    assert_eq!(
        resumed_to(&got)?,
        format!(
            "/consent#ticket={}&client_id=app&scope=openid",
            need.ticket().as_str()
        )
    );
    assert_eq!(
        reached(&f),
        vec![
            (f.account.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (f.account.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
        ]
    );
    assert_eq!(f.rig.mem.minted().len(), 1);
    assert_eq!(f.rig.mem.minted(), f.rig.mem.named());
    f.rig.same_rows()?;
    assert_eq!(f.rig.object_rows(), 2);
    Ok(())
}

#[test]
fn a_resume_is_taken_from_the_origin_of_the_deployment_alone() -> Check {
    let f = fixture(&[])?;
    let rows = f.rig.object_contents();
    let body = ticket_body(&f.ticket);
    let held = cookies(&f);
    let other = "https://id.example.org";
    let pages = pages::none()?;
    let deployment = Deployment::new(address(other)?, f.rig.provider.lifetimes(), pages);
    let from = |at: &str| {
        let req = sent("POST", RESUME_PATH, &[at], &[JSON], body.as_bytes(), &held)?;
        undressed(block_on(serve(&f.rig.mem, &f.rig.core, &deployment, req))?)
    };
    let got = from(OWN)?;
    assert_eq!(shape(&got), problem(403, ORIGIN_P), "the request's own");
    assert_eq!(f.rig.mem.calls(), Vec::new());
    assert_eq!(f.rig.object_contents(), rows);

    let to = resumed_to(&from(other)?)?;
    assert!(to.starts_with("https://app.example/cb?"), "{to}");
    assert!(to.contains("code="), "{to}");
    Ok(())
}
