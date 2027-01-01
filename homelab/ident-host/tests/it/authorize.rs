use crate::common;

use common::answer::{location, same};
use common::passkey::{Authenticator, login, run, staff_in};
use common::{
    Check, Rig, Script, T0, authorize_request, binding, block_on, browser_cookie, browser_line,
    deployed, ok, posted_form, query, request, respond, set_cookie, shape, token_text,
};
use http::header::{CACHE_CONTROL, SET_COOKIE};
use http::{Response, StatusCode};
use ident_accounts::BrowserToken;
use ident_host::{Object, RpcError, authorize};
use ident_oidc_provider::{MAX_TARGET, Outcome};
use ident_testkit::seeded;

#[test]
fn the_providers_answer_leaves_unchanged() -> Check {
    let prompt = [("prompt", "none")];
    let one = browser_cookie(7);
    let among = format!("a=b; {one}; c=d");
    for (set, cookie) in [(&prompt[..], one.clone()), (&prompt[..], among)] {
        let mut rig = Rig::new()?;
        rig.mem.seed.set(5);
        let req = authorize_request(set, &[cookie])?;
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            req.clone(),
        ))?;
        let want = respond(rig.oracle_outcome(&req, binding(7), 5)?)?;
        assert_eq!(got.status(), StatusCode::FOUND);
        assert!(
            location(&got)?.starts_with("https://app.example/cb?error=login_required"),
            "{:?}",
            location(&got)
        );
        assert_eq!(location(&got)?, location(&want)?);
        same(&got, &want);
        assert_eq!(rig.mem.calls(), vec![(Object::Provider, "load")]);
        assert_eq!(rig.mem.minted(), Vec::new());
    }
    let mut rig = Rig::new()?;
    rig.mem.seed.set(5);
    let req = authorize_request(&[("client_id", "nobody")], &[one])?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let want = respond(rig.oracle_outcome(&req, binding(7), 5)?)?;
    assert_eq!(got.status(), StatusCode::BAD_REQUEST);
    assert!(!got.body().is_empty());
    same(&got, &want);
    assert_eq!(rig.mem.calls(), vec![(Object::Provider, "load")]);
    assert_eq!(rig.mem.minted(), Vec::new());
    Ok(())
}

#[test]
fn another_route_is_not_found() -> Check {
    for (method, url) in [
        ("POST", "https://example.org/token"),
        ("GET", "https://example.org/authorize/"),
        (
            "GET",
            "https://example.org/.well-known/openid-configuration",
        ),
    ] {
        let rig = Rig::new()?;
        let req = request(method, url, &[browser_cookie(7)])?;
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            req,
        ))?;
        assert_eq!(got.status(), StatusCode::NOT_FOUND, "{method} {url}");
        assert!(got.body().is_empty(), "{method} {url}");
        assert!(got.headers().is_empty(), "{method} {url}");
        assert_eq!(rig.mem.calls(), Vec::new());
        assert_eq!(rig.mem.minted(), Vec::new());
    }
    Ok(())
}

fn login_ticket(rig: &mut Rig, req: &http::Request<Vec<u8>>, seed: u64) -> Result<String, String> {
    match rig.oracle_outcome(req, binding(7), seed)? {
        Outcome::NeedLogin(need) => Ok(need.ticket().as_str().to_owned()),
        _ => Err("the oracle did not ask for a login".to_owned()),
    }
}

#[test]
fn a_request_without_a_login_is_sent_to_the_login_page() -> Check {
    let mut rig = Rig::new()?;
    let req = authorize_request(&[], &[browser_cookie(7)])?;
    rig.mem.seed.set(5);
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let ticket = login_ticket(&mut rig, &req, 5)?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert_eq!(location(&got)?, format!("/login#ticket={ticket}"));
    assert!(!location(&got)?.contains('?'));
    assert_eq!(
        got.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(got.headers().len(), 2);
    assert!(got.body().is_empty());
    assert_eq!(
        rig.mem.calls(),
        vec![(Object::Provider, "load"), (Object::Provider, "apply")]
    );
    assert_eq!(rig.mem.minted().len(), 1);
    assert_eq!(rig.mem.minted(), rig.mem.named());
    rig.same_rows()?;
    assert_eq!(rig.object_rows(), 2);
    rig.mem.seed.set(6);
    let again = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let other = login_ticket(&mut rig, &req, 6)?;
    assert_ne!(other, ticket);
    assert_eq!(location(&again)?, format!("/login#ticket={other}"));
    rig.same_rows()?;
    assert_eq!(rig.object_rows(), 3);
    Ok(())
}

fn ticket(outcome: Outcome) -> Result<String, String> {
    match outcome {
        Outcome::NeedLogin(need) => Ok(need.ticket().as_str().to_owned()),
        _ => Err("the oracle did not ask for a login".to_owned()),
    }
}

fn without_cookie(got: &Response<Vec<u8>>) -> Response<Vec<u8>> {
    let mut stripped = got.clone();
    stripped.headers_mut().remove(SET_COOKIE);
    stripped
}

#[test]
fn a_cookie_given_twice_is_read_as_none() -> Check {
    let t = token_text(7);
    let name = common::COOKIE_NAME;
    let pair = format!("{name}={t}");
    let cases: Vec<(&str, Vec<String>)> = vec![
        ("no Cookie line", vec![]),
        ("twice on one line", vec![format!("{pair}; {pair}")]),
        ("on each of two lines", vec![pair.clone(), pair.clone()]),
        ("a value parse refuses", vec![format!("{name}=not-a-token")]),
        ("another name", vec![format!("{name}x={t}")]),
    ];
    for (why, cookies) in cases {
        let mut rig = Rig::new()?;
        rig.mem.seed.set(5);
        let req = authorize_request(&[], &cookies)?;
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            req.clone(),
        ))?;
        let (fresh, outcome) = rig.oracle_fresh(&req, 5)?;
        assert_eq!(got.status(), StatusCode::FOUND, "{why}");
        assert_eq!(
            location(&got)?,
            format!("/login#ticket={}", ticket(outcome)?),
            "{why}"
        );
        assert_eq!(set_cookie(&got)?, browser_line(&fresh), "{why}");
        assert_ne!(format!("{}", fresh.display()), t, "{why}");
        assert_eq!(got.headers().len(), 3, "{why}");
        assert!(got.body().is_empty(), "{why}");
        assert_eq!(
            rig.mem.calls(),
            vec![(Object::Provider, "load"), (Object::Provider, "apply")],
            "{why}"
        );
        rig.same_rows()?;
    }
    let rig = Rig::new()?;
    let req = authorize_request(&[("prompt", "none")], &[pair])?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req,
    ))?;
    assert_eq!(got.status(), StatusCode::FOUND);
    Ok(())
}

#[test]
fn an_unknown_browser_is_given_a_cookie() -> Check {
    let mut rig = Rig::new()?;
    rig.mem.seed.set(5);
    let req = authorize_request(&[], &[])?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let (fresh, outcome) = rig.oracle_fresh(&req, 5)?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert_eq!(
        location(&got)?,
        format!("/login#ticket={}", ticket(outcome)?)
    );
    assert_eq!(set_cookie(&got)?, browser_line(&fresh));
    assert_eq!(
        got.headers()
            .get(CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    assert_eq!(got.headers().len(), 3);
    assert!(got.body().is_empty());
    assert_eq!(
        rig.mem.calls(),
        vec![(Object::Provider, "load"), (Object::Provider, "apply")]
    );
    assert_eq!(rig.mem.minted().len(), 1);
    assert_eq!(rig.mem.minted(), rig.mem.named());
    rig.same_rows()?;

    let held = format!("{}={}", common::COOKIE_NAME, fresh.display());
    let known = authorize_request(&[("prompt", "none")], &[held])?;
    rig.mem.seed.set(6);
    let again = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        known.clone(),
    ))?;
    let want = respond(rig.oracle_outcome(&known, fresh.binding(), 6)?)?;
    same(&again, &want);
    assert_eq!(again.headers().get(SET_COOKIE), None);

    let mut rig = Rig::new()?;
    rig.mem.seed.set(8);
    let req = authorize_request(&[("prompt", "none")], &[])?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let (fresh, outcome) = rig.oracle_fresh(&req, 8)?;
    let want = respond(outcome)?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert!(
        location(&got)?.starts_with("https://app.example/cb?error=login_required"),
        "{:?}",
        location(&got)
    );
    assert_eq!(set_cookie(&got)?, browser_line(&fresh));
    assert_eq!(got.headers().len(), want.headers().len() + 1);
    same(&without_cookie(&got), &want);

    let mut rig = Rig::new()?;
    rig.mem.seed.set(9);
    let req = authorize_request(&[("client_id", "nobody")], &[])?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let (fresh, outcome) = rig.oracle_fresh(&req, 9)?;
    let want = respond(outcome)?;
    assert_eq!(got.status(), StatusCode::BAD_REQUEST);
    assert_eq!(set_cookie(&got)?, browser_line(&fresh));
    same(&without_cookie(&got), &want);

    let rig = Rig::new()?;
    rig.mem.seed.set(10);
    rig.mem.script(0, Script::Fail(RpcError::Transport));
    let req = authorize_request(&[], &[])?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req,
    ))?;
    assert_eq!(got.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(got.body().is_empty());
    assert_eq!(got.headers().len(), 2);
    assert_eq!(
        set_cookie(&got)?,
        browser_line(&BrowserToken::generate(&mut seeded(10)))
    );
    assert_eq!(rig.mem.calls(), vec![(Object::Provider, "load"); 3]);
    Ok(())
}

#[test]
fn the_provider_gets_the_claim_of_the_session_read_in_the_same_request() -> Check {
    let mut rig = Rig::new()?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let first = staff_in(&rig, &browser, &mut device, T0)?;
    let account = first.context().account().clone();
    let second = login(&rig.mem, &rig.core, &browser, &mut device, &account, 3, T0)?;
    let account = Object::Account(account);
    let cookies = [browser_cookie(7), rig.session_cookie(first.token())];
    let req = authorize_request(&[], &cookies)?;
    let untouched = rig.oracle.clone();
    let before = rig.mem.core_store(&account);
    let rows_before = rig.mem.core_contents(&account);
    rig.mem.seed.set(5);
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let want = rig.oracle_session(&req, binding(7), 5, first.token(), before.clone())?;
    let at = location(&got)?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert!(at.starts_with("https://app.example/cb?"), "{at}");
    assert!(at.contains("code="), "{at}");
    assert!(at.contains("state=xyz"), "{at}");
    assert!(!at.contains("error"), "{at}");
    let want_response = respond(want.outcome)?;
    same(&got, &want_response);
    assert_eq!(
        rig.mem.calls(),
        vec![
            (account.clone(), "load"),
            (Object::Provider, "load"),
            (account.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
        ]
    );
    assert_eq!(rig.mem.minted().len(), 1);
    assert_eq!(rig.mem.minted(), rig.mem.named());
    rig.same_rows()?;
    assert_eq!(rig.mem.core_contents(&account), rows_before);
    assert_eq!(rig.mem.core_contents(&account), want.account);

    let mut other = untouched;
    let wrong = rig.session_oracle(&mut other, before, &req, binding(7), 5, second.token())?;
    assert_eq!(location(&respond(wrong.outcome)?)?, at);
    assert_ne!(rig.wrapped(&other), rig.object_contents());

    let now = rig.mem.clock();
    ok(run(
        &rig.mem,
        rig.core.logout(first.token(), now),
        &mut seeded(50),
    )?)?;
    rig.mem.seed.set(6);
    let again = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let ticket = login_ticket(&mut rig, &req, 6)?;
    assert_eq!(again.status(), StatusCode::FOUND);
    assert_eq!(location(&again)?, format!("/login#ticket={ticket}"));
    assert_eq!(rig.mem.calls().len(), 9);
    assert_eq!(rig.mem.calls().get(6), Some(&(account, "load")));
    rig.same_rows()?;
    Ok(())
}

fn see_other(to: &str) -> common::Shape {
    let lines = [("cache-control", "no-store"), ("location", to)];
    let lines = lines.map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()));
    (303, lines.to_vec(), Vec::new())
}

fn untouched(rig: &Rig, why: &str) {
    assert_eq!(rig.mem.draws.get(), 0, "{why}");
    assert_eq!(rig.mem.calls(), Vec::new(), "{why}");
    assert_eq!(rig.mem.minted(), Vec::new(), "{why}");
}

#[test]
fn a_post_without_the_browsers_cookie_is_sent_back_as_a_get() -> Check {
    let mut rig = Rig::new()?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let live = staff_in(&rig, &browser, &mut device, T0)?;
    let session = rig.session_cookie(live.token());
    let pair = browser_cookie(7);
    let account = Object::Account(live.context().account().clone());
    let known = query(&[])?.replace("%3A", ":").replace("%2F", "/");
    let back = format!("/authorize?{}", query(&[])?);
    rig.mem.forget();
    rig.mem.draws.set(0);
    for (form, to) in [
        (known.as_str(), back.as_str()),
        ("", "/authorize"),
        ("client_id=nobody", "/authorize?client_id=nobody"),
        ("&garbage=<>&&", "/authorize?garbage=%3C%3E"),
    ] {
        for cookies in [
            vec![],
            vec![pair.clone(), pair.clone()],
            vec![format!("{}=not-a-token", common::COOKIE_NAME)],
            vec![session.clone()],
        ] {
            let why = format!("{form} {}", cookies.len());
            let req = posted_form(form.as_bytes(), &cookies)?;
            let got = block_on(authorize(
                &rig.mem,
                &rig.core,
                &deployed()?,
                &rig.provider,
                req,
            ))?;
            assert_eq!(shape(&got), see_other(to), "{why}");
            untouched(&rig, &why);
        }
    }

    let before = rig.mem.core_store(&account);
    let cookies = [pair, session];
    let req = request("GET", &format!("https://example.org{back}"), &cookies)?;
    rig.mem.seed.set(5);
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let want = rig.oracle_session(&req, binding(7), 5, live.token(), before)?;
    assert!(location(&got)?.starts_with("https://app.example/cb?code="));
    same(&got, &respond(want.outcome)?);
    assert_eq!(got.headers().get(SET_COOKIE), None);
    rig.same_rows()
}

#[test]
fn a_form_sent_back_is_judged_as_it_was_posted() -> Check {
    let good = query(&[])?;
    let quiet = query(&[("prompt", "none"), ("state", "a+b &=%#?/~")])?;
    let many = (0..25).fold(good.clone(), |form, n| format!("{form}&x{n}=%0d%0A"));
    let client = "https://app.example/cb?error=";
    for (form, status, to) in [
        (good.clone(), 302, "/login#ticket=".to_owned()),
        (many, 302, "/login#ticket=".to_owned()),
        (
            format!("&&{good}&login_hint=caf%c3%a9&empty=&bare"),
            302,
            format!("{client}invalid_request"),
        ),
        (quiet, 302, format!("{client}login_required")),
        (
            good.replace("scope=openid", "scope=openid+profile%20email"),
            302,
            "/login#ticket=".to_owned(),
        ),
        (
            good.replace("client_id", "client%5Fi%64"),
            302,
            "/login#ticket=".to_owned(),
        ),
        (
            format!("{good}&scope=openid"),
            302,
            format!("{client}invalid_request"),
        ),
        (
            format!("{good}&state=other"),
            302,
            format!("{client}invalid_request"),
        ),
        (format!("{good}&client_id=app"), 400, String::new()),
        (
            format!("{good}&client_id="),
            302,
            "/login#ticket=".to_owned(),
        ),
        (String::new(), 400, String::new()),
    ] {
        let (posted, sent) = (Rig::new()?, Rig::new()?);
        posted.mem.seed.set(5);
        sent.mem.seed.set(5);
        let held = [browser_cookie(7)];
        let req = posted_form(form.as_bytes(), &held)?;
        let want = block_on(authorize(
            &posted.mem,
            &posted.core,
            &deployed()?,
            &posted.provider,
            req,
        ))?;
        assert_eq!(want.status().as_u16(), status, "{form}");
        assert!(
            location(&want).unwrap_or_default().starts_with(&to),
            "{form} {:?}",
            location(&want)
        );
        assert_eq!(want.headers().get(SET_COOKIE), None, "{form}");

        let req = posted_form(form.as_bytes(), &[])?;
        let back = block_on(authorize(
            &sent.mem,
            &sent.core,
            &deployed()?,
            &sent.provider,
            req,
        ))?;
        assert_eq!(back.status(), StatusCode::SEE_OTHER, "{form}");
        let url = format!("https://example.org{}", location(&back)?);
        let req = request("GET", &url, &held)?;
        let got = block_on(authorize(
            &sent.mem,
            &sent.core,
            &deployed()?,
            &sent.provider,
            req,
        ))?;
        same(&got, &want);
        assert_eq!(sent.mem.calls(), posted.mem.calls(), "{form}");
        assert_eq!(sent.object_contents(), posted.object_contents(), "{form}");
    }
    Ok(())
}

#[test]
fn a_form_no_get_can_carry_is_the_providers_page() -> Check {
    let mut rig = Rig::new()?;
    let nameless = request("GET", "https://example.org/authorize", &[])?;
    let page = respond(rig.oracle_outcome(&nameless, binding(7), 5)?)?;
    assert_eq!(page.status(), StatusCode::BAD_REQUEST);
    assert_eq!(page.headers().get(SET_COOKIE), None);
    let good = query(&[])?;
    let room = MAX_TARGET - "/authorize?".len() - good.len() - "&x=".len();
    let most = format!("{good}&x={}", "a".repeat(room));
    let req = posted_form(most.as_bytes(), &[])?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req,
    ))?;
    assert_eq!(shape(&got), see_other(&format!("/authorize?{most}")));
    assert_eq!(location(&got)?.len(), MAX_TARGET);
    untouched(&rig, "a target at the bound");
    for (why, form) in [
        ("one byte past the bound", format!("{most}a").into_bytes()),
        (
            "past the bound once encoded",
            format!("{good}&x={}", "~".repeat(3_000)).into_bytes(),
        ),
        ("a broken escape", format!("{good}&x=%zz").into_bytes()),
        ("no UTF-8", format!("{good}&x=%ff").into_bytes()),
        ("33 fields", "x=1&".repeat(33).into_bytes()),
    ] {
        let req = posted_form(&form, &[])?;
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            req,
        ))?;
        assert_eq!(shape(&got), shape(&page), "{why}");
        untouched(&rig, why);
    }
    Ok(())
}
