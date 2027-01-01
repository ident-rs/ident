use crate::common;

use common::passkey::{Authenticator, run, started};
use common::setup::{OWN, post, sent};
use common::site::{Site, json};
use common::{Check, Script, Shape, T0, at, bare, browser_cookie, ok, problem, request, shape};
use http::header::USER_AGENT;
use http::{HeaderValue, Request};
use ident_accounts::{LoggedIn, SESSION_TOUCH_SECS, Visit};
use ident_base::b64url_encode;
use ident_host::{LOGIN_PASSKEY_PATH, Object, RpcError};
use ident_testkit::seeded;

const LOGOUT: &str = "/api/v1/logout";
const ACCOUNT: &str = "/api/v1/account";
const SESSIONS: &str = "/api/v1/account/sessions";
const STEP_UP: &str = "/api/v1/step-up/passkey";
const LIFE: u64 = 2_592_000;
const CLEARED: &str = "__Host-ident=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0";
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const MISSING: &str =
    r#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;

fn ended(own: bool) -> Shape {
    let (status, mut lines, body) = bare(204);
    if own {
        lines.push(("set-cookie".to_owned(), CLEARED.as_bytes().to_vec()));
    }
    (status, lines, body)
}

fn revoke(site: &Site, id: &str, live: &LoggedIn, seed: u64) -> Result<Shape, String> {
    site.delete(&format!("{SESSIONS}/{id}"), live, seed)
}

#[test]
fn a_logout_ends_the_session_and_clears_its_cookie() -> Check {
    let site = Site::new()?;
    let own = site.cookies(&site.first);
    for body in ["", "{ }", "[]", r#"{"all":true}"#] {
        let got = site.send(post(LOGOUT, body.as_bytes(), &own)?, 200)?;
        assert_eq!(shape(&got), problem(400, MALFORMED), "{body}");
        assert_eq!(site.rig.mem.calls(), Vec::new());
    }
    let logout = |cookies: &[String], seed| {
        let got = site.send(post(LOGOUT, b"{}", cookies)?, seed)?;
        Ok::<_, String>(shape(&got))
    };
    assert_eq!(logout(&own, 201)?, ended(true));
    let calls = vec![
        (site.home(), "load"),
        (Object::Directory, "load"),
        (Object::Directory, "apply"),
        (site.home(), "apply"),
    ];
    assert_eq!(site.rig.mem.calls(), calls);
    assert_eq!(site.alive(&site.first, 202)?, None);
    let second = site.second.context().session().clone();
    assert_eq!(site.alive(&site.second, 203)?, Some(second));

    let rows = site.rig.mem.core_contents(&site.home());
    assert_eq!(logout(&own, 204)?, ended(true));
    assert_eq!(site.rig.mem.calls(), vec![(site.home(), "load")]);
    for cookies in [
        vec![browser_cookie(7)],
        vec!["__Host-ident=x".to_owned()],
        Vec::new(),
    ] {
        assert_eq!(logout(&cookies, 205)?, ended(true), "{cookies:?}");
        assert_eq!(site.rig.mem.calls(), Vec::new());
    }
    assert!(site.rig.mem.core_contents(&site.home()) == rows);
    Ok(())
}

#[test]
fn an_overview_shows_the_accounts_own_rows() -> Check {
    let site = Site::new()?;
    site.other()?;
    site.rig.mem.now.set(T0 + SESSION_TOUCH_SECS + 10);
    let rows = site.rig.mem.core_contents(&site.home());
    let want = format!(
        concat!(
            r#"{{"id":"{}","username":"ada","email":"ada@example.org","email_verified":true,"name":"Ada","#,
            r#""role":"admin","groups":[],"passkeys":[{{"id":"{}","label":"Phone","added":{}}}],"#,
            r#""pair":false,"codes_left":10,"codes_made":{}}}"#
        ),
        site.first.context().account(),
        b64url_encode(b"virtual-credential"),
        T0,
        T0
    );
    assert_eq!(site.get(ACCOUNT, &site.first, 210)?, json(want));
    let calls = [(site.home(), "load"), (Object::Provider, "load")];
    assert_eq!(site.rig.mem.calls(), calls);
    assert!(site.rig.mem.core_contents(&site.home()) == rows);
    Ok(())
}

fn listed(live: &LoggedIn, made: u64, current: bool) -> String {
    let id = live.context().session();
    let passkey = b64url_encode(b"virtual-credential");
    format!(
        r#"{{"id":"{id}","created":{made},"auth_time":{made},"last_seen":{made},"browser":"A browser","method":"passkey","passkey":"{passkey}","current":{current}}}"#
    )
}

fn list(entries: &[String]) -> Shape {
    json(format!(r#"{{"sessions":[{}]}}"#, entries.join(",")))
}

#[test]
fn the_live_sessions_of_the_account_are_listed() -> Check {
    let site = Site::new()?;
    site.other()?;
    site.rig.mem.now.set(T0 + SESSION_TOUCH_SECS + 10);
    let rows = site.rig.mem.core_contents(&site.home());
    let both = |first| {
        let one = listed(&site.first, T0, first);
        list(&[one, listed(&site.second, T0 + 1, !first)])
    };
    assert_eq!(site.get(SESSIONS, &site.first, 220)?, both(true));
    assert_eq!(site.rig.mem.calls(), vec![(site.home(), "load"); 3]);
    assert_eq!(site.get(SESSIONS, &site.second, 221)?, both(false));
    assert!(site.rig.mem.core_contents(&site.home()) == rows);

    let step = site
        .rig
        .core
        .logout(site.first.token(), site.rig.mem.clock());
    ok(run(&site.rig.mem, step, &mut seeded(222))?)?;
    assert_eq!(
        site.get(SESSIONS, &site.second, 223)?,
        list(&[listed(&site.second, T0 + 1, true)])
    );
    Ok(())
}

#[test]
fn a_browser_that_signs_in_again_is_listed_once() -> Check {
    const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:146.0) Gecko/20100101 Firefox/146.0";
    let mut site = Site::new()?;
    let (theirs, mut other) = site.other()?;
    let (account, bob) = (
        site.first.context().account().clone(),
        theirs.context().account().clone(),
    );
    let now = site.rig.mem.now.get();
    let (one, two) = (site.cookies(&site.first), site.cookies(&site.second));
    let none = vec![browser_cookie(7)];
    let mut sign_in = |round: u8, cookies: &[String], bobs: bool| {
        let challenge = started(&site.rig.mem, &site.rig.core, &site.browser, round, now)?;
        let proof = if bobs {
            other.assert(&challenge, &bob)
        } else {
            site.device.assert(&challenge, &account)
        };
        let mut request = post(LOGIN_PASSKEY_PATH, proof.body().as_bytes(), cookies)?;
        let sent = HeaderValue::from_static(FIREFOX);
        request.headers_mut().insert(USER_AGENT, sent);
        let got = site.send(request, 290 + u64::from(round))?;
        Ok::<_, String>((got.status().as_u16(), common::set_cookie(&got)?.to_owned()))
    };
    let (status, line) = sign_in(5, &one, false)?;
    assert_eq!(status, 200);
    assert_eq!(sign_in(6, &none, false)?.0, 200);
    assert_eq!(sign_in(7, &two, true)?.0, 200);
    assert_eq!(site.alive(&site.first, 298)?, None);
    assert_eq!(site.alive(&site.second, 299)?, None);
    assert!(site.alive(&theirs, 300)?.is_some());

    let cookie = line.split(';').next().ok_or("no cookie")?.to_owned();
    let got = site.send(request("GET", &format!("{OWN}{SESSIONS}"), &[cookie])?, 301)?;
    let body = ok(String::from_utf8(got.into_body()))?;
    assert_eq!(body.matches(r#""browser":"Firefox on Linux""#).count(), 2);
    assert_eq!(body.matches(r#""id":"#).count(), 2, "{body}");
    assert!(!body.contains("Mozilla"), "{body}");
    for object in [site.home(), Object::Account(bob.clone())] {
        let rows = site.rig.mem.core_contents(&object);
        let held = |row: &Vec<u8>| row.windows(7).any(|part| part == b"Mozilla");
        assert!(!rows.values().any(held));
    }
    Ok(())
}

#[test]
fn a_login_that_is_refused_ends_no_session_and_one_that_cannot_end_the_old_one_stands() -> Check {
    let login = |known: bool, fails: Option<usize>| {
        let mut site = Site::new()?;
        let own = site.cookies(&site.first);
        let account = site.first.context().account().clone();
        let now = site.rig.mem.now.get();
        let challenge = started(&site.rig.mem, &site.rig.core, &site.browser, 5, now)?;
        let proof = if known {
            site.device.assert(&challenge, &account)
        } else {
            Authenticator::named(b"nobodys-credential").assert(&challenge, &account)
        };
        if let Some(nth) = fails {
            site.rig.mem.script(nth, Script::Fail(RpcError::Transport));
        }
        let got = site.send(
            post(LOGIN_PASSKEY_PATH, proof.body().as_bytes(), &own)?,
            297,
        )?;
        let calls = site.rig.mem.calls().len();
        let stays = site.alive(&site.first, 298)?.is_some();
        Ok::<_, String>((got.status().as_u16(), stays, calls))
    };
    let (status, stays, _) = login(false, None)?;
    assert_eq!((status, stays), (400, true));
    let (status, stays, calls) = login(true, None)?;
    assert_eq!((status, stays), (200, false));
    let last = calls.checked_sub(1).ok_or("no call")?;
    let (status, stays, _) = login(true, Some(last))?;
    assert_eq!((status, stays), (200, true));
    Ok(())
}

#[test]
fn a_session_is_revoked_by_its_own_account_alone() -> Check {
    let site = Site::new()?;
    let (theirs, _) = site.other()?;
    let id = |live: &LoggedIn| live.context().session().to_string();
    let (first, second) = (id(&site.first), id(&site.second));
    for text in ["x".to_owned(), format!("{second}A")] {
        let got = revoke(&site, &text, &site.first, 230)?;
        assert_eq!(got, problem(400, MALFORMED), "{text}");
        assert_eq!(site.rig.mem.calls(), Vec::new());
    }
    let nobody = b64url_encode(&[9; 16]);
    let rows = site.rig.mem.core_contents(&site.home());
    for text in [&nobody, &id(&theirs)] {
        let got = revoke(&site, text, &site.first, 231)?;
        assert_eq!(got, problem(404, MISSING), "{text}");
    }
    assert!(site.rig.mem.core_contents(&site.home()) == rows);
    let kept = Some(theirs.context().session().clone());
    assert_eq!(site.alive(&theirs, 232)?, kept);

    assert_eq!(revoke(&site, &second, &site.first, 233)?, ended(false));
    assert_eq!(site.alive(&site.second, 234)?, None);
    let got = revoke(&site, &second, &site.first, 235)?;
    assert_eq!(got, problem(404, MISSING));
    let held = Some(site.first.context().session().clone());
    assert_eq!(site.alive(&site.first, 236)?, held);
    assert_eq!(revoke(&site, &first, &site.first, 237)?, ended(true));
    assert_eq!(site.alive(&site.first, 238)?, None);
    Ok(())
}

#[test]
fn every_session_of_the_account_ends_at_once() -> Check {
    let site = Site::new()?;
    let (theirs, _) = site.other()?;
    assert_eq!(site.delete(SESSIONS, &site.first, 240)?, ended(true));
    assert_eq!(site.alive(&site.first, 241)?, None);
    assert_eq!(site.alive(&site.second, 242)?, None);
    let kept = Some(theirs.context().session().clone());
    assert_eq!(site.alive(&theirs, 243)?, kept);
    Ok(())
}

#[test]
fn a_page_of_one_account_changes_nothing_of_another() -> Check {
    let site = Site::new()?;
    let (theirs, _) = site.other()?;
    let end_all = |page_of: &LoggedIn, seed: u64| {
        let (_, _, body) = site.get(ACCOUNT, page_of, seed)?;
        let body = ok(String::from_utf8(body))?;
        let id = body.split('"').nth(3).ok_or("no id")?;
        let mut request = sent("DELETE", SESSIONS, &[OWN], &[], b"", &site.cookies(&theirs))?;
        let id = ok(HeaderValue::try_from(id))?;
        request.headers_mut().insert("ident-account", id);
        site.send(request, seed + 1).map(|got| shape(&got))
    };
    assert_eq!(end_all(&site.first, 250)?, problem(403, ANONYMOUS));
    assert_eq!(site.rig.mem.calls(), Vec::new());
    let kept = Some(theirs.context().session().clone());
    assert_eq!(site.alive(&theirs, 252)?, kept);
    assert_eq!(end_all(&theirs, 253)?, ended(true));
    assert_eq!(site.alive(&theirs, 255)?, None);
    Ok(())
}

#[test]
fn a_step_up_replaces_the_cookie_of_its_session() -> Check {
    let mut site = Site::new()?;
    let now = T0 + 1_000;
    site.rig.mem.now.set(now);
    let account = site.first.context().account().clone();
    let challenge = started(&site.rig.mem, &site.rig.core, &site.browser, 5, now)?;
    let body = site.device.assert(&challenge, &account).body();
    let got = site.send(
        post(STEP_UP, body.as_bytes(), &site.cookies(&site.first))?,
        250,
    )?;
    let line = common::set_cookie(&got)?.to_owned();
    let (status, mut lines, empty) = json("{}".to_owned());
    lines.push(("set-cookie".to_owned(), line.clone().into_bytes()));
    assert_eq!(shape(&got), (status, lines, empty));
    let value = line
        .strip_prefix("__Host-ident=")
        .and_then(|rest| {
            rest.strip_suffix(&format!(
                "; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={LIFE}"
            ))
        })
        .ok_or_else(|| format!("not the session's cookie for its whole bound: {line}"))?;
    let token = ok(ident_accounts::SessionToken::parse(value))?;
    assert_ne!(value, site.first.token().display().to_string());
    assert_eq!(site.alive(&site.first, 251)?, None);
    let step = site.rig.core.visit(&token, site.rig.mem.clock());
    let Visit::Session(renewed) = run(&site.rig.mem, step, &mut seeded(252))? else {
        return Err("the new cookie holds no session".to_owned());
    };
    assert_eq!(renewed.id(), site.first.context().session());
    assert_eq!(renewed.context().auth_time(), at(now));
    let second = site.second.context().session().clone();
    assert_eq!(site.alive(&site.second, 253)?, Some(second));
    Ok(())
}

#[test]
fn a_step_up_that_is_refused_keeps_the_session() -> Check {
    let mut site = Site::new()?;
    let (theirs, mut device) = site.other()?;
    let now = site.rig.mem.now.get();
    let account = site.first.context().account().clone();
    let (mem, core) = (&site.rig.mem, &site.rig.core);
    let challenge = started(mem, core, &site.browser, 5, now)?;
    let own = site.device.assert(&challenge, &account).body();
    let challenge = started(mem, core, &site.browser, 6, now)?;
    let foreign = device.assert(&challenge, theirs.context().account()).body();
    let session = site.rig.session_cookie(site.first.token());
    let both = site.cookies(&site.first);
    for (body, cookies, want) in [
        ("{}", &both[..], problem(400, MALFORMED)),
        (
            &own,
            core::slice::from_ref(&session),
            problem(400, REJECTED),
        ),
        (&own, &[browser_cookie(7)][..], problem(403, ANONYMOUS)),
    ] {
        let got = site.send(post(STEP_UP, body.as_bytes(), cookies)?, 260)?;
        assert_eq!(shape(&got), want);
        assert_eq!(site.rig.mem.calls(), Vec::new());
    }
    let rows = site.rig.mem.core_contents(&site.home());
    let got = site.send(post(STEP_UP, foreign.as_bytes(), &both)?, 261)?;
    assert_eq!(shape(&got), problem(400, REJECTED));
    assert!(site.rig.mem.core_contents(&site.home()) == rows);

    let got = site.send(post(STEP_UP, own.as_bytes(), &both)?, 262)?;
    assert_eq!(got.status().as_u16(), 200);
    Ok(())
}

#[test]
fn an_ended_session_is_anonymous_and_writes_nothing() -> Check {
    let mut site = Site::new()?;
    let now = site.rig.mem.now.get();
    let account = site.first.context().account().clone();
    let challenge = started(&site.rig.mem, &site.rig.core, &site.browser, 5, now)?;
    let proof = site.device.assert(&challenge, &account).body();
    let step = site.rig.core.logout(site.first.token(), at(now));
    ok(run(&site.rig.mem, step, &mut seeded(270))?)?;
    let rows = site.rig.mem.core_contents(&site.home());
    let revoke = format!("{SESSIONS}/{}", site.second.context().session());
    let each = |cookies: &[String]| -> Result<[Request<Vec<u8>>; 5], String> {
        Ok([
            request("GET", &format!("{OWN}{ACCOUNT}"), cookies)?,
            request("GET", &format!("{OWN}{SESSIONS}"), cookies)?,
            sent("DELETE", &revoke, &[OWN], &[], b"", cookies)?,
            sent("DELETE", SESSIONS, &[OWN], &[], b"", cookies)?,
            post(STEP_UP, proof.as_bytes(), cookies)?,
        ])
    };
    for (n, request) in each(&[browser_cookie(7)])?.into_iter().enumerate() {
        let got = site.send(request, 271)?;
        assert_eq!(shape(&got), problem(403, ANONYMOUS), "{n}");
        assert_eq!(site.rig.mem.calls(), Vec::new(), "{n}");
    }
    for (seed, request) in (272..).zip(each(&site.cookies(&site.first))?) {
        let got = site.send(request, seed)?;
        assert_eq!(shape(&got), problem(403, ANONYMOUS), "{seed}");
        assert!(site.rig.mem.core_contents(&site.home()) == rows, "{seed}");
    }
    Ok(())
}

#[test]
fn an_answer_that_is_no_success_changes_no_cookie() -> Check {
    let mut site = Site::new()?;
    let now = site.rig.mem.now.get();
    let account = site.first.context().account().clone();
    let revoke = format!("{SESSIONS}/{}", site.first.context().session());
    let mut proofs = Vec::new();
    for round in 5..9 {
        let challenge = started(&site.rig.mem, &site.rig.core, &site.browser, round, now)?;
        proofs.push(site.device.assert(&challenge, &account).body());
    }
    let cookies = site.cookies(&site.first);
    let rows = site.rig.mem.core_contents(&site.home());
    let mut seed = 280;
    let mut fail = |request: Request<Vec<u8>>, nth: usize| -> Check {
        seed += 1;
        site.rig.mem.stuck.borrow_mut().clear();
        site.rig.mem.script(nth, Script::Fail(RpcError::Store));
        let got = site.send(request, seed)?;
        assert_eq!(shape(&got), bare(503), "{seed} {nth}");
        assert!(site.rig.mem.core_contents(&site.home()) == rows);
        Ok(())
    };
    fail(request("GET", &format!("{OWN}{ACCOUNT}"), &cookies)?, 0)?;
    for nth in 0..2 {
        fail(request("GET", &format!("{OWN}{SESSIONS}"), &cookies)?, nth)?;
        fail(post(LOGOUT, b"{}", &cookies)?, nth)?;
        fail(sent("DELETE", SESSIONS, &[OWN], &[], b"", &cookies)?, nth)?;
    }
    for nth in 0..3 {
        fail(sent("DELETE", &revoke, &[OWN], &[], b"", &cookies)?, nth)?;
    }
    for (nth, proof) in proofs.iter().enumerate() {
        fail(post(STEP_UP, proof.as_bytes(), &cookies)?, nth)?;
    }
    Ok(())
}
