use crate::common;

use common::answer::{location, unanswered};
use common::passkey::{Authenticator, run, staff_in};
use common::{
    Check, CoreObject, Rig, Script, T0, at, authorize_request, binding, block_on, browser_cookie,
    deployed, ok,
};
use http::{Request, StatusCode};
use ident_accounts::{AccountId, BrowserToken, Key, LoggedIn, SESSION_COOKIE, SESSION_TOUCH_SECS};
use ident_base::{Effect, Slot, Store};
use ident_host::{Object, RpcError, authorize};
use ident_oidc_provider::Outcome;
use ident_testkit::seeded;

struct Fixture {
    rig: Rig,
    session: LoggedIn,
    account: Object,
}

fn fixture() -> Result<Fixture, String> {
    let rig = Rig::new()?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let session = staff_in(&rig, &browser, &mut device, T0)?;
    let account = Object::Account(session.context().account().clone());
    Ok(Fixture {
        rig,
        session,
        account,
    })
}

fn pair(session: &LoggedIn) -> String {
    format!("{SESSION_COOKIE}={}", session.token().display())
}

fn ticket(rig: &mut Rig, req: &Request<Vec<u8>>, seed: u64) -> Result<String, String> {
    match rig.oracle_outcome(req, binding(7), seed)? {
        Outcome::NeedLogin(need) => Ok(need.ticket().as_str().to_owned()),
        _ => Err("the oracle did not ask for a login".to_owned()),
    }
}

#[test]
fn a_cookie_of_no_live_session_is_a_browser_without_a_login() -> Check {
    let name = "__Host-identx";
    for case in 0..5_u8 {
        let mut f = fixture()?;
        let pair = pair(&f.session);
        let (why, cookies) = match case {
            0 => (
                "twice on one line",
                vec![browser_cookie(7), format!("{pair}; {pair}")],
            ),
            1 => (
                "on each of two lines",
                vec![browser_cookie(7), pair.clone(), pair.clone()],
            ),
            2 => (
                "a value parse refuses",
                vec![browser_cookie(7), format!("{SESSION_COOKIE}=not-a-token")],
            ),
            3 => (
                "another name",
                vec![
                    browser_cookie(7),
                    format!("{name}={}", f.session.token().display()),
                ],
            ),
            _ => ("after the logout", vec![browser_cookie(7), pair.clone()]),
        };
        if case == 4 {
            let step = f.rig.core.logout(f.session.token(), f.rig.mem.clock());
            ok(run(&f.rig.mem, step, &mut seeded(50))?)?;
        }
        f.rig.mem.seed.set(5);
        let req = authorize_request(&[], &cookies)?;
        let got = block_on(authorize(
            &f.rig.mem,
            &f.rig.core,
            &deployed()?,
            &f.rig.provider,
            req.clone(),
        ))?;
        let want = ticket(&mut f.rig, &req, 5)?;
        assert_eq!(got.status(), StatusCode::FOUND, "{why}");
        assert_eq!(location(&got)?, format!("/login#ticket={want}"), "{why}");
        assert!(got.body().is_empty(), "{why}");
        let provider = [(Object::Provider, "load"), (Object::Provider, "apply")];
        let mut calls = Vec::new();
        if case == 4 {
            calls.push((f.account.clone(), "load"));
        }
        calls.extend(provider);
        assert_eq!(f.rig.mem.calls(), calls, "{why}");
        assert_eq!(f.rig.mem.minted(), f.rig.mem.named(), "{why}");
        assert_eq!(f.rig.mem.minted().len(), 1, "{why}");
        f.rig.same_rows()?;
    }
    Ok(())
}

#[test]
fn a_session_past_the_touch_bound_is_rewritten_before_the_provider_is_called() -> Check {
    let mut f = fixture()?;
    f.rig.mem.now.set(T0 + SESSION_TOUCH_SECS + 1);
    f.rig.mem.seed.set(5);
    let before = f.rig.mem.core_store(&f.account);
    let rows_before = f.rig.mem.core_contents(&f.account);
    let cookies = [browser_cookie(7), f.rig.session_cookie(f.session.token())];
    let req = authorize_request(&[], &cookies)?;
    let got = block_on(authorize(
        &f.rig.mem,
        &f.rig.core,
        &deployed()?,
        &f.rig.provider,
        req.clone(),
    ))?;
    let want = f
        .rig
        .oracle_session(&req, binding(7), 5, f.session.token(), before)?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert!(
        location(&got)?.starts_with("https://app.example/cb?code="),
        "{:?}",
        location(&got)
    );
    let want_response = common::respond(want.outcome)?;
    assert_eq!(got.headers(), want_response.headers());
    assert_eq!(got.body(), want_response.body());
    assert_eq!(
        f.rig.mem.calls(),
        vec![
            (f.account.clone(), "load"),
            (f.account.clone(), "apply"),
            (Object::Provider, "load"),
            (f.account.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
        ]
    );
    let applied = f.rig.mem.named();
    assert_eq!(applied.len(), 2);
    assert_eq!(f.rig.mem.minted(), applied);
    f.rig.same_rows()?;
    let after = f.rig.mem.core_contents(&f.account);
    assert_eq!(after, want.account);
    assert_ne!(after, rows_before);
    Ok(())
}

pub(crate) fn change_identity(account: AccountId, seed: u64) -> Script {
    Script::CoreHook(Box::new(move |store: &mut CoreObject| {
        let key = Key::Identity(account);
        let now = at(T0 + SESSION_TOUCH_SECS + 1);
        let rows = ok(store.load(std::slice::from_ref(&key), now))?;
        let Some(Slot::Row(seen)) = rows.get(&key) else {
            return Err("no identity row".to_owned());
        };
        let effect = Effect::updated(&mut seeded(seed), key, seen, seen.record().clone(), None);
        ok(ok(store.apply(&effect, now))?)?;
        Ok(())
    }))
}

fn failure(case: u8) -> (&'static str, Script) {
    match case {
        0 => ("a frame error", Script::Fail(RpcError::Frame)),
        1 => ("a store error", Script::Fail(RpcError::Store)),
        2 => ("a transport error", Script::Fail(RpcError::Transport)),
        _ => ("three arbitrary bytes", Script::Reply(vec![1, 2, 3])),
    }
}

#[test]
fn a_visit_that_is_not_answered_ends_the_request_unanswered() -> Check {
    for case in 0..4_u8 {
        let (why, script) = failure(case);
        let f = fixture()?;
        let rows = f.rig.mem.core_contents(&f.account);
        f.rig.mem.script(0, script);
        f.rig.mem.seed.set(5);
        let cookies = [browser_cookie(7), f.rig.session_cookie(f.session.token())];
        let req = authorize_request(&[], &cookies)?;
        let got = block_on(authorize(
            &f.rig.mem,
            &f.rig.core,
            &deployed()?,
            &f.rig.provider,
            req,
        ))?;
        unanswered(&got, why);
        let sends = if case == 0 { 1 } else { 3 };
        assert_eq!(
            f.rig.mem.calls(),
            vec![(f.account.clone(), "load"); sends],
            "{why}"
        );
        assert_eq!(f.rig.mem.minted(), Vec::new(), "{why}");
        assert_eq!(f.rig.object_rows(), 1, "{why}");
        assert_eq!(f.rig.mem.core_contents(&f.account), rows, "{why}");
    }

    let f = fixture()?;
    let rows = f.rig.mem.core_contents(&f.account);
    f.rig.mem.now.set(T0 + SESSION_TOUCH_SECS + 1);
    f.rig.mem.script(1, Script::Fail(RpcError::Transport));
    f.rig.mem.seed.set(5);
    let cookies = [browser_cookie(7), f.rig.session_cookie(f.session.token())];
    let got = block_on(authorize(
        &f.rig.mem,
        &f.rig.core,
        &deployed()?,
        &f.rig.provider,
        authorize_request(&[], &cookies)?,
    ))?;
    unanswered(&got, "the visit's apply failed");
    assert_eq!(
        f.rig.mem.calls(),
        vec![
            (f.account.clone(), "load"),
            (f.account.clone(), "apply"),
            (f.account.clone(), "apply"),
            (f.account.clone(), "apply"),
        ]
    );
    assert_eq!(f.rig.mem.minted(), Vec::new());
    assert_eq!(f.rig.object_rows(), 1);
    assert_eq!(f.rig.mem.core_contents(&f.account), rows);

    let f = fixture()?;
    f.rig.mem.now.set(T0 + SESSION_TOUCH_SECS + 1);
    f.rig.mem.seed.set(905);
    let applies = [(1, 900), (3, 901), (5, 902), (7, 903)];
    let attempts = applies.len();
    assert_eq!(attempts, usize::from(ident_base::REDECIDE) + 1);
    for (nth, seed) in applies {
        f.rig.mem.script(
            nth,
            change_identity(f.session.context().account().clone(), seed),
        );
    }
    let cookies = [browser_cookie(7), f.rig.session_cookie(f.session.token())];
    let got = block_on(authorize(
        &f.rig.mem,
        &f.rig.core,
        &deployed()?,
        &f.rig.provider,
        authorize_request(&[], &cookies)?,
    ))?;
    unanswered(&got, "a visit the store kept changing under");
    let pairs: Vec<_> = (0..attempts)
        .flat_map(|_| [(f.account.clone(), "load"), (f.account.clone(), "apply")])
        .collect();
    assert_eq!(f.rig.mem.calls(), pairs);
    assert_eq!(f.rig.mem.minted(), Vec::new());
    assert_eq!(f.rig.object_rows(), 1);
    Ok(())
}
