use core::cell::RefCell;

use crate::common;
use crate::logouts::sent;
use crate::token::{BROWSER, ID, SECRET, Site, code_in, entry_of, listing, tokens, userinfo};

use common::enrol::{FINISH, Jar, Offer, challenged, finish_of};
use common::member::{BY_CODE, code_body, joined};
use common::pair;
use common::passkey::{Authenticator, login, run};
use common::{
    CB, Check, T0, at, authorize_request, block_on, browser_cookie, ok, request, resume_request,
};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Request, Response};
use ident_accounts::{
    AccountId, BrowserToken, Group, Groups, LAST_DAY_SETTLE_SECS, LoggedIn, MAX_SESSIONS, Method,
    SESSION_COOKIE, SessionToken,
};
use ident_base::b64url_encode;
use ident_host::{
    Deployment, Object, OutboxError, ProviderKey, Sweep, Tried, run_followup, run_notice, run_sweep,
};
use ident_testkit::{form, seeded, vector};

const WIKI: &str = "https://wiki.example/bye";
const FILES: &str = "https://files.example/bye";

type Heard = Vec<(String, bool)>;

struct Home {
    site: Site,
    list: Deployment,
    bob: AccountId,
    codes: Vec<String>,
    device: RefCell<Authenticator>,
    live: LoggedIn,
    sid: String,
    hint: String,
}

impl Home {
    fn new() -> Result<Self, String> {
        let site = Site::new()?;
        let entry = |id: &str, uri: &str, groups: &str| {
            let told = format!(r#""backchannel_logout_uri":"{uri}","groups":{groups}"#);
            entry_of(id).replace(r#""groups":["staff"]"#, &told)
        };
        let list = listing(&format!(
            r#"{{"clients":[{},{}]}}"#,
            entry("wiki", WIKI, r#"["readers","staff"]"#),
            entry("files", FILES, r#"["staff"]"#)
        ))?;
        let (bob, _, codes) = joined(&site.rig, site.live.token())?;
        let (mem, core) = (&site.rig.mem, &site.rig.core);
        mem.post.open(&[1]);
        mem.define(&["ops", "readers"])?;
        let staff = ok(Groups::new(vec![ok(Group::parse("staff"))?]))?;
        let none = ok(Groups::new(Vec::new()))?;
        let step = core.set_groups(site.live.token(), &bob, none, staff, mem.clock());
        ok(run(mem, step, &mut seeded(720))?)?;
        let mut device = Authenticator::named(b"the-members-credential");
        let live = login(mem, core, &own(), &mut device, &bob, 40, T0)?;
        let sid = live.context().session().to_string();
        let mut home = Self {
            sid,
            site,
            list,
            bob,
            codes,
            device: RefCell::new(device),
            live,
            hint: String::new(),
        };
        home.send(&userinfo(None)?)?;
        for id in ["files", "wiki"] {
            home.hint = home.enters(id)?;
        }
        Ok(home)
    }

    fn cookies(&self) -> [String; 2] {
        let session = self.site.rig.session_cookie(self.live.token());
        [browser_cookie(BROWSER), session]
    }

    fn send(&self, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
        self.site.send_to(&self.list, request, self.site.seed())
    }

    fn enters(&self, id: &str) -> Result<String, String> {
        self.enters_with(id, &self.cookies())
    }

    fn enters_with(&self, id: &str, cookies: &[String]) -> Result<String, String> {
        let asked = authorize_request(&[("client_id", id)], cookies)?;
        let got = self.send(&asked)?;
        let code = code_in(&got).map_err(|e| {
            format!(
                "{e} {} {}",
                got.status(),
                String::from_utf8_lossy(got.body())
            )
        })?;
        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={}&code_verifier={}",
            CB.replace(':', "%3A").replace('/', "%2F"),
            vector!("rfc7636/pkce.json").string("b-valid", "verifier")
        );
        let redeemed = self.send(&ok(Request::builder()
            .method("POST")
            .uri(format!("{ID}/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, form::basic(id, SECRET))
            .body(body.into_bytes()))?)?;
        Ok(tokens(&redeemed)?.id_token)
    }

    fn does(&self, method: &str, path: &str, body: &str, cookies: &[String]) -> Check {
        let types: &[&str] = if method == "DELETE" {
            &[]
        } else {
            &["application/json"]
        };
        let path = format!("/api/v1{path}");
        let asked = resume_request(method, &path, &[ID], types, body, cookies)?;
        let got = self.send(&asked)?;
        assert_eq!(got.status().as_u16(), 204, "{method} {path}");
        Ok(())
    }

    fn bob_does(&self, method: &str, path: &str, body: &str) -> Check {
        self.does(method, path, body, &self.cookies())
    }

    fn ada_does(&self, method: &str, path: &str, body: &str) -> Check {
        let session = self.site.rig.session_cookie(self.site.live.token());
        let path = format!("/admin/users/{}{path}", self.bob);
        self.does(method, &path, body, &[browser_cookie(BROWSER), session])
    }

    fn rest(&self) -> Result<usize, String> {
        let left = self.site.rig.mem.later.take();
        let count = left.len();
        for work in left {
            self.site.rig.mem.seed.set(self.site.seed());
            block_on(work.run(&self.site.shell(), &self.list))?;
        }
        Ok(count)
    }

    fn heard(&self) -> Result<Heard, String> {
        let mem = &self.site.rig.mem;
        mem.post.hears.set(Some(200));
        let mut heard = Vec::new();
        for sealed in mem.post.notices.take() {
            mem.seed.set(self.site.seed());
            let tried = block_on(run_notice(&self.site.shell(), &self.list, &sealed, 1))?;
            assert_eq!(tried, Tried::Done);
            let (uri, claims) = sent(&self.site)?;
            assert_eq!(claims.iss, ID);
            assert_eq!(claims.sub, self.bob.to_string());
            assert!(uri.contains(&claims.aud));
            if let Some(sid) = &claims.sid {
                assert_eq!(*sid, self.sid);
            }
            heard.push((uri, claims.sid.is_some()));
        }
        heard.sort();
        Ok(heard)
    }

    fn noted(&self) -> bool {
        let home = Object::Account(self.bob.clone());
        let rows = self.site.rig.mem.core_contents(&home);
        rows.contains_key(&ident_accounts::Key::Untold(self.bob.clone()))
    }

    fn swept(&self, now: u64) -> Result<Sweep, String> {
        self.site.rig.mem.now.set(now);
        self.site.rig.mem.seed.set(self.site.seed());
        ok(block_on(run_sweep(
            &self.site.shell(),
            Some(&self.list),
            at(now),
        ))?)
    }

    fn enrolling(&self) -> Result<Jar, String> {
        let mut jar = Jar::default();
        for cookie in self.cookies() {
            let (name, value) = cookie.split_once('=').ok_or("no cookie")?;
            jar.set(name, value);
        }
        let got = jar.send(&self.site.rig, "/api/v1/enrol", "{}", self.site.seed())?;
        assert_eq!(got.status().as_u16(), 200);
        Ok(jar)
    }

    fn signs_in(&self, cookies: &[String]) -> Check {
        let send = |path: &str, body: &str| {
            let types = ["application/json"];
            let path = format!("/api/v1/login/passkey{path}");
            let got = self.send(&resume_request(
                "POST",
                &path,
                &[ID],
                &types,
                body,
                cookies,
            )?)?;
            assert_eq!(got.status().as_u16(), 200, "{path}");
            Ok::<_, String>(got)
        };
        let challenge = Offer::read(send("/start", "{}")?.body())?.bytes()?;
        let answer = self.device.borrow_mut().assert(&challenge, &self.bob);
        send("", &answer.body()).map(drop)
    }

    fn second(&mut self) -> Result<LoggedIn, String> {
        let (mut jar, rig) = (self.enrolling()?, &self.site.rig);
        let mut device = Authenticator::named(b"his-other-credential");
        let made = device.register(&challenged(rig, &mut jar, self.site.seed())?);
        let got = jar.send(rig, FINISH, &finish_of("Key", &made), self.site.seed())?;
        assert_eq!(got.status().as_u16(), 200);
        let (mem, core) = (&rig.mem, &rig.core);
        login(mem, core, &own(), &mut device, &self.bob, 41, T0)
    }
}

fn own() -> BrowserToken {
    BrowserToken::generate(&mut seeded(BROWSER))
}

fn both(session: bool) -> Heard {
    [FILES, WIKI].map(|uri| (uri.to_owned(), session)).to_vec()
}

type Cause = (&'static str, fn(&mut Home) -> Check, fn() -> Heard);

const CAUSES: [Cause; 15] = [
    (
        "a sign-out here",
        |home| home.bob_does("POST", "/logout", "{}"),
        || both(true),
    ),
    (
        "a sign-out by an application",
        |home| {
            let path = format!(
                "{ID}/end_session?client_id=wiki&id_token_hint={}",
                home.hint
            );
            let got = home.send(&request("GET", &path, &home.cookies())?)?;
            assert!([200, 302, 303].contains(&got.status().as_u16()));
            Ok(())
        },
        || both(true),
    ),
    (
        "one session revoked",
        |home| {
            let own = home.live.context().session().to_string();
            let live = home.second()?;
            let cookies = [
                browser_cookie(BROWSER),
                home.site.rig.session_cookie(live.token()),
            ];
            home.does("DELETE", &format!("/account/sessions/{own}"), "", &cookies)
        },
        || both(true),
    ),
    (
        "a login that takes the place of a session in its browser",
        |home| home.signs_in(&home.cookies()),
        || both(true),
    ),
    (
        "a login that puts out the session seen longest ago",
        |home| {
            let (mem, core) = (&home.site.rig.mem, &home.site.rig.core);
            let mut device = home.device.borrow_mut();
            for round in (50..).take(MAX_SESSIONS - 1) {
                login(mem, core, &own(), &mut device, &home.bob, round, T0 + 1)?;
            }
            drop(device);
            home.signs_in(&[browser_cookie(BROWSER)])
        },
        || both(true),
    ),
    (
        "a removed passkey",
        |home| {
            let live = home.second()?;
            let cookies = [
                browser_cookie(BROWSER),
                home.site.rig.session_cookie(live.token()),
            ];
            let passkey = b64url_encode(b"the-members-credential");
            home.does(
                "DELETE",
                &format!("/account/passkeys/{passkey}"),
                "",
                &cookies,
            )
        },
        || both(true),
    ),
    (
        "every session, by the person",
        |home| home.bob_does("DELETE", "/account/sessions", ""),
        || both(false),
    ),
    (
        "a recovery",
        |home| {
            let rig = &home.site.rig;
            let (mut jar, code) = (Jar::default(), home.codes.first().ok_or("no code")?);
            let seed = || home.site.seed();
            let got = jar.send(rig, BY_CODE, &code_body("bob", code), seed())?;
            assert_eq!(got.status().as_u16(), 200);
            let device = Authenticator::named(b"a-new-credential");
            let made = device.register(&challenged(rig, &mut jar, seed())?);
            let got = jar.send(rig, FINISH, &finish_of("New", &made), seed())?;
            assert_eq!(got.status().as_u16(), 200);
            Ok(())
        },
        || both(false),
    ),
    (
        "another email address",
        |home| {
            home.ada_does(
                "PUT",
                "/email",
                r#"{"from":"bob@example.org","email":"robert@example.org"}"#,
            )
        },
        || both(false),
    ),
    (
        "every session, by an administrator",
        |home| home.ada_does("DELETE", "/sessions", ""),
        || both(false),
    ),
    (
        "a disabled account",
        |home| home.ada_does("POST", "/disable", "{}"),
        || both(false),
    ),
    (
        "a deleted account",
        |home| home.ada_does("DELETE", "", ""),
        || both(false),
    ),
    (
        "a last day in the past",
        |home| {
            home.ada_does(
                "PUT",
                "/end",
                &format!(r#"{{"from":null,"end":{}}}"#, T0 - 1),
            )
        },
        || both(false),
    ),
    (
        "a lost group",
        |home| {
            home.ada_does(
                "PUT",
                "/groups",
                r#"{"from":["staff"],"groups":["readers"]}"#,
            )
        },
        || vec![(FILES.to_owned(), false)],
    ),
    (
        "a group more",
        |home| {
            home.ada_does(
                "PUT",
                "/groups",
                r#"{"from":["staff"],"groups":["ops","staff"]}"#,
            )
        },
        Vec::new,
    ),
];

#[test]
fn each_way_to_lose_access_tells_the_applications_once_the_answer_is_out() -> Check {
    for (what, act, want) in CAUSES {
        let mut home = Home::new()?;
        assert_eq!(home.rest()?, 0, "{what}");
        act(&mut home).map_err(|error| format!("{what}: {error}"))?;
        let mem = &home.site.rig.mem;
        assert!(mem.post.notices.borrow().is_empty(), "{what}");
        let want = want();
        assert_eq!(home.rest()?, usize::from(!want.is_empty()), "{what}");
        assert_eq!(home.heard()?, want, "{what}");
        assert!(!home.noted(), "{what}");
        assert_eq!(home.rest()?, 0, "{what}");
    }
    Ok(())
}

#[test]
fn a_removed_password_tells_the_applications_of_the_session_it_opened() -> Check {
    let mut home = Home::new()?;
    let (mut jar, rig) = (home.enrolling()?, &home.site.rig);
    let app = pair::enrolled_of("bob", rig, &mut jar, 7_200)?;
    let form = pair::form("bob", pair::PASSWORD, &app.code(T0 + 30)?);
    let mut other = Jar::default();
    let got = other.send(rig, pair::LOGIN, &form, 7_202)?;
    assert_eq!(got.status().as_u16(), 200);
    let token = ok(SessionToken::parse(other.value(SESSION_COOKIE)?))?;
    for id in ["files", "wiki"] {
        home.enters_with(id, &other.lines())?;
    }
    let listed = ok(run(
        &rig.mem,
        rig.core.sessions(&token, rig.mem.clock()),
        &mut seeded(7_203),
    )?)?;
    let mut paired = listed
        .iter()
        .filter(|one| one.method() == Method::PasswordTotp);
    home.sid = paired.next().ok_or("no session")?.id().to_string();
    assert_eq!(home.rest()?, 0);
    home.bob_does("DELETE", "/account/pair", "")?;
    assert_eq!(home.rest()?, 1);
    assert_eq!(home.heard()?, both(true));
    assert!(!home.noted());
    Ok(())
}

#[test]
fn a_last_day_is_told_when_what_began_before_it_is_over() -> Check {
    let home = Home::new()?;
    let end = T0 + 1_000;
    home.ada_does("PUT", "/end", &format!(r#"{{"from":null,"end":{end}}}"#))?;
    assert_eq!(home.rest()?, 0);
    let come = end + LAST_DAY_SETTLE_SECS;
    assert_eq!(home.swept(come - 1)?.ended, 0);
    assert_eq!(home.heard()?, []);
    let swept = home.swept(come)?;
    assert_eq!((swept.ended, swept.failed), (1, 0));
    assert_eq!(home.heard()?, both(false));
    assert!(!home.noted());
    Ok(())
}

#[test]
fn a_sweep_tells_what_the_request_left_untold() -> Check {
    for crashed in [false, true] {
        let home = Home::new()?;
        home.bob_does("DELETE", "/account/sessions", "")?;
        let mem = &home.site.rig.mem;
        let then = mem.now.get();
        if crashed {
            mem.later.take();
        } else {
            mem.post.takes.set(false);
            assert_eq!(home.rest()?, 1);
        }
        assert!(home.noted());
        assert_eq!(home.swept(then + 599)?, Sweep::default());
        let failed = home.swept(then + 600)?.failed;
        assert_eq!(failed, usize::from(!crashed));
        mem.post.takes.set(true);
        home.swept(then + 600 + 3_600)?;
        assert_eq!(home.heard()?, both(false), "{crashed}");
        assert!(!home.noted());
    }
    Ok(())
}

#[test]
fn the_rows_of_a_deleted_account_go_after_its_applications_were_told() -> Check {
    let home = Home::new()?;
    home.ada_does("DELETE", "", "")?;
    let mem = &home.site.rig.mem;
    mem.later.take();
    let sealed = mem.post.sealed();
    let purge = sealed.last().ok_or("no purge")?;
    let ran = || {
        mem.seed.set(home.site.seed());
        block_on(run_followup(&home.site.shell(), &home.list, purge))
    };
    let object = Object::Account(home.bob.clone());
    let reached = || {
        let rows = home.site.rig.object_contents();
        let of = |key: &ProviderKey| format!("{key:?}").contains("Reached");
        rows.into_iter()
            .find(|(key, _)| of(key))
            .map(|(_, row)| row)
    };
    let before = reached().ok_or("nobody was reached")?;
    mem.post.takes.set(false);
    assert_eq!(ran()?, Err(OutboxError::Unavailable));
    assert!(home.noted());
    mem.post.takes.set(true);
    assert_eq!(ran()?, Ok(()));
    assert_eq!(home.heard()?, both(false));
    assert!(mem.core_contents(&object).is_empty());
    assert!(reached().is_some_and(|row| row.len() < before.len()));
    assert_eq!(ran()?, Ok(()));
    assert_eq!(home.heard()?, []);

    Ok(())
}
