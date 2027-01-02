use crate::common;

use crate::token::STAFF;
use common::custody::held;
use common::pair;
use common::passkey::{Authenticator, login, run, staff_in};
use common::ring::{access, id_token, seeded_ring};
use common::setup::{JSON, OWN, post, sent};
use common::site::json;
use common::{
    CB, Check, Rig, Shape, T0, at, block_on, browser_cookie, lent, ok, open_client, pages, problem,
    request, shape, undressed,
};
use http::Request;
use http::header::CONTENT_TYPE;
use ident_accounts::{BrowserToken, Group, Groups, LoggedIn};
use ident_host::{
    Address, Deployment, OwnOrigin, RingEntry, SoftCustody, default_lifetimes, serve,
};
use ident_oidc_provider::{IssuerUrl, KeyLead, KeyPurpose, TokenAlg};
use ident_testkit::{form, seeded};
use ident_webauthn_rp::RpId;
use serde::Deserialize;

const VERIFY: &str = "/api/v1/device/verify";
const APPROVE: &str = "/api/v1/device/approve";
const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
const T: u64 = T0 + 5;

const MISSING: &str =
    r#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;
const FORBIDDEN: &str =
    r#"{"type":"https://ident.rs/problem/forbidden","title":"Not allowed","status":403}"#;
const STEP_UP: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Confirm your sign-in to continue","status":403}"#;
const PASSKEY: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Use a passkey to continue","status":403,"reason":"passkey","detail":"This application takes a passkey only."}"#;
const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const ORIGIN: &str = r#"{"type":"https://ident.rs/problem/origin","title":"The request came from another origin","status":403}"#;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Codes {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}

#[derive(Deserialize)]
struct Question {
    ticket: String,
}

#[derive(Deserialize)]
struct Tokens {
    id_token: String,
    refresh_token: String,
}

struct Site {
    rig: Rig,
    custody: SoftCustody,
    browser: BrowserToken,
    device: Authenticator,
    live: LoggedIn,
    deployment: Deployment,
}

fn list(groups: &str) -> String {
    let client = |id: &str, groups: &str, more: &str| {
        format!(
            r#"{{"client_id":"{id}","redirect_uris":["{CB}"],"token_endpoint_auth_method":"none",
            "id_token_signed_response_alg":"ES256","refresh":true,"groups":{groups}{more}}}"#
        )
    };
    let tv = client(
        "tv",
        groups,
        r#","client_name":"The television","device_grant":true"#,
    );
    format!(r#"{{"clients":[{tv},{}]}}"#, client("web", STAFF, ""))
}

impl Site {
    fn new(groups: &str) -> Result<Self, String> {
        let rig = Rig::new()?;
        let custody = held(&[(1, 7)])?;
        let generated = ok(block_on(ident_host::KeyCustody::generate(
            &custody,
            KeyPurpose::IdToken,
            TokenAlg::Es256,
            &mut seeded(21),
        ))?)?;
        let es = ok(RingEntry::new(
            generated,
            KeyPurpose::IdToken,
            TokenAlg::Es256,
            KeyLead::Standard,
            at(1_000),
        ))?;
        seeded_ring(&rig.mem, &[access()?, id_token()?, es])?;
        let browser = BrowserToken::generate(&mut seeded(7));
        let mut device = Authenticator::new();
        let live = staff_in(&rig, &browser, &mut device, T0)?;
        rig.mem.seed.set(1_000);
        let deployment = deployment(OWN, true)?;
        Ok(Self {
            rig,
            custody,
            browser,
            device,
            live,
            deployment: ok(deployment.with_clients(&list(groups)))?,
        })
    }

    fn send(&self, request: Request<Vec<u8>>) -> Result<Shape, String> {
        let mem = &self.rig.mem;
        mem.seed.set(mem.seed.get() + 1);
        mem.forget();
        let (shell, core) = (lent(mem, &self.custody), &self.rig.core);
        let got = block_on(serve(&shell, core, &self.deployment, request))?;
        Ok(shape(&undressed(got)?))
    }

    fn form(&self, path: &str, set: &[(&str, &str)]) -> Result<Shape, String> {
        self.send(ok(Request::post(format!("{OWN}{path}"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form::query(set).into_bytes()))?)
    }

    fn start(&self) -> Result<Codes, String> {
        let set = [("client_id", "tv"), ("scope", "openid offline_access")];
        let (status, _, body) = self.form("/device_authorization", &set)?;
        assert_eq!(status, 200);
        ok(serde_json::from_slice(&body))
    }

    fn poll(&self, codes: &Codes, secs: u64) -> Result<(u16, String), String> {
        self.rig.mem.now.set(T + secs);
        let set = [
            ("grant_type", GRANT),
            ("device_code", codes.device_code.as_str()),
            ("client_id", "tv"),
        ];
        let (status, _, body) = self.form("/token", &set)?;
        Ok((status, ok(String::from_utf8(body))?))
    }

    fn refresh(&self, token: &str) -> Result<(u16, String), String> {
        let set = [
            ("grant_type", "refresh_token"),
            ("refresh_token", token),
            ("client_id", "tv"),
        ];
        let (status, _, body) = self.form("/token", &set)?;
        Ok((status, ok(String::from_utf8(body))?))
    }

    fn cookies(&self, live: &LoggedIn) -> Vec<String> {
        vec![browser_cookie(7), self.rig.session_cookie(live.token())]
    }

    fn say(&self, path: &str, body: &str) -> Result<Shape, String> {
        self.send(post(path, body.as_bytes(), &self.cookies(&self.live))?)
    }

    fn verify(&self, code: &str) -> Result<Shape, String> {
        self.say(VERIFY, &typed(code))
    }

    fn asked(&self, codes: &Codes) -> Result<Question, String> {
        let (status, _, body) = self.verify(&codes.user_code)?;
        assert_eq!(status, 200, "{}", String::from_utf8_lossy(&body));
        ok(serde_json::from_slice(&body))
    }

    fn again(&mut self, round: u8) -> Result<LoggedIn, String> {
        let (mem, core) = (&self.rig.mem, &self.rig.core);
        let account = self.live.token().account();
        let (browser, device) = (&self.browser, &mut self.device);
        login(mem, core, browser, device, account, round, mem.now.get())
    }

    fn moved(&self, live: &LoggedIn, from: &[&str], to: &[&str], seed: u64) -> Check {
        let groups = |names: &[&str]| -> Result<Groups, String> {
            let names = names.iter().map(|name| Group::parse(name));
            ok(Groups::new(ok(names.collect::<Result<_, _>>())?))
        };
        let (mem, token) = (&self.rig.mem, live.token());
        let (from, to) = (groups(from)?, groups(to)?);
        let step = self
            .rig
            .core
            .set_groups(token, token.account(), from, to, mem.clock());
        ok(run(mem, step, &mut seeded(seed))?)
    }
}

fn deployment(issuer: &str, page: bool) -> Result<Deployment, String> {
    let bundle = if page {
        pages::device()?
    } else {
        pages::none()?
    };
    let address = Address::new(
        ok(IssuerUrl::parse(issuer))?,
        ok(OwnOrigin::parse(OWN))?,
        ok(RpId::parse("example.org"))?,
    );
    Ok(Deployment::new(
        ok(address)?,
        ok(default_lifetimes().build())?,
        bundle,
    ))
}

fn typed(code: &str) -> String {
    format!(r#"{{"user_code":"{code}"}}"#)
}

fn yes(ticket: &str, client: &str) -> String {
    format!(r#"{{"ticket":"{ticket}","client_id":"{client}","scope":"openid offline_access"}}"#)
}

fn no(ticket: &str) -> String {
    format!(r#"{{"ticket":"{ticket}"}}"#)
}

fn error(name: &str) -> (u16, String) {
    (400, format!(r#"{{"error":"{name}"}}"#))
}

const DONE: u16 = 204;

#[test]
fn a_person_types_the_code_and_says_yes_and_the_device_is_signed_in() -> Check {
    let mut site = Site::new(STAFF)?;
    let codes = site.start()?;
    assert_eq!(codes.verification_uri, "https://example.org/device");
    assert_eq!((codes.expires_in, codes.interval), (600, 5));
    assert_eq!(site.poll(&codes, 4)?, error("slow_down"));
    assert_eq!(site.poll(&codes, 13)?, error("slow_down"));
    assert_eq!(site.poll(&codes, 28)?, error("authorization_pending"));

    let lax = codes.user_code.to_ascii_lowercase().replace('-', " ");
    let (status, lines, body) = site.verify(&lax)?;
    let question: Question = ok(serde_json::from_slice(&body))?;
    let want = format!(
        r#"{{"ticket":"{}","client_id":"tv","client_name":"The television","scope":"offline_access openid","started":{T},"expires":{}}}"#,
        question.ticket,
        T + 600
    );
    assert_eq!((status, lines, body), json(want));
    assert_eq!(site.poll(&codes, 43)?, error("authorization_pending"));

    let got = site.say(APPROVE, &yes(&question.ticket, "tv"))?;
    assert_eq!(got, common::bare(DONE));
    let audit = format!(
        "{OWN}/api/v1/admin/users/{}/audit",
        site.live.token().account()
    );
    let (_, _, log) = site.send(request("GET", &audit, &site.cookies(&site.live))?)?;
    let log = ok(String::from_utf8(log))?;
    let newest = format!(
        r#"{{"entries":[{{"at":{},"event":"witnessed","actor":"{}","application":"tv"}},"#,
        T + 43,
        site.live.token().account()
    );
    assert!(log.starts_with(&newest), "{log}");

    let (status, body) = site.poll(&codes, 58)?;
    assert_eq!(status, 200, "{body}");
    let tokens: Tokens = ok(serde_json::from_str(&body))?;
    assert_eq!(tokens.id_token.split('.').count(), 3);
    assert_eq!(site.poll(&codes, 58)?, error("invalid_grant"));
    assert_eq!(site.refresh(&tokens.refresh_token)?, error("invalid_grant"));

    let codes = site.start()?;
    let question = site.asked(&codes)?;
    assert_eq!(site.say(APPROVE, &yes(&question.ticket, "tv"))?.0, DONE);
    let (_, body) = site.poll(&codes, 60)?;
    let tokens: Tokens = ok(serde_json::from_str(&body))?;
    assert_eq!(site.say("/api/v1/logout", "{}")?.0, DONE);
    let (status, body) = site.refresh(&tokens.refresh_token)?;
    assert_eq!(status, 200, "{body}");
    let tokens: Tokens = ok(serde_json::from_str(&body))?;
    site.live = site.again(3)?;
    let all = "/api/v1/account/sessions";
    let end = sent("DELETE", all, &[OWN], &[], b"", &site.cookies(&site.live))?;
    assert_eq!(site.send(end)?.0, DONE);
    assert_eq!(site.refresh(&tokens.refresh_token)?, error("invalid_grant"));
    Ok(())
}

#[test]
fn a_person_outside_the_groups_is_told_before_they_say_yes_and_the_gate_holds_afterwards() -> Check
{
    let site = Site::new(r#"["screens"]"#)?;
    let codes = site.start()?;
    assert_eq!(site.verify(&codes.user_code)?, problem(403, FORBIDDEN));
    site.moved(&site.live, &["staff"], &["screens"], 500)?;
    let question = site.asked(&codes)?;
    site.moved(&site.live, &["screens"], &["staff"], 501)?;
    let allow = yes(&question.ticket, "tv");
    assert_eq!(site.say(APPROVE, &allow)?, problem(403, FORBIDDEN));
    site.moved(&site.live, &["staff"], &["screens"], 502)?;
    assert_eq!(site.say(APPROVE, &allow)?.0, DONE);

    let other = site.start()?;
    let question = site.asked(&other)?;
    assert_eq!(site.say(APPROVE, &yes(&question.ticket, "tv"))?.0, DONE);
    let (status, body) = site.poll(&codes, 10)?;
    assert_eq!(status, 200, "{body}");
    let tokens: Tokens = ok(serde_json::from_str(&body))?;
    site.moved(&site.live, &["screens"], &["staff"], 503)?;
    assert_eq!(site.poll(&other, 10)?, error("invalid_grant"));
    assert_eq!(site.refresh(&tokens.refresh_token)?, error("invalid_grant"));
    Ok(())
}

#[test]
fn a_device_of_an_application_with_passkey_only_is_allowed_after_the_passkey_alone() -> Check {
    let mut site = Site::new(r#"["staff"],"passkey_only":true"#)?;
    let codes = site.start()?;
    let jar = pair::by_password(&site.rig, &site.live, &site.browser, 400)?;
    let code = typed(&codes.user_code);
    let asked = post(VERIFY, code.as_bytes(), &jar.lines())?;
    assert_eq!(site.send(asked)?, problem(403, PASSKEY));
    site.live = site.again(3)?;
    let question = site.asked(&codes)?;
    let approve = yes(&question.ticket, "tv");
    let swapped = post(APPROVE, approve.as_bytes(), &jar.lines())?;
    assert_eq!(site.send(swapped)?, problem(403, PASSKEY));
    assert_eq!(site.poll(&codes, 40)?, error("authorization_pending"));
    site.live = site.again(4)?;
    assert_eq!(site.say(APPROVE, &approve)?.0, DONE);
    let (status, body) = site.poll(&codes, 60)?;
    assert_eq!(status, 200, "{body}");
    let tokens: Tokens = ok(serde_json::from_str(&body))?;
    let payload = tokens.id_token.split('.').nth(1).ok_or("no payload")?;
    let claims = ok(ident_base::b64url_decode(payload))?;
    let claims: serde_json::Value = ok(serde_json::from_slice(&claims))?;
    assert_eq!(
        claims.get("auth_time").and_then(serde_json::Value::as_u64),
        Some(site.live.context().auth_time().secs())
    );
    assert_eq!(
        claims.get("sid").and_then(serde_json::Value::as_str),
        Some(site.live.context().session().to_string().as_str())
    );
    Ok(())
}

#[test]
fn a_code_that_waits_for_no_answer_is_missing_whatever_became_of_it() -> Check {
    let site = Site::new(STAFF)?;
    let (allowed, denied) = (site.start()?, site.start()?);
    let question = site.asked(&allowed)?;
    assert_eq!(site.say(APPROVE, &yes(&question.ticket, "tv"))?.0, DONE);
    let question = site.asked(&denied)?;
    assert_eq!(site.say(APPROVE, &no(&question.ticket))?.0, DONE);
    assert_eq!(site.poll(&denied, 10)?, error("access_denied"));
    let missing = problem(404, MISSING);
    let texts = [
        &allowed.user_code,
        &denied.user_code,
        "BBBB-BBBB",
        "AEIO-U123",
        "",
    ];
    for text in texts {
        assert_eq!(site.verify(text)?, missing, "{text}");
    }
    assert_eq!(site.poll(&allowed, 10)?.0, 200);
    assert_eq!(site.verify(&allowed.user_code)?, missing);
    Ok(())
}

#[test]
fn a_code_past_its_time_is_missing_and_its_question_too() -> Check {
    let mut site = Site::new(STAFF)?;
    let codes = site.start()?;
    site.rig.mem.now.set(T + 599);
    site.live = site.again(3)?;
    let question = site.asked(&codes)?;
    site.rig.mem.now.set(T + 600);
    assert_eq!(site.verify(&codes.user_code)?, problem(404, MISSING));
    let late = site.say(APPROVE, &yes(&question.ticket, "tv"))?;
    assert_eq!(late, problem(404, MISSING));
    assert_eq!(site.poll(&codes, 600)?, error("expired_token"));
    Ok(())
}

#[test]
fn only_a_deliberate_yes_of_a_person_who_proved_the_login_lately_allows_a_device() -> Check {
    let mut site = Site::new(STAFF)?;
    let codes = site.start()?;
    let question = site.asked(&codes)?;
    let (code, allow) = (typed(&codes.user_code), yes(&question.ticket, "tv"));
    let cookies = site.cookies(&site.live);
    let session = cookies.get(1..).ok_or("no session")?.to_vec();
    for (path, body) in [(VERIFY, &code), (APPROVE, &allow)] {
        let body = body.as_bytes();
        for (origins, want) in [(&["https://evil.example"][..], ORIGIN), (&[], ORIGIN)] {
            let got = site.send(sent("POST", path, origins, &[JSON], body, &cookies)?)?;
            assert_eq!(got, problem(403, want), "{path} {origins:?}");
        }
        let get = request("GET", &format!("{OWN}{path}"), &cookies)?;
        assert_eq!(site.send(get)?.0, 405, "{path}");
        let got = site.send(post(path, body, &[browser_cookie(7)])?)?;
        assert_eq!(got, problem(403, ANONYMOUS), "{path}");
        let got = site.send(post(path, body, &session)?)?;
        assert_eq!(got, problem(400, REJECTED), "{path}");
    }
    let ticket = &question.ticket;
    for body in [
        format!(r#"{{"ticket":"{ticket}","client_id":"tv"}}"#),
        format!(r#"{{"ticket":"{ticket}","scope":"openid"}}"#),
        format!(r#"{{"ticket":"{ticket}","client_id":"tv","scope":""}}"#),
        r#"{"client_id":"tv","scope":"openid"}"#.to_owned(),
    ] {
        assert_eq!(site.say(APPROVE, &body)?, problem(400, MALFORMED), "{body}");
    }
    assert_eq!(
        site.say(APPROVE, &yes(ticket, "web"))?,
        problem(400, REJECTED)
    );
    let consent = format!(r#"{{"ticket":"{ticket}","scope":"openid"}}"#);
    let got = site.say("/api/v1/consent", &consent)?;
    assert_eq!(got, problem(400, REJECTED));
    assert_eq!(
        site.say("/login/resume", &no(ticket))?,
        problem(400, REJECTED)
    );

    site.rig.mem.now.set(T0 + 301);
    for code in [&code, &typed("BBBB-BBBB"), &typed("no code")] {
        assert_eq!(site.say(VERIFY, code)?, problem(403, STEP_UP), "{code}");
    }
    assert_eq!(site.say(APPROVE, &allow)?, problem(403, STEP_UP));
    assert_eq!(site.poll(&codes, 301)?, error("authorization_pending"));
    site.live = site.again(3)?;
    assert_eq!(site.say(APPROVE, &allow)?.0, DONE);
    assert_eq!(site.poll(&codes, 306)?.0, 200);
    Ok(())
}

#[test]
fn guesses_are_counted_for_the_account_whatever_session_makes_them() -> Check {
    let mut site = Site::new(STAFF)?;
    let codes = site.start()?;
    let second = site.again(3)?;
    let account = site.live.token().account().to_string();
    let mem = &site.rig.mem;
    mem.room.set(Some(4));
    let guess = |live: &LoggedIn, code: &str| {
        let request = post(VERIFY, typed(code).as_bytes(), &site.cookies(live))?;
        mem.seed.set(mem.seed.get() + 1);
        let got = block_on(serve(mem, &site.rig.core, &site.deployment, request))?;
        Ok::<_, String>(shape(&undressed(got)?))
    };
    assert_eq!(guess(&site.live, "no code")?.0, 404);
    let keys = || {
        let asked = mem.asked.borrow();
        asked
            .iter()
            .map(|(limit, key, _)| (limit.binding(), key.clone()))
            .collect::<Vec<_>>()
    };
    let address = ("LIMIT_ACCOUNT", "127.0.0.1".to_owned());
    assert_eq!(
        keys(),
        std::slice::from_ref(&address),
        "a text that is no code"
    );
    mem.asked.borrow_mut().clear();
    assert_eq!(guess(&site.live, "BBBB-BBBB")?.0, 404);
    assert_eq!(keys(), [address, ("LIMIT_DEVICE", account)]);

    let own = |live: &LoggedIn| {
        mem.asked
            .borrow_mut()
            .retain(|(limit, ..)| limit.binding() == "LIMIT_DEVICE");
        guess(live, &codes.user_code)
    };
    assert_eq!(own(&site.live)?.0, 200);
    assert_eq!(own(&second)?.0, 200);
    assert_eq!(own(&second)?.0, 200);
    for live in [&site.live, &second] {
        let (status, lines, _) = own(live)?;
        assert_eq!(status, 429);
        assert!(lines.contains(&("retry-after".to_owned(), b"60".to_vec())));
    }
    Ok(())
}

#[test]
fn a_client_without_the_permission_starts_nothing() -> Check {
    let site = Site::new(STAFF)?;
    let set = [("client_id", "web"), ("scope", "openid")];
    let (status, _, body) = site.form("/device_authorization", &set)?;
    let body = ok(String::from_utf8(body))?;
    assert_eq!((status, body), error("unauthorized_client"));
    Ok(())
}

#[test]
fn the_grant_is_in_discovery_with_its_page_and_the_page_is_at_the_own_origin() -> Check {
    let mut site = Site::new(STAFF)?;
    let endpoint =
        r#""device_authorization_endpoint":"https://example.org/id/device_authorization""#;
    for page in [false, true] {
        site.deployment =
            ok(deployment("https://example.org/id", page)?.with_clients(&list(STAFF)))?;
        let document = format!("{OWN}/id/.well-known/openid-configuration");
        let (_, _, body) = site.send(request("GET", &document, &[])?)?;
        let body = ok(String::from_utf8(body))?;
        assert_eq!(body.contains(endpoint), page, "{body}");
        assert_eq!(body.contains(GRANT), page, "{body}");
    }
    let set = [("client_id", "tv"), ("scope", "openid")];
    let (_, _, body) = site.form("/id/device_authorization", &set)?;
    let codes: Codes = ok(serde_json::from_slice(&body))?;
    assert_eq!(codes.verification_uri, "https://example.org/device");
    assert_eq!(site.rig.mem.clock(), at(T));
    Ok(())
}

#[test]
fn a_program_that_an_older_release_opened_to_everybody_gets_nobody_in() -> Check {
    let site = Site::new(STAFF)?;
    let (codes, other) = (site.start()?, site.start()?);
    let question = site.asked(&codes)?;
    assert_eq!(site.say(APPROVE, &yes(&question.ticket, "tv"))?.0, DONE);

    open_client(&site.rig.mem, "tv")?;
    assert_eq!(site.poll(&codes, 10)?.0, 500);
    assert_ne!(site.verify(&other.user_code)?.0, 200);
    assert_eq!(
        site.form("/device_authorization", &[("client_id", "tv")])?
            .0,
        500
    );
    Ok(())
}
