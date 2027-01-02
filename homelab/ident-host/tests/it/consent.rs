use crate::common;

use common::digest;
use common::passkey::{Authenticator, enrolled, founder, login, relinked, run, staff_in};
use common::ring::{full, with_ring};
use common::{
    CB, Check, Mem, Rig, Script, T0, address, at, authorize_request, bare, block_on,
    browser_cookie, ok, pages, problem, request, resume_request, resumed_to, shape, ticket_body,
    undressed,
};
use http::Response;
use http::header::LOCATION;
use ident_accounts::{BrowserToken, LoggedIn};
use ident_base::{Digest, Effect, Slot, Store};
use ident_host::{
    Deployment, Object, ProviderKey, RESUME_PATH, RpcError, default_lifetimes, serve,
};
use ident_oidc_provider::{Key, MAX_TICKET_SECS};
use ident_testkit::seeded;

const ID: &str = "https://example.org";
const JSON: &str = "application/json";
const API: &str = "https://api.example.org/v1&client_id=b";
const CONSENT: &str = "/api/v1/consent";
const CONSENT_QUESTION: &str = "/api/v1/consent/question";
const KEPT: &str = "/api/v1/account/consents";
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const ORIGIN_P: &str = r#"{"type":"https://ident.rs/problem/origin","title":"The request came from another origin","status":403}"#;
const MISSING: &str =
    r#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;
const BUSY: &str =
    r#"{"type":"https://ident.rs/problem/busy","title":"Busy, try again","status":503}"#;
const SERVER: &str =
    r#"{"type":"https://ident.rs/problem/server","title":"Server error","status":500}"#;

struct Site {
    rig: Rig,
    live: LoggedIn,
    deployment: Deployment,
}

impl Site {
    fn new() -> Result<Self, String> {
        let digest = digest("a secret").to_b64url();
        Self::of(&format!(
            r#""client_secret_basic","client_secret_sha256":"{digest}""#
        ))
    }

    fn of(auth: &str) -> Result<Self, String> {
        let rig = with_ring(&full()?)?;
        let live = staff_in(
            &rig,
            &BrowserToken::generate(&mut seeded(7)),
            &mut Authenticator::new(),
            T0,
        )?;
        let list = format!(
            r#"{{"clients":[{{"client_id":"app","client_name":"Mum's <b>notes</b>","redirect_uris":["{CB}"],"token_endpoint_auth_method":{auth},
            "id_token_signed_response_alg":"ES256","refresh":true,"groups":["staff"],
            "resources":[{{"resource":"{API}","scope":"read"}}]}}],
            "resources":[{{"resource":"{API}","scope":"read","access_token_signed_response_alg":"RS256"}}]}}"#
        );
        let deployment = Deployment::new(
            address(ID)?,
            ok(default_lifetimes().build())?,
            pages::none()?,
        );
        let site = Self {
            rig,
            live,
            deployment: ok(deployment.with_clients(&list))?,
        };
        let stored = site.send(request("GET", &format!("{ID}/userinfo"), &[])?, 199)?;
        assert_eq!(stored.status().as_u16(), 401);
        Ok(site)
    }

    fn cookies(&self) -> Vec<String> {
        vec![
            browser_cookie(7),
            self.rig.session_cookie(self.live.token()),
        ]
    }

    fn second(&self) -> Result<LoggedIn, String> {
        let (mem, (core, setup)) = (Mem::new(), relinked()?);
        let browser = BrowserToken::generate(&mut seeded(7));
        let mut device = Authenticator::new();
        let step = core.setup(&setup, founder("bob")?, &browser, at(T0));
        let opened = ok(run(&mem, step, &mut seeded(50))?)?;
        let account = enrolled(&mem, &core, opened.token(), &browser, &device, T0)??;
        let live = login(&mem, &core, &browser, &mut device, &account, 3, T0)?;
        let object = Object::Account(account);
        let rows = mem.core_store(&object);
        self.rig.mem.core_objects.borrow_mut().push((object, rows));
        Ok(live)
    }

    fn send(
        &self,
        request: http::Request<Vec<u8>>,
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        self.rig.mem.seed.set(seed);
        self.rig.mem.forget();
        undressed(block_on(serve(
            &self.rig.mem,
            &self.rig.core,
            &self.deployment,
            request,
        ))?)
    }

    fn page(&self, set: &[(&str, &str)], seed: u64) -> Result<String, String> {
        let sent = self.send(authorize_request(set, &self.cookies())?, seed)?;
        let to = sent.headers().get(LOCATION).ok_or("no Location")?;
        let to = ok(to.to_str())?.to_owned();
        let (_, mut lines, _) = bare(302);
        lines.push(("location".to_owned(), to.clone().into_bytes()));
        assert_eq!(shape(&sent), (302, lines, Vec::new()));
        Ok(to)
    }

    fn ticket(&self, set: &[(&str, &str)], seed: u64) -> Result<String, String> {
        let page = self.page(set, seed)?;
        let ticket = page
            .strip_prefix("/consent#ticket=")
            .ok_or_else(|| format!("not the consent page: {page}"))?;
        if ticket.contains('&') {
            return Err(format!("unexpected members in consent fragment: {page}"));
        }
        Ok(ticket.to_owned())
    }

    fn question(
        &self,
        body: &str,
        cookies: &[String],
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        self.send(
            resume_request("POST", CONSENT_QUESTION, &[ID], &[JSON], body, cookies)?,
            seed,
        )
    }

    fn decide(
        &self,
        body: &str,
        cookies: &[String],
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        self.send(
            resume_request("POST", CONSENT, &[ID], &[JSON], body, cookies)?,
            seed,
        )
    }

    fn kept(&self, seed: u64) -> Result<Response<Vec<u8>>, String> {
        self.send(
            request("GET", &format!("{ID}{KEPT}"), &self.cookies())?,
            seed,
        )
    }

    fn withdraw(&self, id: &str, seed: u64) -> Result<Response<Vec<u8>>, String> {
        let path = format!("{KEPT}/{id}");
        self.send(
            resume_request("DELETE", &path, &[ID], &[], "", &self.cookies())?,
            seed,
        )
    }

    fn name(&self, rest: &str) -> Digest {
        digest(&format!("{}\0{rest}", self.live.token().account()))
    }

    fn keep(&self, set: &[(&str, &str)], scope: &str, seed: u64) -> Check {
        let ticket = self.ticket(set, seed)?;
        let body = format!(r#"{{"ticket":"{ticket}","scope":"{scope}","remember":true}}"#);
        let got = self.decide(&body, &self.cookies(), seed + 1)?;
        assert!(resumed_to(&got)?.contains("code="));
        Ok(())
    }

    fn row(&self, name: Digest) -> Result<Option<Vec<u8>>, String> {
        let key = ProviderKey::Provider(Key::Consent(name));
        Ok(self.rig.object_contents().remove(&key))
    }

    fn plant(&self, name: Digest, bytes: Vec<u8>, seed: u64) -> Check {
        let key = ProviderKey::Provider(Key::Consent(name));
        let effect = Effect::created(&mut seeded(seed), key, bytes, None);
        ok(ok(self.rig.mem.store.borrow_mut().apply(&effect, at(T0)))?)?;
        Ok(())
    }
}

const RESOURCE: [(&str, &str); 2] = [("scope", "openid read"), ("resource", API)];

fn listed(id: &Digest, resource: Option<&str>) -> String {
    let resource = resource.map_or_else(String::new, |r| format!(r#""resource":"{r}","#));
    format!(
        r#"{{"id":"{}","client_id":"app","client_name":"Mum's <b>notes</b>",{resource}"expires":{}}}"#,
        id.to_b64url(),
        T0 + 5 + 2_592_000
    )
}

fn list(entries: &[String]) -> common::Shape {
    (
        200,
        vec![
            ("content-type".to_owned(), JSON.as_bytes().to_vec()),
            ("cache-control".to_owned(), b"no-store".to_vec()),
        ],
        format!(r#"{{"consents":[{}]}}"#, entries.join(",")).into_bytes(),
    )
}

#[test]
fn the_page_is_told_the_client_the_scopes_and_the_resource() -> Check {
    let site = Site::new()?;
    let page = site.page(&RESOURCE, 200)?;
    let ticket = page
        .strip_prefix("/consent#ticket=")
        .ok_or("not the consent page")?;
    assert!(!ticket.contains('&'), "{page}");
    ok(ident_oidc_provider::Ticket::parse(ticket))?;
    let told = |body: &str| {
        let (_, lines, _) = list(&[]);
        (200, lines, body.as_bytes().to_vec())
    };
    let rows = site.rig.object_contents();
    let got = site.question(&ticket_body(ticket), &site.cookies(), 201)?;
    assert_eq!(
        shape(&got),
        told(&format!(
            r#"{{"client_id":"app","client_name":"Mum's <b>notes</b>","scope":"openid read","resource":"{API}","remember":true}}"#
        ))
    );
    assert_eq!(site.rig.object_contents(), rows, "the ticket is kept");

    let plain = site.ticket(&[], 202)?;
    let got = site.question(&ticket_body(&plain), &site.cookies(), 203)?;
    assert_eq!(
        shape(&got),
        told(
            r#"{"client_id":"app","client_name":"Mum's <b>notes</b>","scope":"openid","remember":true}"#
        )
    );

    let session = site.rig.session_cookie(site.live.token());
    let second = site.second()?;
    let theirs = [browser_cookie(7), site.rig.session_cookie(second.token())];
    assert_eq!(
        shape(&site.question(&ticket_body(&plain), &[browser_cookie(7)], 204)?),
        problem(403, ANONYMOUS)
    );
    for cookies in [
        vec![session.clone()],
        vec![browser_cookie(8), session],
        theirs.to_vec(),
    ] {
        assert_eq!(
            shape(&site.question(&ticket_body(&plain), &cookies, 205)?),
            problem(400, REJECTED)
        );
    }
    let login = site.send(authorize_request(&[], &[browser_cookie(7)])?, 206)?;
    let login_ticket = ok(login.headers().get(LOCATION).ok_or("no Location")?.to_str())?
        .strip_prefix("/login#ticket=")
        .ok_or("not the login page")?;
    assert_eq!(
        shape(&site.question(&ticket_body(login_ticket), &site.cookies(), 207)?),
        problem(400, REJECTED),
        "a login ticket is not a consent question"
    );

    let public = Site::of(r#""none""#)?;
    let ticket = public.ticket(&RESOURCE, 200)?;
    let got = public.question(&ticket_body(&ticket), &public.cookies(), 201)?;
    assert_eq!(
        shape(&got),
        told(&format!(
            r#"{{"client_id":"app","client_name":"Mum's <b>notes</b>","scope":"openid read","resource":"{API}"}}"#
        ))
    );
    let ticket = public.ticket(&[], 202)?;
    let got = public.question(&ticket_body(&ticket), &public.cookies(), 203)?;
    assert_eq!(
        shape(&got),
        told(r#"{"client_id":"app","client_name":"Mum's <b>notes</b>","scope":"openid"}"#)
    );
    Ok(())
}

#[test]
fn a_refusal_is_the_clients_access_denied_and_spends_the_ticket() -> Check {
    let site = Site::new()?;
    let ticket = site.ticket(&[], 210)?;
    let body = format!(r#"{{"ticket":"{ticket}"}}"#);
    let to = resumed_to(&site.decide(&body, &site.cookies(), 211)?)?;
    assert!(to.starts_with(&format!("{CB}?error=access_denied")), "{to}");
    assert!(!to.contains("code="), "{to}");
    let again = site.decide(&body, &site.cookies(), 212)?;
    assert_eq!(shape(&again), problem(400, REJECTED));
    assert_eq!(shape(&site.kept(213)?), list(&[]));
    Ok(())
}

#[test]
fn a_consent_given_once_is_asked_for_again() -> Check {
    let site = Site::new()?;
    for (seed, tail) in [(220, ""), (230, r#","remember":false"#)] {
        let ticket = site.ticket(&[], seed)?;
        let body = format!(r#"{{"ticket":"{ticket}","scope":"openid"{tail}}}"#);
        let got = site.decide(&body, &site.cookies(), seed + 1)?;
        assert!(resumed_to(&got)?.contains("code="));
        assert_eq!(shape(&site.kept(seed + 2)?), list(&[]));
    }
    site.ticket(&[], 240)?;
    Ok(())
}

#[test]
fn a_decision_that_is_refused_keeps_the_ticket() -> Check {
    let site = Site::new()?;
    let ticket = site.ticket(&[], 250)?;
    let good = format!(r#"{{"ticket":"{ticket}","scope":"openid"}}"#);
    for body in [
        String::new(),
        "{}".to_owned(),
        format!(" {good}"),
        format!(r#"["{ticket}","openid",false]"#),
        r#"{"ticket":"x","scope":"openid"}"#.to_owned(),
        format!(r#"{{"ticket":"{ticket}","scope":""}}"#),
        format!(r#"{{"ticket":"{ticket}","scope":null}}"#),
        format!(r#"{{"ticket":"{ticket}","remember":true}}"#),
        format!(r#"{{"ticket":"{ticket}","remember":1}}"#),
        format!(r#"{{"ticket":"{ticket}","scope":"openid","client_id":"app"}}"#),
    ] {
        let got = site.decide(&body, &site.cookies(), 251)?;
        assert_eq!(shape(&got), problem(400, MALFORMED), "{body}");
    }
    let session = site.rig.session_cookie(site.live.token());
    let alone = site.decide(&good, &[browser_cookie(7)], 252)?;
    assert_eq!(shape(&alone), problem(403, ANONYMOUS));
    let none = site.decide(&good, core::slice::from_ref(&session), 253)?;
    assert_eq!(shape(&none), problem(400, REJECTED));
    let other = site.decide(&good, &[browser_cookie(8), session], 254)?;
    assert_eq!(shape(&other), problem(400, REJECTED));
    let foreign = resume_request(
        "POST",
        CONSENT,
        &["https://evil.example"],
        &[JSON],
        &good,
        &site.cookies(),
    )?;
    assert_eq!(shape(&site.send(foreign, 255)?), problem(403, ORIGIN_P));
    assert_eq!(site.rig.mem.calls(), Vec::new());
    for wide in ["openid email", "email"] {
        let wide = format!(r#"{{"ticket":"{ticket}","scope":"{wide}"}}"#);
        let got = site.decide(&wide, &site.cookies(), 256)?;
        assert_eq!(shape(&got), problem(500, SERVER));
    }
    let got = site.decide(&good, &site.cookies(), 257)?;
    assert!(resumed_to(&got)?.starts_with(&format!("{CB}?")));
    Ok(())
}

#[test]
fn a_decision_under_another_account_is_rejected_and_keeps_the_ticket() -> Check {
    let site = Site::new()?;
    let second = site.second()?;
    assert_ne!(second.token().account(), site.live.token().account());
    let theirs = [browser_cookie(7), site.rig.session_cookie(second.token())];
    let ticket = site.ticket(&[], 300)?;
    let allowed = |tail: &str| format!(r#"{{"ticket":"{ticket}","scope":"openid"{tail}}}"#);
    let keep = allowed(r#","remember":true"#);
    let before = site.rig.object_contents();
    let refused = |cookies: &[String], seed: u64| -> Check {
        for body in [
            allowed(""),
            keep.clone(),
            format!(r#"{{"ticket":"{ticket}"}}"#),
        ] {
            let got = site.decide(&body, cookies, seed)?;
            assert_eq!(shape(&got), problem(400, REJECTED), "{body}");
            assert!(site.rig.object_contents() == before, "{body}");
        }
        Ok(())
    };
    refused(&theirs, 301)?;
    let now = site.rig.mem.now.replace(T0 - 1);
    refused(&site.cookies(), 302)?;
    site.rig.mem.now.set(now);
    assert_eq!(shape(&site.kept(303)?), list(&[]));

    let got = site.decide(&keep, &site.cookies(), 304)?;
    assert!(resumed_to(&got)?.starts_with(&format!("{CB}?code=")));
    assert_eq!(
        shape(&site.kept(305)?),
        list(&[listed(&site.name("app"), None)])
    );
    Ok(())
}

#[test]
fn an_account_lists_and_withdraws_its_own_consents_alone() -> Check {
    let site = Site::new()?;
    let alone = site.name("app");
    let api = site.name(&format!("app\0{API}"));
    site.keep(&[], "openid", 260)?;
    assert_eq!(shape(&site.kept(262)?), list(&[listed(&alone, None)]));
    site.keep(&RESOURCE, "openid read", 263)?;
    let both = [listed(&alone, None), listed(&api, Some(API))];
    assert_eq!(shape(&site.kept(265)?), list(&both));

    let row = site.row(alone)?.ok_or("no consent row")?;
    let theirs = digest("another\0app");
    let unlisted = site.name("gone");
    site.plant(theirs, row.clone(), 266)?;
    site.plant(unlisted, row.clone(), 267)?;
    assert_eq!(shape(&site.kept(268)?), list(&both));
    for id in [theirs, unlisted] {
        let got = site.withdraw(&id.to_b64url(), 269)?;
        assert_eq!(shape(&got), problem(404, MISSING));
    }
    for id in ["x".to_owned(), format!("{}A", alone.to_b64url())] {
        let got = site.withdraw(&id, 269)?;
        assert_eq!(shape(&got), problem(400, MALFORMED), "{id}");
        assert_eq!(site.rig.mem.calls(), Vec::new(), "{id}");
    }
    assert_eq!(site.row(theirs)?, Some(row.clone()));
    assert_eq!(site.row(unlisted)?, Some(row));

    assert_eq!(shape(&site.withdraw(&alone.to_b64url(), 270)?), bare(204));
    assert_eq!(site.row(alone)?, None);
    assert_eq!(shape(&site.kept(271)?), list(&both[1..]));
    let again = site.withdraw(&alone.to_b64url(), 272)?;
    assert_eq!(shape(&again), problem(404, MISSING));
    site.ticket(&[], 273)?;
    let code = authorize_request(&RESOURCE, &site.cookies())?;
    let code = site.send(code, 274)?;
    let to = code.headers().get(LOCATION).ok_or("no Location")?;
    assert!(ok(to.to_str())?.starts_with(&format!("{CB}?code=")));
    Ok(())
}

#[test]
fn a_consent_is_listed_and_withdrawn_only_in_a_session_and_by_the_own_origin() -> Check {
    let site = Site::new()?;
    let id = site.name("app").to_b64url();
    site.keep(&[], "openid", 280)?;
    let row = site.row(site.name("app"))?;
    let home = Object::Account(site.live.context().account().clone());
    let own = list(&[listed(&site.name("app"), None)]);
    assert_eq!(shape(&site.kept(289)?), own);
    assert_eq!(
        site.rig.mem.calls(),
        vec![
            (home.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load")
        ]
    );
    let path = format!("{KEPT}/{id}");
    let browser = [browser_cookie(7)];
    let got = site.send(request("GET", &format!("{ID}{KEPT}"), &browser)?, 282)?;
    assert_eq!(shape(&got), problem(403, ANONYMOUS));
    assert_eq!(site.rig.mem.calls(), Vec::new());
    let delete = resume_request("DELETE", &path, &[ID], &[], "", &browser)?;
    assert_eq!(shape(&site.send(delete, 283)?), problem(403, ANONYMOUS));
    assert_eq!(site.rig.mem.calls(), Vec::new());
    for origins in [&[][..], &["https://evil.example"][..]] {
        let delete = resume_request("DELETE", &path, origins, &[], "", &site.cookies())?;
        assert_eq!(shape(&site.send(delete, 284)?), problem(403, ORIGIN_P));
        assert_eq!(site.rig.mem.calls(), Vec::new());
    }
    let step = site
        .rig
        .core
        .logout(site.live.token(), site.rig.mem.clock());
    ok(run(&site.rig.mem, step, &mut seeded(286))?)?;
    let read = vec![(home, "load")];
    let got = site.kept(287)?;
    assert_eq!(shape(&got), problem(403, ANONYMOUS));
    assert_eq!(site.rig.mem.calls(), read);
    assert_eq!(shape(&site.withdraw(&id, 288)?), problem(403, ANONYMOUS));
    assert_eq!(site.rig.mem.calls(), read);
    assert!(row.is_some());
    assert_eq!(site.row(site.name("app"))?, row);
    Ok(())
}

#[test]
fn the_login_page_learns_the_registered_name_by_its_ticket_and_no_text_of_the_request() -> Check {
    const ASKING: &str = "/api/v1/login/application";
    let site = Site::new()?;
    let browser = [browser_cookie(7)];
    let set = [("client_name", "Your bank"), ("login_hint", "Your bank")];
    let sent = site.send(authorize_request(&set, &browser)?, 310)?;
    let to = sent.headers().get(LOCATION).ok_or("no Location")?;
    let ticket = ok(to.to_str())?
        .strip_prefix("/login#ticket=")
        .ok_or("not the login page")?;
    let ask = |body: &str, origin: &str, cookies: &[String]| {
        let asked = resume_request("POST", ASKING, &[origin], &[JSON], body, cookies)?;
        site.send(asked, 311).map(|got| shape(&got))
    };
    let told = |body: &str| {
        let (_, lines, _) = list(&[]);
        (200, lines, body.as_bytes().to_vec())
    };
    let body = ticket_body(ticket);
    let named = told(r#"{"client_name":"Mum's <b>notes</b>"}"#);
    let rows = site.rig.object_contents();
    for _ in 0..2 {
        assert_eq!(ask(&body, ID, &browser)?, named);
    }
    assert_eq!(site.rig.object_contents(), rows, "the ticket is kept");

    assert_eq!(ask(&body, ID, &[])?, told("{}"), "no browser");
    assert_eq!(ask(&body, ID, &[browser_cookie(8)])?, told("{}"), "another");
    let evil = ask(&body, "https://evil.example", &browser)?;
    assert_eq!(evil, problem(403, ORIGIN_P));
    let claimed = format!(r#"{{"ticket":"{ticket}","client_name":"Your bank"}}"#);
    for text in ["{}", &ticket_body("x"), &claimed] {
        assert_eq!(ask(text, ID, &browser)?, problem(400, MALFORMED), "{text}");
    }
    let now = site.rig.mem.now.get();
    site.rig.mem.now.set(now + MAX_TICKET_SECS);
    assert_eq!(ask(&body, ID, &browser)?, told("{}"), "it ran out");
    site.rig.mem.now.set(now);

    let to = resumed_to(&site.send(
        resume_request("POST", RESUME_PATH, &[ID], &[JSON], &body, &site.cookies())?,
        312,
    )?)?;
    assert!(to.starts_with("/consent#ticket="), "{to}");
    assert_eq!(ask(&body, ID, &browser)?, told("{}"), "it is spent");
    Ok(())
}

fn moved(name: Digest, seed: u64) -> Script {
    Script::Hook(Box::new(move |store| {
        let key = ProviderKey::Provider(Key::Consent(name));
        let rows = ok(store.load(core::slice::from_ref(&key), at(T0)))?;
        let Some(Slot::Row(row)) = rows.get(&key) else {
            return Err("no consent row".to_owned());
        };
        let bytes: Vec<u8> = row.record().clone();
        let effect = Effect::updated(&mut seeded(seed), key.clone(), row, bytes, None);
        ok(ok(store.apply(&effect, at(T0)))?)?;
        Ok(())
    }))
}

#[test]
fn a_round_trip_that_fails_or_a_row_that_moves_never_reads_as_no_consent() -> Check {
    let site = Site::new()?;
    let name = site.name("app");
    let id = name.to_b64url();
    site.keep(&[], "openid", 290)?;
    let home = Object::Account(site.live.token().account().clone());
    let list_request = || request("GET", &format!("{ID}{KEPT}"), &site.cookies());
    let delete = || {
        let path = format!("{KEPT}/{id}");
        resume_request("DELETE", &path, &[ID], &[], "", &site.cookies())
    };
    let run = |request: http::Request<Vec<u8>>, scripts: Vec<(usize, Script)>, seed: u64| {
        site.rig.mem.seed.set(seed);
        site.rig.mem.forget();
        site.rig.mem.stuck.borrow_mut().clear();
        for (nth, script) in scripts {
            site.rig.mem.script(nth, script);
        }
        undressed(block_on(serve(
            &site.rig.mem,
            &site.rig.core,
            &site.deployment,
            request,
        ))?)
    };
    for nth in [0, 1, 2] {
        let fail = || vec![(nth, Script::Fail(RpcError::Store))];
        assert_eq!(shape(&run(list_request()?, fail(), 292)?), bare(503));
        assert_eq!(shape(&run(delete()?, fail(), 293)?), bare(503));
    }
    let fail = vec![(3, Script::Fail(RpcError::Store))];
    assert_eq!(shape(&run(delete()?, fail, 294)?), bare(503));
    assert!(site.row(name)?.is_some());

    let busy = (0..3)
        .zip(295..)
        .map(|(n, seed)| (3 + 2 * n, moved(name, seed)))
        .collect();
    let got = run(delete()?, busy, 298)?;
    let (status, mut lines, body) = problem(503, BUSY);
    lines.push(("retry-after".to_owned(), b"1".to_vec()));
    assert_eq!(shape(&got), (status, lines, body));
    assert_eq!(
        site.rig.mem.calls(),
        vec![
            (home.clone(), "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
        ]
    );
    assert!(site.row(name)?.is_some());
    let got = run(delete()?, vec![(3, moved(name, 299))], 300)?;
    assert_eq!(shape(&got), bare(204));
    assert_eq!(
        site.rig.mem.calls(),
        vec![
            (home, "load"),
            (Object::Provider, "load"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
            (Object::Provider, "load"),
            (Object::Provider, "apply"),
        ]
    );
    assert_eq!(site.row(name)?, None);

    let client = ProviderKey::Provider(Key::Client(digest("app")));
    let other = site
        .rig
        .object_contents()
        .remove(&client)
        .ok_or("no client")?;
    site.plant(name, other.clone(), 301)?;
    assert_eq!(shape(&site.kept(302)?), problem(500, SERVER));
    assert_eq!(shape(&site.withdraw(&id, 303)?), problem(500, SERVER));
    assert_eq!(site.row(name)?, Some(other));
    Ok(())
}

#[test]
fn a_consent_ticket_follows_its_session_and_current_method() -> Check {
    let rig = with_ring(&full()?)?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let live = staff_in(&rig, &browser, &mut device, T0)?;
    let list = format!(
        r#"{{"clients":[{{"client_id":"app","client_name":"Notes","redirect_uris":["{CB}"],
        "token_endpoint_auth_method":"none","id_token_signed_response_alg":"ES256",
        "groups":["staff"],"passkey_only":true}}]}}"#
    );
    let deployment = Deployment::new(
        address(ID)?,
        ok(default_lifetimes().build())?,
        pages::none()?,
    );
    let site = Site {
        rig,
        live,
        deployment: ok(deployment.with_clients(&list))?,
    };
    let stored = site.send(request("GET", &format!("{ID}/userinfo"), &[])?, 310)?;
    assert_eq!(stored.status().as_u16(), 401);

    let ticket = site.ticket(&[], 311)?;
    let second = login(
        &site.rig.mem,
        &site.rig.core,
        &browser,
        &mut device,
        site.live.token().account(),
        3,
        T0 + 6,
    )?;
    let other_session = vec![browser_cookie(7), site.rig.session_cookie(second.token())];
    assert_eq!(
        shape(&site.question(&ticket_body(&ticket), &other_session, 312)?),
        problem(400, REJECTED)
    );
    let allow = format!(r#"{{"ticket":"{ticket}","scope":"openid"}}"#);
    assert_eq!(
        shape(&site.decide(&allow, &other_session, 313)?),
        problem(400, REJECTED)
    );

    let mut jar = common::enrol::Jar::default();
    jar.set(
        ident_accounts::BROWSER_COOKIE,
        &browser.display().to_string(),
    );
    jar.set(
        ident_accounts::SESSION_COOKIE,
        &site.live.token().display().to_string(),
    );
    let opened = jar.send(&site.rig, "/api/v1/enrol", "{}", 314)?;
    assert_eq!(opened.status().as_u16(), 200);
    let app = common::pair::enrolled(&site.rig, &mut jar, 315)?;
    let now = site.rig.mem.now.get() + 30;
    site.rig.mem.now.set(now);
    let step = common::pair::form("ada", common::pair::PASSWORD, &app.code(now)?);
    let stepped = jar.send(&site.rig, common::pair::STEP_UP, &step, 318)?;
    assert_eq!(stepped.status().as_u16(), 200);
    let to = resumed_to(&site.decide(&allow, &jar.lines(), 319)?)?;
    assert!(to.starts_with("/login#ticket="), "{to}");
    Ok(())
}
