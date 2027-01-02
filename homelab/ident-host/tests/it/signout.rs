use crate::common;

use common::answer::location;
use common::passkey::{Authenticator, run, staff_in};
use common::ring::{full, signed, with_ring};
use common::site::json;
use common::{
    CB, Check, Rig, Script, T0, address, bare, block_on, browser_cookie, ok, pages, problem,
    request, resume_request, set_cookie, shape, undressed,
};
use http::header::{LOCATION, SET_COOKIE};
use http::{Request, Response};
use ident_accounts::{BrowserToken, LoggedIn, Visit};
use ident_base::{Digest, Rows, SecretBytes};
use ident_host::{Deployment, LimitName, Object, ProviderKey, RpcError, default_lifetimes, serve};
use ident_oidc_provider::{Key, MAX_TARGET};
use ident_testkit::seeded;

const ID: &str = "https://example.org";
const JSON: &str = "application/json";
const CONFIRM: &str = "/api/v1/sign-out";
const QUESTION: &str = "/api/v1/sign-out/question";
const OUT: &str = "https://app.example.org/out";
const CLEARED: &str = "__Host-ident=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0";
const KEPT: &str = r#"{"signed_out":false}"#;
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const ORIGIN_P: &str = r#"{"type":"https://ident.rs/problem/origin","title":"The request came from another origin","status":403}"#;

const SERVER: &str =
    r#"{"type":"https://ident.rs/problem/server","title":"Server error","status":500}"#;
const INVALID: &str = "<main><h1>Sign-out cannot go on</h1><p>An application asked to sign you out in a way that this service does not accept, so you were not signed out.</p><p>If this page comes back, tell the person who runs the application.</p><p><a href=\"/\">Go to your services</a></p></main></body></html>";
const RING_AND_LIST: [(Object, &str); 3] = [const { (Object::Provider, "load") }; 3];

fn deployment() -> Result<Deployment, String> {
    let made = Deployment::new(
        address(ID)?,
        ok(default_lifetimes().build())?,
        pages::none()?,
    );
    ok(made.with_clients(&format!(
        r#"{{"clients":[{{"client_id":"app","client_name":"The notes","redirect_uris":["{CB}"],"post_logout_redirect_uris":["{OUT}"],
        "token_endpoint_auth_method":"none","id_token_signed_response_alg":"ES256","groups":["staff"]}}]}}"#
    )))
}

struct Site {
    rig: Rig,
    live: LoggedIn,
    deployment: Deployment,
    hint: String,
}

impl Site {
    fn new() -> Result<Self, String> {
        let rig = with_ring(&full()?)?;
        let live = staff_in(
            &rig,
            &BrowserToken::generate(&mut seeded(7)),
            &mut Authenticator::new(),
            T0,
        )?;
        let hint = signed(
            1,
            &format!(
                r#"{{"iss":"{ID}","sub":"{}","aud":"app","exp":1000,"iat":900,"sid":"{}"}}"#,
                live.context().account(),
                live.context().session()
            ),
        )?;
        let site = Self {
            rig,
            live,
            deployment: deployment()?,
            hint,
        };
        site.send(request("GET", &format!("{ID}/userinfo"), &[])?)?;
        Ok(site)
    }

    fn cookies(&self) -> Vec<String> {
        vec![
            browser_cookie(7),
            self.rig.session_cookie(self.live.token()),
        ]
    }

    fn send(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
        self.rig.mem.forget();
        undressed(block_on(serve(
            &self.rig.mem,
            &self.rig.core,
            &self.deployment,
            request,
        ))?)
    }

    fn get(&self, fields: &str, cookies: &[String]) -> Result<Response<Vec<u8>>, String> {
        self.send(request(
            "GET",
            &format!("{ID}/end_session?{fields}"),
            cookies,
        )?)
    }

    fn form(&self, fields: &str, cookies: &[String]) -> Result<Response<Vec<u8>>, String> {
        let origin = ["https://app.example.org"];
        let types = ["application/x-www-form-urlencoded"];
        self.send(resume_request(
            "POST",
            "/end_session",
            &origin,
            &types,
            fields,
            cookies,
        )?)
    }

    fn confirm(&self, body: &str, cookies: &[String]) -> Result<Response<Vec<u8>>, String> {
        self.send(resume_request(
            "POST",
            CONFIRM,
            &[ID],
            &[JSON],
            body,
            cookies,
        )?)
    }

    fn question(&self, body: &str, cookies: &[String]) -> Result<Response<Vec<u8>>, String> {
        self.send(resume_request(
            "POST",
            QUESTION,
            &[ID],
            &[JSON],
            body,
            cookies,
        )?)
    }

    fn alive(&self) -> Result<bool, String> {
        let step = self.rig.core.visit(self.live.token(), self.rig.mem.clock());
        match run(&self.rig.mem, step, &mut seeded(5))? {
            Visit::Session(_) => Ok(true),
            Visit::Anonymous => Ok(false),
            other => Err(format!("{other:?}")),
        }
    }
}

fn asked(got: &Response<Vec<u8>>) -> Result<&str, String> {
    let to = location(got)?;
    let mut want = bare(303);
    want.1.push(("location".to_owned(), to.as_bytes().to_vec()));
    assert_eq!(shape(got), want);
    Ok(to)
}

fn member(to: &str, name: &str) -> Result<String, String> {
    let (page, fragment) = to.split_once('#').ok_or("no fragment")?;
    assert_eq!(page, "/sign-out");
    let value = fragment
        .split('&')
        .filter_map(|member| member.split_once('='))
        .find_map(|(found, value)| (found == name).then_some(value))
        .ok_or_else(|| format!("no {name}"))?;
    let mut parts = value.split('%');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (digits, rest) = part.split_at_checked(2).ok_or("a cut escape")?;
        out.push(char::from(ok(u8::from_str_radix(digits, 16))?));
        out.push_str(rest);
    }
    Ok(out)
}

fn said(fields: &str, confirm: bool) -> String {
    format!(r#"{{"request":"{fields}","confirm":{confirm}}}"#)
}

fn ended(got: &Response<Vec<u8>>, to: Option<&str>) -> Check {
    let body = match to {
        Some(to) => format!(r#"{{"signed_out":true,"location":"{to}"}}"#),
        None => r#"{"signed_out":true}"#.to_owned(),
    };
    let mut want = json(body);
    want.1
        .push(("set-cookie".to_owned(), CLEARED.as_bytes().to_vec()));
    assert_eq!(shape(got), want);
    Ok(())
}

#[test]
fn a_hinted_sign_out_ends_the_session_and_returns_only_to_a_registered_address() -> Check {
    for (post, back, want) in [
        (false, OUT, Some("https://app.example.org/out?state=a%2Fb")),
        (true, OUT, Some("https://app.example.org/out?state=a%2Fb")),
        (false, "https://evil.example/out", None),
        (true, "https://app.example.org/out/", None),
    ] {
        let site = Site::new()?;
        let fields = format!(
            "id_token_hint={}&post_logout_redirect_uri={back}&state=a%2Fb",
            site.hint
        );
        let got = if post {
            site.form(&fields, &site.cookies())?
        } else {
            site.get(&fields, &site.cookies())?
        };
        assert_eq!(set_cookie(&got)?, CLEARED);
        assert!(!site.alive()?);
        assert_eq!(got.status().as_u16(), 303);
        assert_eq!(location(&got)?, want.unwrap_or("/login?out"));
        assert_eq!(got.body(), b"");
    }
    Ok(())
}

#[test]
fn a_sign_out_that_is_not_written_sends_no_redirect_and_keeps_the_cookie() -> Check {
    let site = Site::new()?;
    let fields = format!("id_token_hint={}&post_logout_redirect_uri={OUT}", site.hint);
    let yes = said(
        &format!("post_logout_redirect_uri={OUT}&client_id=app"),
        true,
    );
    let send = |route: bool| {
        if route {
            site.confirm(&yes, &site.cookies())
        } else {
            site.get(&fields, &site.cookies())
        }
    };
    for route in [false, true] {
        for nth in 0..9 {
            site.rig.mem.stuck.borrow_mut().clear();
            site.rig.mem.script(nth, Script::Fail(RpcError::Store));
            let got = send(route)?;
            assert_eq!(shape(&got), bare(503), "{route} {nth}");
            assert!(site.alive()?, "{route} {nth}");
        }
    }
    site.rig.mem.stuck.borrow_mut().clear();
    let got = send(true)?;
    let home = Object::Account(site.live.context().account().clone());
    let calls = site.rig.mem.calls();
    assert_eq!(calls.len(), 9, "{calls:?}");
    assert_eq!(calls.last(), Some(&(home, "apply")));
    ended(&got, Some(OUT))
}

#[test]
fn a_sign_out_without_proof_is_asked_on_the_page_and_a_no_keeps_the_session() -> Check {
    let site = Site::new()?;
    let fields = format!("client_id=app&post_logout_redirect_uri={OUT}&state=s+1%26client_id%3Dx");
    let home = Object::Account(site.live.context().account().clone());
    let kept = || {
        (
            site.rig.object_contents(),
            site.rig.mem.core_contents(&home),
        )
    };
    let before = kept();
    site.rig.mem.room.set(Some(usize::MAX));
    site.rig.mem.counted.borrow_mut().clear();
    let got = site.get(&fields, &site.cookies())?;
    assert!(kept() == before);
    assert_eq!(*site.rig.mem.counted.borrow(), []);
    let to = asked(&got)?;
    assert!(!to.contains("&client_id="), "{to}");
    assert!(!to.contains("&client_name="), "{to}");
    let carried = member(to, "request")?;
    assert_eq!(
        carried,
        "client_id=app&post_logout_redirect_uri=https%3A%2F%2Fapp.example.org%2Fout&state=s+1%26client_id%3Dx"
    );
    let told = site.question(&format!(r#"{{"request":"{carried}"}}"#), &site.cookies())?;
    assert_eq!(
        shape(&told),
        json(r#"{"client_id":"app","client_name":"The notes"}"#.to_owned())
    );
    assert!(site.alive()?);

    let unknown = site.question(r#"{"request":"client_id=stranger"}"#, &site.cookies())?;
    assert_eq!(shape(&unknown), json("{}".to_owned()));
    let differ = site.question(
        &format!(
            r#"{{"request":"id_token_hint={}&client_id=other"}}"#,
            site.hint
        ),
        &site.cookies(),
    )?;
    assert_eq!(shape(&differ), problem(400, REJECTED));
    assert!(site.alive()?);

    let no = site.confirm(&said(&carried, false), &site.cookies())?;
    assert_eq!(shape(&no), json(KEPT.to_owned()));
    assert_eq!(site.rig.mem.calls(), RING_AND_LIST);
    assert!(site.alive()?);

    let to = format!("{OUT}?state=s%201%26client_id%3Dx");
    for cookies in [site.cookies(), site.cookies(), Vec::new()] {
        ended(&site.confirm(&said(&carried, true), &cookies)?, Some(&to))?;
        assert!(!site.alive()?);
    }

    let nobody = site.get("", &[])?;
    assert_eq!(location(&nobody)?, "/sign-out#request=");
    ended(&site.confirm(&said("", true), &[])?, None)
}

#[test]
fn a_post_from_another_site_comes_without_the_cookie_and_is_asked() -> Check {
    let site = Site::new()?;
    let fields = format!("id_token_hint={}&post_logout_redirect_uri={OUT}", site.hint);
    let got = site.form(&fields, &[])?;
    let to = asked(&got)?;
    assert!(!to.contains("&client_id="), "{to}");
    assert!(site.alive()?);
    let carried = member(to, "request")?;
    let told = site.question(&format!(r#"{{"request":"{carried}"}}"#), &site.cookies())?;
    assert_eq!(
        shape(&told),
        json(r#"{"client_id":"app","client_name":"The notes"}"#.to_owned())
    );
    assert!(
        site.alive()?,
        "inspecting a hinted sign-out keeps the session"
    );
    let yes = site.confirm(&said(&carried, true), &site.cookies())?;
    ended(&yes, Some(OUT))?;
    assert!(!site.alive()?);
    let again = site.get(&fields, &site.cookies())?;
    assert!(location(&again)?.starts_with("/sign-out#request="));
    Ok(())
}

#[test]
fn a_post_longer_than_an_address_signs_out_only_with_the_cookie() -> Check {
    let site = Site::new()?;
    let fields = format!(
        "id_token_hint={}&post_logout_redirect_uri={OUT}&x={}",
        site.hint,
        "a".repeat(MAX_TARGET)
    );
    let past = site.form(&fields, &[])?;
    assert_eq!(past.status().as_u16(), 414);
    assert!(site.alive()?);
    let own = site.form(&fields, &site.cookies())?;
    assert_eq!(location(&own)?, OUT);
    assert!(!site.alive()?);
    Ok(())
}

#[test]
fn an_answer_that_is_refused_keeps_the_session() -> Check {
    let site = Site::new()?;
    let yes = said("client_id=app", true);
    let long = said(&"a".repeat(MAX_TARGET + 1), true);
    let differ = said(
        &format!("id_token_hint={}&client_id=other", site.hint),
        true,
    );
    let late = format!(" {yes}");
    let foreign = ["https://evil.example"];
    for (origins, types, body, want) in [
        (
            &foreign[..],
            &[JSON][..],
            yes.as_str(),
            problem(403, ORIGIN_P),
        ),
        (&[], &[JSON], &yes, problem(403, ORIGIN_P)),
        (&[ID], &[JSON], "{}", problem(400, MALFORMED)),
        (&[ID], &[JSON], &late, problem(400, MALFORMED)),
        (&[ID], &[JSON], r#"{"request":""}"#, problem(400, MALFORMED)),
        (
            &[ID],
            &[JSON],
            r#"["client_id=app",true]"#,
            problem(400, MALFORMED),
        ),
        (
            &[ID],
            &[JSON],
            r#"{"request":"","confirm":true,"x":1}"#,
            problem(400, MALFORMED),
        ),
        (&[ID], &[JSON], &long, problem(400, MALFORMED)),
        (&[ID], &[JSON], &differ, problem(400, REJECTED)),
    ] {
        let sent = resume_request("POST", CONFIRM, origins, types, body, &site.cookies())?;
        assert_eq!(shape(&site.send(sent)?), want, "{body}");
        if want == problem(400, MALFORMED) {
            assert_eq!(site.rig.mem.calls(), RING_AND_LIST, "{body}");
        }
        assert!(site.alive()?, "{body}");
    }
    let sent = resume_request(
        "POST",
        CONFIRM,
        &[ID],
        &["text/plain"],
        &yes,
        &site.cookies(),
    )?;
    assert_eq!(site.send(sent)?.status().as_u16(), 415);
    let refused = site.get(
        &format!("id_token_hint={}&client_id=other", site.hint),
        &site.cookies(),
    )?;
    assert_eq!(refused.status().as_u16(), 400);
    assert_eq!(refused.headers().get(SET_COOKIE), None);
    let page = String::from_utf8_lossy(refused.body());
    assert!(page.ends_with(INVALID), "{page}");
    assert!(site.alive()?);
    let most = MAX_TARGET - "/end_session?x=".len();
    let fits = site.form(&format!("x={}", "a".repeat(most)), &[])?;
    assert_eq!(fits.status().as_u16(), 303);
    let past = site.form(&format!("x={}", "a".repeat(most + 1)), &[])?;
    assert_eq!(past.status().as_u16(), 414);
    assert_eq!(past.headers().get(LOCATION), None);
    Ok(())
}

#[test]
fn a_client_that_cannot_be_read_is_a_server_problem_and_keeps_the_session() -> Check {
    let site = Site::new()?;
    let name: Digest = SecretBytes::new(b"app".to_vec()).digest();
    let client = ProviderKey::Provider(Key::Client(name));
    assert!(site.rig.object_contents().contains_key(&client));
    let mut rows = Rows::<ProviderKey, Vec<u8>>::new();
    rows.corrupt(client);
    let nth = RING_AND_LIST.len() + 1;
    site.rig
        .mem
        .script(nth, Script::Reply(ok(rows.to_frame())?));
    let got = site.confirm(&said("client_id=app", true), &site.cookies())?;
    assert_eq!(shape(&got), problem(500, SERVER));
    assert_eq!(site.rig.mem.calls().len(), nth + 1);
    assert!(site.alive()?);
    Ok(())
}

#[test]
fn the_endpoint_is_named_and_counted_against_a_limit_of_its_own() -> Check {
    let site = Site::new()?;
    let document = format!("{ID}/.well-known/openid-configuration");
    let named = r#""end_session_endpoint":"https://example.org/end_session""#;
    let yes = said("client_id=app", true);
    let got = site.send(request("GET", &document, &[])?)?;
    assert!(String::from_utf8_lossy(got.body()).contains(named));

    site.rig.mem.room.set(Some(0));
    for (route, limit) in [(false, LimitName::EndSession), (true, LimitName::Account)] {
        site.rig.mem.asked.borrow_mut().clear();
        let got = if route {
            site.confirm(&yes, &site.cookies())?
        } else {
            site.get("client_id=app", &site.cookies())?
        };
        assert_eq!(got.status().as_u16(), 429, "{route}");
        let asked = site.rig.mem.asked.borrow();
        let limits: Vec<LimitName> = asked.iter().map(|(limit, ..)| *limit).collect();
        assert_eq!(limits, [limit], "{route}");
    }
    assert!(site.alive()?);
    Ok(())
}
