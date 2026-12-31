use crate::common;

use common::ring::{full, seeded_ring};
use common::setup::{JSON, OWN};
use common::site::Site;
use common::table::TABLE;
use common::{Check, Script, browser_cookie, ok, query, token_text};
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, USER_AGENT};
use http::{HeaderValue, Request, Response};
use ident_host::{API_PREFIX, Reached};
use serde::Deserialize;

const MARK: &str = "m4rked-secret";
const ADDRESS: &str = "203.0.113.77";
const EMAIL: &str = "ada@example.org";
const FORM: &str = "application/x-www-form-urlencoded";

#[derive(Deserialize)]
struct Problem {
    #[serde(rename = "type")]
    kind: String,
}

fn marked(
    method: &str,
    path: &str,
    media: &str,
    body: &str,
    cookies: &[String],
) -> Result<Request<Vec<u8>>, String> {
    let path = path.replace("{id}", MARK);
    let more = if path.contains('?') { '&' } else { '?' };
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{OWN}{path}{more}token={MARK}&email={EMAIL}"))
        .header(ORIGIN, OWN)
        .header(CONTENT_TYPE, media)
        .header(AUTHORIZATION, format!("Bearer {MARK}"))
        .header(USER_AGENT, MARK)
        .header("x-forwarded-for", ADDRESS)
        .header(COOKIE, format!("other={MARK}"));
    for line in cookies {
        builder = builder.header(COOKIE, line.as_str());
    }
    ok(builder.body(body.as_bytes().to_vec()))
}

fn secrets(site: &Site) -> Vec<String> {
    let context = site.first.context();
    vec![
        MARK.to_owned(),
        ADDRESS.to_owned(),
        EMAIL.to_owned(),
        token_text(7),
        context.account().to_string(),
        site.first.token().display().to_string(),
        site.second.token().display().to_string(),
    ]
}

fn found(text: &str, secrets: &[String]) -> bool {
    secrets.iter().any(|secret| text.contains(secret))
}

fn told(site: &Site, request: Request<Vec<u8>>, route: &str) -> Result<Response<Vec<u8>>, String> {
    let secrets = secrets(site);
    assert!(found(&request.uri().to_string(), &secrets), "{route}");
    site.rig.mem.client.set(ok(ADDRESS.parse())?);
    site.rig.mem.events.borrow_mut().clear();
    let got = site.send(request, 40)?;
    let problem = match serde_json::from_slice::<Problem>(got.body()) {
        Ok(problem) => format!("\"{}\"", problem.kind),
        Err(_) => "null".to_owned(),
    };
    let status = got.status().as_u16();
    let events = site.rig.mem.events.borrow().clone();
    let [event] = events.as_slice() else {
        return Err(format!("{route}: {events:?}"));
    };
    assert_eq!(
        event.line(),
        format!(r#"{{"route":"{route}","status":{status},"problem":{problem}}}"#)
    );
    for text in [event.line(), format!("{event:?}")] {
        assert!(!found(&text, &secrets), "{text}");
    }
    assert!(got.extensions().is_empty(), "{route}");
    Ok(got)
}

fn site() -> Result<Site, String> {
    let site = Site::new()?;
    seeded_ring(&site.rig.mem, &full()?)?;
    Ok(site)
}

#[test]
fn no_token_in_a_log_line() -> Check {
    let body = format!(
        r#"{{"token":"{MARK}","ticket":"{MARK}","email":"{EMAIL}","label":"{MARK}","password":"{MARK}"}}"#
    );
    for &(route, method, path) in TABLE {
        let name = format!("{method} {API_PREFIX}{path}");
        let at = format!("{API_PREFIX}{path}");
        let site = site()?;
        for signed_in in [false, true] {
            for body in [body.as_str(), "", "{}"] {
                let cookies = if signed_in {
                    site.cookies(&site.first)
                } else {
                    vec![format!("__Host-ident-session={MARK}")]
                };
                told(&site, marked(method, &at, JSON, body, &cookies)?, &name)?;
                let last = site.rig.mem.events.borrow().last().map(|e| e.reached());
                assert_eq!(last, Some(Reached::Api(route)));
            }
        }
    }

    let site = site()?;
    let own = site.cookies(&site.first);
    let account = format!("{API_PREFIX}/account");
    let got = told(
        &site,
        marked("GET", &account, JSON, "", &own)?,
        "GET /api/v1/account",
    )?;
    assert_eq!(got.status().as_u16(), 200);
    assert!(String::from_utf8_lossy(got.body()).contains(EMAIL));

    let authorize = format!("/authorize?{}", query(&[("state", MARK)])?);
    let browser = [browser_cookie(7)];
    for (method, path, route, status) in [
        ("GET", "/login", "GET /login", 200),
        ("GET", "/recover", "GET /recover", 501),
        ("GET", "/health", "GET /health", 200),
        ("GET", "/health/backup", "GET /health/backup", 404),
        ("GET", "/ui/0123456789abcdef/base.css", "asset", 200),
        ("POST", "/ui/0123456789abcdef/base.css", "asset", 405),
        ("POST", "/login/resume", "POST /login/resume", 400),
        ("PUT", "/login/resume", "method", 405),
        ("GET", "/api/v1/{id}", "missing", 404),
        ("GET", "/{id}", "provider not-found", 404),
        ("GET", "/jwks.json", "provider jwks", 200),
        (
            "GET",
            "/.well-known/openid-configuration",
            "provider metadata",
            200,
        ),
        ("GET", "/userinfo", "provider userinfo", 401),
    ] {
        let got = told(&site, marked(method, path, JSON, &body, &browser)?, route)?;
        assert_eq!(got.status().as_u16(), status, "{method} {path}");
    }
    let request = marked("GET", &authorize, JSON, "", &browser)?;
    let got = told(&site, request, "provider authorize")?;
    let page = got.headers().get(LOCATION).map(HeaderValue::as_bytes);
    assert!(page.is_some_and(|page| page.starts_with(b"/login#ticket=")));

    let form = format!("grant_type=authorization_code&code={MARK}&client_secret={MARK}");
    let token = marked("POST", "/token", FORM, &form, &[])?;
    assert_eq!(told(&site, token, "provider token")?.status().as_u16(), 401);
    Ok(())
}

#[test]
fn an_event_of_a_failure_holds_no_text_of_it() -> Check {
    let site = site()?;
    let own = site.cookies(&site.first);
    let account = format!("{API_PREFIX}/account");
    site.rig.mem.forget();
    let reply = Script::Reply(MARK.as_bytes().to_vec());
    site.rig.mem.script(0, reply);
    let request = marked("GET", &account, JSON, "", &own)?;
    let got = told(&site, request, "GET /api/v1/account")?;
    assert_eq!(got.status().as_u16(), 503);

    site.rig.mem.room.set(Some(0));
    let request = marked("GET", &account, JSON, "", &own)?;
    let got = told(&site, request, "GET /api/v1/account")?;
    assert_eq!(got.status().as_u16(), 429);

    site.rig.mem.room.set(None);
    let reply = Script::Reply(MARK.as_bytes().to_vec());
    site.rig.mem.script(0, reply);
    let request = marked("GET", "/jwks.json", JSON, "", &[])?;
    let got = told(&site, request, "provider jwks")?;
    assert_eq!(got.status().as_u16(), 503);
    Ok(())
}
