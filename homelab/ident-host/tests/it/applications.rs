use crate::common;
use crate::token;

use common::enrol::Jar;
use common::pair;
use common::passkey::started;
use common::{
    CB, Check, Script, T0, address, at, authorize_request, block_on, browser_cookie, digest,
    interop, ok, problem, request, resume_request, resumed_to, shape,
};
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use http::{Request, Response};
use ident_accounts::BrowserToken;
use ident_base::{Digest, Effect, Row, Slot, Store, b64url_encode};
use ident_host::{
    Application, ApplicationEntry, ApplicationError, Applications, Asked, ClientsError, Deployment,
    EntryError, EntryRefusal, MAX_APPLICATIONS, MAX_LISTED, ProviderKey, RESUME_PATH, ROTATE_SECS,
    RebuildError, Rebuilt, RpcError, Run, rebuild_applications, run_schedule,
};
use ident_oidc_provider::{ClientSecret, EMERGENCY_LEAD_SECS, Key, KeyPurpose, TokenAlg};
use ident_testkit::{MemStore, form, seeded};
use token::{
    BROWSER, ID, INVALID_GRANT, Registered, SECRET, Site, code_in, entry_of, json, list_of,
    listing, tokens, userinfo,
};

const API: &str = "https://api.example.org";
const NONE: &str = r#"{"clients":[]}"#;
const INVALID_CLIENT: &[u8] = br#"{"error":"invalid_client"}"#;
pub(crate) const PASSKEY_ONLY: &str =
    r#","preauthorized":true,"refresh":true,"groups":["staff"],"passkey_only":true"#;
const WANTED: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Use a passkey to continue","status":403,"reason":"passkey","detail":"This application takes a passkey only."}"#;
const TRUSTED: &str = r#","preauthorized":true,"refresh":true,"groups":["staff"]"#;

type Changed<T> = Result<T, ApplicationError>;

pub(crate) fn text(id: &str, more: &str) -> String {
    format!(
        r#"{{"client_id":"{id}","redirect_uris":["{CB}"],"token_endpoint_auth_method":"client_secret_basic",
        "id_token_signed_response_alg":"ES256"{more}}}"#
    )
}

fn entry(text: &str) -> Result<ApplicationEntry, String> {
    ok(serde_json::from_str(text))
}

pub(crate) struct Home {
    pub(crate) site: Site,
    pub(crate) list: Deployment,
}

impl Home {
    pub(crate) fn new() -> Result<Self, String> {
        let (site, list) = (Site::new()?, listing(NONE)?);
        let home = Self { site, list };
        let stray = ProviderKey::Provider(Key::Client(digest("app")));
        let effect = Effect::consumed(&mut seeded(1), stray);
        ok(ok(home
            .site
            .rig
            .mem
            .store
            .borrow_mut()
            .apply(&effect, at(T0)))?)?;
        Ok(home)
    }

    fn on<T>(
        &self,
        act: impl AsyncFnOnce(
            &Applications<
                '_,
                common::Keyed<&common::Mem, &ident_host::SoftCustody, ident_host::SoftCustody>,
            >,
            Option<u64>,
        ) -> Changed<T>,
    ) -> Result<Changed<T>, String> {
        self.send(&userinfo(None)?)?;
        self.site.rig.mem.seed.set(self.site.seed());
        let shell = self.site.shell();
        block_on(async {
            let open = Applications::open(&shell, &self.list).await?;
            let (version, ..) = open.all().await?;
            act(&open, version).await
        })
    }

    fn all(&self) -> Result<Vec<Application>, String> {
        ok(self.on(async |open, _| Ok(open.all().await?.1))?)
    }

    fn try_add(&self, text: &str) -> Result<Changed<Option<ClientSecret>>, String> {
        let entry = entry(text)?;
        self.on(async |open, version| open.add(version, entry).await)
    }

    pub(crate) fn add(&self, id: &str, more: &str) -> Result<String, String> {
        let secret = ok(self.try_add(&text(id, more))?)?;
        Ok(secret.ok_or("no secret")?.to_text())
    }

    fn try_replace(&self, text: &str) -> Result<Changed<Option<ClientSecret>>, String> {
        let entry = entry(text)?;
        self.on(async |open, version| open.replace(version.unwrap_or_default(), entry).await)
    }

    fn remove(&self, id: &str) -> Result<Changed<Option<ApplicationEntry>>, String> {
        self.on(async |open, version| open.remove(version.unwrap_or_default(), &digest(id)).await)
    }

    pub(crate) fn cookies(&self) -> [String; 2] {
        let session = self.site.rig.session_cookie(self.site.live.token());
        [browser_cookie(BROWSER), session]
    }

    pub(crate) fn send(&self, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
        self.site.send_to(&self.list, request, self.site.seed())
    }

    fn asked(&self, id: &str, cookies: &[String]) -> Result<Response<Vec<u8>>, String> {
        self.send(&authorize_request(&[("client_id", id)], cookies)?)
    }

    pub(crate) fn enters(&self, id: &str) -> Result<String, String> {
        place(&self.asked(id, &self.cookies())?)
    }

    fn ticket(&self, id: &str) -> Result<String, String> {
        let to = place(&self.asked(id, &self.cookies()[..1])?)?;
        let ticket = to.strip_prefix("/login#ticket=").ok_or("no login")?;
        Ok(ticket.to_owned())
    }

    fn post(&self, path: &str, body: &str) -> Result<Response<Vec<u8>>, String> {
        let types = ["application/json"];
        self.send(&resume_request(
            "POST",
            path,
            &[ID],
            &types,
            body,
            &self.cookies(),
        )?)
    }

    fn by_password(&self, seed: u64) -> Result<(BrowserToken, Jar), String> {
        let browser = BrowserToken::generate(&mut seeded(BROWSER));
        let jar = pair::by_password(&self.site.rig, &self.site.live, &browser, seed)?;
        Ok((browser, jar))
    }

    fn prove(&self, browser: &BrowserToken, jar: &mut Jar) -> Check {
        let (rig, account) = (&self.site.rig, &self.site.account);
        let challenge = started(&rig.mem, &rig.core, browser, 9, rig.mem.now.get())?;
        let passkey = self.site.device.borrow_mut().assert(&challenge, account);
        let proven = jar.send(rig, "/api/v1/step-up/passkey", &passkey.body(), 410)?;
        assert!(proven.status().is_success(), "{}", proven.status());
        Ok(())
    }

    fn post_as(&self, path: &str, body: &str, jar: &Jar) -> Result<Response<Vec<u8>>, String> {
        let types = ["application/json"];
        let asked = resume_request("POST", path, &[ID], &types, body, &jar.lines())?;
        self.send(&asked)
    }

    fn resume(&self, ticket: &str) -> Result<Response<Vec<u8>>, String> {
        self.post(RESUME_PATH, &format!(r#"{{"ticket":"{ticket}"}}"#))
    }

    fn redeem(&mut self, secret: &str, code: &str) -> Result<Response<Vec<u8>>, String> {
        self.site.clients.retain(|client| client.id != "app");
        self.site.clients.push(Registered {
            id: "app",
            key: Key::Client(digest("app")),
            secret: secret.to_owned(),
        });
        self.send(&self.site.redeem("app", code)?)
    }

    fn refresh(&self, secret: &str, token: &str) -> Result<Response<Vec<u8>>, String> {
        let body = format!("grant_type=refresh_token&refresh_token={token}");
        self.send(&ok(Request::builder()
            .method("POST")
            .uri(format!("{ID}/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, form::basic("app", secret))
            .body(body.into_bytes()))?)
    }

    pub(crate) fn row(&self, key: &ProviderKey) -> Option<Vec<u8>> {
        self.site.rig.object_contents().remove(key)
    }

    pub(crate) fn overwrite(&self, key: &ProviderKey, bytes: Vec<u8>) -> Check {
        let mut store = self.site.rig.mem.store.borrow_mut();
        let now = self.site.rig.mem.clock();
        let rows = ok(store.load(core::slice::from_ref(key), now))?;
        let Some(Slot::Row(row)) = rows.get(key) else {
            return Err("no row".to_owned());
        };
        let seen = Row::new((), row.version());
        let mut e = seeded(self.site.seed());
        let effect = Effect::updated(&mut e, key.clone(), &seen, bytes, None);
        ok(ok(store.apply(&effect, now))?)?;
        Ok(())
    }

    fn consents(&self) -> Result<Vec<(String, String)>, String> {
        #[derive(serde::Deserialize)]
        struct Listed {
            consents: Vec<One>,
        }
        #[derive(serde::Deserialize)]
        struct One {
            id: String,
            client_id: String,
        }
        let path = format!("{ID}/api/v1/account/consents");
        let got = self.send(&request("GET", &path, &self.cookies())?)?;
        assert_eq!(got.status().as_u16(), 200);
        let listed: Listed = ok(serde_json::from_slice(got.body()))?;
        let consents = listed.consents.into_iter();
        Ok(consents.map(|one| (one.client_id, one.id)).collect())
    }

    fn staying(&self, id: &str) -> Result<String, String> {
        let set = [("client_id", id), ("scope", "openid offline_access")];
        code_in(&self.send(&authorize_request(&set, &self.cookies())?)?)
    }

    fn consent(&self, id: &str, scope: &str) -> Result<String, String> {
        let set = [("client_id", id), ("scope", scope)];
        let to = place(&self.send(&authorize_request(&set, &self.cookies())?)?)?;
        let ticket = to
            .strip_prefix("/consent#ticket=")
            .and_then(|rest| rest.split('&').next())
            .ok_or_else(|| format!("no consent page: {to}"))?;
        let body = format!(r#"{{"ticket":"{ticket}","scope":"{scope}","remember":true}}"#);
        let to = resumed_to(&self.post("/api/v1/consent", &body)?)?;
        let code = to
            .split(['?', '&'])
            .find_map(|part| part.strip_prefix("code="));
        code.map(str::to_owned).ok_or(to.clone())
    }

    fn question(&self, to: &str) -> Result<String, String> {
        let ticket = to
            .strip_prefix("/consent#ticket=")
            .filter(|ticket| !ticket.contains('&'))
            .ok_or_else(|| format!("no consent page: {to}"))?;
        let got = self.post("/api/v1/consent/question", &common::ticket_body(ticket))?;
        if got.status().as_u16() != 200 {
            return Err(format!(
                "question failed {}: {}",
                got.status(),
                String::from_utf8_lossy(got.body())
            ));
        }
        Ok(String::from_utf8_lossy(got.body()).into_owned())
    }

    fn withdraw(&self, id: &str) -> Result<u16, String> {
        let path = format!("/api/v1/account/consents/{id}");
        let asked = resume_request("DELETE", &path, &[ID], &[], "", &self.cookies())?;
        Ok(self.send(&asked)?.status().as_u16())
    }
}

fn place(got: &Response<Vec<u8>>) -> Result<String, String> {
    match got.headers().get(LOCATION) {
        Some(to) => Ok(ok(to.to_str())?.to_owned()),
        None => Ok(got.status().as_u16().to_string()),
    }
}

pub(crate) fn told(home: &Home, to: &str) -> bool {
    told_of(home, to, "app")
}

fn told_of(home: &Home, to: &str, id: &str) -> bool {
    home.question(to).is_ok_and(|body| {
        body.contains(&format!(r#""client_id":"{id}""#)) && !body.contains(r#""scope""#)
    })
}

fn at_member(member: &'static str, why: EntryError) -> ApplicationError {
    ApplicationError::Entry(EntryRefusal { member, why })
}

#[test]
fn an_application_lets_in_nobody_until_it_names_a_group_of_theirs() -> Check {
    for more in ["", r#","groups":[]"#] {
        let home = Home::new()?;
        let ask = format!(r#"{more},"preauthorized":true"#);
        home.add("app", &ask)?;
        let to = home.enters("app")?;
        assert!(told(&home, &to), "the administrator enters: {to}");
        let ticket = home.ticket("app")?;
        assert!(told(&home, &resumed_to(&home.resume(&ticket)?)?));

        ok(home.try_replace(&text("app", r#","preauthorized":true,"groups":["ops"]"#))?)?;
        assert!(told(&home, &home.enters("app")?));
        ok(home.try_replace(&text("app", TRUSTED))?)?;
        code_in(&home.asked("app", &home.cookies())?)?;
        ok(home.try_replace(&text("app", &ask))?)?;
        assert!(told(&home, &home.enters("app")?));
    }
    let mut home = Home::new()?;
    let own = entry_of("own");
    for (groups, enters) in [
        ("", false),
        (r#","groups":[]"#, false),
        (r#","groups":["ops"]"#, false),
        (r#","groups":["staff"]"#, true),
    ] {
        let own = own.replace(r#","groups":["staff"]"#, groups);
        home.list = listing(&format!(r#"{{"clients":[{own}]}}"#))?;
        assert_eq!(
            told_of(&home, &home.enters("own")?, "own"),
            !enters,
            "{groups}"
        );
    }
    for groups in ["null", r#""staff""#, "true", "{}"] {
        let read = entry(&text("app", &format!(r#","groups":{groups}"#)));
        let why = read.err().unwrap_or_default();
        assert!(why.contains("did not match any variant"), "{groups}: {why}");
    }
    let open = home.try_add(&text("app", r#","groups":"everybody""#))?;
    let refused = at_member("groups", EntryError::Everybody);
    assert_eq!(open.err(), Some(refused));
    Ok(())
}

#[test]
fn a_change_of_the_groups_holds_at_each_step_of_a_sign_in_that_began_before() -> Check {
    let mut home = Home::new()?;
    let secret = home.add("app", TRUSTED)?;
    let spent = home.staying("app")?;
    let code = code_in(&home.asked("app", &home.cookies())?)?;
    let issued = tokens(&home.redeem(&secret, &spent)?)?;
    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    let renewed = tokens(&home.refresh(&secret, &refresh)?)?;
    let refresh = renewed.refresh_token.ok_or("no refresh token")?;
    let ticket = home.ticket("app")?;

    ok(home.try_replace(&text("app", r#","preauthorized":true,"refresh":true"#))?)?;
    assert!(told(&home, &home.enters("app")?));
    assert!(told(&home, &resumed_to(&home.resume(&ticket)?)?));
    let refused = json(400, INVALID_GRANT);
    assert_eq!(shape(&home.redeem(&secret, &code)?), refused);
    assert_eq!(shape(&home.refresh(&secret, &refresh)?), refused);
    Ok(())
}

#[test]
fn a_resume_for_an_application_costs_ten_round_trips_and_one_for_the_sessions_last_use() -> Check {
    let home = Home::new()?;
    home.add("app", TRUSTED)?;
    for (since, trips) in [(5, 10), (3_601, 11)] {
        home.site.rig.mem.now.set(T0 + since);
        let ticket = home.ticket("app")?;
        home.site.rig.mem.forget();
        let to = resumed_to(&home.resume(&ticket)?)?;
        assert!(to.starts_with(&format!("{CB}?code=")), "{to}");
        assert_eq!(home.site.rig.mem.calls().len(), trips);
    }
    Ok(())
}

#[test]
fn an_application_added_under_the_id_of_a_removed_one_inherits_nothing() -> Check {
    let mut home = Home::new()?;
    let first = home.add("app", TRUSTED)?;
    let spent = home.staying("app")?;
    let code = code_in(&home.asked("app", &home.cookies())?)?;
    let issued = tokens(&home.redeem(&first, &spent)?)?;
    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    let access = userinfo(Some(&issued.access_token))?;
    let ticket = home.ticket("app")?;
    assert_eq!(home.send(&access)?.status().as_u16(), 200);

    let removed = ok(home.remove("app")?)?;
    assert_eq!(removed, Some(entry(&text("app", TRUSTED))?));
    assert_eq!(home.enters("app")?, "400");
    assert_eq!(home.send(&access)?.status().as_u16(), 401);
    let gone = home.redeem(&first, &code)?;
    assert_eq!(
        (gone.status().as_u16(), &gone.body()[..]),
        (401, INVALID_CLIENT)
    );
    let gone = home.refresh(&first, &refresh)?;
    assert_eq!(
        (gone.status().as_u16(), &gone.body()[..]),
        (401, INVALID_CLIENT)
    );
    assert!(home.all()?.is_empty());

    let second = home.add("app", TRUSTED)?;
    assert_ne!(first, second);
    assert_eq!(home.redeem(&first, &code)?.status().as_u16(), 401);
    let refused = json(400, INVALID_GRANT);
    assert_eq!(shape(&home.redeem(&second, &code)?), refused);
    assert_eq!(shape(&home.refresh(&second, &refresh)?), refused);
    assert_eq!(home.send(&access)?.status().as_u16(), 401);
    assert_eq!(home.resume(&ticket)?.headers().get(LOCATION), None);
    let own = code_in(&home.asked("app", &home.cookies())?)?;
    tokens(&home.redeem(&second, &own)?)?;
    Ok(())
}

#[test]
fn an_application_that_gains_or_loses_its_secret_begins_anew() -> Check {
    let mut home = Home::new()?;
    let more = r#","refresh":true,"groups":["staff"]"#;
    let with = text("app", more);
    let without = with.replace("client_secret_basic", "none");
    let incarnation = |home: &Home| {
        let row = home.row(&ProviderKey::Application(digest("app")));
        row.and_then(|row| row.get(1..17).map(<[u8]>::to_vec))
    };

    let secret = home.add("app", more)?;
    let code = home.consent("app", "openid offline_access")?;
    let issued = tokens(&home.redeem(&secret, &code)?)?;
    let first = incarnation(&home).ok_or("no row")?;
    assert!(ok(home.try_replace(&with.replace("staff\"", "staff\",\"ops\""))?)?.is_none());
    assert_eq!(incarnation(&home).as_ref(), Some(&first));
    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    let issued = tokens(&home.refresh(&secret, &refresh)?)?;
    let access = userinfo(Some(&issued.access_token))?;
    assert_eq!(home.send(&access)?.status().as_u16(), 200);
    assert_eq!(home.consents()?.len(), 1);

    assert!(ok(home.try_replace(&without)?)?.is_none());
    let second = incarnation(&home).ok_or("no row")?;
    assert_ne!(second, first);
    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    let body = format!("grant_type=refresh_token&refresh_token={refresh}&client_id=app");
    let public = ok(Request::builder()
        .method("POST")
        .uri(format!("{ID}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body.into_bytes()))?;
    assert_eq!(shape(&home.send(&public)?), json(400, INVALID_GRANT));
    assert_eq!(home.send(&access)?.status().as_u16(), 401);
    assert_eq!(home.consents()?.len(), 0);

    assert!(ok(home.try_replace(&with)?)?.is_some());
    let third = incarnation(&home).ok_or("no row")?;
    assert!(third != second && third != first);
    Ok(())
}

#[test]
fn a_device_follows_the_application_it_was_allowed_for() -> Check {
    #[derive(serde::Deserialize)]
    struct Codes {
        device_code: String,
        user_code: String,
    }
    #[derive(serde::Deserialize)]
    struct Question {
        ticket: String,
    }
    let more = format!(r#"{TRUSTED},"device_grant":true"#);
    for added in [false, true] {
        let mut home = Home::new()?;
        let form = |home: &Home, secret: &str, path: &str, body: String| {
            home.send(&ok(Request::builder()
                .method("POST")
                .uri(format!("{ID}{path}"))
                .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                .header(AUTHORIZATION, form::basic("app", secret))
                .body(body.into_bytes()))?)
        };
        let first = home.add("app", &more)?;
        let start = |home: &Home| -> Result<Codes, String> {
            let body = "scope=openid%20offline_access".to_owned();
            let got = form(home, &first, "/device_authorization", body)?;
            ok(serde_json::from_slice(got.body()))
        };
        let verify = |home: &Home, codes: &Codes| {
            let body = format!(r#"{{"user_code":"{}"}}"#, codes.user_code);
            home.post("/api/v1/device/verify", &body)
        };
        let ticket = |home: &Home, codes: &Codes| -> Result<String, String> {
            let question: Question = ok(serde_json::from_slice(verify(home, codes)?.body()))?;
            Ok(question.ticket)
        };
        let approve = |home: &Home, ticket: &str| -> Result<u16, String> {
            let scope = "openid offline_access";
            let body = format!(r#"{{"ticket":"{ticket}","client_id":"app","scope":"{scope}"}}"#);
            let got = home.post("/api/v1/device/approve", &body)?;
            Ok(got.status().as_u16())
        };
        let poll = |home: &Home, secret: &str, codes: &Codes| {
            let grant = "urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code";
            let body = format!("grant_type={grant}&device_code={}", codes.device_code);
            form(home, secret, "/token", body)
        };

        let [exchanged, allowed, shown, waiting] =
            [start(&home)?, start(&home)?, start(&home)?, start(&home)?];
        for codes in [&exchanged, &allowed] {
            assert_eq!(approve(&home, &ticket(&home, codes)?)?, 204);
        }
        let had = tokens(&poll(&home, &first, &exchanged)?)?;
        let refresh = had.refresh_token.ok_or("no refresh token")?;
        let had = tokens(&home.refresh(&first, &refresh)?)?;
        let refresh = had.refresh_token.ok_or("no refresh token")?;
        let asked = ticket(&home, &shown)?;

        ok(home.remove("app")?)?;
        let (secret, refused) = if added {
            (home.add("app", &more)?, json(400, INVALID_GRANT))
        } else {
            (first.clone(), shape(&home.redeem(&first, "none")?))
        };
        assert_eq!(refused.0, if added { 400 } else { 401 });
        assert_eq!(shape(&poll(&home, &secret, &allowed)?), refused);
        assert_eq!(shape(&home.refresh(&secret, &refresh)?), refused);
        assert_eq!(approve(&home, &asked)?, 404, "added again: {added}");
        assert_eq!(verify(&home, &waiting)?.status().as_u16(), 404);
    }
    Ok(())
}

#[test]
fn the_consents_are_those_of_the_clients_there_are_now() -> Check {
    let mut home = Home::new()?;
    let asks = r#","refresh":true,"groups":["staff"]"#;
    let ours = entry_of("ours").replace(r#""preauthorized":true"#, r#""refresh":true"#);
    home.list = listing(&format!(r#"{{"clients":[{ours}]}}"#))?;
    home.add("app", asks)?;
    home.consent("app", "openid")?;
    home.consent("ours", "openid")?;
    let names = |home: &Home| -> Result<Vec<String>, String> {
        Ok(home
            .consents()?
            .into_iter()
            .map(|(client, _)| client)
            .collect())
    };
    assert_eq!(names(&home)?, ["ours", "app"]);
    let (_, id) = home.consents()?.remove(1);

    ok(home.remove("app")?)?;
    assert_eq!(names(&home)?, ["ours"]);
    assert_eq!(home.withdraw(&id)?, 404);
    home.add("app", asks)?;
    assert_eq!(names(&home)?, ["ours"], "another's consent");
    assert_eq!(home.withdraw(&id)?, 404);
    home.consent("app", "openid")?;
    assert_eq!(names(&home)?, ["ours", "app"]);
    assert_eq!(home.withdraw(&id)?, 204);
    assert_eq!(names(&home)?, ["ours"]);
    assert!(home.enters("app")?.starts_with("/consent#"));
    Ok(())
}

#[test]
fn the_consent_page_hears_when_another_application_has_the_name() -> Check {
    let mut home = Home::new()?;
    let named = |name: &str| format!(r#","groups":["staff"],"client_name":"{name}""#);
    home.add("photos", &named("Family photos"))?;
    home.add("notes", &named("Notes"))?;
    assert!(!home.question(&home.enters("photos")?)?.contains("alike"));
    home.add("other", &named("family\\u200b Photos."))?;
    for id in ["photos", "other"] {
        let body = home.question(&home.enters(id)?)?;
        assert!(body.contains(r#""alike":true,"scope":"#), "{body}");
    }
    assert!(!home.question(&home.enters("notes")?)?.contains("alike"));
    home.list = listing(&format!(r#"{{"clients":[{}]}}"#, entry_of("Notes")))?;
    let body = home.question(&home.enters("notes")?)?;
    assert!(body.contains(r#""alike":true,"scope":"#), "{body}");
    Ok(())
}

#[test]
fn the_declared_list_wins_and_what_it_took_the_place_of_never_returns() -> Check {
    let post_quantum = list_of(&["app"], &[], "RS256").replace("ES256", "ML-DSA-65");
    let mut key = interop("EdDSA")?;
    key.remove("d");
    let program = format!(
        r#"{{"machines":[{{"client_id":"app","jwks":{{"keys":[{}]}},"resources":[{{"resource":"{API}","scope":"read"}}]}}],"#,
        ok(serde_json::to_string(&key))?
    );
    let program = list_of(&[], &[API], "RS256").replacen('{', &program, 1);
    for (what, list, enters) in [
        ("declared", list_of(&["app"], &[], "RS256"), true),
        ("declared without a key", post_quantum, false),
        ("a program", program, false),
    ] {
        let mut home = Home::new()?;
        home.add("app", TRUSTED)?;
        home.add("other", TRUSTED)?;
        let code = code_in(&home.asked("app", &home.cookies())?)?;

        home.list = listing(&list)?;
        let to = home.enters("app")?;
        assert_eq!(
            to.starts_with(&format!("{CB}?code=")),
            enters,
            "{what}: {to}"
        );
        if enters {
            let got = home.redeem(SECRET, &code)?;
            assert_eq!(shape(&got), json(400, INVALID_GRANT), "{what}");
        }
        assert_eq!(home.row(&ProviderKey::Application(digest("app"))), None);
        let again = home.try_add(&text("app", ""))?;
        assert_eq!(again.err(), Some(ApplicationError::Declared), "{what}");
        code_in(&home.asked("other", &home.cookies())?)?;

        home.list = listing(NONE)?;
        assert_eq!(home.enters("app")?, "400", "{what}");
        let left: Vec<Digest> = home.all()?.iter().map(|one| one.id).collect();
        assert_eq!(left, [digest("other")], "{what}");
    }
    let mut home = Home::new()?;
    home.add(API, TRUSTED)?;
    home.list = listing(&list_of(&["app"], &[API], "RS256"))?;
    assert!(home.all()?.is_empty());
    for (id, want) in [
        (API, ApplicationError::Declared),
        (ID, at_member("client_id", EntryError::Duplicate)),
        (
            &b64url_encode(&[0; 16]),
            at_member("client_id", EntryError::Account),
        ),
    ] {
        assert_eq!(home.try_add(&text(id, ""))?.err(), Some(want), "{id}");
    }
    Ok(())
}

#[test]
fn a_change_is_made_against_the_applications_and_the_list_it_was_decided_on() -> Check {
    let mut home = Home::new()?;
    let app = entry(&text("app", ""))?;
    for version in [None, Some(7)] {
        let got = home.on(async |open, _| open.remove(7, &digest("app")).await)?;
        assert_eq!(got.err(), Some(ApplicationError::Changed), "{version:?}");
    }
    home.add("app", "")?;
    let taken = home.try_add(&text("app", ""))?;
    assert_eq!(taken.err(), Some(ApplicationError::Taken));
    let missing = home.try_replace(&text("other", ""))?;
    assert_eq!(missing.err(), Some(ApplicationError::Missing));
    assert_eq!(home.remove("other")?, Err(ApplicationError::Missing));
    let old = home.on(async |open, version| {
        let version = version.unwrap_or_default();
        open.renew(version, &digest("app")).await?;
        open.replace(version, app.clone()).await
    })?;
    assert_eq!(old.err(), Some(ApplicationError::Changed));

    let (other, before) = (listing(&list_of(&["new"], &[], "RS256"))?, home.all()?);
    let unknown = userinfo(None)?;
    let raced = home.on(async |open, version| {
        let sent = home.site.send_to(&other, &unknown, 700);
        assert_eq!(sent.map(|got| got.status().as_u16()), Ok(401));
        open.replace(version.unwrap_or_default(), app.clone()).await
    })?;
    assert_eq!(raced.err(), Some(ApplicationError::Changed));
    home.list = other;
    assert_eq!(home.all()?, before);
    Ok(())
}

#[test]
fn an_entry_is_refused_as_the_list_refuses_it_and_the_member_is_named() -> Check {
    let home = Home::new()?;
    let role = |name: &str| {
        format!(r#","role_claim":{{"name":"{name}","roles":[{{"group":"ops","value":"Admin"}}]}}"#)
    };
    let logout = r#","backchannel_logout_uri":"https://127.0.0.1/bye""#;
    let grant = format!(r#","resources":[{{"resource":"{API}","scope":"read"}}]"#);
    let long = format!(r#","client_name":"{}""#, "n".repeat(65));
    let given = format!(
        r#","client_secret_sha256":"{}""#,
        digest(SECRET).to_b64url()
    );
    for (more, member, why) in [
        (logout, "backchannel_logout_uri", EntryError::Value),
        (&role("email"), "role_claim", EntryError::Value),
        (r#","service":"photos""#, "service", EntryError::Value),
        (r#","groups":["Staff"]"#, "groups", EntryError::Value),
        (&grant, "resources", EntryError::Grant),
        (&long, "client_name", EntryError::Value),
        (&given, "client_secret_sha256", EntryError::Secret),
        (
            r#","post_logout_redirect_uris":["out"]"#,
            "post_logout_redirect_uris",
            EntryError::Value,
        ),
    ] {
        let got = home.try_add(&text("app", more))?;
        assert_eq!(got.err(), Some(at_member(member, why)), "{more}");
        let declared =
            entry_of("app").replace(r#""preauthorized":true,"groups":["staff"]"#, &more[1..]);
        if member != "client_secret_sha256" {
            let list = listing(&format!(r#"{{"clients":[{declared}]}}"#));
            assert_eq!(
                list.err(),
                Some(format!(
                    "Client(0, EntryRefusal {{ member: {member:?}, why: {why:?} }})"
                )),
                "{more}"
            );
        }
    }
    let keyless = text("app", "").replace("ES256", "ML-DSA-65");
    let got = home.try_add(&keyless)?;
    assert_eq!(got.err(), Some(ApplicationError::Keyless));
    assert!(home.all()?.is_empty());
    home.add("app", "")?;
    let got = home.try_replace(&keyless)?;
    assert_eq!(got.err(), Some(ApplicationError::Keyless));
    Ok(())
}

#[test]
fn a_secret_is_told_once_and_kept_as_a_digest() -> Check {
    let mut home = Home::new()?;
    let first = home.add("app", TRUSTED)?;
    let shown = home.all()?;
    let written = ok(serde_json::to_string(&shown[0].entry))?;
    let seen = format!("{shown:?}{written}");
    for text in [&first, &digest(&first).to_b64url()] {
        assert!(!seen.contains(text.as_str()), "{seen}");
    }
    let holds = |home: &Home, text: &str| {
        let rows = home.site.rig.object_contents();
        rows.values()
            .any(|row| row.windows(text.len()).any(|part| part == text.as_bytes()))
    };
    assert!(!holds(&home, &first));

    let version_kept = ok(home.try_replace(&text("app", TRUSTED))?)?;
    assert!(version_kept.is_none(), "a change keeps the secret");
    let secret = home.on(async |open, version| {
        open.renew(version.unwrap_or_default(), &digest("app"))
            .await
    })?;
    let second = ok(secret)?.to_text();
    assert!(!holds(&home, &second));
    let code = code_in(&home.asked("app", &home.cookies())?)?;
    assert_eq!(home.redeem(&first, &code)?.status().as_u16(), 401);
    tokens(&home.redeem(&second, &code)?)?;

    let public = text("app", r#","groups":["staff"]"#).replace("client_secret_basic", "none");
    assert!(ok(home.try_replace(&public)?)?.is_none());
    let none = home.on(async |open, version| {
        open.renew(version.unwrap_or_default(), &digest("app"))
            .await
    })?;
    let want = at_member("client_secret_sha256", EntryError::Secret);
    assert_eq!(none.err(), Some(want));
    let third = ok(home.try_replace(&text("app", TRUSTED))?)?;
    assert!(third.is_some_and(|third| third.to_text() != second));
    Ok(())
}

#[test]
fn a_stored_application_keeps_the_key_it_asks_for() -> Check {
    let id = (KeyPurpose::IdToken, TokenAlg::MlDsa65);
    for stored in [true, false] {
        let mut home = Home::new()?;
        let text = text("app", "").replace("ES256", "ML-DSA-65");
        let list = list_of(&["ours"], &[], "RS256").replace("ES256", "ML-DSA-65");
        let address = common::address(ID)?;
        let asked = |list: &str| ok(Asked::read(Some(list), &address));
        let ran = |home: &Home, asked: &Asked, now: u64| -> Result<_, String> {
            home.site.rig.mem.seed.set(home.site.seed());
            match block_on(run_schedule(&home.site.shell(), asked, at(now)))? {
                Ok(Run::Changed(change)) => Ok(change),
                other => Err(format!("{other:?}")),
            }
        };
        let now = T0 + 5;
        assert!(ran(&home, &asked(&list)?, now)?.filled().contains(&id));
        home.list = listing(&list)?;
        let early = home.try_add(&text)?;
        assert_eq!(early.err(), Some(ApplicationError::Keyless));
        home.site.rig.mem.now.set(now + EMERGENCY_LEAD_SECS);
        if stored {
            ok(home.try_add(&text)?)?;
        }
        let change = ran(&home, &asked(NONE)?, now + ROTATE_SECS)?;
        assert_eq!(change.published().contains(&id), stored);
    }
    Ok(())
}

#[test]
fn the_service_of_an_application_is_shown_and_is_no_part_of_its_client() -> Check {
    let home = Home::new()?;
    home.add("app", r#","groups":["staff"]"#)?;
    let client = ProviderKey::Provider(Key::Client(digest("app")));
    let before = home.row(&client);
    assert!(before.is_some());
    let linked = text(
        "app",
        r#","groups":["staff"],"service":"AAECAwQFBgcICQoLDA0ODw""#,
    );
    ok(home.try_replace(&linked)?)?;
    let shown = home.all()?;
    assert_eq!(shown[0].entry, Some(entry(&linked)?));
    let written = ok(serde_json::to_string(&shown[0].entry))?;
    assert!(written.contains(r#""service":"AAECAwQFBgcICQoLDA0ODw""#));
    assert_eq!(shown[0].fault, None);
    assert_eq!(home.row(&client), before);
    Ok(())
}

#[test]
fn one_application_that_does_not_read_hides_no_other_and_is_repaired_or_removed() -> Check {
    let home = Home::new()?;
    let role = r#","role_claim":{"name":"app_role","roles":[{"group":"staff","value":"b"},{"group":"ops","value":"a"}]}"#;
    let with = format!("{TRUSTED}{role}");
    for id in ["torn", "named", "whole"] {
        home.add(id, &with)?;
    }
    let shown = home.all()?;
    assert_eq!(shown[1].entry, Some(entry(&text("named", &with))?));
    let written = ok(serde_json::to_string(&shown[1].entry))?;
    let order = r#""roles":[{"group":"staff","value":"b"},{"group":"ops","value":"a"}]"#;
    assert!(written.contains(order), "{written}");

    let named = [
        ProviderKey::Application(digest("named")),
        ProviderKey::Provider(Key::Client(digest("named"))),
    ];
    for key in &named {
        let mut row = home.row(key).ok_or("no row")?;
        let begins = row.windows(8).position(|part| part == b"app_role");
        let begins = begins.ok_or("no claim")?;
        row.splice(begins..begins + 8, *b"username");
        home.overwrite(key, row)?;
    }
    home.overwrite(&ProviderKey::Application(digest("torn")), vec![9])?;

    let shown = home.all()?;
    let faults: Vec<_> = shown.iter().map(|one| one.fault).collect();
    let claim = at_member("role_claim", EntryError::Value);
    assert_eq!(faults, [Some(ApplicationError::Server), Some(claim), None]);
    let read: Vec<bool> = shown.iter().map(|one| one.entry.is_some()).collect();
    assert_eq!(read, [false, true, true]);
    code_in(&home.asked("whole", &home.cookies())?)?;
    assert_eq!(home.enters("named")?, "400");
    assert_eq!(home.consents()?, []);

    ok(home.try_replace(&text("named", &with))?)?;
    code_in(&home.asked("named", &home.cookies())?)?;
    let anew = ok(home.try_replace(&text("torn", &with))?)?;
    assert!(anew.is_some(), "a secret for the one that begins anew");
    code_in(&home.asked("torn", &home.cookies())?)?;
    home.overwrite(&ProviderKey::Application(digest("torn")), vec![9])?;
    assert_eq!(home.remove("torn")?, Ok(None));
    assert_eq!(home.enters("torn")?, "400");
    assert!(home.all()?.iter().all(|one| one.fault.is_none()));
    Ok(())
}

#[test]
fn a_deployment_stores_64_applications_and_a_full_list_takes_the_ids_of_24() -> Check {
    assert_eq!((MAX_LISTED, MAX_APPLICATIONS), (24, 64));
    let mut home = Home::new()?;
    let ids: Vec<String> = (0..64).map(|n| format!("app{n}")).collect();
    for id in &ids {
        home.add(id, "")?;
    }
    let full = home.try_add(&text("more", ""))?;
    assert_eq!(full.err(), Some(ApplicationError::Full));
    let names: Vec<&str> = ids.iter().take(24).map(String::as_str).collect();
    home.list = listing(&list_of(&names, &[], "RS256"))?;
    code_in(&home.asked("app0", &home.cookies())?)?;
    let left: Vec<Digest> = home.all()?.iter().map(|one| one.id).collect();
    let want: Vec<Digest> = ids.iter().skip(24).map(|id| digest(id)).collect();
    assert_eq!(left, want);
    Ok(())
}

#[test]
fn a_person_can_be_told_out_of_every_client_there_can_be() {
    const { assert!(MAX_LISTED + MAX_APPLICATIONS <= ident_oidc_provider::MAX_REACHED_CLIENTS) };
}

fn aged(home: &Home, ids: &[&str]) -> Check {
    for id in ids {
        home.overwrite(&ProviderKey::Provider(Key::Client(digest(id))), vec![1, 2])?;
    }
    let mut list = home.row(&ProviderKey::Applications).ok_or("no list")?;
    list.splice(2..34, [7; 32]);
    home.overwrite(&ProviderKey::Applications, list)
}

#[test]
fn rows_of_another_layout_are_written_anew_by_the_next_request() -> Check {
    let names: Vec<String> = (0..24).map(|n| format!("own{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    for full in [false, true] {
        let mut home = Home::new()?;
        if full {
            home.list = listing(&list_of(&names, &[], "RS256"))?;
        }
        let secret = home.add("app", TRUSTED)?;
        home.add("torn", TRUSTED)?;
        let spent = home.staying("app")?;
        let issued = tokens(&home.redeem(&secret, &spent)?)?;
        let refresh = issued.refresh_token.ok_or("no refresh token")?;
        let had = home.row(&ProviderKey::Provider(Key::Client(digest("app"))));

        aged(&home, &["app", "torn"])?;
        let held = home.site.rig.mem.post.keks.borrow().clone();
        crate::restore::restorable(&home.site.rig.mem)?;
        home.site.rig.mem.post.hold(&held);
        home.overwrite(&ProviderKey::Application(digest("torn")), vec![9])?;
        if full {
            home.list = listing(&list_of(&names[1..], &[], "RS256"))?;
        }
        code_in(&home.asked("app", &home.cookies())?)?;
        let row = home.row(&ProviderKey::Provider(Key::Client(digest("app"))));
        assert_eq!(row, had);
        let calls = |home: &Home| home.site.rig.mem.calls();
        home.send(&userinfo(None)?)?;
        assert_eq!(calls(&home).len(), 3, "once, though one is torn");
        let access = userinfo(Some(&issued.access_token))?;
        assert_eq!(home.send(&access)?.status().as_u16(), 200);
        tokens(&home.refresh(&secret, &refresh)?)?;
        assert_eq!(home.enters("torn")?, "400");
        let faults: Vec<_> = home.all()?.iter().map(|one| one.fault).collect();
        assert_eq!(faults, [None, Some(ApplicationError::Server)]);
        if full {
            code_in(&home.asked("own1", &home.cookies())?)?;
        }
    }
    Ok(())
}

/// No release stored one that says so.
pub(crate) fn open_to_everybody(home: &Home, id: &str) -> Check {
    common::open_client(&home.site.rig.mem, id)?;
    let key = ProviderKey::Application(digest(id));
    let mut row = home.row(&key).ok_or("no row")?;
    let named = br#"["staff"]"#;
    let at = row.windows(named.len()).position(|part| part == named);
    let at = at.ok_or("no groups")?;
    row.splice(at..at + named.len(), *br#""everybody""#);
    home.overwrite(&key, row)
}

#[test]
fn a_stored_application_that_says_everybody_lets_nobody_in_until_it_is_saved() -> Check {
    let mut home = Home::new()?;
    let secret = home.add("app", TRUSTED)?;
    let spent = home.staying("app")?;
    let issued = tokens(&home.redeem(&secret, &spent)?)?;
    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    let waiting = home.staying("app")?;
    let ticket = home.ticket("app")?;

    open_to_everybody(&home, "app")?;
    assert_eq!(home.enters("app")?, "400");
    assert_eq!(home.redeem(&secret, &waiting)?.status(), 500);
    assert_eq!(home.refresh(&secret, &refresh)?.status(), 500);
    let asking = home.post("/api/v1/login/application", &common::ticket_body(&ticket))?;
    assert_eq!(asking.body(), b"{}");
    assert_eq!(home.resume(&ticket)?.status(), 400);
    ok(home.try_replace(&text("app", TRUSTED))?)?;
    code_in(&home.asked("app", &home.cookies())?)?;
    tokens(&home.refresh(&secret, &refresh)?)?;
    Ok(())
}

#[test]
fn a_declared_client_that_an_older_release_opened_to_everybody_lets_nobody_in() -> Check {
    let mut home = Home::new()?;
    home.list = listing(&list_of(&["own"], &[], "RS256"))?;
    code_in(&home.asked("own", &home.cookies())?)?;
    common::open_client(&home.site.rig.mem, "own")?;
    assert_eq!(home.enters("own")?, "400");
    Ok(())
}

#[test]
fn an_application_whose_client_does_not_read_is_shown_with_a_fault() -> Check {
    let home = Home::new()?;
    home.add("app", TRUSTED)?;
    home.overwrite(
        &ProviderKey::Provider(Key::Client(digest("app"))),
        vec![1, 2],
    )?;
    let shown = home.all()?;
    assert_eq!(shown[0].fault, Some(ApplicationError::Server));
    assert_eq!(shown[0].entry, Some(entry(&text("app", TRUSTED))?));
    ok(home.try_replace(&text("app", TRUSTED))?)?;
    assert_eq!(home.all()?[0].fault, None);
    code_in(&home.asked("app", &home.cookies())?)?;
    Ok(())
}

#[test]
fn a_repair_that_stops_goes_on_with_the_next_request() -> Check {
    let home = Home::new()?;
    let ids: Vec<String> = (0..64).map(|n| format!("app{n}")).collect();
    for id in &ids {
        home.add(id, "")?;
    }
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let before = home.site.rig.object_contents();
    aged(&home, &ids)?;
    for nth in 6..9 {
        home.site.rig.mem.script(nth, Script::Fail(RpcError::Store));
    }
    assert_eq!(home.send(&userinfo(None)?)?.status().as_u16(), 401);
    home.site.rig.mem.stuck.borrow_mut().clear();
    let stands = |id: &str| {
        let key = ProviderKey::Provider(Key::Client(digest(id)));
        home.row(&key) == before.get(&key).cloned()
    };
    let done: Vec<bool> = ids.iter().map(|id| stands(id)).collect();
    assert_eq!(done, (0..64).map(|n| n < 32).collect::<Vec<_>>());
    let list = home.row(&ProviderKey::Applications).ok_or("no list")?;
    assert_eq!(list.get(2..34), Some(&[7; 32][..]), "said last");

    home.send(&userinfo(None)?)?;
    assert!(ids.iter().all(|id| stands(id)));
    let list = home.row(&ProviderKey::Applications);
    assert_eq!(list, before.get(&ProviderKey::Applications).cloned());

    aged(&home, &ids)?;
    home.send(&userinfo(None)?)?;
    assert!(ids.iter().all(|id| stands(id)), "all in one request");
    Ok(())
}

#[test]
fn a_list_of_applications_that_does_not_read_shuts_out_no_declared_client() -> Check {
    let mut home = Home::new()?;
    home.add("app", TRUSTED)?;
    home.add("keyless", TRUSTED)?;
    home.overwrite(&ProviderKey::Applications, vec![9])?;
    code_in(&home.asked("app", &home.cookies())?)?;
    let keyless = entry_of("keyless").replace("ES256", "ML-DSA-65");
    let (own, app) = (entry_of("own"), entry_of("app"));
    home.list = listing(&format!(r#"{{"clients":[{own},{app},{keyless}]}}"#))?;
    home.send(&userinfo(None)?)?;
    for id in ["own", "app"] {
        code_in(&home.asked(id, &home.cookies())?)?;
    }
    assert_eq!(
        home.enters("keyless")?,
        "400",
        "the declared one has no key"
    );
    let shown = home.on(async |open, _| open.all().await)?;
    assert_eq!(shown.err(), Some(ApplicationError::Server));
    Ok(())
}

#[test]
fn a_sign_out_returns_to_an_application_while_it_is_there() -> Check {
    let out = "https://app.example.org/out";
    for there in [true, false] {
        let mut home = Home::new()?;
        let more = format!(r#"{TRUSTED},"post_logout_redirect_uris":["{out}"]"#);
        let secret = home.add("app", &more)?;
        let code = code_in(&home.asked("app", &home.cookies())?)?;
        let hint = tokens(&home.redeem(&secret, &code)?)?.id_token;
        if !there {
            ok(home.remove("app")?)?;
        }
        let uri = format!("{ID}/end_session?id_token_hint={hint}&post_logout_redirect_uri={out}");
        let to = place(&home.send(&request("GET", &uri, &home.cookies())?)?)?;
        assert_eq!(to == out, there, "{to}");
    }
    Ok(())
}

#[test]
fn a_change_that_overtakes_a_repair_stands() -> Check {
    let client = ProviderKey::Provider(Key::Client(digest("app")));
    let keys = [
        ProviderKey::Applications,
        ProviderKey::Application(digest("app")),
        client.clone(),
    ];
    for what in ["renewed", "without groups", "removed"] {
        for nth in [2, 3, 4] {
            let home = Home::new()?;
            home.add("app", TRUSTED)?;
            let old = home.row(&client).ok_or("no client")?;
            match what {
                "renewed" => {
                    let new = home.on(async |open, version| {
                        open.renew(version.unwrap_or_default(), &digest("app"))
                            .await
                    })?;
                    ok(new)?;
                }
                "removed" => {
                    ok(home.remove("app")?)?;
                }
                _ => {
                    ok(home.try_replace(&text("app", ""))?)?;
                }
            }
            let left = keys.each_ref().map(|key| home.row(key));
            assert_ne!(left[2].as_ref(), Some(&old));
            let home = Home::new()?;
            home.add("app", TRUSTED)?;
            aged(&home, &["app"])?;
            let (put, seen) = (keys.clone(), left.clone());
            let hook = move |store: &mut MemStore<ProviderKey, Vec<u8>>| {
                for ((seed, key), record) in (700..).zip(put).zip(seen) {
                    let rows = ok(store.load(core::slice::from_ref(&key), at(T0)))?;
                    let Some(Slot::Row(row)) = rows.get(&key) else {
                        return Err("no row".to_owned());
                    };
                    let row = Row::new((), row.version());
                    let mut e = seeded(seed);
                    let effect = match record {
                        Some(record) => Effect::updated(&mut e, key, &row, record, None),
                        None => Effect::consumed(&mut e, key),
                    };
                    ok(ok(store.apply(&effect, at(T0)))?)?;
                }
                Ok(())
            };
            home.site.rig.mem.script(nth, Script::Hook(Box::new(hook)));
            home.send(&userinfo(None)?)?;
            let after = keys.each_ref().map(|key| home.row(key));
            assert_eq!(after, left, "{what} at {nth}");
        }
    }
    Ok(())
}

fn rebuilt(home: &Home, list: &str) -> Result<Result<Rebuilt, RebuildError>, String> {
    let address = address(ID)?;
    home.site.rig.mem.seed.set(home.site.seed());
    home.site.rig.mem.forget();
    let shell = home.site.shell();
    block_on(rebuild_applications(&shell, Some(list), &address, at(T0)))
}

#[test]
fn a_list_of_applications_that_does_not_read_is_made_again_without_what_is_gone() -> Check {
    let mut home = Home::new()?;
    let secret = home.add("app", TRUSTED)?;
    for id in ["removed", "taken", "declared", "torn"] {
        home.add(id, TRUSTED)?;
    }
    let spent = home.staying("app")?;
    let refresh = tokens(&home.redeem(&secret, &spent)?)?.refresh_token;
    ok(home.remove("removed")?)?;
    home.overwrite(&ProviderKey::Application(digest("torn")), vec![9])?;
    assert_eq!(rebuilt(&home, NONE)?, Ok(Rebuilt::Held));

    home.overwrite(&ProviderKey::Applications, vec![1, 9])?;
    home.list = listing(&list_of(&["taken"], &[], "RS256"))?;
    home.send(&userinfo(None)?)?;
    home.list = listing(NONE)?;
    home.send(&userinfo(None)?)?;
    let next = list_of(&["declared"], &[], "RS256");
    let torn = home.row(&ProviderKey::Applications);
    let refused = Err(RebuildError::Clients(ClientsError::Malformed));
    assert_eq!(rebuilt(&home, "{}")?, refused);
    assert_eq!(home.row(&ProviderKey::Applications), torn);
    let made = Rebuilt::Made {
        listed: 2,
        cleared: 2,
    };
    assert_eq!(rebuilt(&home, &next)?, Ok(made));

    for id in ["removed", "taken", "declared"] {
        assert_eq!(home.enters(id)?, "400", "{id}");
        assert_eq!(home.row(&ProviderKey::Application(digest(id))), None);
    }
    let shown = home.all()?;
    let mut ids: Vec<_> = shown.iter().map(|one| (one.id, one.fault)).collect();
    ids.sort_by_key(|(_, fault)| fault.is_some());
    let fault = Some(ApplicationError::Server);
    assert_eq!(ids, [(digest("app"), None), (digest("torn"), fault)]);
    tokens(&home.refresh(&secret, &refresh.ok_or("no refresh token")?)?)?;
    ok(home.remove("app")?)?;
    assert_eq!(home.enters("app")?, "400");
    ok(home.remove("torn")?)?;
    home.add("taken", TRUSTED)?;
    assert_eq!(home.all()?.len(), 1);
    Ok(())
}

#[test]
fn a_list_of_applications_that_a_newer_release_wrote_is_left_to_it() -> Check {
    let home = Home::new()?;
    home.add("app", TRUSTED)?;
    let ours = home.row(&ProviderKey::Applications).ok_or("no list")?;
    let mut newer = ours.clone();
    newer[0] = 2;
    newer.push(7);
    home.overwrite(&ProviderKey::Applications, newer.clone())?;
    assert_eq!(rebuilt(&home, NONE)?, Ok(Rebuilt::Newer));
    assert_eq!(home.row(&ProviderKey::Applications), Some(newer));
    code_in(&home.asked("app", &home.cookies())?)?;
    Ok(())
}

#[test]
fn a_declared_list_stored_during_the_walk_stops_it() -> Check {
    for nth in 1..5 {
        let mut home = Home::new()?;
        home.list = listing(&list_of(&["own"], &[], "RS256"))?;
        for id in ["app", "declared"] {
            home.add(id, TRUSTED)?;
        }
        home.overwrite(&ProviderKey::Applications, vec![1, 9])?;
        home.site.rig.mem.script(
            nth,
            Script::Hook(Box::new(|store| {
                let key = ProviderKey::Listed;
                let rows = ok(store.load(core::slice::from_ref(&key), at(T0)))?;
                let Some(Slot::Row(row)) = rows.get(&key) else {
                    return Err("no row".to_owned());
                };
                let same = row.record().clone();
                let effect = Effect::updated(&mut seeded(700), key, row, same, None);
                ok(ok(store.apply(&effect, at(T0)))?)?;
                Ok(())
            })),
        );
        let next = list_of(&["own", "declared"], &[], "RS256");
        assert_eq!(rebuilt(&home, &next)?, Err(RebuildError::Changed), "{nth}");
        let torn = home.row(&ProviderKey::Applications);
        assert_eq!(torn, Some(vec![1, 9]));
        assert!(matches!(rebuilt(&home, &next)?, Ok(Rebuilt::Made { .. })));
    }
    Ok(())
}

#[test]
fn a_repair_of_the_layout_brings_back_no_client_that_is_gone() -> Check {
    let home = Home::new()?;
    home.add("app", TRUSTED)?;
    aged(&home, &["app"])?;
    let client = ProviderKey::Provider(Key::Client(digest("app")));
    let effect = Effect::consumed(&mut seeded(700), client.clone());
    let applied = home.site.rig.mem.store.borrow_mut().apply(&effect, at(T0));
    ok(ok(applied)?)?;
    assert_eq!(home.enters("app")?, "400");
    assert_eq!(home.row(&client), None);
    assert_eq!(home.all()?[0].fault, Some(ApplicationError::Server));
    ok(home.try_replace(&text("app", TRUSTED))?)?;
    assert_eq!(home.all()?[0].fault, None);
    code_in(&home.asked("app", &home.cookies())?)?;
    Ok(())
}

#[test]
fn an_id_that_a_list_took_in_any_way_does_not_come_back() -> Check {
    let keyless = list_of(&["app"], &[], "RS256").replace("ES256", "ML-DSA-65");
    for (id, taken) in [
        ("app", list_of(&["app"], &[], "RS256")),
        ("app", keyless),
        (API, list_of(&[], &[API], "RS256")),
    ] {
        for dropped in [true, false] {
            let mut home = Home::new()?;
            home.add(id, TRUSTED)?;
            home.add("other", TRUSTED)?;
            home.overwrite(&ProviderKey::Applications, vec![1, 9])?;
            home.list = listing(&taken)?;
            home.send(&userinfo(None)?)?;
            if dropped {
                home.list = listing(NONE)?;
                home.send(&userinfo(None)?)?;
            }
            let client = ProviderKey::Provider(Key::Client(digest(id)));
            let before = home.row(&client);
            let made = Rebuilt::Made {
                listed: 1,
                cleared: 1,
            };
            assert_eq!(rebuilt(&home, NONE)?, Ok(made), "{taken}");
            assert_eq!(home.row(&client), before, "a declared client stays");
            assert_eq!(home.row(&ProviderKey::Application(digest(id))), None);
            home.list = listing(NONE)?;
            assert_eq!(home.enters(id)?, "400", "{taken} {dropped}");
            let left: Vec<Digest> = home.all()?.iter().map(|one| one.id).collect();
            assert_eq!(left, [digest("other")]);
            code_in(&home.asked("other", &home.cookies())?)?;
        }
    }
    Ok(())
}

#[test]
fn an_application_with_passkey_only_asks_whoever_came_by_password_for_the_passkey() -> Check {
    let listed = entry_of("app").replace('}', r#","passkey_only":true}"#);
    for declared in [false, true] {
        let mut home = Home::new()?;
        if declared {
            home.list = listing(&format!(r#"{{"clients":[{listed}]}}"#))?;
        } else {
            home.add("app", PASSKEY_ONLY)?;
        }
        code_in(&home.asked("app", &home.cookies())?)?;

        let (browser, mut jar) = home.by_password(400)?;
        let to = place(&home.asked("app", &jar.lines())?)?;
        let ticket = to.strip_prefix("/login#ticket=").ok_or(to.clone())?;
        let body = common::ticket_body(ticket);
        let told = home.post_as("/api/v1/login/application", &body, &jar)?;
        assert_eq!(told.body(), br#"{"passkey_only":true}"#);
        for _ in 0..2 {
            let got = home.post_as(RESUME_PATH, &body, &jar)?;
            assert_eq!(shape(&got), problem(403, WANTED));
        }

        home.prove(&browser, &mut jar)?;
        let to = resumed_to(&home.post_as(RESUME_PATH, &body, &jar)?)?;
        assert!(to.starts_with(&format!("{CB}?code=")), "{to}");
    }
    Ok(())
}

#[test]
fn an_application_turned_to_passkey_only_ends_what_a_password_had_opened() -> Check {
    let mut home = Home::new()?;
    let secret = home.add("app", TRUSTED)?;
    let set = [("client_id", "app"), ("scope", "openid offline_access")];
    let (_, jar) = home.by_password(400)?;
    let code = || code_in(&home.send(&authorize_request(&set, &jar.lines())?)?);
    let (spent, code) = (code()?, code()?);
    let issued = tokens(&home.redeem(&secret, &spent)?)?;
    let refresh = issued.refresh_token.ok_or("no refresh token")?;
    ok(home.try_replace(&text("app", PASSKEY_ONLY))?)?;
    let refused = json(400, INVALID_GRANT);
    assert_eq!(shape(&home.redeem(&secret, &code)?), refused);
    assert_eq!(shape(&home.refresh(&secret, &refresh)?), refused);
    Ok(())
}

#[test]
fn a_consent_by_password_to_an_application_turned_to_passkey_only_leads_to_the_login() -> Check {
    let home = Home::new()?;
    home.add("app", r#","groups":["staff"]"#)?;
    let (browser, mut jar) = home.by_password(400)?;
    let to = place(&home.asked("app", &jar.lines())?)?;
    let ticket = to.strip_prefix("/consent#ticket=").ok_or(to.clone())?;
    let ticket = ticket.split('&').next().unwrap_or_default();
    ok(home.try_replace(&text("app", r#","groups":["staff"],"passkey_only":true"#))?)?;
    let body = format!(r#"{{"ticket":"{ticket}","scope":"openid"}}"#);
    let to = resumed_to(&home.post_as("/api/v1/consent", &body, &jar)?)?;
    let ticket = to.strip_prefix("/login#ticket=").ok_or(to.clone())?;
    home.prove(&browser, &mut jar)?;
    let to = resumed_to(&home.post_as(RESUME_PATH, &common::ticket_body(ticket), &jar)?)?;
    assert!(to.starts_with("/consent#ticket="), "{to}");
    Ok(())
}

#[test]
fn passkey_only_is_stored_when_it_is_on_and_is_never_lost_unsaid() -> Check {
    let home = Home::new()?;
    let key = ProviderKey::Application(digest("app"));
    let stored = |home: &Home| -> Result<String, String> {
        let row = home.row(&key).ok_or("no row")?;
        Ok(String::from_utf8_lossy(&row).into_owned())
    };
    home.add("app", TRUSTED)?;
    let plain = stored(&home)?;
    assert!(!plain.contains("passkey_only"), "{plain}");
    let off = PASSKEY_ONLY.replace("only\":true", "only\":false");
    ok(home.try_replace(&text("app", &off))?)?;
    assert_eq!(stored(&home)?, plain);

    ok(home.try_replace(&text("app", PASSKEY_ONLY))?)?;
    let on = stored(&home)?;
    assert!(on.contains(r#""passkey_only":true"#), "{on}");
    let silent = home.try_replace(&text("app", TRUSTED))?;
    assert_eq!(silent.err(), Some(ApplicationError::Changed));
    assert_eq!(stored(&home)?, on);
    crate::restore::restorable(&home.site.rig.mem)?;
    ok(home.try_replace(&text("app", &off))?)?;
    assert_eq!(stored(&home)?, plain);
    for other in ["null", "1", r#""true""#] {
        let wrong = PASSKEY_ONLY.replace("only\":true", &format!("only\":{other}"));
        assert_eq!(entry(&text("app", &wrong)).ok(), None, "{other}");
    }
    Ok(())
}
