use std::collections::BTreeMap;

use crate::applications::{Home, told};
use crate::common;
use crate::token;

use common::{Check, Script, digest, ok, request, resume_request, shape};
use http::header::CACHE_CONTROL;
use ident_host::{ProviderKey, RpcError};
use ident_oidc_provider::Key;
use serde::Deserialize;
use serde_json::value::RawValue;
use token::{ID, code_in, entry_of, listing};

const PATH: &str = "/api/v1/admin/applications";
const CB: &str = "https://app.example/cb";
const SAVED: u16 = 200;

#[derive(Default, Deserialize)]
#[serde(default)]
struct Got {
    #[serde(rename = "type")]
    kind: String,
    member: Option<String>,
    reason: String,
    detail: String,
    version: Option<u64>,
    applications: Vec<One>,
    secret: Option<String>,
    entries: Vec<Entry>,
}

#[derive(Deserialize)]
struct One {
    declared: bool,
    enters: Option<String>,
    application: Option<Named>,
    fault: Option<Fault>,
}

#[derive(Deserialize)]
struct Named {
    client_id: String,
    groups: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct Fault {
    reason: String,
}

#[derive(Deserialize)]
struct Entry {
    event: String,
    application: Option<String>,
}

fn read(text: &str) -> Result<Got, String> {
    ok(serde_json::from_str(text))
}

fn ask(home: &Home, method: &str, rest: &str, body: &str) -> Result<(u16, String), String> {
    ask_as(home, method, rest, body, &home.cookies())
}

fn ask_as(
    home: &Home,
    method: &str,
    rest: &str,
    body: &str,
    cookies: &[String],
) -> Result<(u16, String), String> {
    let path = format!("{PATH}{rest}");
    let request = match method {
        "GET" => request("GET", &format!("{ID}{path}"), cookies)?,
        "DELETE" => resume_request(method, &path, &[ID], &[], "", cookies)?,
        _ => resume_request(method, &path, &[ID], &["application/json"], body, cookies)?,
    };
    let got = home.send(&request)?;
    let line = got.headers().get(CACHE_CONTROL).map(|line| line.as_bytes());
    assert_eq!(line, Some(b"no-store".as_slice()), "{method} {rest}");
    let text = ok(String::from_utf8(got.body().clone()))?;
    Ok((got.status().as_u16(), text))
}

fn app(more: &[(&str, &str)]) -> String {
    let own = [
        ("client_id", r#""app""#),
        ("client_name", r#""Notes""#),
        ("redirect_uris", r#"["https://app.example/cb"]"#),
        ("token_endpoint_auth_method", r#""client_secret_basic""#),
        ("id_token_signed_response_alg", r#""ES256""#),
    ];
    let members: BTreeMap<_, _> = own.iter().chain(more).copied().collect();
    let members = members
        .iter()
        .map(|(name, value)| format!(r#""{name}":{value}"#));
    format!("{{{}}}", members.collect::<Vec<_>>().join(","))
}

fn listed(home: &Home) -> Result<(Got, String), String> {
    let (status, text) = ask(home, "GET", "", "")?;
    assert_eq!(status, 200, "{text}");
    Ok((read(&text)?, text))
}

fn version(home: &Home) -> Result<u64, String> {
    listed(home)?.0.version.ok_or_else(|| "no version".into())
}

fn form(home: &Home, entry: &str) -> Result<String, String> {
    Ok(match listed(home)?.0.version {
        Some(version) => format!(r#"{{"version":{version},"application":{entry}}}"#),
        None => format!(r#"{{"application":{entry}}}"#),
    })
}

fn refused(member: Option<&str>, reason: &str, (status, text): &(u16, String)) -> Check {
    let got = read(text)?;
    assert_eq!(*status, 422, "{text}");
    assert_eq!(got.kind, "https://ident.rs/problem/application");
    assert_eq!(
        (got.member.as_deref(), got.reason.as_str()),
        (member, reason),
        "{text}"
    );
    assert!(got.detail.ends_with('.'), "{text}");
    Ok(())
}

fn log(home: &Home) -> Result<Vec<(String, String)>, String> {
    let path = format!("{ID}/api/v1/admin/users/{}/audit", home.site.account);
    let got = home.send(&request("GET", &path, &home.cookies())?)?;
    let entries: Got = ok(serde_json::from_slice(got.body()))?;
    let named = entries.entries.into_iter();
    Ok(named
        .filter_map(|entry| Some((entry.event, entry.application?)))
        .collect())
}

fn digest_text(home: &Home) -> Result<String, String> {
    let row = home.row(&ProviderKey::Application(digest("app")));
    let row = row.ok_or("no row")?;
    let digest = row.get(18..50).ok_or("no digest")?;
    Ok(ident_base::b64url_encode(digest))
}

#[test]
fn an_application_is_added_changed_given_another_secret_and_removed() -> Check {
    let home = Home::new()?;
    home.site.put_in(&["staff"], 90)?;
    let empty = r#"{"applications":[],"algorithms":["ES256","RS256"],"device_grant":false,"issuer":"https://example.org"}"#;
    assert_eq!(listed(&home)?.1, empty);

    let id = digest("app").to_b64url();
    let (status, added) = ask(&home, "POST", "", &form(&home, &app(&[]))?)?;
    let secret = read(&added)?.secret.ok_or("no secret")?;
    let want = format!(r#"{{"id":"{id}","enters":"nobody","secret":"{secret}"}}"#);
    assert_eq!((status, added), (SAVED, want));
    assert_eq!(
        ident_base::b64url_decode(&secret).map_or(0, |raw| raw.len()),
        32
    );
    assert!(told(&home.enters("app")?));

    let own = digest_text(&home)?;
    let at = version(&home)?;
    let shown = format!(
        r#"{{"version":{at},"applications":[{{"id":"{id}","declared":false,"enters":"nobody","application":{{"client_id":"app","redirect_uris":["{CB}"],"post_logout_redirect_uris":[],"token_endpoint_auth_method":"client_secret_basic","id_token_signed_response_alg":"ES256","pkce_optional":false,"preauthorized":false,"refresh":false,"groups":[],"resources":[],"client_name":"Notes","backchannel_logout_session_required":false,"device_grant":false}}}}],"algorithms":["ES256","RS256"],"device_grant":false,"issuer":"https://example.org"}}"#
    );
    assert_eq!(listed(&home)?.1, shown);

    let path = format!("/{id}");
    let staff = app(&[
        ("groups", r#"["staff"]"#),
        ("preauthorized", "true"),
        ("backchannel_logout_uri", r#""https://app.example/bye""#),
        ("backchannel_logout_session_required", "true"),
    ]);
    let body = form(&home, &staff)?;
    let want = format!(r#"{{"id":"{id}","enters":"groups"}}"#);
    assert_eq!(ask(&home, "PUT", &path, &body)?, (SAVED, want));
    let asked = common::authorize_request(&[("client_id", "app")], &home.cookies())?;
    code_in(&home.send(&asked)?)?;
    let told = r#""backchannel_logout_uri":"https://app.example/bye","backchannel_logout_session_required":true"#;
    assert!(listed(&home)?.1.contains(told));
    let (status, late) = ask(&home, "PUT", &path, &body)?;
    assert_eq!(
        (status, read(&late)?.kind.as_str()),
        (409, "https://ident.rs/problem/changed")
    );
    assert_eq!(digest_text(&home)?, own);

    let body = format!(r#"{{"version":{}}}"#, version(&home)?);
    let (status, renewed) = ask(&home, "POST", &format!("/{id}/secret"), &body)?;
    let other = read(&renewed)?.secret.ok_or("no secret")?;
    assert_eq!(
        (status, renewed),
        (SAVED, format!(r#"{{"secret":"{other}"}}"#))
    );
    assert_ne!(other, secret);
    assert_ne!(digest_text(&home)?, own);
    let list = listed(&home)?.1;
    for hidden in [&secret, &other, &digest_text(&home)?] {
        assert!(!list.contains(hidden.as_str()));
    }

    let path = format!("/{id}?version={}", version(&home)?);
    assert_eq!(ask(&home, "DELETE", &path, "")?, (204, String::new()));
    assert_eq!(home.enters("app")?, "400");
    assert_eq!(ask(&home, "DELETE", &path, "")?.0, 404);

    let want = [
        "application-removed",
        "application-secret-renewed",
        "application-changed",
        "application-changed",
        "application-added",
    ];
    assert_eq!(
        log(&home)?,
        want.map(|event| (event.to_owned(), "app".to_owned()))
    );
    Ok(())
}

#[test]
fn a_refusal_names_the_member_and_says_nothing_that_was_sent() -> Check {
    let mut home = Home::new()?;
    let list = format!(
        r#"{{"clients":[{}],"resources":[{{"resource":"https://api.example.org","scope":"read",
        "access_token_signed_response_alg":"RS256"}}]}}"#,
        entry_of("own")
    );
    home.list = listing(&list)?;
    let before = home.row(&ProviderKey::Applications);
    let issuer = format!(r#""{ID}""#);
    let secret = format!(r#""{}""#, digest("marked").to_b64url());
    for (member, sent, reason) in [
        ("redirect_uris", r#""https://marked.example/""#, "value"),
        (
            "redirect_uris",
            r#"["https://marked.example/<b>"]"#,
            "value",
        ),
        ("redirect_uris", "[]", "value"),
        ("redirect_uris", r#"["http://127.0.0.1/marked"]"#, "https"),
        ("redirect_uris", r#"["org.marked:/cb"]"#, "https"),
        (
            "post_logout_redirect_uris",
            r#"["http://[::1]/marked"]"#,
            "https",
        ),
        (
            "backchannel_logout_uri",
            r#""http://marked.example/""#,
            "https",
        ),
        (
            "backchannel_logout_uri",
            r#""https://10.0.0.1/marked""#,
            "value",
        ),
        ("backchannel_logout_session_required", "true", "value"),
        ("groups", r#"["marked","marked"]"#, "value"),
        ("groups", "null", "value"),
        ("groups", r#""marked""#, "value"),
        ("client_id", r#""marked id""#, "value"),
        ("client_id", "7", "value"),
        ("client_id", r#""own""#, "declared"),
        ("client_id", r#""https://api.example.org""#, "declared"),
        ("client_id", &issuer, "issuer"),
        ("client_name", r#""marked\n""#, "value"),
        ("client_secret_sha256", &secret, "secret"),
        ("token_endpoint_auth_method", r#""marked""#, "value"),
        ("id_token_signed_response_alg", r#""marked""#, "value"),
        ("id_token_signed_response_alg", r#""ML-DSA-65""#, "keyless"),
        ("device_grant", "true", "not-built"),
        (
            "resources",
            r#"[{"resource":"https://marked.example","scope":"read"}]"#,
            "grant",
        ),
        (
            "role_claim",
            r#"{"name":"sub","roles":[{"group":"marked","value":"a"}]}"#,
            "value",
        ),
    ] {
        let body = format!(r#"{{"application":{}}}"#, app(&[(member, sent)]));
        let got = ask(&home, "POST", "", &body)?;
        refused(Some(member), reason, &got)?;
        assert!(!got.1.contains("marked"), "{}", got.1);
    }
    let public = [
        ("token_endpoint_auth_method", r#""none""#),
        ("preauthorized", "true"),
    ];
    let own = app(&[]);
    let lacking = own
        .replace("redirect_uris", "refresh")
        .replace(&format!(r#"["{CB}"]"#), "true");
    for (entry, member, reason) in [
        (app(&public), Some("preauthorized"), "public"),
        (lacking, Some("redirect_uris"), "absent"),
        (app(&[("marked", "1")]), None, "unknown"),
    ] {
        let got = ask(&home, "POST", "", &format!(r#"{{"application":{entry}}}"#))?;
        refused(member, reason, &got)?;
        assert!(!got.1.contains("marked"), "{}", got.1);
    }
    let more = format!(r#"{{"application":{own},"more":1}}"#);
    for body in ["{}", r#"{"application":1}"#, "[", &more] {
        let (status, text) = ask(&home, "POST", "", body)?;
        assert_eq!(
            (status, read(&text)?.kind.as_str()),
            (400, "https://ident.rs/problem/malformed")
        );
    }
    assert_eq!(home.row(&ProviderKey::Applications), before);
    Ok(())
}

#[test]
fn a_declared_application_is_shown_and_changed_by_no_route() -> Check {
    let mut home = Home::new()?;
    let open = entry_of("open");
    let with = |id: &str, groups: &str| {
        open.replace("open", id)
            .replace(r#","groups":"everybody""#, groups)
    };
    let (closed, unsaid) = (with("closed", r#","groups":["staff"]"#), with("unsaid", ""));
    let keyless = open
        .replace("open", "keyless")
        .replace("ES256", "ML-DSA-65");
    home.list = listing(&format!(
        r#"{{"clients":[{open},{closed},{unsaid},{keyless}]}}"#
    ))?;
    let (list, text) = listed(&home)?;
    let seen = |one: &One| {
        let entry = one.application.as_ref()?;
        let fault = one.fault.as_ref().map(|fault| fault.reason.clone());
        Some((
            one.declared,
            one.enters.clone()?,
            entry.client_id.clone(),
            entry.groups.clone(),
            fault,
        ))
    };
    let staff = Some(vec!["staff".to_owned()]);
    let want = [
        Some((true, "everybody".to_owned(), "open".to_owned(), None, None)),
        Some((true, "groups".to_owned(), "closed".to_owned(), staff, None)),
        Some((
            true,
            "nobody".to_owned(),
            "unsaid".to_owned(),
            Some(Vec::new()),
            None,
        )),
        Some((
            true,
            "everybody".to_owned(),
            "keyless".to_owned(),
            None,
            Some("keyless".to_owned()),
        )),
    ];
    assert_eq!(list.applications.iter().map(seen).collect::<Vec<_>>(), want);
    assert!(!text.contains("client_secret_sha256"));
    assert!(!text.contains(&digest(token::SECRET).to_b64url()));

    let id = digest("open").to_b64url();
    let entry = app(&[("client_id", r#""open""#)]);
    let put = format!(r#"{{"version":1,"application":{entry}}}"#);
    for (method, rest, body) in [
        ("PUT", format!("/{id}"), put.as_str()),
        ("POST", format!("/{id}/secret"), r#"{"version":1}"#),
        ("DELETE", format!("/{id}?version=1"), ""),
    ] {
        refused(
            Some("client_id"),
            "declared",
            &ask(&home, method, &rest, body)?,
        )?;
    }
    Ok(())
}

#[test]
fn only_an_administrator_with_a_fresh_sign_in_reads_or_changes_them() -> Check {
    let home = Home::new()?;
    let id = digest("app").to_b64url();
    let body = format!(r#"{{"application":{}}}"#, app(&[]));
    let put = format!(r#"{{"version":1,"application":{}}}"#, app(&[]));
    let each = [
        ("GET", String::new(), ""),
        ("POST", String::new(), body.as_str()),
        ("PUT", format!("/{id}"), put.as_str()),
        ("POST", format!("/{id}/secret"), r#"{"version":1}"#),
        ("DELETE", format!("/{id}?version=1"), ""),
    ];
    let kind = |text: &str| read(text).map(|got| got.kind);
    let before = home.site.rig.object_contents();
    for (method, rest, body) in &each {
        let (status, text) = ask_as(&home, method, rest, body, &home.cookies()[..1])?;
        assert_eq!(
            (status, kind(&text)?.as_str()),
            (403, "https://ident.rs/problem/anonymous")
        );
        if *method == "GET" {
            continue;
        }
        let types: &[&str] = if body.is_empty() {
            &[]
        } else {
            &["application/json"]
        };
        for origins in [&[][..], &["https://evil.example"]] {
            let path = format!("{PATH}{rest}");
            let asked = resume_request(method, &path, origins, types, body, &home.cookies())?;
            let (status, _, text) = shape(&home.send(&asked)?);
            let text = ok(String::from_utf8(text))?;
            assert_eq!(
                (status, kind(&text)?.as_str()),
                (403, "https://ident.rs/problem/origin")
            );
        }
    }
    let now = home.site.rig.mem.now.get();
    home.site
        .rig
        .mem
        .now
        .set(now + ident_accounts::FRESH_SECS + 1);
    for (method, rest, body) in &each {
        let (status, text) = ask(&home, method, rest, body)?;
        assert_eq!(
            (status, kind(&text)?.as_str()),
            (403, "https://ident.rs/problem/step-up")
        );
    }
    assert_eq!(home.site.rig.object_contents(), before);
    Ok(())
}

#[test]
fn a_change_whose_answer_is_lost_says_to_look_again() -> Check {
    let home = Home::new()?;
    let body = form(&home, &app(&[]))?;
    home.site.rig.mem.script(6, Script::Lose);
    for nth in 7..10 {
        home.site.rig.mem.script(nth, Script::Fail(RpcError::Store));
    }
    let (status, text) = ask(&home, "POST", "", &body)?;
    assert_eq!(
        (status, read(&text)?.reason.as_str()),
        (503, "unsure"),
        "{text}"
    );
    home.site.rig.mem.stuck.borrow_mut().clear();
    assert_eq!(listed(&home)?.0.applications.len(), 1);
    assert_eq!(log(&home)?.len(), 1);
    Ok(())
}

#[test]
fn an_application_that_nobody_can_enter_is_shown_with_why_and_is_removed() -> Check {
    let home = Home::new()?;
    for id in [r#""app""#, r#""torn""#] {
        let body = form(&home, &app(&[("client_id", id)]))?;
        assert_eq!(ask(&home, "POST", "", &body)?.0, SAVED);
    }
    home.overwrite(
        &ProviderKey::Provider(Key::Client(digest("app"))),
        vec![1, 2],
    )?;
    home.overwrite(&ProviderKey::Application(digest("torn")), vec![9])?;
    let seen = |one: &One| {
        let fault = one.fault.as_ref().map(|fault| fault.reason.clone());
        (one.application.is_some(), one.enters.clone(), fault)
    };
    let why = || Some("unreadable".to_owned());
    let want = [
        (true, Some("nobody".to_owned()), why()),
        (false, None, why()),
    ];
    let list = listed(&home)?.0;
    assert_eq!(list.applications.iter().map(seen).collect::<Vec<_>>(), want);
    let id = digest("torn").to_b64url();
    let body = format!(r#"{{"version":{}}}"#, version(&home)?);
    let (status, text) = ask(&home, "POST", &format!("/{id}/secret"), &body)?;
    let got = read(&text)?;
    assert_eq!((status, got.reason.as_str()), (500, "unreadable"));
    assert!(got.detail.contains("Give it again"), "{text}");
    let path = format!("/{id}?version={}", version(&home)?);
    assert_eq!(ask(&home, "DELETE", &path, "")?.0, 204);
    let last = ("application-removed".to_owned(), id);
    assert_eq!(log(&home)?.first(), Some(&last));

    home.overwrite(&ProviderKey::Applications, vec![1, 9])?;
    let (status, text) = ask(&home, "GET", "", "")?;
    assert_eq!((status, read(&text)?.reason.as_str()), (500, "unreadable"));
    Ok(())
}

#[test]
fn a_replacement_keeps_the_id_and_an_application_without_a_secret_is_given_none() -> Check {
    let home = Home::new()?;
    let entry = app(&[("token_endpoint_auth_method", r#""none""#)]);
    let id = digest("app").to_b64url();
    let want = format!(r#"{{"id":"{id}","enters":"nobody"}}"#);
    assert_eq!(
        ask(&home, "POST", "", &form(&home, &entry)?)?,
        (SAVED, want)
    );
    let body = format!(r#"{{"version":{}}}"#, version(&home)?);
    let got = ask(&home, "POST", &format!("/{id}/secret"), &body)?;
    refused(Some("token_endpoint_auth_method"), "public", &got)?;
    let other = form(&home, &app(&[("client_id", r#""other""#)]))?;
    refused(
        Some("client_id"),
        "fixed",
        &ask(&home, "PUT", &format!("/{id}"), &other)?,
    )?;
    let (_, changed) = ask(&home, "PUT", &format!("/{id}"), &form(&home, &app(&[]))?)?;
    assert_ne!(read(&changed)?.secret, None);
    let taken = form(&home, &app(&[]))?;
    refused(Some("client_id"), "taken", &ask(&home, "POST", "", &taken)?)
}

#[derive(Deserialize)]
struct Ready {
    applications: Vec<ReadyOne>,
}

#[derive(Deserialize)]
struct ReadyOne {
    application: BTreeMap<String, Box<RawValue>>,
    role_claim: Option<Roles>,
    unknown: Vec<String>,
    sources: Vec<String>,
}

#[derive(Deserialize)]
struct Roles {
    name: String,
    values: Vec<String>,
    kept: bool,
}

fn ready(home: &Home, cookies: &[String]) -> Result<(u16, String), String> {
    let path = format!("{ID}/api/v1/admin/ready-applications");
    let got = home.send(&request("GET", &path, cookies)?)?;
    let text = ok(String::from_utf8(got.body().clone()))?;
    Ok((got.status().as_u16(), text))
}

#[test]
fn each_ready_setting_is_taken_as_it_is_filled_in() -> Check {
    let home = Home::new()?;
    let (status, text) = ready(&home, &home.cookies())?;
    assert_eq!(status, 200, "{text}");
    let text = text.replace("{address}", "https://app.example:8443");
    let table: Ready = ok(serde_json::from_str(&text))?;
    assert!(!table.applications.is_empty());
    let mut keep = Vec::new();
    for one in table.applications {
        let mut entry = one.application;
        let named = |member: &str| entry.get(member).map(|value| value.get().to_owned());
        assert_eq!(named("groups"), None);
        assert!(!one.sources.is_empty(), "{entry:?}");
        for member in &one.unknown {
            let value = named(member);
            let left = [Some("[]"), Some(r#""RS256""#)].contains(&value.as_deref());
            assert!(left, "{member} of {entry:?}");
        }
        let id: String = ok(serde_json::from_str(&named("client_id").ok_or("no id")?))?;
        let body = form(&home, &ok(serde_json::to_string(&entry))?)?;
        let (status, added) = ask(&home, "POST", "", &body)?;
        assert_eq!(status, SAVED, "{entry:?}: {added}");
        assert!(added.contains(r#""enters":"nobody""#), "{added}");

        let Some(Roles { name, values, kept }) = one.role_claim else {
            continue;
        };
        if kept {
            keep.push(id.clone());
        }
        let roles = values.iter().enumerate();
        let roles =
            roles.map(|(at, value)| format!(r#"{{"group":"group-{at}","value":"{value}"}}"#));
        let roles = roles.collect::<Vec<_>>().join(",");
        let claim = format!(r#"{{"name":"{name}","roles":[{roles}]}}"#);
        entry.insert("role_claim".to_owned(), ok(RawValue::from_string(claim))?);
        let body = form(&home, &ok(serde_json::to_string(&entry))?)?;
        let path = format!("/{}", digest(&id).to_b64url());
        let (status, changed) = ask(&home, "PUT", &path, &body)?;
        assert_eq!(status, SAVED, "{entry:?}: {changed}");
    }
    assert_eq!(keep, ["immich", "open-webui"]);
    assert!(!listed(&home)?.1.contains("fault"));

    let refused = |cookies: &[String]| {
        let (status, text) = ready(&home, cookies)?;
        Ok::<_, String>((status, read(&text)?.kind))
    };
    let kind = |word: &str| (403, format!("https://ident.rs/problem/{word}"));
    assert_eq!(refused(&home.cookies()[..1])?, kind("anonymous"));
    let now = home.site.rig.mem.now.get();
    home.site
        .rig
        .mem
        .now
        .set(now + ident_accounts::FRESH_SECS + 1);
    assert_eq!(refused(&home.cookies())?, kind("step-up"));
    Ok(())
}
