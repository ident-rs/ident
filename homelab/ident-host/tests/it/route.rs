use crate::common;

use std::collections::HashSet;

use common::table::TABLE;
use http::{HeaderValue, Method, Response};
use ident_host::{
    API_PREFIX, LOGIN_PASSKEY_PATH, PASSKEY_START_PATH, Page, RESUME_PATH, Route, Target, unrouted,
};

type Check = Result<(), String>;

const PAGES: &[(Page, &str)] = &[
    (Page::Home, "/"),
    (Page::Setup, "/setup"),
    (Page::Link, "/link"),
    (Page::Login, "/login"),
    (Page::Consent, "/consent"),
    (Page::SignOut, "/sign-out"),
    (Page::Recover, "/recover"),
    (Page::Device, "/device"),
    (Page::Account, "/account"),
    (Page::Admin, "/admin"),
    (Page::Groups, "/groups"),
    (Page::Services, "/services"),
    (Page::Applications, "/applications"),
    (Page::History, "/history"),
    (Page::Health, "/health"),
    (Page::Backup, "/health/backup"),
];

const ALLOW: &[(&str, &str)] = &[
    ("/api/v1/setup", "POST"),
    ("/api/v1/links/redeem", "POST"),
    ("/api/v1/enrol", "POST"),
    ("/api/v1/enrol/passkey/start", "POST"),
    ("/api/v1/enrol/passkey/finish", "POST"),
    ("/api/v1/enrol/pair/start", "POST"),
    ("/api/v1/enrol/pair/finish", "POST"),
    ("/api/v1/login/passkey/start", "POST"),
    ("/api/v1/login/passkey", "POST"),
    ("/api/v1/login/pair", "POST"),
    ("/api/v1/login/application", "POST"),
    ("/api/v1/step-up/passkey", "POST"),
    ("/api/v1/step-up/pair", "POST"),
    ("/api/v1/logout", "POST"),
    ("/api/v1/recover/code", "POST"),
    ("/api/v1/recover/email", "POST"),
    ("/api/v1/account", "GET"),
    ("/api/v1/account/sessions", "GET, DELETE"),
    ("/api/v1/account/sessions/x7", "DELETE"),
    ("/api/v1/account/passkeys/x7", "PATCH, DELETE"),
    ("/api/v1/account/pair", "DELETE"),
    ("/api/v1/account/codes", "POST"),
    ("/api/v1/account/link", "POST"),
    ("/api/v1/account/consents", "GET"),
    ("/api/v1/account/consents/x7", "DELETE"),
    ("/api/v1/consent", "POST"),
    ("/api/v1/consent/question", "POST"),
    ("/api/v1/sign-out", "POST"),
    ("/api/v1/sign-out/question", "POST"),
    ("/api/v1/admin/users", "GET, POST"),
    ("/api/v1/admin/users/x7", "GET, DELETE"),
    ("/api/v1/admin/users/x7/disable", "POST"),
    ("/api/v1/admin/users/x7/enable", "POST"),
    ("/api/v1/admin/users/x7/open", "POST"),
    ("/api/v1/admin/history", "GET"),
    ("/api/v1/admin/export", "POST"),
    ("/api/v1/admin/users/x7/groups", "PUT"),
    ("/api/v1/admin/users/x7/email", "PUT"),
    ("/api/v1/admin/users/x7/vouch", "POST"),
    ("/api/v1/admin/users/x7/end", "PUT"),
    ("/api/v1/admin/users/x7/role", "PUT"),
    ("/api/v1/admin/users/x7/link", "POST"),
    ("/api/v1/admin/users/x7/sessions", "GET, DELETE"),
    ("/api/v1/admin/users/x7/sessions/x7", "DELETE"),
    ("/api/v1/admin/users/x7/audit", "GET"),
    ("/api/v1/device/verify", "POST"),
    ("/api/v1/device/approve", "POST"),
    ("/api/v1/directory/roster", "GET"),
    ("/api/v1/directory/groups", "POST"),
    ("/api/v1/directory/groups/x7", "PATCH, DELETE"),
    ("/api/v1/directory/memberships/x7", "PUT"),
    ("/", "GET"),
    ("/setup", "GET"),
    ("/link", "GET"),
    ("/login", "GET"),
    ("/consent", "GET"),
    ("/sign-out", "GET"),
    ("/recover", "GET"),
    ("/device", "GET"),
    ("/account", "GET"),
    ("/admin", "GET"),
    ("/groups", "GET"),
    ("/services", "GET"),
    ("/applications", "GET"),
    ("/history", "GET"),
    ("/health", "GET"),
    ("/health/backup", "GET"),
    ("/login/resume", "POST"),
];

const VERBS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];
const OTHERS: [&str; 5] = ["HEAD", "OPTIONS", "get", "Get", "QUERY"];

const LONG_ID: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCdE";

const MISSING: &[&str] = &[
    "/api/v1",
    "/api/v1/",
    "/api/v1/nope",
    "/api/v1/login",
    "/api/v1/login/passkey/",
    "/api/v1/login/passkey/start/x",
    "/api/v1//login/passkey",
    "/api/v1/Login/passkey",
    "/api/v1/login%2Fpasskey",
    "/api/v1/login/resume",
    "/api/v1/health",
    "/api/v1/account/passkeys",
    "/api/v1/account/sessions/x/y",
    "/api/v1/admin/users/",
    "/api/v1/admin/users//groups",
    "/api/v1/admin/users/x/",
    "/api/v1/admin/users/x/nope",
    "/api/v1/admin/users/x/groups/y",
    "/api/v1/admin/users/x/GROUPS",
];

const OUTSIDE: &[&str] = &[
    "",
    "//",
    "*",
    "/api",
    "/api/",
    "/api/v1x",
    "/api/v10/setup",
    "/api/v2/setup",
    "/API/v1/setup",
    "//api/v1/setup",
    "api/v1/setup",
    "/login/",
    "/Login",
    "/login/resume/",
    "/login/resume/x",
    "/setup/x",
    "/consent/",
    "/ui/0123456789abcdef/base.css",
    "/healthz",
    "/token",
    "/authorize",
    "/userinfo",
    "/jwks.json",
    "/.well-known/openid-configuration",
    "/favicon.ico",
];

const METHOD_BODY: &[u8] =
    br#"{"type":"https://ident.rs/problem/method","title":"The method is not allowed","status":405}"#;
const MISSING_BODY: &[u8] =
    br#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;

fn method(text: &str) -> Result<Method, String> {
    Method::from_bytes(text.as_bytes()).map_err(|e| format!("{text:?}: {e}"))
}

fn concrete(path: &str, id: &str) -> String {
    format!("{API_PREFIX}{}", path.replace("{id}", id))
}

fn every_method() -> Result<Vec<Method>, String> {
    VERBS
        .iter()
        .chain(OTHERS.iter())
        .map(|m| method(m))
        .collect()
}

fn lines(response: &Response<Vec<u8>>, name: &str) -> Vec<Vec<u8>> {
    response
        .headers()
        .get_all(name)
        .iter()
        .map(|value: &HeaderValue| value.as_bytes().to_vec())
        .collect()
}

fn answered(
    response: Option<Response<Vec<u8>>>,
    status: u16,
    allow: Option<&str>,
    body: &[u8],
) -> Check {
    let response = response.ok_or_else(|| "no answer".to_string())?;
    assert_eq!(response.status().as_u16(), status);
    assert_eq!(response.headers().len(), 2 + usize::from(allow.is_some()));
    assert_eq!(
        lines(&response, "content-type"),
        vec![b"application/problem+json".to_vec()]
    );
    assert_eq!(
        lines(&response, "cache-control"),
        vec![b"no-store".to_vec()]
    );
    let wanted: Vec<Vec<u8>> = allow
        .map(|list| list.as_bytes().to_vec())
        .into_iter()
        .collect();
    assert_eq!(lines(&response, "allow"), wanted);
    assert_eq!(response.body().as_slice(), body);
    Ok(())
}

#[test]
fn the_table_resolves_exactly() -> Check {
    let ids = ["x7", "a", "..", "%2F", "{id}", LONG_ID];
    for &(route, verb, path) in TABLE {
        assert_eq!(route.method(), verb);
        assert_eq!(route.path(), path);
        let own = method(verb)?;
        for id in ids {
            assert_eq!(
                Target::resolve(&own, &concrete(path, id)),
                Target::Api(route)
            );
        }
    }
    let mut paths: Vec<String> = TABLE
        .iter()
        .map(|&(_, _, path)| concrete(path, "x7"))
        .collect();
    paths.sort();
    paths.dedup();
    for path in &paths {
        for verb in VERBS {
            let want = TABLE
                .iter()
                .find(|&&(_, own, row)| own == verb && concrete(row, "x7") == *path)
                .map_or(Target::Method, |&(route, _, _)| Target::Api(route));
            assert_eq!(Target::resolve(&method(verb)?, path), want, "{verb} {path}");
        }
        for other in OTHERS {
            assert_eq!(
                Target::resolve(&method(other)?, path),
                Target::Method,
                "{other} {path}"
            );
        }
    }
    for &(page, path) in PAGES {
        assert_eq!(page.path(), path);
        for verb in VERBS {
            let want = if verb == "GET" {
                Target::Page(page)
            } else {
                Target::Method
            };
            assert_eq!(Target::resolve(&method(verb)?, path), want, "{verb} {path}");
        }
        for other in OTHERS {
            assert_eq!(
                Target::resolve(&method(other)?, path),
                Target::Method,
                "{other} {path}"
            );
        }
    }
    for verb in VERBS {
        let want = if verb == "POST" {
            Target::Resume
        } else {
            Target::Method
        };
        assert_eq!(Target::resolve(&method(verb)?, RESUME_PATH), want, "{verb}");
    }
    for other in OTHERS {
        assert_eq!(
            Target::resolve(&method(other)?, RESUME_PATH),
            Target::Method,
            "{other}"
        );
    }
    assert_eq!(
        TABLE
            .iter()
            .map(|&(route, _, _)| route)
            .collect::<HashSet<_>>()
            .len(),
        TABLE.len()
    );
    assert_eq!(
        PAGES
            .iter()
            .map(|&(page, _)| page)
            .collect::<HashSet<_>>()
            .len(),
        PAGES.len()
    );
    Ok(())
}

#[test]
fn nothing_but_the_table_resolves() -> Check {
    for own in every_method()? {
        for path in MISSING {
            assert_eq!(Target::resolve(&own, path), Target::Missing, "{own} {path}");
        }
        for path in OUTSIDE {
            assert_eq!(Target::resolve(&own, path), Target::Outside, "{own} {path}");
        }
    }
    Ok(())
}

#[test]
fn a_known_path_under_another_method_is_405_with_its_methods() -> Check {
    assert_eq!(ALLOW.len(), 51 + PAGES.len() + 1);
    for &(path, allow) in ALLOW {
        let named: Vec<&str> = allow.split(", ").collect();
        for verb in VERBS {
            let answer = unrouted(&method(verb)?, path);
            if named.contains(&verb) {
                assert!(answer.is_none(), "{verb} {path}: {answer:?}");
            } else {
                answered(answer, 405, Some(allow), METHOD_BODY)?;
            }
        }
        for other in OTHERS {
            answered(
                unrouted(&method(other)?, path),
                405,
                Some(allow),
                METHOD_BODY,
            )?;
        }
    }
    Ok(())
}

#[test]
fn an_unknown_api_path_is_the_missing_problem() -> Check {
    for own in every_method()? {
        for path in MISSING {
            answered(unrouted(&own, path), 404, None, MISSING_BODY)?;
        }
        for path in OUTSIDE {
            let answer = unrouted(&own, path);
            assert!(answer.is_none(), "{own} {path}: {answer:?}");
        }
    }
    Ok(())
}

#[test]
fn the_served_paths_are_the_tables() -> Check {
    let served = [
        (LOGIN_PASSKEY_PATH, Some(Route::LoginPasskey)),
        (PASSKEY_START_PATH, Some(Route::PasskeyStart)),
        (RESUME_PATH, None),
    ];
    for (path, route) in served {
        let post = method("POST")?;
        let want = route.map_or(Target::Resume, Target::Api);
        assert_eq!(Target::resolve(&post, path), want);
        if let Some(route) = route {
            assert_eq!(path, format!("{API_PREFIX}{}", route.path()));
            assert_eq!(route.method(), "POST");
        }
        assert!(unrouted(&post, path).is_none());
        answered(
            unrouted(&method("GET")?, path),
            405,
            Some("POST"),
            METHOD_BODY,
        )?;
    }
    Ok(())
}
