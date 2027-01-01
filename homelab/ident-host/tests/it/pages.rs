use crate::common;

use common::answer::lines;
use common::pages::{
    ASSETS, Built, CSS, FONT, HTML, ICON, JS, LOGIN, PAGES, SCRIPT, STYLE, bytes, files, manifest,
    read,
};
use common::ring::{full, with_ring};
use common::setup::{OWN, sent, served};
use common::{Check, Rig, address, bare, block_on, problem, provider, shape};
use http::Response;
use ident_accounts::ServiceName;
use ident_host::{Bundle, BundleError, Deployment, serve};
use sha2::{Digest as _, Sha256};

const METHOD: &str = r#"{"type":"https://ident.rs/problem/method","title":"The method is not allowed","status":405}"#;

fn alone(built: Built) -> Result<(), BundleError> {
    read(&manifest(&[built])).map(|_| ())
}

#[test]
fn a_bundle_is_read_whole_or_refused() -> Check {
    let whole = common::pages::bundle()?;
    assert_eq!(
        format!("{whole:?}"),
        r#"{"/link", "/login", "/setup", "/ui/0123456789abcdef/base.css", "/ui/0123456789abcdef/geist.woff2", "/ui/0123456789abcdef/icon.svg", "/ui/0123456789abcdef/login.js"}"#
    );
    assert_eq!(format!("{:?}", common::pages::none()?), "{}");
    for built in files() {
        assert_eq!(alone(built), Ok(()), "{}", built.path);
    }

    let entry = r#""path":"/login","file":"pages/login.html","type":"text/html; charset=utf-8""#;
    let digest = format!(r#""sha256":"{}""#, LOGIN.sha256);
    let object = format!("{{{entry},{digest}}}");
    let one = common::ok(read(&format!("[{object}]")))?;
    assert_eq!(format!("{one:?}"), r#"{"/login"}"#);
    let values = format!(
        r#"["/login","pages/login.html","text/html; charset=utf-8","{}"]"#,
        LOGIN.sha256
    );
    for text in [
        String::new(),
        "[".to_owned(),
        "{}".to_owned(),
        "null".to_owned(),
        object.clone(),
        format!("[{object}]x"),
        format!("[{values}]"),
        format!(r#"[{{{entry},{digest},"etag":"x"}}]"#),
        format!("[{{{entry},{digest},{digest}}}]"),
        format!("[{{{entry}}}]"),
        format!(r#"[{{{entry},"sha256":1}}]"#),
        format!(r#"[{{{entry},"sha256":null}}]"#),
        format!("[{object},1]"),
    ] {
        assert_eq!(
            read(&text).map(|_| ()),
            Err(BundleError::Manifest),
            "{text}"
        );
    }

    for path in ["/health", "/health/backup", "/nope", "/login/"] {
        let got = alone(Built { path, ..LOGIN });
        assert_eq!(got, Err(BundleError::Path), "{path}");
    }
    for path in [
        "/ui/x.css",
        "/ui/0123456789abcde/base.css",
        "/ui/0123456789abcdef0/base.css",
        "/ui/0123456789ABCDEF/base.css",
        "/ui/0123456789abcdef/A.css",
        "/ui/0123456789abcdef/0a.css",
        "/ui/0123456789abcdef/-a.css",
        "/ui/0123456789abcdef/../base.css",
        "/ui/0123456789abcdef/base.txt",
    ] {
        let got = alone(Built { path, ..STYLE });
        assert_eq!(got, Err(BundleError::Path), "{path}");
    }
    let twice = read(&manifest(&[LOGIN, STYLE, LOGIN]));
    assert_eq!(twice.map(|_| ()), Err(BundleError::Path));

    for (built, media) in [
        (LOGIN, "text/html"),
        (LOGIN, CSS),
        (SCRIPT, CSS),
        (STYLE, "text/css"),
        (FONT, "application/octet-stream"),
        (ICON, "image/png"),
    ] {
        let got = alone(Built { media, ..built });
        assert_eq!(got, Err(BundleError::Type), "{} as {media}", built.path);
    }

    let text = manifest(&files());
    for built in files() {
        let absent = |name: &str| bytes(name).filter(|_| name != built.file);
        let got = Bundle::read(text.as_bytes(), absent).map(|_| ());
        assert_eq!(got, Err(BundleError::File), "no {}", built.file);
        let changed = |name: &str| {
            let mut bytes = bytes(name)?;
            if name == built.file {
                *bytes.last_mut()? ^= 1;
            }
            Some(bytes)
        };
        let got = Bundle::read(text.as_bytes(), changed).map(|_| ());
        assert_eq!(got, Err(BundleError::File), "another {}", built.file);
    }
    let upper = text.replace(LOGIN.sha256, &LOGIN.sha256.to_uppercase());
    assert_ne!(upper, text);
    assert_eq!(read(&upper).map(|_| ()), Err(BundleError::File));
    Ok(())
}

#[test]
fn a_page_names_the_service_and_says_what_the_deployment_offers() -> Check {
    let body = r#"<!doctype html><html lang="en"><p>to <strong data-service>this service</strong>, <strong data-service>this service</strong>"#;
    let sum: String = Sha256::digest(body)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let text = format!(
        r#"[{{"path":"/login","file":"a","type":"{HTML}","sha256":"{sum}"}},{{"path":"{}","file":"b","type":"{JS}","sha256":"{sum}"}}]"#,
        SCRIPT.path
    );
    let rig = with_ring(&full()?)?;
    for (passwords, mails, root) in [
        (true, true, r#"<html lang="en" data-passwords data-mails>"#),
        (true, false, r#"<html lang="en" data-passwords>"#),
        (false, true, r#"<html lang="en" data-mails>"#),
        (false, false, r#"<html lang="en">"#),
    ] {
        let read = Bundle::read(text.as_bytes(), |_| Some(body.as_bytes().to_vec()));
        let service = common::ok(ServiceName::parse(r#"A <b> & "C""#))?;
        let pages = common::ok(read)?.named(&service, passwords, mails);
        let deployment = Deployment::new(address(OWN)?, provider()?.lifetimes(), pages);
        let get = |path| {
            let request = sent("GET", path, &[], &[], b"", &[])?;
            let answer = block_on(serve(&rig.mem, &rig.core, &deployment, request))?;
            common::ok(String::from_utf8(answer.into_body()))
        };
        let name = r#"<strong data-service>A &lt;b&gt; &amp; "C"</strong>"#;
        assert_eq!(
            get("/login")?,
            format!("<!doctype html>{root}<p>to {name}, {name}")
        );
        assert_eq!(get(SCRIPT.path)?, body);
    }
    Ok(())
}

fn ask(rig: &Rig, method: &str, path: &str) -> Result<Response<Vec<u8>>, String> {
    served(&rig.mem, &rig.core, sent(method, path, &[], &[], b"", &[])?)
}

#[test]
fn a_file_of_the_bundle_is_answered_at_its_exact_path() -> Check {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    let pages = PAGES.map(|built| (built, "no-store, no-transform"));
    let assets = ASSETS.map(|built| (built, "public, max-age=31536000, immutable"));
    for (built, cache) in pages.into_iter().chain(assets) {
        for query in ["", "?", "?v=1&path=/nope"] {
            let what = format!("{}{query}", built.path);
            let got = ask(&rig, "GET", &what)?;
            assert_eq!(got.status().as_u16(), 200, "{what}");
            assert_eq!(got.body().as_slice(), built.body, "{what}");
            assert_eq!(lines(&got, "content-type"), [built.media], "{what}");
            assert_eq!(lines(&got, "cache-control"), [cache], "{what}");
            assert_eq!(lines(&got, "etag"), Vec::<String>::new(), "{what}");
        }
    }
    assert_eq!(rig.mem.calls(), Vec::new());
    Ok(())
}

#[test]
fn a_path_the_bundle_does_not_hold_is_no_page() -> Check {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    for path in ["/", "/consent", "/recover"] {
        assert_eq!(shape(&ask(&rig, "GET", path)?), bare(501), "{path}");
    }
    let mut barred = problem(405, METHOD);
    barred.1.push(("allow".to_owned(), b"GET".to_vec()));
    for (method, path) in [
        ("POST", "/consent"),
        ("POST", LOGIN.path),
        ("HEAD", LOGIN.path),
        ("HEAD", STYLE.path),
        ("POST", STYLE.path),
    ] {
        let got = ask(&rig, method, path)?;
        assert_eq!(shape(&got), barred, "{method} {path}");
    }

    for path in [
        "/ui/",
        "/ui/0123456789abcdef",
        "/ui/fedcba9876543210/base.css",
        "/ui/0123456789abcdef/base.CSS",
    ] {
        let got = ask(&rig, "GET", path)?;
        assert_eq!(shape(&got), (404, Vec::new(), Vec::new()), "{path}");
    }
    assert_eq!(rig.mem.calls(), Vec::new());
    Ok(())
}

#[test]
fn a_page_of_another_version_is_loaded_again_by_its_script() -> Check {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    let path = "/ui/fedcba9876543210/login.js";
    let got = ask(&rig, "GET", path)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(lines(&got, "content-type"), [common::pages::JS]);
    assert_eq!(lines(&got, "cache-control"), ["no-store"]);
    let text = String::from_utf8_lossy(got.body()).into_owned();
    assert!(text.contains("!=='reload')location.reload()"), "{text}");
    assert_eq!(rig.mem.calls(), Vec::new());
    assert_eq!(ask(&rig, "HEAD", path)?.status().as_u16(), 404);
    Ok(())
}

#[test]
fn a_request_that_must_not_redirect_gets_a_page_in_the_look_of_the_others() -> Check {
    let rig = with_ring(&full()?)?;
    let service = common::ok(ServiceName::parse(r#"A <b> & "C""#))?;
    let pages = common::pages::two_styles()?.named(&service, true, true);
    let deployment = Deployment::new(address(OWN)?, provider()?.lifetimes(), pages);
    let page = |title: &str, words: &str| {
        format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><title>{title}</title><link rel="icon" href="{}"><link rel="stylesheet" href="{}"></head><body><main><h1>{title}</h1>{words}<p><a href="/">Go to your services</a></p></main></body></html>"#,
            ICON.path, STYLE.path
        )
    };
    let refused = "Sign-in cannot go on";
    let name = r#"<strong>A &lt;b&gt; &amp; "C"</strong>"#;
    for (set, words) in [
        (
            ("client_id", "nobody<b>"),
            format!(
                "<p>The application that sent you here is not known to {name}.</p><p>Tell the person who runs the application: its client_id has to be the one registered here, letter for letter.</p>"
            ),
        ),
        (
            ("redirect_uri", "https://elsewhere.example/%3Cb%3E"),
            format!(
                "<p>The application wants you sent back to an address that {name} does not have for it.</p><p>Tell the person who runs the application: its redirect_uri has to be registered here, letter for letter.</p>"
            ),
        ),
        (
            ("client_id", ""),
            format!(
                "<p>The request that came to {name} is not complete, or it is over.</p><p>Go back to the application and start again. If this page comes back, tell the person who runs it.</p>"
            ),
        ),
    ] {
        let request = common::authorize_request(&[set], &[])?;
        let got = block_on(serve(&rig.mem, &rig.core, &deployment, request))?;
        assert_eq!(got.status().as_u16(), 400, "{set:?}");
        assert_eq!(lines(&got, "content-type"), [HTML], "{set:?}");
        let text = String::from_utf8_lossy(got.body());
        assert_eq!(text, page(refused, &words), "{set:?}");
    }
    Ok(())
}

#[test]
fn a_browser_is_told_that_there_is_no_such_page() -> Check {
    let rig = with_ring(&full()?)?;
    let asked = |method, path| {
        let mut request = sent(method, path, &[], &[], b"", &[])?;
        let accept = http::HeaderValue::from_static("text/html,*/*;q=0.8");
        request.headers_mut().insert("accept", accept);
        served(&rig.mem, &rig.core, request)
    };
    let got = asked("GET", "/no-such-page")?;
    assert_eq!(got.status().as_u16(), 404);
    assert_eq!(lines(&got, "content-type"), [common::pages::HTML]);
    let policy = lines(&got, "content-security-policy").join("");
    assert!(policy.contains("frame-ancestors 'none'"), "{policy}");
    assert!(String::from_utf8_lossy(got.body()).contains("<h1>No such page</h1>"));
    assert_eq!(asked("POST", "/no-such-page")?.body().len(), 0);
    let bare = ask(&rig, "GET", "/no-such-page")?;
    assert_eq!(shape(&bare), (404, Vec::new(), Vec::new()));
    Ok(())
}
