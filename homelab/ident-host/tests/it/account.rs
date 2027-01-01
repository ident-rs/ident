use crate::common;

use std::collections::BTreeSet;

use common::enrol::{FINISH, Jar, START, challenged, finish_of, link_of, linked, planted};
use common::member::mail_of;
use common::pair;
use common::passkey::{Authenticator, login, run, started, twin};
use common::setup::{JSON, OWN, post, sent};
use common::site::{Site, json};
use common::{
    Check, Script, Shape, T0, at, bare, block_on, browser_cookie, browser_line, ok, problem, shape,
};
use http::header::SET_COOKIE;
use http::{Request, Response};
use ident_accounts::{
    ADMIN_LINK_SECS, AccountId, BROWSER_COOKIE, BrowserToken, Cause, Enrolment, FRESH_SECS, Key,
    LinkToken, LoggedIn, MailTemplate, RECOVERY_CODES, Refusal, Step,
};
use ident_base::b64url_encode;
use ident_host::{Object, RpcError, serve};
use ident_testkit::seeded;
use serde::Deserialize;

const REDEEM: &str = "/api/v1/links/redeem";
const ENROL: &str = "/api/v1/enrol";
const ACCOUNT: &str = "/api/v1/account";
const NAME: &str = "/api/v1/account/name";
const PASSKEYS: &str = "/api/v1/account/passkeys";
const PAIR: &str = "/api/v1/account/pair";
const CODES: &str = "/api/v1/account/codes";
const DEVICE: &str = "/api/v1/account/link";
const STEP_UP: &str = "/api/v1/step-up/passkey";
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const NOT_FRESH: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Confirm your sign-in to continue","status":403}"#;
const MISSING: &str =
    r#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;
const LAST: &str = r#"{"type":"https://ident.rs/problem/last-method","title":"The last sign-in method cannot be removed","status":409}"#;
const GONE: &str =
    r#"{"type":"https://ident.rs/problem/gone","title":"No longer available","status":410}"#;

fn account(site: &Site) -> &AccountId {
    site.first.context().account()
}

fn passkey(id: &[u8]) -> String {
    format!("{PASSKEYS}/{}", b64url_encode(id))
}

fn own_passkey() -> String {
    passkey(b"virtual-credential")
}

fn rename(path: &str, body: &str, cookies: &[String]) -> Result<Request<Vec<u8>>, String> {
    sent("PATCH", path, &[OWN], &[JSON], body.as_bytes(), cookies)
}

fn name(body: &str, cookies: &[String]) -> Result<Request<Vec<u8>>, String> {
    sent("PUT", NAME, &[OWN], &[JSON], body.as_bytes(), cookies)
}

fn remove(path: &str, cookies: &[String]) -> Result<Request<Vec<u8>>, String> {
    sent("DELETE", path, &[OWN], &[], b"", cookies)
}

fn token_body(link: &LinkToken) -> String {
    format!(r#"{{"token":"{}"}}"#, link.display())
}

fn silent(got: &Response<Vec<u8>>, link: &LinkToken) -> Check {
    let text = link.display().to_string();
    let (_, secret) = text.split_once('.').ok_or("a link token of one part")?;
    let said = format!("{:?}{}", got.headers(), String::from_utf8_lossy(got.body()));
    assert!(!said.contains(secret), "{said}");
    Ok(())
}

fn redeemed(
    site: &Site,
    link: &LinkToken,
    cookies: &[String],
    seed: u64,
) -> Result<Response<Vec<u8>>, String> {
    let request = post(REDEEM, token_body(link).as_bytes(), cookies)?;
    let got = site.send(request, seed)?;
    silent(&got, link)?;
    Ok(got)
}

fn opens(
    site: &Site,
    request: Request<Vec<u8>>,
    seed: u64,
    known: bool,
    step: impl Fn(&BrowserToken) -> Step<Result<Enrolment, Refusal>>,
) -> Result<Response<Vec<u8>>, String> {
    let oracle = twin(&site.rig.mem);
    let mut e = seeded(seed);
    let browser = if known {
        BrowserToken::generate(&mut seeded(7))
    } else {
        BrowserToken::generate(&mut e)
    };
    let enrolment = ok(run(&oracle, step(&browser), &mut e)?)?;
    let recovery = enrolment.cause() != Cause::Session;
    let (status, mut lines, body) = json(if recovery {
        // an administrator's link lives a day
        format!(
            r#"{{"username":"ada","recovery":true,"until":{}}}"#,
            T0 + 86_400
        )
    } else {
        r#"{"username":"ada"}"#.to_owned()
    });
    let enrol = format!(
        "__Host-ident-enrol={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900",
        enrolment.token().display()
    );
    lines.push(("set-cookie".to_owned(), enrol.into_bytes()));
    if !known {
        let line = browser_line(&browser);
        lines.push(("set-cookie".to_owned(), line.into_bytes()));
    }
    let got = site.send(request, seed)?;
    assert_eq!(shape(&got), (status, lines, body));
    let calls = vec![(site.home(), "load"), (site.home(), "apply")];
    assert_eq!(site.rig.mem.calls(), calls);
    let home = site.home();
    assert!(site.rig.mem.core_contents(&home) == oracle.core_contents(&home));
    Ok(got)
}

fn paired(site: &Site, seed: u64) -> Check {
    let hash = format!(
        "$argon2id$v=19$m=19456,t=2,p=1${}${}",
        "A".repeat(22),
        "A".repeat(43)
    );
    let row = [
        &[1, 7, 0, 97][..],
        hash.as_bytes(),
        &1_u32.to_be_bytes(),
        &[0, 48],
        &[7; 48],
        &[1],
        &T0.to_be_bytes(),
    ]
    .concat();
    let key = Key::Pair(account(site).clone());
    planted(&site.rig, account(site), key, row, seed)
}

fn overview(site: &Site, live: &LoggedIn, seed: u64) -> Result<String, String> {
    let (status, _, body) = site.get(ACCOUNT, live, seed)?;
    assert_eq!(status, 200);
    ok(String::from_utf8(body))
}

#[test]
fn a_link_opens_an_enrolment_and_only_its_post_redeems_it() -> Check {
    let site = Site::new()?;
    let link = linked(&site.rig, account(&site), [0xcd; 32], 3, 300)?;
    let rows = site.rig.mem.core_contents(&site.home());
    let text = link.display();
    for (path, status) in [
        (format!("/link?token={text}"), 200),
        (format!("/link?{text}"), 200),
        (REDEEM.to_owned(), 405),
        (format!("{REDEEM}?token={text}"), 405),
    ] {
        let request = sent("GET", &path, &[], &[], b"", &site.cookies(&site.first))?;
        let got = site.send(request, 301)?;
        assert_eq!(got.status().as_u16(), status, "{path}");
        assert!(!got.headers().contains_key(SET_COOKIE), "{path}");
        silent(&got, &link)?;
        assert_eq!(site.rig.mem.calls(), Vec::new(), "{path}");
    }
    assert!(site.rig.mem.core_contents(&site.home()) == rows);

    let core = &site.rig.core;
    for (seed, cookies) in [(302, Vec::new()), (303, vec![browser_cookie(7)])] {
        let request = post(REDEEM, token_body(&link).as_bytes(), &cookies)?;
        let known = !cookies.is_empty();
        let got = opens(&site, request, seed, known, |browser| {
            core.redeem(&link, browser, site.rig.mem.clock())
        })?;
        silent(&got, &link)?;
    }
    Ok(())
}

fn ways(site: &Site) -> (usize, bool) {
    let passkeys = site.rig.mem.core_contents(&Object::Passkeys);
    let credential = |key: &Key| matches!(key, Key::Passkey(ident_webauthn_rp::Key::Credential(_)));
    let home = site.rig.mem.core_contents(&site.home());
    (
        passkeys.iter().filter(|(key, _)| credential(key)).count(),
        home.iter().any(|(key, _)| matches!(key, Key::Pair(_))),
    )
}

#[test]
fn a_recovery_removes_the_older_ways_unless_its_finish_keeps_them() -> Check {
    for (keep, kept) in [
        ("", false),
        (r#","keep":false"#, false),
        (r#","keep":true"#, true),
    ] {
        for by_passkey in [true, false] {
            let what = format!("{keep:?}, a passkey {by_passkey}");
            let site = Site::new()?;
            pair::hashing(&site.rig);
            paired(&site, 330)?;
            assert_eq!(ways(&site), (1, true));
            let link = linked(&site.rig, account(&site), [6; 32], 3, 331)?;
            let mut jar = Jar::default();
            jar.keep(&redeemed(&site, &link, &[], 332)?)?;
            let (path, body) = if by_passkey {
                let device = Authenticator::named(b"second-credential");
                let made = device.register(&challenged(&site.rig, &mut jar, 333)?);
                (FINISH, finish_of("Key", &made))
            } else {
                let got = jar.send(&site.rig, pair::START, &pair::chosen(pair::PASSWORD), 333)?;
                let app = pair::App::scan(got.body())?;
                (pair::FINISH, pair::code_of(&app.code(T0)?))
            };
            let open = body.strip_suffix('}').ok_or("no object")?;
            for wrong in ["1", r#""true""#, "null"] {
                let got = jar.send(&site.rig, path, &format!(r#"{open},"keep":{wrong}}}"#), 334)?;
                assert_eq!(shape(&got), problem(400, MALFORMED), "{what}: {wrong}");
            }
            assert_eq!(ways(&site), (1, true), "{what}");

            site.rig.mem.forget();
            let got = jar.send(&site.rig, path, &format!("{open}{keep}}}"), 335)?;
            assert_eq!(got.status().as_u16(), 200, "{what}");
            let gone_pair = by_passkey || !kept;
            let said = format!(r#"],"older":{{"kept":{kept},"passkeys":1,"pair":{gone_pair}}}}}"#);
            let text = ok(String::from_utf8(got.body().clone()))?;
            assert!(
                text.starts_with(r#"{"codes":[""#) && text.ends_with(&said),
                "{what}: {text}"
            );
            let left = usize::from(kept) + usize::from(by_passkey);
            assert_eq!(ways(&site), (left, kept || !by_passkey), "{what}");
            let last = (Object::Passkeys, "apply");
            assert_eq!(
                site.rig.mem.calls().iter().rev().nth(2) == Some(&last),
                !kept,
                "{what}"
            );
        }
    }
    Ok(())
}

#[test]
fn a_link_that_opens_nothing_is_gone_in_one_answer() -> Check {
    let site = Site::new()?;
    let gone = problem(410, GONE);
    let link = linked(&site.rig, account(&site), [1; 32], 3, 310)?;
    let unknown = link_of(account(&site), [2; 32])?;
    let nobody = link_of(&AccountId::generate(&mut seeded(311)), [1; 32])?;
    assert_eq!(shape(&redeemed(&site, &unknown, &[], 312)?), gone);
    assert_eq!(shape(&redeemed(&site, &nobody, &[], 313)?), gone);

    site.rig.mem.now.set(T0 + ADMIN_LINK_SECS - 1);
    let got = redeemed(&site, &link, &[], 314)?;
    assert_eq!(got.status().as_u16(), 200);
    site.rig.mem.now.set(T0 + ADMIN_LINK_SECS);
    assert_eq!(shape(&redeemed(&site, &link, &[], 315)?), gone);

    site.rig.mem.now.set(T0 + 5);
    let (mut one, mut other) = (Jar::default(), Jar::default());
    one.keep(&redeemed(&site, &link, &[], 316)?)?;
    other.keep(&redeemed(&site, &link, &[], 317)?)?;
    let device = Authenticator::named(b"second-credential");
    let made = device.register(&challenged(&site.rig, &mut one, 318)?);
    site.rig.mem.post.open(&[1]);
    let got = one.send(&site.rig, FINISH, &finish_of("Key", &made), 319)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(site.rig.mem.post.sealed().len(), 1);
    assert_eq!(shape(&redeemed(&site, &link, &[], 320)?), gone);
    let got = other.send(&site.rig, START, "{}", 321)?;
    assert_eq!(shape(&got), gone);
    Ok(())
}

#[test]
fn a_signed_in_person_enrols_a_second_passkey() -> Check {
    let mut site = Site::new()?;
    let now = site.rig.mem.now.get();
    let owner = account(&site).clone();
    let session = site.rig.session_cookie(site.first.token());
    let core = &site.rig.core;
    let step = |browser: &BrowserToken| core.enrol_open(site.first.token(), browser, at(now));
    let request = post(ENROL, b"{}", std::slice::from_ref(&session))?;
    opens(&site, request, 330, false, step)?;
    let request = post(ENROL, b"{}", &site.cookies(&site.first))?;
    let got = opens(&site, request, 331, true, step)?;

    let mut jar = Jar::default();
    jar.set(BROWSER_COOKIE, &site.browser.display().to_string());
    jar.keep(&got)?;
    let mut second = Authenticator::named(b"second-credential");
    let made = second.register(&challenged(&site.rig, &mut jar, 332)?);
    let got = jar.send(&site.rig, FINISH, &finish_of("Key", &made), 333)?;
    assert_eq!(
        (got.status().as_u16(), got.body().as_slice()),
        (200, &b"{}"[..])
    );

    let (mem, browser) = (&site.rig.mem, &site.browser);
    for (round, device) in [(20, &mut second), (21, &mut site.device)] {
        let live = login(mem, core, browser, device, &owner, round, now)?;
        assert_eq!(live.context().account(), &owner);
    }
    let held = Some(site.first.context().session().clone());
    assert_eq!(site.alive(&site.first, 334)?, held);
    let shown = overview(&site, &site.first, 335)?;
    let listed = [&b"virtual-credential"[..], b"second-credential"].map(b64url_encode);
    assert!(listed.iter().all(|id| shown.contains(id)), "{shown}");
    assert!(shown.contains(r#""codes_left":10"#), "{shown}");
    Ok(())
}

#[test]
fn a_passkey_is_renamed_by_its_own_account_alone() -> Check {
    let site = Site::new()?;
    let (theirs, _) = site.other()?;
    let homes = [
        site.home(),
        Object::Account(theirs.context().account().clone()),
    ];
    let rows = || {
        homes
            .each_ref()
            .map(|home| site.rig.mem.core_contents(home))
    };
    let before = rows();
    let cookies = site.cookies(&site.first);
    let body = r#"{"label":"Laptop"}"#;
    for id in [&b"another-credential"[..], b"nobody"] {
        let got = site.send(rename(&passkey(id), body, &cookies)?, 340)?;
        assert_eq!(shape(&got), problem(404, MISSING), "{id:?}");
    }
    assert!(rows() == before);

    let got = site.send(rename(&own_passkey(), body, &cookies)?, 341)?;
    assert_eq!(shape(&got), bare(204));
    let calls = vec![(site.home(), "load"), (site.home(), "apply")];
    assert_eq!(site.rig.mem.calls(), calls);
    let entry = format!(
        r#""passkeys":[{{"id":"{}","label":"Laptop","added":{T0}}}]"#,
        b64url_encode(b"virtual-credential")
    );
    let shown = overview(&site, &site.first, 342)?;
    assert!(shown.contains(&entry), "{shown}");
    let shown = overview(&site, &theirs, 343)?;
    assert!(shown.contains(r#""label":"Phone""#), "{shown}");
    Ok(())
}

#[test]
fn a_person_changes_the_own_name_alone() -> Check {
    let site = Site::new()?;
    let (theirs, _) = site.other()?;
    let cookies = site.cookies(&site.first);
    let got = site.send(name(r#"{"name":"Ada, Countess"}"#, &cookies)?, 344)?;
    assert_eq!(shape(&got), bare(204));
    let calls = vec![(site.home(), "load"), (site.home(), "apply")];
    assert_eq!(site.rig.mem.calls(), calls);
    let shown = overview(&site, &site.first, 345)?;
    let names = r#""username":"ada","email":"ada@example.org","email_verified":true,"name":"Ada, Countess""#;
    assert!(shown.contains(names), "{shown}");
    let shown = overview(&site, &theirs, 346)?;
    assert!(!shown.contains("Countess"), "{shown}");
    Ok(())
}

#[test]
fn only_somebody_whose_one_way_to_sign_in_is_one_passkey_is_asked_for_a_second() -> Check {
    let site = Site::new()?;
    let cookies = site.cookies(&site.first);
    let asked = |passwords: bool| {
        let deployed = common::deployed()?;
        let deployed = if passwords {
            deployed.with_passwords()
        } else {
            deployed
        };
        let request = sent("GET", "/api/v1/services", &[], &[], b"", &cookies)?;
        let got = block_on(serve(&site.rig.mem, &site.rig.core, &deployed, request))?;
        assert_eq!(got.status().as_u16(), 200);
        Ok::<_, String>(String::from_utf8_lossy(got.body()).contains("one-passkey"))
    };
    let gone = |path: &str, seed: u64| {
        let got = site.send(remove(path, &cookies)?, seed)?;
        assert_eq!(shape(&got), bare(204), "{path}");
        Ok::<_, String>(())
    };
    assert_eq!((asked(true)?, asked(false)?), (true, true));
    paired(&site, 900)?;
    assert_eq!((asked(true)?, asked(false)?), (false, true));

    let got = site.send(post(ENROL, b"{}", &cookies)?, 901)?;
    let mut jar = Jar::default();
    jar.set(BROWSER_COOKIE, &site.browser.display().to_string());
    jar.keep(&got)?;
    let second = Authenticator::named(b"second-credential");
    let made = second.register(&challenged(&site.rig, &mut jar, 902)?);
    let got = jar.send(&site.rig, FINISH, &finish_of("Key", &made), 903)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!((asked(true)?, asked(false)?), (false, false));
    gone(PAIR, 904)?;
    assert_eq!((asked(true)?, asked(false)?), (false, false));

    paired(&site, 905)?;
    gone(&passkey(b"second-credential"), 906)?;
    gone(&own_passkey(), 907)?;
    assert_eq!((asked(true)?, asked(false)?), (false, false));
    Ok(())
}

#[test]
fn a_removed_passkey_logs_nobody_in_and_the_last_method_stays() -> Check {
    let mut site = Site::new()?;
    let (theirs, _) = site.other()?;
    let homes = [
        site.home(),
        Object::Account(theirs.context().account().clone()),
    ];
    let rows = |site: &Site| {
        homes
            .each_ref()
            .map(|home| site.rig.mem.core_contents(home))
    };
    let before = rows(&site);
    let cookies = site.cookies(&site.first);
    let ask = |site: &Site, path: &str, seed: u64| -> Result<Shape, String> {
        Ok(shape(&site.send(remove(path, &cookies)?, seed)?))
    };
    let own = own_passkey();
    assert_eq!(ask(&site, &own, 350)?, problem(409, LAST));
    assert_eq!(ask(&site, PAIR, 351)?, problem(404, MISSING));
    for id in [&b"another-credential"[..], b"nobody"] {
        let got = ask(&site, &passkey(id), 352)?;
        assert_eq!(got, problem(404, MISSING), "{id:?}");
    }
    assert!(rows(&site) == before);

    paired(&site, 353)?;
    assert_eq!(ask(&site, PAIR, 354)?, bare(204));
    assert_eq!(ask(&site, PAIR, 355)?, problem(404, MISSING));
    paired(&site, 356)?;
    assert_eq!(ask(&site, &own, 357)?, bare(204));
    assert_eq!(ask(&site, &own, 358)?, problem(404, MISSING));
    assert_eq!(ask(&site, PAIR, 359)?, problem(409, LAST));
    let shown = overview(&site, &site.first, 360)?;
    assert!(shown.contains(r#""passkeys":[],"pair":true"#), "{shown}");

    let now = site.rig.mem.now.get();
    let owner = account(&site).clone();
    let (mem, core) = (&site.rig.mem, &site.rig.core);
    let refused = login(mem, core, &site.browser, &mut site.device, &owner, 22, now);
    assert_eq!(refused.err().as_deref(), Some("Rejected"));
    Ok(())
}

#[derive(Deserialize)]
struct Codes {
    codes: Vec<String>,
}

#[test]
fn renewed_codes_are_shown_once() -> Check {
    let site = Site::new()?;
    let cookies = site.cookies(&site.first);
    let mut seen = BTreeSet::new();
    for seed in [370, 371] {
        let oracle = twin(&site.rig.mem);
        let step = site
            .rig
            .core
            .codes_renew(site.first.token(), site.rig.mem.clock());
        let want: Vec<String> = ok(run(&oracle, step, &mut seeded(seed))?)?
            .iter()
            .map(|code| code.display().to_string())
            .collect();
        let got = site.send(post(CODES, b"{}", &cookies)?, seed)?;
        let body = format!(r#"{{"codes":["{}"]}}"#, want.join(r#"",""#));
        assert_eq!(shape(&got), json(body));
        let given: Codes = ok(serde_json::from_slice(got.body()))?;
        assert_eq!(given.codes.len(), usize::from(RECOVERY_CODES));
        for code in given.codes {
            assert!(seen.insert(code), "a code was given twice");
        }
    }
    let shown = overview(&site, &site.first, 372)?;
    assert!(shown.contains(r#""codes_left":10"#), "{shown}");
    assert!(!seen.iter().any(|code| shown.contains(code)), "{shown}");
    Ok(())
}

fn sensitive(cookies: &[String]) -> Result<[Request<Vec<u8>>; 5], String> {
    Ok([
        post(ENROL, b"{}", cookies)?,
        post(CODES, b"{}", cookies)?,
        post(DEVICE, b"{}", cookies)?,
        remove(PAIR, cookies)?,
        remove(&own_passkey(), cookies)?,
    ])
}

#[test]
fn what_needs_a_fresh_login_does_nothing_without_one() -> Check {
    let mut site = Site::new()?;
    paired(&site, 380)?;
    let now = T0 + FRESH_SECS + 1;
    site.rig.mem.now.set(now);
    let cookies = site.cookies(&site.first);
    let rows = site.rig.mem.core_contents(&site.home());
    for (seed, request) in (381..).zip(sensitive(&cookies)?) {
        let got = site.send(request, seed)?;
        assert_eq!(shape(&got), problem(403, NOT_FRESH), "{seed}");
        assert!(site.rig.mem.core_contents(&site.home()) == rows, "{seed}");
    }
    let body = r#"{"label":"Laptop"}"#;
    let got = site.send(rename(&own_passkey(), body, &cookies)?, 394)?;
    assert_eq!(shape(&got), bare(204));
    let got = site.send(name(r#"{"name":"Ada L"}"#, &cookies)?, 384)?;
    assert_eq!(shape(&got), bare(204));

    let owner = account(&site).clone();
    let challenge = started(&site.rig.mem, &site.rig.core, &site.browser, 5, now)?;
    let proof = site.device.assert(&challenge, &owner).body();
    let got = site.send(post(STEP_UP, proof.as_bytes(), &cookies)?, 386)?;
    let (session, _) = common::set_cookie(&got)?
        .split_once(';')
        .ok_or("a cookie of no attribute")?;
    let cookies = [browser_cookie(7), session.to_owned()];
    let mut told = Vec::new();
    for (seed, request) in (387..).zip(sensitive(&cookies)?) {
        if seed == 391 {
            paired(&site, 392)?;
        }
        told.push(site.send(request, seed)?.status().as_u16());
    }
    assert_eq!(told, [200, 200, 200, 204, 204]);
    Ok(())
}

#[test]
fn a_request_that_is_not_read_reaches_no_object() -> Check {
    let site = Site::new()?;
    let link = linked(&site.rig, account(&site), [3; 32], 3, 400)?;
    let text = link.display();
    let cookies = site.cookies(&site.first);
    let own = own_passkey();
    let mut requests = Vec::new();
    for body in [
        String::new(),
        "{}".to_owned(),
        format!(r#"["{text}"]"#),
        r#"{"token":"x"}"#.to_owned(),
        r#"{"token":1}"#.to_owned(),
        format!(r#"{{"token":"{text}","label":"x"}}"#),
        format!(r#"{{"token":"{text}","token":"{text}"}}"#),
    ] {
        requests.push(post(REDEEM, body.as_bytes(), &cookies)?);
    }
    for body in ["", "{ }", "[]", r#"{"all":true}"#] {
        requests.push(post(ENROL, body.as_bytes(), &cookies)?);
        requests.push(post(CODES, body.as_bytes(), &cookies)?);
        requests.push(post(DEVICE, body.as_bytes(), &cookies)?);
    }
    for body in [
        "",
        "{}",
        r#"["Laptop"]"#,
        r#"{"label":""}"#,
        r#"{"label":1}"#,
        r#"{"label":"Laptop","id":"x"}"#,
    ] {
        requests.push(rename(&own, body, &cookies)?);
    }
    for body in [
        "",
        "{}",
        r#"["Ada"]"#,
        r#"{"name":""}"#,
        r#"{"name":"a\nb"}"#,
        r#"{"name":"Ada","username":"eve"}"#,
        &format!(r#"{{"name":"{}"}}"#, "a".repeat(65)),
    ] {
        requests.push(name(body, &cookies)?);
    }
    for path in [
        format!("{PASSKEYS}/x"),
        format!("{own}="),
        passkey(&[7; 1024]),
    ] {
        requests.push(rename(&path, r#"{"label":"Laptop"}"#, &cookies)?);
        requests.push(remove(&path, &cookies)?);
    }
    let draws = site.rig.mem.draws.get();
    for (n, request) in requests.into_iter().enumerate() {
        let got = site.send(request, 401)?;
        assert_eq!(shape(&got), problem(400, MALFORMED), "{n}");
        assert_eq!(site.rig.mem.calls(), Vec::new(), "{n}");
    }
    assert_eq!(site.rig.mem.draws.get(), draws);
    Ok(())
}

#[test]
fn an_ended_session_changes_nothing_of_the_account() -> Check {
    let site = Site::new()?;
    paired(&site, 410)?;
    let step = site
        .rig
        .core
        .logout(site.first.token(), site.rig.mem.clock());
    ok(run(&site.rig.mem, step, &mut seeded(411))?)?;
    let rows = site.rig.mem.core_contents(&site.home());
    let each = |cookies: &[String]| -> Result<Vec<Request<Vec<u8>>>, String> {
        let mut all = Vec::from(sensitive(cookies)?);
        all.push(rename(&own_passkey(), r#"{"label":"Laptop"}"#, cookies)?);
        all.push(name(r#"{"name":"Ada L"}"#, cookies)?);
        Ok(all)
    };
    for (n, request) in each(&[browser_cookie(7)])?.into_iter().enumerate() {
        let got = site.send(request, 412)?;
        assert_eq!(shape(&got), problem(403, ANONYMOUS), "{n}");
        assert_eq!(site.rig.mem.calls(), Vec::new(), "{n}");
    }
    for (seed, request) in (413..).zip(each(&site.cookies(&site.first))?) {
        let got = site.send(request, seed)?;
        assert_eq!(shape(&got), problem(403, ANONYMOUS), "{seed}");
        assert!(site.rig.mem.core_contents(&site.home()) == rows, "{seed}");
    }
    Ok(())
}

#[test]
fn a_failed_round_trip_gives_no_enrolment_and_no_code() -> Check {
    let site = Site::new()?;
    paired(&site, 420)?;
    let link = linked(&site.rig, account(&site), [4; 32], 3, 421)?;
    let cookies = site.cookies(&site.first);
    let rows = site.rig.mem.core_contents(&site.home());
    let mut seed = 430;
    let mut fail = |request: Request<Vec<u8>>, nth: usize| -> Check {
        seed += 1;
        site.rig.mem.stuck.borrow_mut().clear();
        site.rig.mem.script(nth, Script::Fail(RpcError::Store));
        let got = site.send(request, seed)?;
        assert_eq!(shape(&got), bare(503), "{seed} {nth}");
        Ok(())
    };
    for nth in 0..2 {
        fail(post(REDEEM, token_body(&link).as_bytes(), &[])?, nth)?;
        fail(post(ENROL, b"{}", &cookies)?, nth)?;
        fail(rename(&own_passkey(), r#"{"label":"x"}"#, &cookies)?, nth)?;
        fail(name(r#"{"name":"x"}"#, &cookies)?, nth)?;
    }
    for nth in 0..3 {
        fail(remove(PAIR, &cookies)?, nth)?;
        fail(remove(&own_passkey(), &cookies)?, nth)?;
        fail(post(CODES, b"{}", &cookies)?, nth)?;
    }
    assert!(site.rig.mem.core_contents(&site.home()) == rows);

    fail(remove(&own_passkey(), &cookies)?, 5)?;
    site.rig.mem.stuck.borrow_mut().clear();
    let got = site.send(remove(&own_passkey(), &cookies)?, 460)?;
    assert_eq!(shape(&got), problem(404, MISSING));
    Ok(())
}

#[derive(Deserialize)]
struct Handed {
    link: String,
}

#[test]
fn a_link_for_another_device_adds_its_passkey_and_no_password() -> Check {
    let site = Site::new()?;
    pair::hashing(&site.rig);
    let cookies = site.cookies(&site.first);
    let got = site.send(post(DEVICE, b"{}", &cookies)?, 410)?;
    assert_eq!(got.status().as_u16(), 200);
    let Handed { link } = ok(serde_json::from_slice(got.body()))?;
    let token = link.strip_prefix("/link#").ok_or("another link")?;
    let link = ok(LinkToken::parse(token))?;
    assert!(!overview(&site, &site.first, 411)?.contains(token));

    let mut jar = Jar::default();
    let got = redeemed(&site, &link, &[], 412)?;
    assert_eq!(
        String::from_utf8_lossy(got.body()),
        r#"{"username":"ada","device":true,"until":1000905}"#
    );
    jar.keep(&got)?;
    let got = jar.send(&site.rig, pair::START, &pair::chosen(pair::PASSWORD), 413)?;
    assert_eq!(got.status().as_u16(), 403);
    let device = Authenticator::named(b"second-credential");
    let made = device.register(&challenged(&site.rig, &mut jar, 414)?);
    site.rig.mem.post.open(&[1]);
    let got = jar.send(&site.rig, FINISH, &finish_of("Phone", &made), 415)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(String::from_utf8_lossy(got.body()), "{}");
    let kinds: Vec<_> = mail_of(&site.rig.mem)?.iter().map(|mail| mail.0).collect();
    assert_eq!(kinds, [MailTemplate::DeviceAdded]);
    assert_eq!(ways(&site), (2, false));
    let shown = overview(&site, &site.first, 416)?;
    assert!(shown.contains(r#""label":"Phone""#), "{shown}");
    assert_eq!(
        shape(&redeemed(&site, &link, &[], 417)?),
        problem(410, GONE)
    );
    Ok(())
}
