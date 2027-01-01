use crate::common;

use common::enrol::{CLEARED, Jar};
use common::hash::Mode;
use common::member::mail_of;
use common::pair::{
    App, FINISH, LOGIN, PASSWORD, START, STEP_UP, chosen, code_of, form, paired, ready,
};
use common::setup::{JSON, OWN, sent, served};
use common::site::json;
use common::{Check, Rig, Script, Shape, T0, bare, ok, problem, request, shape};
use http::header::SET_COOKIE;
use ident_accounts::{BROWSER_COOKIE, ENROL_COOKIE, MailTemplate, RECOVERY_CODES, SESSION_COOKIE};
use ident_host::{Counter, Object, OutboundError, RpcError};
use serde::Deserialize;

const SHA1_REST: &str = "AD6438836DBE526AA231ABDE2D0EEF74D42:7";
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const UNAVAILABLE: &str = r#"{"type":"https://ident.rs/problem/unavailable","title":"Temporarily unavailable","status":503}"#;
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const COOKIELESS: &str = r#"{"type":"https://ident.rs/problem/cookieless","title":"The browser sent no cookie","status":400}"#;
const GONE: &str =
    r#"{"type":"https://ident.rs/problem/gone","title":"No longer available","status":410}"#;
const ONE: [(u32, [u32; 3]); 1] = [(1, [65_536, 3, 4])];

fn send(rig: &Rig, jar: &mut Jar, path: &str, body: &str, seed: u64) -> Result<Shape, String> {
    rig.mem.forget();
    rig.mem.hasher.asked.take();
    Ok(shape(&jar.send(rig, path, body, seed)?))
}

fn hashes(rig: &Rig) -> Vec<(u32, [u32; 3])> {
    rig.mem.hasher.asked.borrow().clone()
}

fn entered(jar: &Jar, life: u64) -> Result<Shape, String> {
    let (status, mut lines, body) = json("{}".to_owned());
    let line = format!(
        "{SESSION_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={life}",
        jar.value(SESSION_COOKIE)?
    );
    lines.push((SET_COOKIE.as_str().to_owned(), line.into_bytes()));
    Ok((status, lines, body))
}

fn silent(got: &Shape, texts: &[&str]) {
    let (_, lines, body) = got;
    let lines = lines.iter().map(|(_, value)| value);
    for held in lines.chain([body]) {
        let held = String::from_utf8_lossy(held);
        for text in texts {
            assert!(!held.contains(text), "{text} in {held}");
        }
    }
}

fn lifetime(got: &Shape) -> Result<u64, String> {
    let line = got.1.iter().rfind(|(name, _)| name == "set-cookie");
    let line = String::from_utf8_lossy(&line.ok_or("no cookie")?.1).into_owned();
    let (_, life) = line.rsplit_once("Max-Age=").ok_or("no life")?;
    ok(life.parse())
}

fn sessions(rig: &Rig, jar: &Jar) -> Result<(u16, String), String> {
    let path = format!("{OWN}/api/v1/account/sessions");
    let got = served(&rig.mem, &rig.core, request("GET", &path, &jar.lines())?)?;
    Ok((
        got.status().as_u16(),
        ok(String::from_utf8(got.body().clone()))?,
    ))
}

#[derive(Deserialize)]
struct Codes {
    codes: Vec<String>,
}

#[test]
fn a_pair_is_enrolled_and_its_key_is_shown_once() -> Check {
    let (rig, mut jar) = ready(100)?;
    let start = send(&rig, &mut jar, START, &chosen(PASSWORD), 101)?;
    let app = App::scan(&start.2)?;
    assert_eq!(start, json(format!(r#"{{"uri":"{}"}}"#, app.uri)));
    assert_eq!(hashes(&rig), ONE);
    assert_eq!(rig.mem.ranges.take(), ["ABF7A"]);
    let kinds = |rig: &Rig| rig.mem.calls().iter().map(|(_, k)| *k).collect::<Vec<_>>();
    assert_eq!(kinds(&rig), ["load", "apply"]);

    let wrong = app.wrong(T0)?;
    let refused = send(&rig, &mut jar, FINISH, &code_of(&wrong), 102)?;
    assert_eq!(refused, problem(400, REJECTED));
    let code = app.code(T0)?;
    let done = send(&rig, &mut jar, FINISH, &code_of(&code), 103)?;
    let Codes { codes } = ok(serde_json::from_slice(&done.2))?;
    assert_eq!(codes.len(), usize::from(RECOVERY_CODES));
    let (status, mut lines, body) = json(format!(r#"{{"codes":["{}"]}}"#, codes.join(r#"",""#)));
    lines.push(("set-cookie".to_owned(), CLEARED.as_bytes().to_vec()));
    assert_eq!(done, (status, lines, body));
    assert_eq!(hashes(&rig), []);
    assert!(!jar.names().contains(&ENROL_COOKIE));

    let next = app.code(T0 + 30)?;
    let login = send(&rig, &mut jar, LOGIN, &form("ada", PASSWORD, &next), 104)?;
    assert_eq!(login, entered(&jar, lifetime(&login)?)?);
    assert_eq!(hashes(&rig), ONE);
    let (status, listed) = sessions(&rig, &jar)?;
    assert_eq!(status, 200);
    assert!(
        listed.contains(r#""browser":"A browser","method":"pair","current":true"#),
        "{listed}"
    );
    for got in [&refused, &done, &login] {
        silent(got, &[&app.text, PASSWORD, &code]);
    }
    Ok(())
}

#[test]
fn a_new_start_shows_a_new_key_and_an_ended_enrolment_none() -> Check {
    let (rig, mut jar) = ready(110)?;
    let first = App::scan(&send(&rig, &mut jar, START, &chosen(PASSWORD), 111)?.2)?;
    let second = App::scan(&send(&rig, &mut jar, START, &chosen(PASSWORD), 112)?.2)?;
    assert_ne!(first.text, second.text);
    let old = send(&rig, &mut jar, FINISH, &code_of(&first.code(T0)?), 113)?;
    assert_eq!(old, problem(400, REJECTED));
    let held = jar.clone();
    let done = send(&rig, &mut jar, FINISH, &code_of(&second.code(T0)?), 114)?;
    assert_eq!(done.0, 200);
    let late = held.clone();
    for (path, body) in [
        (START, chosen(PASSWORD)),
        (FINISH, code_of(&second.code(T0)?)),
    ] {
        let got = send(&rig, &mut late.clone(), path, &body, 115)?;
        assert_eq!(got, problem(410, GONE), "{path}");
        assert_eq!(hashes(&rig), []);
    }
    Ok(())
}

#[test]
fn every_failed_login_by_the_pair_is_one_answer_after_one_hash() -> Check {
    let (rig, _, app) = paired(120)?;
    let used = app.code(T0)?;
    let code = app.code(T0 + 30)?;
    let wrong = app.wrong(T0)?;
    let refused = problem(400, REJECTED);
    let mut trips = Vec::new();
    let good = form("ada", PASSWORD, &code);
    let tries = [
        ("a wrong name", form("bob", PASSWORD, &code)),
        (
            "an unknown address",
            form("bob@example.org", PASSWORD, &code),
        ),
        (
            "a wrong password",
            form("ada", "another long password", &code),
        ),
        ("a wrong code", form("ada", PASSWORD, &wrong)),
        ("a used code", form("ada", PASSWORD, &used)),
        ("both wrong", form("ada", "x", &wrong)),
        ("the fifth of the account", form("ada", "x", &wrong)),
        ("the sixth of the account", form("ada", "x", &wrong)),
        ("a throttled try of the right form", good.clone()),
    ];
    for (seed, (why, body)) in (130..).zip(&tries) {
        let got = send(&rig, &mut Jar::default(), LOGIN, body, seed)?;
        assert_eq!(got, refused, "{why}");
        assert_eq!(hashes(&rig), ONE, "{why}");
        trips.push(rig.mem.calls().iter().map(|(_, k)| *k).collect::<Vec<_>>());
    }
    assert!(trips.iter().all(|kinds| kinds == &trips[0]), "{trips:?}");
    rig.mem.now.set(T0 + 7_200);
    let later = form("ada", PASSWORD, &app.code(T0 + 7_200)?);
    let mut jar = Jar::default();
    let got = send(&rig, &mut jar, LOGIN, &later, 150)?;
    let mut expected = entered(&jar, lifetime(&got)?)?;
    let line = format!(
        "{BROWSER_COOKIE}={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=34560000",
        jar.value(BROWSER_COOKIE)?
    );
    let before = expected.1.len() - 1;
    let line = (SET_COOKIE.as_str().to_owned(), line.into_bytes());
    expected.1.insert(before, line);
    assert_eq!(got, expected, "a browser with no cookie gets one");
    assert_eq!(hashes(&rig), ONE);
    let again = send(&rig, &mut Jar::default(), LOGIN, &later, 151)?;
    assert_eq!(again, refused);
    Ok(())
}

#[test]
fn what_core_signals_of_a_login_is_counted_and_a_single_refusal_is_not() -> Check {
    let (rig, _, app) = paired(180)?;
    let wrong = form("ada", "another long password", &app.wrong(T0)?);
    let tried = |now: u64, body: &str, seed: u64| -> Result<Vec<Counter>, String> {
        rig.mem.now.set(now);
        rig.mem.counted.take();
        send(&rig, &mut Jar::default(), LOGIN, body, seed)?;
        let counted = rig.mem.counted.take().into_iter();
        Ok(counted
            .filter(|one| *one != Counter::LimitUnknown)
            .collect())
    };
    let mut now = T0;
    for seed in 200..210 {
        now += 3_600;
        assert_eq!(tried(now, &wrong, seed)?, [], "{seed}");
    }
    now += 3_600;
    assert_eq!(tried(now, &wrong, 210)?, [Counter::SustainedGuessing]);
    assert_eq!(tried(now + 1, &wrong, 211)?, [], "a try during the wait");
    assert_eq!(
        tried(now - 172_800, &wrong, 212)?.first(),
        Some(&Counter::ClockFault)
    );
    let nobody = form("bob", PASSWORD, &app.wrong(T0)?);
    for seed in 230..242 {
        now += 3_600;
        assert_eq!(tried(now, &nobody, seed)?, [], "no account has the name");
    }

    let (rig, _, app) = paired(190)?;
    rig.mem.hasher.mode.set(Mode::NoPepper);
    let right = form("ada", PASSWORD, &app.code(T0 + 30)?);
    rig.mem.counted.take();
    let got = send(&rig, &mut Jar::default(), LOGIN, &right, 220)?;
    assert_eq!(got, problem(400, REJECTED));
    assert!(rig.mem.counted.take().contains(&Counter::PepperMissing));

    let names = [
        (Counter::SustainedGuessing, "sustained-guessing"),
        (Counter::ClockFault, "clock-fault"),
        (Counter::MailCapped, "mail-capped"),
        (Counter::PepperMissing, "pepper-missing"),
    ];
    for (counter, name) in names {
        assert_eq!(counter.name(), name);
    }
    Ok(())
}

#[test]
fn a_step_up_by_the_pair_replaces_the_cookie_of_its_session() -> Check {
    let (rig, mut jar, app) = paired(160)?;
    let body = form("ada@example.org", PASSWORD, &app.code(T0 + 30)?);
    let login = send(&rig, &mut jar, LOGIN, &body, 165)?;
    let life = lifetime(&login)?;
    let old = jar.clone();
    rig.mem.now.set(T0 + 60);
    let code = app.code(T0 + 60)?;
    for (seed, body) in [
        (166, form("ada", PASSWORD, &app.wrong(T0 + 60)?)),
        (167, form("ada", "another long password", &code)),
        (168, form("bob", PASSWORD, &code)),
    ] {
        let got = send(&rig, &mut jar, STEP_UP, &body, seed)?;
        assert_eq!(got, problem(400, REJECTED), "{seed}");
        assert_eq!(hashes(&rig), ONE, "{seed}");
        assert_eq!(sessions(&rig, &jar)?.0, 200, "{seed}");
    }
    let good = form("ada", PASSWORD, &code);
    let got = send(&rig, &mut Jar::default(), STEP_UP, &good, 169)?;
    assert_eq!(got, problem(403, ANONYMOUS));
    assert_eq!((rig.mem.calls(), hashes(&rig)), (Vec::new(), Vec::new()));

    let got = send(&rig, &mut jar, STEP_UP, &good, 170)?;
    assert_eq!(got, entered(&jar, life)?);
    assert_eq!(hashes(&rig), ONE);
    assert_ne!(jar.value(SESSION_COOKIE)?, old.value(SESSION_COOKIE)?);
    let (status, listed) = sessions(&rig, &jar)?;
    assert_eq!((status, listed.matches(r#""id""#).count()), (200, 1));
    assert_eq!(sessions(&rig, &old)?.0, 403);
    Ok(())
}

#[test]
fn a_hash_that_was_not_computed_is_unavailable() -> Check {
    let (rig, mut jar, app) = paired(180)?;
    let code = app.code(T0 + 30)?;
    let good = form("ada", PASSWORD, &code);
    let login = send(&rig, &mut jar, LOGIN, &good, 183)?;
    assert_eq!(login.0, 200);
    rig.mem.now.set(T0 + 60);
    let good = form("ada", PASSWORD, &app.code(T0 + 60)?);
    let (open, mut enrol) = ready(184)?;
    let home = Object::Account(enrol.enrol()?.account().clone());
    let rows = open.mem.core_contents(&home);
    let unavailable = problem(503, UNAVAILABLE);
    let modes = [
        Mode::Silent,
        Mode::NoPepper,
        Mode::Unavailable,
        Mode::Garbled,
    ];
    let rejected = problem(400, REJECTED);
    for (seed, mode) in (200..).step_by(10).zip(modes) {
        let proof = match mode {
            Mode::NoPepper => &rejected,
            _ => &unavailable,
        };
        rig.mem.hasher.mode.set(mode);
        open.mem.hasher.mode.set(mode);
        for (n, body) in (0..).zip([
            good.clone(),
            form("bob", PASSWORD, &code),
            form("ada", "another long password", &code),
        ]) {
            let got = send(&rig, &mut Jar::default(), LOGIN, &body, seed + n)?;
            assert_eq!(&got, proof, "{mode:?} {n}");
            assert_eq!(hashes(&rig), ONE, "{mode:?} {n}");
        }
        let got = send(&rig, &mut jar, STEP_UP, &good, seed + 3)?;
        assert_eq!(&got, proof, "{mode:?}");
        let got = send(&open, &mut enrol, START, &chosen(PASSWORD), seed + 4)?;
        assert_eq!(got, unavailable, "{mode:?}");
        assert_eq!(hashes(&open), ONE, "{mode:?}");
        assert_eq!(open.mem.core_contents(&home), rows, "{mode:?}");
    }
    rig.mem.hasher.mode.set(Mode::Computes);
    let got = send(&rig, &mut Jar::default(), LOGIN, &good, 250)?;
    assert_eq!(got.0, 200);
    Ok(())
}

#[test]
fn a_breached_or_unchecked_password_asks_for_no_hash() -> Check {
    let (rig, mut jar) = ready(260)?;
    let breached = r#"{"type":"https://ident.rs/problem/breached","title":"#;
    *rig.mem.corpus.borrow_mut() = Ok(SHA1_REST.as_bytes().to_vec());
    let (status, lines, body) = send(&rig, &mut jar, START, &chosen(PASSWORD), 261)?;
    assert_eq!((status, lines), (422, problem(422, "").1));
    assert!(ok(String::from_utf8(body))?.starts_with(breached));
    assert_eq!(hashes(&rig), []);
    *rig.mem.corpus.borrow_mut() = Err(OutboundError::Unavailable);
    let unchecked = r#"{"type":"https://ident.rs/problem/unavailable","title":"Temporarily unavailable","status":503,"reason":"unchecked","detail":"The password could not be checked against the list of leaked passwords. Try again later."}"#;
    let got = send(&rig, &mut jar, START, &chosen(PASSWORD), 262)?;
    assert_eq!(got, problem(503, unchecked));
    silent(&got, &[PASSWORD, "ABF7A", "abf7a"]);
    assert_eq!(hashes(&rig), []);
    Ok(())
}

#[test]
fn only_an_own_origin_well_formed_request_of_the_pair_reaches_core() -> Check {
    let (rig, jar) = ready(270)?;
    rig.mem.draws.set(0);
    let (short, long) = ("x".repeat(11), "x".repeat(129));
    let good = form("ada", PASSWORD, "123456");
    let forms = [
        form("", PASSWORD, "123456"),
        form("ada", "", "123456"),
        form("ada", &"x".repeat(513), "123456"),
        form("ada", PASSWORD, "1234567"),
        form("ada", PASSWORD, "12345a"),
        format!(r#"["ada","{PASSWORD}","123456"]"#),
        format!(r#"{{"identifier":"ada","password":"{PASSWORD}"}}"#),
        good.replace('}', r#","more":1}"#),
        format!(" {good}"),
        "{}".to_owned(),
    ];
    let starts = [
        chosen(&short),
        chosen(&long),
        format!(r#"["{PASSWORD}"]"#),
        chosen(PASSWORD).replace('}', r#","more":1}"#),
        "{}".to_owned(),
    ];
    let finishes = [
        code_of("1234567"),
        code_of(""),
        r#"["123456"]"#.to_owned(),
        code_of("123456").replace('}', r#","more":1}"#),
        "{}".to_owned(),
    ];
    let answer = |origins: &[&str], types: &[&str], path: &str, body: &str, cookies: &[String]| {
        let request = sent("POST", path, origins, types, body.as_bytes(), cookies)?;
        let got = shape(&served(&rig.mem, &rig.core, request)?);
        silent(&got, &[PASSWORD, "123456"]);
        Ok::<_, String>(got)
    };
    let cookies = jar.lines();
    for (path, bad) in [
        (LOGIN, &forms[..]),
        (STEP_UP, &forms[..]),
        (START, &starts[..]),
        (FINISH, &finishes[..]),
    ] {
        for body in bad {
            let got = answer(&[OWN], &[JSON], path, body, &cookies)?;
            assert_eq!(got, problem(400, MALFORMED), "{path} {body}");
        }
    }
    for (path, body) in [(START, chosen(PASSWORD)), (FINISH, code_of("123456"))] {
        for name in jar.names() {
            let line = format!("{name}={}", jar.value(name)?);
            let got = answer(&[OWN], &[JSON], path, &body, &[line])?;
            let want = if name == BROWSER_COOKIE {
                problem(410, GONE)
            } else {
                problem(400, COOKIELESS)
            };
            assert_eq!(got, want, "{path} {name}");
        }
    }
    assert!(!jar.names().contains(&SESSION_COOKIE));
    let got = answer(&[OWN], &[JSON], STEP_UP, &good, &cookies)?;
    assert_eq!(got, problem(403, ANONYMOUS));
    assert_eq!((rig.mem.calls(), hashes(&rig)), (Vec::new(), Vec::new()));
    assert_eq!(rig.mem.draws.get(), 0);
    assert_eq!(rig.mem.ranges.take().len(), 0);
    Ok(())
}

#[test]
fn the_longest_password_is_taken_however_it_is_written() -> Check {
    let (rig, mut jar) = ready(280)?;
    let escaped = r"\ud83d\udd11".repeat(128);
    let start = send(&rig, &mut jar, START, &chosen(&escaped), 281)?;
    let app = App::scan(&start.2)?;
    let done = send(&rig, &mut jar, FINISH, &code_of(&app.code(T0)?), 282)?;
    assert_eq!(done.0, 200);
    let plain = "\u{1f511}".repeat(128);
    let login = form("ada", &plain, &app.code(T0 + 30)?);
    assert_eq!(send(&rig, &mut jar, LOGIN, &login, 283)?.0, 200);
    Ok(())
}

fn before(path: &str, seed: u64) -> Result<(Rig, Jar, String), String> {
    if path == START {
        let (rig, jar) = ready(seed)?;
        return Ok((rig, jar, chosen(PASSWORD)));
    }
    if path == FINISH {
        let (rig, mut jar) = ready(seed)?;
        let app = App::scan(&send(&rig, &mut jar, START, &chosen(PASSWORD), seed + 1)?.2)?;
        return Ok((rig, jar, code_of(&app.code(T0)?)));
    }
    let (rig, mut jar, app) = paired(seed)?;
    let login = form("ada", PASSWORD, &app.code(T0 + 30)?);
    if path == LOGIN {
        return Ok((rig, jar, login));
    }
    assert_eq!(send(&rig, &mut jar, LOGIN, &login, seed + 3)?.0, 200);
    rig.mem.now.set(T0 + 60);
    Ok((rig, jar, form("ada", PASSWORD, &app.code(T0 + 60)?)))
}

#[test]
fn a_failed_round_trip_of_the_pair_sets_no_cookie_and_shows_no_key() -> Check {
    let entry = ["load", "load", "apply", "load", "apply"];
    let logged = ["load", "load", "apply", "load", "apply", "load", "apply"];
    for (path, trips, last) in [
        (START, &["load", "apply"][..], 1),
        (FINISH, &logged, 4),
        (LOGIN, &entry, 4),
        (STEP_UP, &entry, 4),
    ] {
        let (rig, mut jar, body) = before(path, 290)?;
        assert_eq!(send(&rig, &mut jar, path, &body, 299)?.0, 200, "{path}");
        let kinds: Vec<_> = rig.mem.calls().iter().map(|(_, k)| *k).collect();
        assert_eq!(kinds, trips, "{path}");
        let (rig, mut jar, body) = before(path, 290)?;
        rig.mem.forget();
        rig.mem.script(last, Script::Fail(RpcError::Store));
        let got = shape(&jar.send(&rig, path, &body, 299)?);
        assert_eq!(got, bare(503), "{path}");
        assert_eq!(rig.mem.calls().len(), last + 3, "{path}");
    }
    Ok(())
}

#[test]
fn a_login_in_a_new_browser_is_told_by_one_mail_and_the_answer_says_nothing() -> Check {
    let (rig, mut own, app) = paired(160)?;
    let mem = &rig.mem;
    mem.post.open(&[1]);
    let mut jar = Jar::default();
    let mut answers = Vec::new();
    for (nth, mails) in [(1, 1), (2, 0)] {
        mem.now.set(T0 + 30 * nth);
        let body = form("ada", PASSWORD, &app.code(T0 + 30 * nth)?);
        answers.push(send(&rig, &mut jar, LOGIN, &body, 170 + nth)?);
        let told = mail_of(mem)?;
        assert_eq!(told.len(), mails, "login {nth}");
        for (template, to, _, username, link) in told {
            assert_eq!(template, MailTemplate::NewBrowser);
            assert_eq!((to.as_str(), username.as_str()), ("ada@example.org", "ada"));
            assert_eq!(link, None);
        }
        assert_eq!(answers.last().map(|got| got.0), Some(200));
    }
    let [first, second] = answers.as_slice() else {
        return Err("two answers".into());
    };
    assert_eq!(first.2, second.2);

    mem.now.set(T0 + 90);
    let body = form("ada", PASSWORD, &app.code(T0 + 90)?);
    assert_eq!(send(&rig, &mut own, LOGIN, &body, 180)?.0, 200);
    assert_eq!(mail_of(mem)?.len(), 0, "the browser that enrolled");

    let (status, list) = sessions(&rig, &jar)?;
    assert_eq!((status, list.matches(r#""id":"#).count()), (200, 2));
    mem.now.set(T0 + 120);
    let body = form("ada", PASSWORD, &app.code(T0 + 120)?);
    assert_eq!(send(&rig, &mut jar, LOGIN, &body, 181)?.0, 200);
    assert_eq!(mail_of(mem)?.len(), 0, "a session that is replaced");
    let get = |path: &str| {
        let got = served(&rig.mem, &rig.core, request("GET", path, &jar.lines())?)?;
        ok(String::from_utf8(got.into_body()))
    };
    let account = get(&format!("{OWN}/api/v1/account"))?;
    let id = account.split('"').nth(3).ok_or("no id")?;
    let log = get(&format!("{OWN}/api/v1/admin/users/{id}/audit"))?;
    assert!(log.contains(r#""event":"logged-in""#), "{log}");
    assert!(!log.contains("logged-out"), "{log}");
    Ok(())
}
