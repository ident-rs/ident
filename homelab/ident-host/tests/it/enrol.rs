use crate::common;
use crate::restore::restored;

use common::answer::{lines, refused as problem, stated, unanswered};
use common::enrol::{CLEARED, FINISH, Jar, Offer, START, challenged, finish_of, opened};
use common::passkey::{Authenticator, Registration, login, relinked, run, twin};
use common::ring::{full, seeded_ring};
use common::same_objects;
use common::setup::{JSON, OWN, SETUP, body_of, post, served};
use common::{Check, CoreObject, Mem, Rig, Script, T0, ok, posted_form, query, request};
use http::Response;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION, SET_COOKIE};
use ident_accounts::{
    AccountId, BROWSER_COOKIE, BrowserToken, CredentialLabel, ENROL_COOKIE, Older, Role,
    SESSION_COOKIE, SessionToken, Visit,
};
use ident_host::{
    LOGIN_PASSKEY_PATH, MAX_API_BODY, Object, PASSKEY_START_PATH, ProblemType, RpcError,
};
use ident_testkit::seeded;

const COOKIELESS: &str = r#"{"type":"https://ident.rs/problem/cookieless","title":"The browser sent no cookie","status":400}"#;
const GONE: &str =
    r#"{"type":"https://ident.rs/problem/gone","title":"No longer available","status":410}"#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;

fn text(response: &Response<Vec<u8>>) -> String {
    String::from_utf8_lossy(response.body()).into_owned()
}

fn answered(got: &Response<Vec<u8>>, cookies: &[&str], body: &str) {
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(got.headers().len(), cookies.len().saturating_add(2));
    assert_eq!(lines(got, CONTENT_TYPE), [JSON]);
    assert_eq!(lines(got, CACHE_CONTROL), ["no-store"]);
    assert_eq!(lines(got, SET_COOKIE), cookies);
    assert!(text(got) == body, "the body of the 200 is another");
}

fn gone(got: &Response<Vec<u8>>, why: &str) {
    stated(got, ProblemType::Gone, 410, GONE, why);
}

fn rejected(got: &Response<Vec<u8>>, why: &str) {
    stated(got, ProblemType::Rejected, 400, REJECTED, why);
}

fn account_of(jar: &Jar) -> Result<AccountId, String> {
    Ok(jar.enrol()?.account().clone())
}

fn given(codes: &[String]) -> String {
    format!(r#"{{"codes":["{}"]}}"#, codes.join(r#"",""#))
}

fn oracle(
    rig: &Rig,
    twin: &Mem,
    jar: &Jar,
    registration: &Registration,
    seed: u64,
) -> Result<Option<Vec<String>>, String> {
    let step = rig.core.enrol_passkey_finish(
        &jar.enrol()?,
        registration.response()?,
        ok(CredentialLabel::parse("Phone"))?,
        Older::Removed,
        &jar.browser()?,
        rig.mem.clock(),
    );
    let enrolled = ok(run(twin, step, &mut seeded(seed))?)?;
    Ok(enrolled.codes().map(|codes| {
        codes
            .iter()
            .map(|code| format!("{}", code.display()))
            .collect()
    }))
}

fn options(account: &AccountId, challenge: &str, listed: &str) -> String {
    let user = ident_base::b64url_encode(account.as_bytes());
    [
        r#"{"rp":{"id":"example.org","name":"Example"},"#,
        &format!(r#""user":{{"id":"{user}","name":"ada","displayName":"Ada"}},"#),
        &format!(r#""challenge":"{challenge}","#),
        r#""pubKeyCredParams":[{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],"timeout":300000,"#,
        &format!(r#""excludeCredentials":[{listed}],"#),
        r#""authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"#,
        r#""userVerification":"required"},"attestation":"none"}"#,
    ]
    .concat()
}

fn trips(account: &AccountId) -> Vec<(Object, &'static str)> {
    let account = Object::Account(account.clone());
    vec![
        (account.clone(), "load"),
        (Object::Passkeys, "load"),
        (Object::Passkeys, "apply"),
        (account, "apply"),
    ]
}

/// The entry in the log stands before the passkey does, and its outcome after.
fn logged(account: &AccountId) -> Vec<(Object, &'static str)> {
    let note = [(Object::Provider, "load"), (Object::Provider, "apply")];
    let mut all = vec![(Object::Account(account.clone()), "load")];
    all.extend(note.clone());
    all.extend(trips(account));
    all.extend(note);
    all
}

/// What the draws of a finish are on from its seed, once the entry is made.
const LOGGED: u64 = 2_000_000;

fn logs_in(
    rig: &Rig,
    jar: &mut Jar,
    device: &mut Authenticator,
    account: &AccountId,
    seed: u64,
) -> Result<SessionToken, String> {
    let got = jar.send(rig, PASSKEY_START_PATH, "{}", seed)?;
    assert_eq!(got.status().as_u16(), 200);
    let challenge = Offer::read(got.body())?.bytes()?;
    let body = device.assert(&challenge, account).body();
    let got = jar.send(rig, LOGIN_PASSKEY_PATH, &body, seed.saturating_add(1))?;
    assert_eq!(got.status().as_u16(), 200, "{}", text(&got));
    ok(SessionToken::parse(jar.value(SESSION_COOKIE)?))
}

fn visited(rig: &Rig, token: &SessionToken, seed: u64) -> Result<Visit, String> {
    let step = rig.core.visit(token, rig.mem.clock());
    run(&rig.mem, step, &mut seeded(seed))
}

#[test]
fn a_deployment_set_up_through_serve_ends_with_an_admin_who_logs_in() -> Check {
    let rig = Rig::new()?;
    rig.mem.now.set(T0);
    let mut jar = Jar::default();
    let mut device = Authenticator::new();
    let got = jar.send(&rig, SETUP, &body_of(&rig.setup, "ada"), 11)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(jar.names(), [BROWSER_COOKIE, ENROL_COOKIE]);

    rig.mem.now.set(T0.saturating_add(400));
    let got = jar.send(&rig, START, "{}", 12)?;
    assert_eq!(got.status().as_u16(), 200);
    let offer = Offer::read(got.body())?;
    let account = offer.account()?;

    rig.mem.now.set(T0.saturating_add(600));
    let body = finish_of("Phone", &device.register(&offer.bytes()?));
    let got = jar.send(&rig, FINISH, &body, 13)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(text(&got).matches('-').count(), 30);
    assert_eq!(jar.names(), [BROWSER_COOKIE]);

    rig.mem.now.set(T0.saturating_add(5_000));
    let token = logs_in(&rig, &mut jar, &mut device, &account, 14)?;
    assert_eq!(jar.names(), [SESSION_COOKIE, BROWSER_COOKIE]);
    let Visit::Session(session) = visited(&rig, &token, 16)? else {
        return Err("the login's session is not live".to_owned());
    };
    assert_eq!(session.context().account(), &account);
    assert_eq!(session.role(), Role::Admin);
    Ok(())
}

/// Some devices, older ones with Windows among them, make no other key.
#[test]
fn a_passkey_with_an_rsa_key_is_enrolled_signs_in_and_comes_back_from_a_backup() -> Check {
    let (rig, mut jar) = opened(11)?;
    seeded_ring(&rig.mem, &full()?)?;
    let mut device = Authenticator::rsa()?;
    let account = account_of(&jar)?;
    let body = finish_of("PC", &device.register(&challenged(&rig, &mut jar, 12)?));
    let got = jar.send(&rig, FINISH, &body, 13)?;
    assert_eq!(got.status().as_u16(), 200, "{}", text(&got));
    logs_in(&rig, &mut jar, &mut device, &account, 14)?;
    let sizes: Vec<_> = rig
        .mem
        .core_contents(&Object::Passkeys)
        .into_values()
        .collect();
    assert!(
        sizes.iter().any(|row| row.len() > 256),
        "no row holds the key"
    );

    let new = restored(&rig.mem, &account)?;
    let now = new.now.get();
    login(
        &new,
        &rig.core,
        &jar.browser()?,
        &mut device,
        &account,
        90,
        now,
    )?;
    Ok(())
}

#[test]
fn a_form_another_site_posts_leaves_an_enrolment_open() -> Check {
    let (rig, mut jar) = opened(11)?;
    seeded_ring(&rig.mem, &full()?)?;
    let held = jar.lines();
    assert_eq!(jar.names(), [BROWSER_COOKIE, ENROL_COOKIE]);
    for (seed, form, status) in [
        (20, query(&[])?, 302),
        (21, query(&[("client_id", "nobody")])?, 400),
        (22, String::new(), 400),
    ] {
        rig.mem.seed.set(seed);
        let got = served(&rig.mem, &rig.core, posted_form(form.as_bytes(), &[])?)?;
        assert_eq!(got.status().as_u16(), 303, "{form}");
        jar.keep(&got)?;
        assert_eq!(jar.lines(), held, "{form}");
        let to = lines(&got, LOCATION).join("");
        let back = request("GET", &format!("{OWN}{to}"), &jar.lines())?;
        let got = served(&rig.mem, &rig.core, back)?;
        assert_eq!(got.status().as_u16(), status, "{form}");
        jar.keep(&got)?;
        assert_eq!(jar.lines(), held, "{form}");
    }
    assert!(!challenged(&rig, &mut jar, 12)?.is_empty());
    Ok(())
}

#[test]
fn a_served_start_answers_the_options_of_its_registration() -> Check {
    let (rig, mut jar) = opened(21)?;
    let account = account_of(&jar)?;
    let object = Object::Account(account.clone());
    let before = jar.names().len();
    for seed in [22, 23] {
        rig.mem.forget();
        rig.mem.now.set(T0.saturating_add(seed));
        let twin = twin(&rig.mem);
        let step = rig
            .core
            .enrol_passkey_start(&jar.enrol()?, &jar.browser()?, rig.mem.clock());
        let want = ok(run(&twin, step, &mut seeded(seed))?)?;
        let got = jar.send(&rig, START, "{}", seed)?;
        let offer = Offer::read(got.body())?;
        assert_eq!(offer.bytes()?.len(), 32);
        answered(&got, &[], &options(&account, &offer.challenge, ""));
        let want = ok(serde_json::to_vec(want.options()))?;
        assert!(got.body() == &want, "the options are not core's");
        assert_eq!(
            rig.mem.calls(),
            [
                (object.clone(), "load"),
                (Object::Passkeys, "load"),
                (Object::Passkeys, "apply"),
            ]
        );
        assert_eq!(rig.mem.minted().len(), 1);
        same_objects(
            &rig.mem,
            &twin,
            &[Object::Passkeys, Object::Account(account.clone())],
        );
    }
    assert_eq!(rig.mem.core_contents(&Object::Passkeys).len(), 2);
    assert_eq!(jar.names().len(), before);
    Ok(())
}

fn unread(good: &str, response: &str) -> Vec<String> {
    let changed = |from: &str, to: &str| good.replacen(from, to, 1);
    let long = format!(r#""label":"{}""#, "a".repeat(65));
    vec![
        String::new(),
        "{}".to_owned(),
        "null".to_owned(),
        format!(" {good}"),
        format!("{good}{good}"),
        format!(r#"["Phone",{response}]"#),
        response.to_owned(),
        changed(r#""label":"Phone","#, ""),
        changed(r#""label":"Phone""#, r#""label":"Phone","label":"Phone""#),
        changed(r#""label":"Phone""#, r#""label":"Phone","codes":true"#),
        changed(r#""label":"Phone""#, r#""Label":"Phone""#),
        changed(r#""label":"Phone""#, r#""label":7"#),
        changed(r#""label":"Phone""#, r#""label":null"#),
        changed(r#""label":"Phone""#, r#""label":"""#),
        changed(r#""label":"Phone""#, r#""label":"A\u0007""#),
        changed(r#""label":"Phone""#, &long),
        changed(&format!(r#","response":{response}"#), ""),
        changed(response, "null"),
        changed(response, &format!("[{response}]")),
        changed(response, &format!(r#"{response},"response":{response}"#)),
        changed(r#""type":"public-key""#, r#""type":"password""#),
        changed(r#""attestationObject":""#, r#""attestationObject":"=""#),
        changed(r#""rawId":""#, r#""rawId":"AAAA"#),
        changed(r#""clientDataJSON""#, r#""clientData""#),
    ]
}

#[test]
fn only_an_own_origin_well_formed_request_of_an_enrolment_reaches_core() -> Check {
    let (rig, mut jar) = opened(31)?;
    let device = Authenticator::new();
    let registration = device.register(&challenged(&rig, &mut jar, 32)?);
    let good = finish_of("Phone", &registration);
    rig.mem.forget();
    let bodies = unread(&good, &registration.body());
    assert_eq!(bodies.len(), 24);
    let starts = ["", "{ }", "{} ", "[]", "null", r#"{"label":"Phone"}"#];
    let malformed = starts
        .iter()
        .map(|body| (START, (*body).to_owned()))
        .chain(bodies.into_iter().map(|body| (FINISH, body)));
    for (path, body) in malformed {
        assert!(body != good, "{path}");
        for cookies in [jar.lines(), Vec::new()] {
            let request = post(path, body.as_bytes(), &cookies)?;
            let got = served(&rig.mem, &rig.core, request)?;
            problem(&got, ProblemType::Malformed, 400, &format!("{path} {body}"));
        }
    }

    let enrol = format!("{ENROL_COOKIE}={}", jar.value(ENROL_COOKIE)?);
    let browser = format!("{BROWSER_COOKIE}={}", jar.value(BROWSER_COOKIE)?);
    let bare = jar.value(BROWSER_COOKIE)?.to_owned();
    for (known, cookies) in [
        (false, vec![]),
        (false, vec![enrol.clone()]),
        (true, vec![browser.clone()]),
        (true, vec![format!("{enrol}; {enrol}; {browser}")]),
        (false, vec![enrol.clone(), format!("{browser}; {browser}")]),
        (true, vec![format!("{ENROL_COOKIE}={bare}; {browser}")]),
        (false, vec![format!("{enrol}; {BROWSER_COOKIE}=short")]),
        (true, vec![format!("{ENROL_COOKIE}=; {browser}")]),
    ] {
        for (path, body) in [(START, "{}"), (FINISH, good.as_str())] {
            let request = post(path, body.as_bytes(), &cookies)?;
            let got = served(&rig.mem, &rig.core, request)?;
            let (kind, status, want) = if known {
                (ProblemType::Gone, 410, GONE)
            } else {
                (ProblemType::Cookieless, 400, COOKIELESS)
            };
            let why = format!("{path} with {} lines", cookies.len());
            stated(&got, kind, status, want, &why);
        }
    }
    assert_eq!(rig.mem.calls(), Vec::new());

    let label = "\u{e9}".repeat(64);
    let turned = format!(
        r#"{{ "response": {}, "label": "{label}" }}"#,
        registration.body()
    );
    let mut most = turned.into_bytes();
    most.resize(MAX_API_BODY, b' ');
    rig.mem.seed.set(33);
    let got = served(&rig.mem, &rig.core, post(FINISH, &most, &jar.lines())?)?;
    assert_eq!(got.status().as_u16(), 200);
    Ok(())
}

#[test]
fn a_finish_grants_the_passkey_and_gives_the_codes_once() -> Check {
    let (rig, mut jar) = opened(41)?;
    let account = account_of(&jar)?;
    let mut device = Authenticator::new();
    let registration = device.register(&challenged(&rig, &mut jar, 42)?);
    let twin = twin(&rig.mem);
    let codes =
        oracle(&rig, &twin, &jar, &registration, 43 + LOGGED)?.ok_or("core issued no codes")?;
    let distinct: std::collections::BTreeSet<&String> = codes.iter().collect();
    assert_eq!(distinct.len(), 10);
    assert!(codes.iter().all(|code| code.len() == 27));

    rig.mem.forget();
    let holding = jar.clone();
    let body = finish_of("Phone", &registration);
    let got = jar.send(&rig, FINISH, &body, 43)?;
    answered(&got, &[CLEARED], &given(&codes));
    assert_eq!(rig.mem.calls(), logged(&account));
    assert_eq!(rig.mem.minted().len(), 4);
    same_objects(
        &rig.mem,
        &twin,
        &[Object::Passkeys, Object::Account(account.clone())],
    );
    assert_eq!(jar.names(), [BROWSER_COOKIE]);

    let object = Object::Account(account.clone());
    let held = rig.mem.core_contents(&object);
    let mut replay = holding.clone();
    rejected(&replay.send(&rig, FINISH, &body, 44)?, "a replayed finish");
    gone(&replay.send(&rig, START, "{}", 45)?, "a start after it");
    gone(&jar.send(&rig, FINISH, &body, 46)?, "without the cookie");
    assert_eq!(rig.mem.core_contents(&object), held);

    let session = logs_in(&rig, &mut jar, &mut device, &account, 47)?;
    let step = rig
        .core
        .enrol_open(&session, &jar.browser()?, rig.mem.clock());
    let again = ok(run(&rig.mem, step, &mut seeded(49))?)?;
    jar.set(ENROL_COOKIE, &format!("{}", again.token().display()));
    let got = jar.send(&rig, START, "{}", 50)?;
    let offer = Offer::read(got.body())?;
    let id = ident_base::b64url_encode(&registration.id);
    let listed = format!(r#"{{"type":"public-key","id":"{id}"}}"#);
    answered(&got, &[], &options(&account, &offer.challenge, &listed));
    let second = Authenticator::named(b"second-credential");
    let body = finish_of("Key", &second.register(&offer.bytes()?));
    let got = jar.send(&rig, FINISH, &body, 51)?;
    answered(&got, &[CLEARED], "{}");
    Ok(())
}

#[test]
fn of_two_finishes_of_one_enrolment_one_gives_codes() -> Check {
    let (rig, mut jar) = opened(61)?;
    let account = account_of(&jar)?;
    let object = Object::Account(account.clone());
    let first = Authenticator::new().register(&challenged(&rig, &mut jar, 62)?);
    let second = Authenticator::named(b"second-credential");
    let second = second.register(&challenged(&rig, &mut jar, 63)?);
    let twin = twin(&rig.mem);
    let codes = oracle(&rig, &twin, &jar, &first, 64 + LOGGED)?.ok_or("core issued no codes")?;
    assert_eq!(codes.len(), 10);
    let winner = twin.core_store(&object);
    let won = twin.core_contents(&object);
    rig.mem.forget();
    rig.mem.script(
        6,
        Script::CoreHook(Box::new(move |store: &mut CoreObject| {
            *store = winner;
            Ok(())
        })),
    );
    let got = jar.send(&rig, FINISH, &finish_of("Phone", &second), 65)?;
    gone(&got, "the finish that lost");
    let mut trips = logged(&account);
    let noted = trips.split_off(7);
    trips.extend([
        (object.clone(), "load"),
        (Object::Passkeys, "load"),
        (Object::Passkeys, "apply"),
    ]);
    trips.extend(noted);
    assert_eq!(rig.mem.calls(), trips);
    assert_eq!(rig.mem.core_contents(&object), won);
    Ok(())
}

#[test]
fn an_enrolment_is_of_one_browser_one_account_and_its_fifteen_minutes() -> Check {
    let (rig, mut jar) = opened(71)?;
    let account = account_of(&jar)?;
    let object = Object::Account(account.clone());
    let device = Authenticator::new();
    let body = finish_of("Phone", &device.register(&challenged(&rig, &mut jar, 72)?));
    let held = rig.mem.core_contents(&object);
    let mut thief = jar.clone();
    let other = BrowserToken::generate(&mut seeded(7));
    thief.set(BROWSER_COOKIE, &format!("{}", other.display()));
    rig.mem.forget();
    gone(&thief.send(&rig, START, "{}", 73)?, "another browser");
    assert_eq!(rig.mem.calls(), [(object.clone(), "load")]);
    rejected(&thief.send(&rig, FINISH, &body, 74)?, "another browser");
    rejected(&jar.send(&rig, FINISH, &body, 75)?, "a spent ceremony");
    assert_eq!(rig.mem.core_contents(&object), held);

    let late = T0.saturating_add(899);
    rig.mem.now.set(late);
    let challenge = challenged(&rig, &mut jar, 76)?;
    let body = finish_of("Phone", &device.register(&challenge));
    rig.mem.now.set(late.saturating_add(1));
    gone(&jar.send(&rig, START, "{}", 77)?, "a start too late");
    rig.mem.forget();
    gone(&jar.send(&rig, FINISH, &body, 78)?, "a finish too late");
    let mut calls = trips(&account);
    calls.pop();
    calls.insert(0, (Object::Account(account), "load"));
    assert_eq!(rig.mem.calls(), calls);

    for (wait, status) in [(299, 200), (300, 400)] {
        let (rig, mut jar) = opened(81)?;
        let body = finish_of("Phone", &device.register(&challenged(&rig, &mut jar, 82)?));
        rig.mem.now.set(T0.saturating_add(wait));
        let got = jar.send(&rig, FINISH, &body, 83)?;
        assert_eq!(got.status().as_u16(), status, "after {wait}");
        if status == 400 {
            rejected(&got, "a ceremony run out");
            let body = finish_of("Phone", &device.register(&challenged(&rig, &mut jar, 84)?));
            assert_eq!(jar.send(&rig, FINISH, &body, 85)?.status().as_u16(), 200);
        }
    }

    let (mut rig, mut jar) = opened(91)?;
    let ada = jar.clone();
    rig.mem.with_core(&Object::Directory, |store| {
        *store = CoreObject::new();
    });
    (rig.core, rig.setup) = relinked()?;
    let got = jar.send(&rig, SETUP, &body_of(&rig.setup, "grace"), 92)?;
    assert_eq!(got.status().as_u16(), 200);
    let (ada_id, grace_id) = (account_of(&ada)?, account_of(&jar)?);
    assert_ne!(ada_id, grace_id);
    assert_eq!(ada.value(BROWSER_COOKIE)?, jar.value(BROWSER_COOKIE)?);
    let accounts = [ada_id, grace_id].map(Object::Account);
    let before = accounts.each_ref().map(|one| rig.mem.core_contents(one));
    let challenge = challenged(&rig, &mut ada.clone(), 93)?;
    let body = finish_of("Phone", &device.register(&challenge));
    rejected(&jar.send(&rig, FINISH, &body, 94)?, "another account");
    let after = accounts.each_ref().map(|one| rig.mem.core_contents(one));
    assert_eq!(after, before);
    Ok(())
}

fn ready(seed: u64) -> Result<(Rig, Jar, Registration), String> {
    let (rig, mut jar) = opened(seed)?;
    let device = Authenticator::new();
    let challenge = challenged(&rig, &mut jar, seed.saturating_add(1))?;
    rig.mem.forget();
    Ok((rig, jar, device.register(&challenge)))
}

#[test]
fn an_enrolment_whose_round_trip_failed_gives_no_codes() -> Check {
    for (nth, sent) in [(0, 3), (1, 4), (2, 5)] {
        let (rig, mut jar) = opened(101)?;
        rig.mem.script(nth, Script::Fail(RpcError::Store));
        let got = jar.send(&rig, START, "{}", 102)?;
        unanswered(&got, &format!("start, call {nth}"));
        assert_eq!(rig.mem.calls().len(), sent, "start, call {nth}");
        rig.mem.now.set(T0.saturating_add(1));
        challenged(&rig, &mut jar, 103)?;
    }
    for (nth, sent, again) in [
        (0, 3, 200),
        (1, 4, 200),
        (2, 5, 200),
        (3, 6, 200),
        (4, 7, 200),
        (5, 8, 200),
        (6, 9, 400),
    ] {
        let (rig, mut jar, registration) = ready(111)?;
        let body = finish_of("Phone", &registration);
        rig.mem.script(nth, Script::Fail(RpcError::Store));
        let got = jar.send(&rig, FINISH, &body, 113)?;
        unanswered(&got, &format!("finish, call {nth}"));
        assert_eq!(rig.mem.calls().len(), sent, "finish, call {nth}");
        assert_eq!(jar.names(), [BROWSER_COOKIE, ENROL_COOKIE]);
        rig.mem.now.set(T0.saturating_add(1));
        let got = jar.send(&rig, FINISH, &body, 114)?;
        assert_eq!(got.status().as_u16(), again, "after call {nth}");
        if again == 400 {
            let device = Authenticator::named(b"second-credential");
            let challenge = challenged(&rig, &mut jar, 115)?;
            let body = finish_of("Phone", &device.register(&challenge));
            let got = jar.send(&rig, FINISH, &body, 116)?;
            assert_eq!(got.status().as_u16(), 200, "after call {nth}");
            assert_eq!(text(&got).matches('-').count(), 30, "after call {nth}");
        }
    }
    for nth in 0..9 {
        let (rig, mut jar, registration) = ready(121)?;
        let account = account_of(&jar)?;
        let twin = twin(&rig.mem);
        let codes = oracle(&rig, &twin, &jar, &registration, 123 + LOGGED)?.ok_or("no codes")?;
        rig.mem.script(nth, Script::Lose);
        let got = jar.send(&rig, FINISH, &finish_of("Phone", &registration), 123)?;
        answered(&got, &[CLEARED], &given(&codes));
        let mut trips = logged(&account);
        let lost = trips.get(nth).cloned().ok_or("no such trip")?;
        trips.insert(nth, lost);
        assert_eq!(rig.mem.calls(), trips, "call {nth}");
        same_objects(
            &rig.mem,
            &twin,
            &[Object::Passkeys, Object::Account(account.clone())],
        );
    }

    let (rig, mut jar, registration) = ready(131)?;
    let account = account_of(&jar)?;
    for nth in 6..9 {
        rig.mem.script(nth, Script::Lose);
    }
    let body = finish_of("Phone", &registration);
    unanswered(&jar.send(&rig, FINISH, &body, 133)?, "every reply lost");
    rejected(&jar.send(&rig, FINISH, &body, 134)?, "sent again");
    gone(&jar.send(&rig, START, "{}", 135)?, "begun again");
    let mut device = Authenticator::new();
    let token = logs_in(&rig, &mut jar, &mut device, &account, 136)?;
    assert!(matches!(visited(&rig, &token, 138)?, Visit::Session(_)));
    Ok(())
}
