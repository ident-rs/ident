use crate::common;

use common::answer::{lines, refused as problem, stated, unanswered};
use common::passkey::{Authenticator, enrolled, founder, login, run, twin};
use common::same_objects;
use common::setup::{JSON, OWN, SETUP, body_of, post, served, setup_of};
use common::{
    Check, CoreObject, Mem, Object0, Rig, Script, T0, address, at, block_on, browser_cookie,
    browser_line, lent, ok, pages, provider,
};
use http::header::{CACHE_CONTROL, CONTENT_TYPE, ORIGIN, SET_COOKIE};
use http::{HeaderValue, Request, Response};
use ident_accounts::{BrowserToken, EnrolToken, Enrolment, SetupToken};
use ident_base::Store as _;
use ident_host::{
    Asked, Counter, Deployment, MAX_API_BODY, Object, ProblemType, ROTATE_SECS, Ring, RpcError,
    Run, Shell, run_schedule,
};
use ident_oidc_provider::{EMERGENCY_LEAD_SECS, KeyPurpose, TokenAlg};
use ident_testkit::{Seeded, seeded};

const GONE: &str =
    r#"{"type":"https://ident.rs/problem/gone","title":"No longer available","status":410}"#;

fn rig(seed: u64) -> Result<(Rig, Mem), String> {
    let rig = Rig::new()?;
    rig.mem.now.set(T0);
    rig.mem.seed.set(seed);
    let twin = twin(&rig.mem);
    Ok((rig, twin))
}

fn oracle(
    rig: &Rig,
    twin: &Mem,
    browser: &BrowserToken,
    e: &mut Seeded,
) -> Result<Enrolment, String> {
    let step = rig
        .core
        .setup(&rig.setup, founder("ada")?, browser, rig.mem.clock());
    ok(run(twin, step, e)?)
}

fn enrol_line(token: &EnrolToken) -> String {
    format!(
        "__Host-ident-enrol={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900",
        token.display()
    )
}

fn founded(got: &Response<Vec<u8>>, cookies: &[String]) {
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(got.headers().len(), cookies.len().saturating_add(2));
    assert_eq!(lines(got, CONTENT_TYPE), [JSON]);
    assert_eq!(lines(got, CACHE_CONTROL), ["no-store"]);
    assert_eq!(lines(got, SET_COOKIE), cookies);
    assert_eq!(got.body().as_slice(), br#"{"username":"ada"}"#);
}

fn gone(got: &Response<Vec<u8>>, why: &str) {
    stated(got, ProblemType::Gone, 410, GONE, why);
}

fn trips(enrol: &EnrolToken) -> Vec<(Object, &'static str)> {
    let account = Object::Account(enrol.account().clone());
    vec![
        (Object::Directory, "load"),
        (Object::Directory, "apply"),
        (account.clone(), "load"),
        (account, "apply"),
    ]
}

#[test]
fn a_setup_founds_the_admin_and_opens_its_enrolment() -> Check {
    let (rig, twin) = rig(21)?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let want = oracle(&rig, &twin, &browser, &mut seeded(21))?;
    let body = body_of(&rig.setup, "ada");
    let got = served(
        &rig.mem,
        &rig.core,
        post(SETUP, body.as_bytes(), &[browser_cookie(7)])?,
    )?;
    founded(&got, &[enrol_line(want.token())]);
    assert_eq!(rig.mem.calls(), trips(want.token()));
    assert_eq!(rig.mem.minted().len(), 2);
    same_objects(
        &rig.mem,
        &twin,
        &[
            Object::Directory,
            Object::Account(want.token().account().clone()),
        ],
    );

    let mut device = Authenticator::new();
    let account = enrolled(&rig.mem, &rig.core, want.token(), &browser, &device, T0)??;
    assert_eq!(&account, want.token().account());
    let session = login(
        &rig.mem,
        &rig.core,
        &browser,
        &mut device,
        &account,
        2,
        T0.saturating_add(1),
    )?;
    assert_eq!(session.context().account(), &account);
    Ok(())
}

#[test]
fn a_browser_without_a_cookie_is_given_one_with_its_enrolment() -> Check {
    for (seed, cookies) in [
        (31, vec![]),
        (32, vec![browser_cookie(7), browser_cookie(8)]),
        (33, vec!["__Host-ident-browser=short".to_owned()]),
    ] {
        let (rig, twin) = rig(seed)?;
        let mut e = seeded(seed);
        let fresh = BrowserToken::generate(&mut e);
        let want = oracle(&rig, &twin, &fresh, &mut e)?;
        let body = body_of(&rig.setup, "ada");
        let got = served(&rig.mem, &rig.core, post(SETUP, body.as_bytes(), &cookies)?)?;
        founded(&got, &[enrol_line(want.token()), browser_line(&fresh)]);
        same_objects(
            &rig.mem,
            &twin,
            &[
                Object::Directory,
                Object::Account(want.token().account().clone()),
            ],
        );
        let device = Authenticator::new();
        let other = BrowserToken::generate(&mut seeded(7));
        assert_eq!(
            enrolled(&rig.mem, &rig.core, want.token(), &other, &device, T0)?,
            Err("Gone".to_owned())
        );
        assert_eq!(
            enrolled(&rig.mem, &rig.core, want.token(), &fresh, &device, T0)?,
            Ok(want.token().account().clone())
        );
    }
    Ok(())
}

fn raw(origins: &[&str], media: &[&str], body: &[u8]) -> Result<Request<Vec<u8>>, String> {
    let mut request = post(SETUP, body, &[])?;
    let headers = request.headers_mut();
    headers.clear();
    for line in origins {
        headers.append(ORIGIN, ok(HeaderValue::from_str(line))?);
    }
    for line in media {
        headers.append(CONTENT_TYPE, ok(HeaderValue::from_str(line))?);
    }
    Ok(request)
}

fn unread(good: &str, token: &str) -> Vec<String> {
    let changed = |from: &str, to: &str| good.replacen(from, to, 1);
    let long = "a".repeat(33);
    vec![
        String::new(),
        "{}".to_owned(),
        "null".to_owned(),
        format!(" {good}"),
        format!("{good}{good}"),
        good.replacen('}', "", 1),
        format!(r#"["{token}","ada","ada@example.org","Ada"]"#),
        changed(r#","name":"Ada""#, ""),
        changed(r#","email":"ada@example.org""#, ""),
        changed(r#""username":"ada","#, ""),
        changed(&format!(r#""token":"{token}","#), ""),
        changed(r#""name":"Ada""#, r#""name":"Ada","name":"Ada""#),
        changed(r#""name":"Ada""#, r#""name":"Ada","role":"admin""#),
        changed(r#""name":"Ada""#, r#""Name":"Ada""#),
        changed(r#""name":"Ada""#, r#""name":7"#),
        changed(r#""name":"Ada""#, r#""name":null"#),
        changed(r#""name":"Ada""#, r#""name":["Ada"]"#),
        changed(r#""name":"Ada""#, r#""name":"""#),
        changed(r#""name":"Ada""#, r#""name":"A\u0007""#),
        changed(r#""ada""#, r#""Ada""#),
        changed(r#""ada""#, &format!(r#""{long}""#)),
        changed("ada@example.org", "ada.example.org"),
        changed("ada@example.org", "ada@Example.org"),
        changed(token, ""),
        changed(token, &format!("{token}=")),
        changed(token, &format!("{token}A")),
        changed(token, token.get(1..).unwrap_or_default()),
    ]
}

#[test]
fn only_an_own_origin_well_formed_setup_reaches_core() -> Check {
    let (rig, _) = rig(41)?;
    let good = body_of(&rig.setup, "ada");
    let got = served(&rig.mem, &rig.core, raw(&[OWN], &[JSON], b"{")?)?;
    problem(
        &got,
        ProblemType::Malformed,
        400,
        "an object that does not end",
    );
    let token = format!("{}", rig.setup.display());
    let bodies = unread(&good, &token);
    assert_eq!(bodies.len(), 27);
    for (nth, body) in bodies.iter().enumerate() {
        assert!(*body != good, "body {nth}");
        let got = served(&rig.mem, &rig.core, post(SETUP, body.as_bytes(), &[])?)?;
        problem(&got, ProblemType::Malformed, 400, &format!("body {nth}"));
    }
    assert_eq!(rig.mem.calls(), Vec::new());

    let turned = format!(
        r#"{{ "name": "Ada", "email": "ada@example.org", "username": "\u0061da", "token": "{token}" }}"#
    );
    let mut most = turned.into_bytes();
    most.resize(MAX_API_BODY, b' ');
    let got = served(&rig.mem, &rig.core, post(SETUP, &most, &[])?)?;
    assert_eq!(got.status().as_u16(), 200);
    Ok(())
}

#[test]
fn a_deployment_is_founded_once_and_by_its_token_alone() -> Check {
    let (rig, _) = rig(51)?;
    let other = SetupToken::generate(&mut seeded(12));
    gone(&setup_of(&rig.mem, &rig.core, &other)?, "another token");
    assert_eq!(rig.mem.calls(), Vec::new());
    assert_eq!(
        setup_of(&rig.mem, &rig.core, &rig.setup)?.status().as_u16(),
        200
    );
    let held = rig.mem.core_contents(&Object::Directory);
    rig.mem.forget();
    for name in ["ada", "grace"] {
        let body = body_of(&rig.setup, name);
        let again = post(SETUP, body.as_bytes(), &[browser_cookie(7)])?;
        gone(&served(&rig.mem, &rig.core, again)?, name);
    }
    assert_eq!(rig.mem.calls(), vec![(Object::Directory, "load"); 2]);
    assert_eq!(rig.mem.core_contents(&Object::Directory), held);

    let (raced, twin) = self::rig(52)?;
    let first = body_of(&raced.setup, "grace");
    twin.seed.set(53);
    let won = served(&twin, &raced.core, post(SETUP, first.as_bytes(), &[])?)?;
    assert_eq!(won.status().as_u16(), 200);
    let winner = twin.core_store(&Object::Directory);
    raced.mem.script(
        1,
        Script::CoreHook(Box::new(move |store: &mut CoreObject| {
            *store = winner;
            Ok(())
        })),
    );
    gone(
        &setup_of(&raced.mem, &raced.core, &raced.setup)?,
        "a race lost",
    );
    assert_eq!(
        raced.mem.calls(),
        [
            (Object::Directory, "load"),
            (Object::Directory, "apply"),
            (Object::Directory, "load"),
        ]
    );
    assert_eq!(
        raced.mem.core_contents(&Object::Directory),
        twin.core_contents(&Object::Directory)
    );
    Ok(())
}

#[test]
fn a_setup_whose_round_trip_failed_is_unanswered_and_never_resumed() -> Check {
    for (nth, sent, next) in [(0, 3, 200), (1, 4, 200), (2, 5, 410), (3, 6, 410)] {
        let (rig, _) = rig(61)?;
        rig.mem.script(nth, Script::Fail(RpcError::Store));
        let got = setup_of(&rig.mem, &rig.core, &rig.setup)?;
        unanswered(&got, &format!("call {nth}"));
        assert_eq!(rig.mem.calls().len(), sent, "call {nth}");
        rig.mem.seed.set(62);
        rig.mem.now.set(T0.saturating_add(1));
        let again = setup_of(&rig.mem, &rig.core, &rig.setup)?;
        assert_eq!(again.status().as_u16(), next, "after call {nth}");
    }
    for nth in 0..4 {
        let (rig, twin) = rig(63)?;
        let mut e = seeded(63);
        let fresh = BrowserToken::generate(&mut e);
        let want = oracle(&rig, &twin, &fresh, &mut e)?;
        rig.mem.script(nth, Script::Lose);
        let got = setup_of(&rig.mem, &rig.core, &rig.setup)?;
        founded(&got, &[enrol_line(want.token()), browser_line(&fresh)]);
        let mut trips = trips(want.token());
        let lost = trips.get(nth).cloned().ok_or("no such trip")?;
        trips.insert(nth, lost);
        assert_eq!(rig.mem.calls(), trips, "call {nth}");
        same_objects(
            &rig.mem,
            &twin,
            &[
                Object::Directory,
                Object::Account(want.token().account().clone()),
            ],
        );
    }
    Ok(())
}

fn make_keys<S: Shell>(mem: &Mem, shell: &S) -> Result<Vec<Counter>, String> {
    let list = r#"{"clients":[{"client_id":"app","redirect_uris":["https://app.example.org/cb"],
        "token_endpoint_auth_method":"none","id_token_signed_response_alg":"ML-DSA-65"}]}"#;
    let deployment = Deployment::new(address(OWN)?, provider()?.lifetimes(), pages::bundle()?);
    let deployment = ok(deployment.with_clients(list))?;
    let left = mem.later.take();
    assert_eq!(left.len(), 1);
    mem.counted.take();
    for work in left {
        block_on(work.run(shell, &deployment))?;
    }
    Ok(mem.counted.take())
}

fn ring_of(mem: &Mem) -> Result<Option<Ring>, String> {
    ok(block_on(Ring::read(mem, mem.clock()))?)
}

#[test]
fn a_founding_alone_makes_the_first_keys_and_touches_no_ring() -> Check {
    let custody = common::custody::held(&[(3, 7)])?;
    let hourly = |mem: &Mem, secs| {
        let shell = lent(mem, &custody);
        ok(block_on(run_schedule(&shell, &Asked::UNKNOWN, at(secs)))?)
    };

    let (rig, _) = rig(71)?;
    let other = SetupToken::generate(&mut seeded(12));
    gone(&setup_of(&rig.mem, &rig.core, &other)?, "another token");
    assert_eq!(rig.mem.later.borrow().len(), 0);
    let got = setup_of(&rig.mem, &rig.core, &rig.setup)?;
    assert_eq!(got.status().as_u16(), 200);
    assert!(ring_of(&rig.mem)?.is_none());
    assert_eq!(make_keys(&rig.mem, &lent(&rig.mem, &custody))?, []);
    let ring = ring_of(&rig.mem)?.ok_or("no ring")?;
    let made: Vec<_> = ring
        .entries()
        .iter()
        .map(|entry| (entry.purpose(), entry.alg(), entry.public().signs_from()))
        .collect();
    let want = [
        (KeyPurpose::IdToken, TokenAlg::MlDsa65),
        (KeyPurpose::IdToken, TokenAlg::Es256),
        (KeyPurpose::IdToken, TokenAlg::Rs256),
        (KeyPurpose::AccessToken, TokenAlg::Es256),
        (KeyPurpose::AccessToken, TokenAlg::Rs256),
    ];
    assert_eq!(
        made,
        want.map(|(purpose, alg)| (purpose, alg, at(T0 + EMERGENCY_LEAD_SECS)))
    );
    gone(&setup_of(&rig.mem, &rig.core, &rig.setup)?, "a second one");
    assert_eq!(rig.mem.later.borrow().len(), 0);

    let (failed, _) = self::rig(72)?;
    let got = setup_of(&failed.mem, &failed.core, &failed.setup)?;
    assert_eq!(got.status().as_u16(), 200);
    let counted = make_keys(&failed.mem, &failed.mem)?;
    assert_eq!(counted, [Counter::FirstKeysFailed]);
    assert_eq!(counted[0].name(), "first-keys-failed");
    assert!(ring_of(&failed.mem)?.is_none());
    assert!(matches!(hourly(&failed.mem, T0 + 60)?, Run::Started(_)));

    let start = ok(Ring::start(ring.entries().to_vec(), &mut seeded(76)))?;
    let other = Script::Hook(Box::new(move |store: &mut Object0| {
        ok(ok(store.apply(&start, at(T0)))?)?;
        Ok(())
    }));
    let unread = Script::Fail(RpcError::Store);
    for (nth, script, want) in [
        (0, unread, vec![Counter::FirstKeysFailed]),
        (2, other, Vec::new()),
    ] {
        let (rig, _) = self::rig(75)?;
        let got = setup_of(&rig.mem, &rig.core, &rig.setup)?;
        assert_eq!(got.status().as_u16(), 200);
        rig.mem.forget();
        rig.mem.script(nth, script);
        assert_eq!(make_keys(&rig.mem, &lent(&rig.mem, &custody))?, want);
        if nth == 2 {
            assert_eq!(ring_of(&rig.mem)?.as_ref(), Some(&ring));
        }
    }

    let (late, _) = self::rig(73)?;
    assert!(matches!(hourly(&late.mem, T0)?, Run::Started(_)));
    let held = ring_of(&late.mem)?;
    late.mem.now.set(T0 + EMERGENCY_LEAD_SECS + ROTATE_SECS);
    late.mem.seed.set(74);
    let got = setup_of(&late.mem, &late.core, &late.setup)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(make_keys(&late.mem, &lent(&late.mem, &custody))?, []);
    assert_eq!(ring_of(&late.mem)?, held);
    Ok(())
}
