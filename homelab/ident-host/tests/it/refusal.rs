use crate::common;

use common::enrol::{FINISH, START, challenged, finish_of, opened};
use common::passkey::{Authenticator, logged_in};
use common::ring::{full, with_ring};
use common::setup::{body_of, post, served, setup_of};
use common::{
    Check, Rig, Shape, T0, authorize_request, browser_cookie, problem, shape, ticket_body,
};
use http::header::LOCATION;
use ident_accounts::{BrowserToken, SetupToken};
use ident_host::{LOGIN_PASSKEY_PATH, RESUME_PATH};
use ident_testkit::seeded;

const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;
const GONE: &str =
    r#"{"type":"https://ident.rs/problem/gone","title":"No longer available","status":410}"#;

fn posted(rig: &Rig, path: &str, body: &str, cookies: &[String]) -> Result<Shape, String> {
    let got = served(&rig.mem, &rig.core, post(path, body.as_bytes(), cookies)?)?;
    Ok(shape(&got))
}

fn resumed(seed: u64) -> Result<Shape, String> {
    let rig = with_ring(&full()?)?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let session = logged_in(&rig.mem, &rig.core, &rig.setup, &browser, &mut device, T0)?;
    let asked = authorize_request(&[], &[browser_cookie(7)])?;
    let sent = served(&rig.mem, &rig.core, asked)?;
    let at = sent.headers().get(LOCATION).ok_or("no Location")?;
    let ticket = at
        .to_str()
        .ok()
        .and_then(|at| at.strip_prefix("/login#ticket="))
        .ok_or("not sent to the login page")?;
    let cookies = [browser_cookie(seed), rig.session_cookie(session.token())];
    rig.mem.seed.set(200);
    posted(&rig, RESUME_PATH, &ticket_body(ticket), &cookies)
}

#[test]
fn rejected_renders_one_message_whatever_led_to_it() -> Check {
    let rejected = problem(400, REJECTED);

    let rig = Rig::new()?;
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = Authenticator::new();
    let session = logged_in(&rig.mem, &rig.core, &rig.setup, &browser, &mut device, T0)?;
    let account = session.context().account().clone();
    let mut stranger = Authenticator::named(b"another-credential");
    let clock = rig.mem.now.get();
    let challenge = common::passkey::started(&rig.mem, &rig.core, &browser, 3, clock)?;
    let unknown = stranger.assert(&challenge, &account).body();
    assert_eq!(
        posted(&rig, LOGIN_PASSKEY_PATH, &unknown, &[browser_cookie(7)])?,
        rejected,
        "a login with an unknown credential"
    );

    let (rig, mut jar) = opened(61)?;
    let registration = Authenticator::new().register(&challenged(&rig, &mut jar, 62)?);
    let body = finish_of("Phone", &registration);
    let replay = jar.clone();
    let first = jar.send(&rig, FINISH, &body, 63)?;
    assert_eq!(first.status().as_u16(), 200);
    rig.mem.seed.set(64);
    assert_eq!(
        posted(&rig, FINISH, &body, &replay.lines())?,
        rejected,
        "an enrolment finish with a spent ceremony"
    );

    assert_eq!(
        resumed(8)?,
        rejected,
        "a resume of another browser's ticket"
    );
    assert_eq!(resumed(7)?.0, 200, "a resume of the browser's own ticket");
    Ok(())
}

#[test]
fn gone_renders_one_message_whatever_led_to_it() -> Check {
    let gone = problem(410, GONE);

    let rig = Rig::new()?;
    let other = SetupToken::generate(&mut seeded(12));
    let got = setup_of(&rig.mem, &rig.core, &other)?;
    assert_eq!(shape(&got), gone, "a setup under another token");
    let founded = setup_of(&rig.mem, &rig.core, &rig.setup)?;
    assert_eq!(founded.status().as_u16(), 200);
    let again = body_of(&rig.setup, "grace");
    rig.mem.seed.set(101);
    assert_eq!(
        posted(&rig, common::setup::SETUP, &again, &[])?,
        gone,
        "a setup after the founding"
    );

    let (rig, mut jar) = opened(71)?;
    assert_eq!(
        posted(&rig, START, "{}", &[browser_cookie(7)])?,
        gone,
        "an enrolment start without its cookie"
    );
    rig.mem.now.set(T0 + 899);
    let last = jar.send(&rig, START, "{}", 72)?;
    assert_eq!(last.status().as_u16(), 200);
    rig.mem.now.set(T0 + 900);
    rig.mem.seed.set(73);
    assert_eq!(
        posted(&rig, START, "{}", &jar.lines())?,
        gone,
        "an enrolment start 900 s after its opening"
    );
    Ok(())
}
