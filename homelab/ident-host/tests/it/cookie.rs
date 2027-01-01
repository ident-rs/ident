use crate::common;

use common::enrol::{FINISH, Jar, Offer, START, finish_of};
use common::passkey::{Authenticator, join};
use common::ring::{full, with_ring};
use common::setup::{SETUP, body_of, served};
use common::{CB, Check, authorize_request, ok, resumed_to, ticket_body};
use http::Response;
use http::header::{LOCATION, SET_COOKIE};
use ident_accounts::{BROWSER_COOKIE, ENROL_COOKIE, SESSION_COOKIE, SessionToken};
use ident_host::{
    CookieName, LOGIN_PASSKEY_PATH, PASSKEY_START_PATH, RESUME_PATH, SameSite, SetCookie,
};

const CONSENT: &str = "/api/v1/consent";

const NAMES: [(CookieName, &str, &str, SameSite, &str); 3] = [
    (
        CookieName::Session,
        "__Host-ident",
        "Lax",
        SameSite::Lax,
        SESSION_COOKIE,
    ),
    (
        CookieName::Browser,
        "__Host-ident-browser",
        "Lax",
        SameSite::Lax,
        BROWSER_COOKIE,
    ),
    (
        CookieName::Enrol,
        "__Host-ident-enrol",
        "Strict",
        SameSite::Strict,
        ENROL_COOKIE,
    ),
];

#[test]
fn host_prefix_secure_httponly_no_domain() -> Check {
    let bad = [
        "",
        "v; Domain=example.org",
        "v;Max-Age=9",
        "v w",
        "v=w",
        "v,w",
        "v\r\nSet-Cookie: a=b",
        "v\u{e9}",
    ];
    for (name, literal, site, same_site, constant) in NAMES {
        assert_eq!(name.name(), constant);
        assert_eq!(name.name(), literal);
        assert!(name.name().starts_with("__Host-"));
        assert_eq!(name.same_site(), same_site);
        let tail = format!("Path=/; Secure; HttpOnly; SameSite={site}");
        assert_eq!(
            SetCookie::set(name, "Az09-_.", 2_592_000).header(),
            format!("{literal}=Az09-_.; {tail}; Max-Age=2592000")
        );
        assert_eq!(
            SetCookie::set(name, "v", 1).header(),
            format!("{literal}=v; {tail}; Max-Age=1")
        );
        let cleared = format!("{literal}=; {tail}; Max-Age=0");
        assert_eq!(SetCookie::clear(name).header(), cleared);
        assert_eq!(SetCookie::set(name, "v", 0).header(), cleared);
        for value in bad {
            let line = SetCookie::set(name, value, 60);
            assert_eq!(line.header(), cleared, "{value:?}");
        }
        for line in [
            SetCookie::set(name, "Az09-_.", 2_592_000),
            SetCookie::clear(name),
        ] {
            assert!(!line.header().to_ascii_lowercase().contains("domain"));
            assert_eq!(line.header().matches(';').count(), 5);
        }
    }
    Ok(())
}

#[test]
fn a_set_cookie_debug_names_the_cookie_only() -> Check {
    let want = [
        "SetCookie(Session)",
        "SetCookie(Browser)",
        "SetCookie(Enrol)",
    ];
    for ((name, ..), text) in NAMES.into_iter().zip(want) {
        let line = SetCookie::set(name, "Secret-Value.1", 60);
        assert_eq!(format!("{line:?}"), text);
        let spread = format!("{line:#?}");
        let squeezed: String = spread
            .chars()
            .filter(|c| !c.is_whitespace() && *c != ',')
            .collect();
        assert_eq!(squeezed, text);
        assert!(line.header().contains("Secret-Value.1"));
        assert_eq!(format!("{:?}", SetCookie::clear(name)), text);
    }
    Ok(())
}

fn holds(bytes: &[u8], part: &[u8]) -> bool {
    bytes.windows(part.len()).any(|window| window == part)
}

fn places(answer: &Response<Vec<u8>>) -> Vec<(&str, &[u8])> {
    let body = answer.body().as_slice();
    let hash = body
        .starts_with(br#"{"location":""#)
        .then(|| body.iter().position(|byte| *byte == b'#'))
        .flatten();
    let mut places = match hash.and_then(|at| body.split_at_checked(at)) {
        Some((before, after)) => vec![("body", before), ("body's fragment", after)],
        None => vec![("body", body)],
    };
    for (name, value) in answer.headers() {
        let value = value.as_bytes();
        if name == LOCATION {
            let mut parts = value.splitn(2, |byte| *byte == b'#');
            places.push(("location", parts.next().unwrap_or_default()));
            places.push(("fragment", parts.next().unwrap_or_default()));
        } else if name != SET_COOKIE {
            places.push((name.as_str(), value));
        }
    }
    places
}

#[test]
fn no_token_in_a_row_or_a_url() -> Check {
    let rig = with_ring(&full()?)?;
    let mut jar = Jar::default();
    let mut device = Authenticator::new();
    let setup = body_of(&rig.setup, "ada");
    let founded = jar.send(&rig, SETUP, &setup, 11)?;
    let browser = jar.value(BROWSER_COOKIE)?.to_owned();
    let enrol = jar.value(ENROL_COOKIE)?.to_owned();
    let started = jar.send(&rig, START, "{}", 12)?;
    let offer = Offer::read(started.body())?;
    let account = offer.account()?;
    let finish = finish_of("Phone", &device.register(&offer.bytes()?));
    let finished = jar.send(&rig, FINISH, &finish, 13)?;

    rig.mem.seed.set(14);
    let asked = authorize_request(&[], &jar.lines())?;
    let sent = served(&rig.mem, &rig.core, asked)?;
    let to = sent.headers().get(LOCATION).ok_or("no Location")?;
    let (_, ticket) = ok(to.to_str())?
        .split_once("ticket=")
        .ok_or("no ticket in the Location")?;
    let ticket = ticket.to_owned();

    let ceremony = jar.send(&rig, PASSKEY_START_PATH, "{}", 15)?;
    let challenge = Offer::read(ceremony.body())?.bytes()?;
    let assertion = device.assert(&challenge, &account).body();
    let welcomed = jar.send(&rig, LOGIN_PASSKEY_PATH, &assertion, 16)?;
    let session = jar.value(SESSION_COOKIE)?.to_owned();
    let first = ok(SessionToken::parse(&session))?;
    join(&rig, &first, &account, "staff", 18)?;
    let resumed = jar.send(&rig, RESUME_PATH, &ticket_body(&ticket), 17)?;
    let back = resumed_to(&resumed)?;
    assert!(back.starts_with(&format!("{CB}?")), "{back}");
    assert!(back.contains("code="), "{back}");

    let known: Vec<String> = jar.lines();
    let stranger: Vec<String> = known
        .iter()
        .flat_map(|line| line.split("; "))
        .filter(|pair| !pair.starts_with(&format!("{SESSION_COOKIE}=")))
        .map(str::to_owned)
        .collect();
    rig.mem.seed.set(18);
    let again = authorize_request(&[("prompt", "consent")], &stranger)?;
    let again = served(&rig.mem, &rig.core, again)?;
    let to_login = again.headers().get(LOCATION).ok_or("no Location")?;
    let first = ok(to_login.to_str())?
        .strip_prefix("/login#ticket=")
        .ok_or("not the login page")?;
    let asked = jar.send(&rig, RESUME_PATH, &ticket_body(first), 19)?;
    let page = resumed_to(&asked)?;
    let second = page
        .strip_prefix("/consent#ticket=")
        .and_then(|rest| rest.split('&').next())
        .ok_or("not the consent page")?
        .to_owned();
    rig.mem.seed.set(20);
    let direct = authorize_request(&[("prompt", "consent")], &known)?;
    let direct = served(&rig.mem, &rig.core, direct)?;
    let to_consent = direct.headers().get(LOCATION).ok_or("no Location")?;
    let third = ok(to_consent.to_str())?
        .strip_prefix("/consent#ticket=")
        .and_then(|rest| rest.split('&').next())
        .ok_or("not the consent page")?
        .to_owned();
    let decision = format!(r#"{{"ticket":"{second}","scope":"openid"}}"#);
    let decided = jar.send(&rig, CONSENT, &decision, 21)?;
    assert!(resumed_to(&decided)?.contains("code="));

    let cookies = |answer: &Response<Vec<u8>>| {
        let lines = answer.headers().get_all(SET_COOKIE).iter();
        lines.fold(Vec::new(), |all, line| [&all, line.as_bytes()].concat())
    };
    let setup_token = rig.setup.display().to_string();
    let tokens = [
        ("setup", &setup_token, setup.into_bytes()),
        ("enrolment", &enrol, cookies(&founded)),
        ("browser", &browser, cookies(&founded)),
        ("session", &session, cookies(&welcomed)),
        ("ticket", &ticket, to.as_bytes().to_vec()),
        ("consent ticket", &second, asked.body().clone()),
        (
            "direct consent ticket",
            &third,
            to_consent.as_bytes().to_vec(),
        ),
    ];
    let answers = [
        ("setup", &founded, 200),
        ("enrolment start", &started, 200),
        ("enrolment finish", &finished, 200),
        ("authorization", &sent, 302),
        ("passkey start", &ceremony, 200),
        ("login", &welcomed, 200),
        ("resume", &resumed, 200),
        ("second authorization", &again, 302),
        ("resume to consent", &asked, 200),
        ("authorization to consent", &direct, 302),
        ("consent", &decided, 200),
    ];
    let allowed = [
        ("ticket", "fragment"),
        ("consent ticket", "body's fragment"),
        ("direct consent ticket", "fragment"),
    ];
    let frames = rig.mem.frames();
    assert!(
        frames.iter().any(|frame| holds(frame, account.as_bytes())),
        "no frame names the account"
    );
    for (token, text, home) in tokens {
        assert!(
            holds(&home, text.as_bytes()),
            "{token}: not where it belongs"
        );
        let secret = text.rsplit('.').next().ok_or("an empty token")?;
        let bytes = ok(ident_base::b64url_decode(secret))?;
        assert_eq!(bytes.len(), 32, "{token}");
        for part in [secret.as_bytes(), &bytes] {
            for (n, frame) in frames.iter().enumerate() {
                assert!(!holds(frame, part), "{token}: in frame {n}");
            }
            for (name, answer, status) in answers {
                assert_eq!(answer.status().as_u16(), status, "{name}");
                for (place, held) in places(answer) {
                    if allowed.contains(&(token, place)) {
                        continue;
                    }
                    assert!(!holds(held, part), "{token}: in the {place} of the {name}");
                }
            }
        }
    }
    Ok(())
}
