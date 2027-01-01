use crate::common;

use core::net::IpAddr;

use common::member::{BY_CODE, BY_EMAIL};
use common::ring::{full, with_ring};
use common::setup::{JSON, OWN, SETUP, post, sent, served};
use common::table::TABLE;
use common::{
    Check, Mem, Rig, Shape, authorize_request, browser_cookie, ok, posted_form, request,
    resume_request, shape, ticket_body,
};
use http::Request;
use http::header::CONTENT_TYPE;
use ident_accounts::AccountId;
use ident_host::{
    API_PREFIX, Counter, LOGIN_PASSKEY_PATH, LimitKey, LimitName, MAX_API_BODY, PASSKEY_START_PATH,
    RESUME_PATH, Route,
};
use ident_testkit::seeded;

const LIMITS: [(LimitName, u32, u32, &str); 11] = [
    (LimitName::Login, 30, 60, "LIMIT_LOGIN"),
    (LimitName::Enrol, 30, 60, "LIMIT_ENROL"),
    (LimitName::Recover, 5, 60, "LIMIT_RECOVER"),
    (LimitName::Account, 120, 60, "LIMIT_ACCOUNT"),
    (LimitName::Device, 5, 60, "LIMIT_DEVICE"),
    (LimitName::Authorize, 60, 60, "LIMIT_AUTHORIZE"),
    (
        LimitName::DeviceAuthorization,
        10,
        60,
        "LIMIT_DEVICE_AUTHORIZATION",
    ),
    (LimitName::Token, 120, 60, "LIMIT_TOKEN"),
    (LimitName::EndSession, 60, 60, "LIMIT_END_SESSION"),
    (LimitName::Health, 10, 60, "LIMIT_HEALTH"),
    (LimitName::Logo, 1200, 60, "LIMIT_LOGO"),
];

const ENROL_START: &str = "/api/v1/enrol/passkey/start";
const ENROL_FINISH: &str = "/api/v1/enrol/passkey/finish";
const CONSENTS: &str = "/api/v1/account/consents";
const SESSIONS: &str = "/api/v1/account/sessions";
const PASSKEYS: &str = "/api/v1/account/passkeys";
const CONSENT: &str = "/api/v1/consent";

fn ip(text: &str) -> Result<IpAddr, String> {
    ok(text.parse())
}

fn rig() -> Result<Rig, String> {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    rig.mem.client.set(ip("192.0.2.7")?);
    Ok(rig)
}

fn send(rig: &Rig, request: Request<Vec<u8>>) -> Result<Shape, String> {
    Ok(shape(&served(&rig.mem, &rig.core, request)?))
}

fn asked(mem: &Mem) -> Vec<(LimitName, String, usize)> {
    mem.asked.borrow().clone()
}

fn limited() -> Shape {
    (
        429,
        vec![
            (
                "content-type".to_owned(),
                b"application/problem+json".to_vec(),
            ),
            ("cache-control".to_owned(), b"no-store".to_vec()),
            ("retry-after".to_owned(), b"60".to_vec()),
        ],
        br#"{"type":"https://ident.rs/problem/limited","title":"Too many requests","status":429}"#
            .to_vec(),
    )
}

fn token_request() -> Result<Request<Vec<u8>>, String> {
    ok(Request::builder()
        .method("POST")
        .uri(format!("{OWN}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Vec::new()))
}

type Counted = (Request<Vec<u8>>, LimitName, u16);

fn counted(n: usize) -> Result<Counted, String> {
    Ok(match n {
        0 => (post(SETUP, b"x", &[])?, LimitName::Enrol, 400),
        1 => (post(ENROL_START, b"x", &[])?, LimitName::Enrol, 400),
        2 => (post(ENROL_FINISH, b"x", &[])?, LimitName::Enrol, 400),
        3 => (post(PASSKEY_START_PATH, b"{}", &[])?, LimitName::Login, 200),
        4 => (post(LOGIN_PASSKEY_PATH, b"{}", &[])?, LimitName::Login, 400),
        5 => (
            authorize_request(&[("prompt", "none")], &[browser_cookie(7)])?,
            LimitName::Authorize,
            302,
        ),
        6 => (token_request()?, LimitName::Token, 401),
        7 => (
            request("GET", &format!("{OWN}{CONSENTS}"), &[])?,
            LimitName::Account,
            403,
        ),
        8 => (
            sent("DELETE", &format!("{CONSENTS}/x"), &[OWN], &[], b"", &[])?,
            LimitName::Account,
            400,
        ),
        9 => (post(CONSENT, b"x", &[])?, LimitName::Account, 400),
        10 => (
            request("GET", &format!("{OWN}/api/v1/account"), &[])?,
            LimitName::Account,
            403,
        ),
        11 => (
            request("GET", &format!("{OWN}{SESSIONS}"), &[])?,
            LimitName::Account,
            403,
        ),
        12 => (post("/api/v1/logout", b"{}", &[])?, LimitName::Account, 204),
        13 => (
            sent("DELETE", &format!("{SESSIONS}/x"), &[OWN], &[], b"", &[])?,
            LimitName::Account,
            400,
        ),
        14 => (
            sent("DELETE", SESSIONS, &[OWN], &[], b"", &[])?,
            LimitName::Account,
            403,
        ),
        15 => (
            post("/api/v1/step-up/passkey", b"{}", &[])?,
            LimitName::Login,
            400,
        ),
        16 => (
            post("/api/v1/links/redeem", b"{}", &[])?,
            LimitName::Enrol,
            400,
        ),
        17 => (post("/api/v1/enrol", b"{}", &[])?, LimitName::Account, 403),
        18 => (
            sent(
                "PATCH",
                &format!("{PASSKEYS}/x"),
                &[OWN],
                &[JSON],
                b"{}",
                &[],
            )?,
            LimitName::Account,
            400,
        ),
        19 => (
            sent("DELETE", &format!("{PASSKEYS}/x"), &[OWN], &[], b"", &[])?,
            LimitName::Account,
            400,
        ),
        20 => (
            sent("DELETE", "/api/v1/account/pair", &[OWN], &[], b"", &[])?,
            LimitName::Account,
            403,
        ),
        21 => (
            post("/api/v1/account/codes", b"{}", &[])?,
            LimitName::Account,
            403,
        ),
        23 => (post(BY_CODE, b"x", &[])?, LimitName::Recover, 400),
        24 => (
            post(BY_EMAIL, br#"{"email":"ada@example.org"}"#, &[])?,
            LimitName::Recover,
            202,
        ),
        25 => (
            request(
                "GET",
                &format!("{OWN}/api/v1/services/{}/logo", "A".repeat(22)),
                &[],
            )?,
            LimitName::Logo,
            403,
        ),
        _ => (
            posted_form(b"client_id=app", &[])?,
            LimitName::Authorize,
            303,
        ),
    })
}

#[test]
fn each_gate_refuses_the_request_past_its_coarse_limit() -> Check {
    for (limit, requests, window, binding) in LIMITS {
        assert_eq!(limit.requests(), requests, "{limit:?}");
        assert_eq!(limit.window_secs(), window, "{limit:?}");
        assert_eq!(limit.binding(), binding, "{limit:?}");
    }

    for n in 0..26 {
        let rig = rig()?;
        let (_, limit, status) = counted(n)?;
        let room = 2;
        rig.mem.room.set(Some(room));
        for turn in 0..room {
            rig.mem.forget();
            let (request, ..) = counted(n)?;
            assert_eq!(send(&rig, request)?.0, status, "request {n}, turn {turn}");
        }
        let entry_ran = !rig.mem.calls().is_empty();
        assert_eq!(entry_ran, matches!(n, 3 | 5 | 6 | 9 | 22), "request {n}");

        rig.mem.forget();
        let (request, ..) = counted(n)?;
        assert_eq!(send(&rig, request)?, limited(), "request {n}");
        assert_eq!(rig.mem.calls(), [], "request {n}");
        assert_eq!(rig.mem.minted(), Vec::new(), "request {n}");
        let one = (limit, "192.0.2.7".to_owned(), 0);
        assert_eq!(
            asked(&rig.mem),
            vec![one; room.saturating_add(1)],
            "request {n}"
        );

        rig.mem.client.set(ip("192.0.2.8")?);
        let (request, ..) = counted(n)?;
        assert_eq!(send(&rig, request)?.0, status, "request {n}");
        assert_eq!(rig.mem.counted.borrow().len(), 0, "request {n}");
    }

    let rig = rig()?;
    rig.mem.room.set(Some(1));
    assert_eq!(send(&rig, post(SETUP, b"x", &[])?)?.0, 400);
    assert_eq!(send(&rig, post(ENROL_START, b"x", &[])?)?, limited());
    assert_eq!(send(&rig, post(LOGIN_PASSKEY_PATH, b"{}", &[])?)?.0, 400);
    Ok(())
}

#[test]
fn a_request_no_limit_names_or_that_is_refused_first_is_not_counted() -> Check {
    let rig = rig()?;
    rig.mem.room.set(Some(0));
    let get = |path: &str| request("GET", &format!("{OWN}{path}"), &[]);
    let long = vec![b' '; MAX_API_BODY + 1];
    let remove = format!("{API_PREFIX}/admin/users/x");
    let resume = resume_request(
        "POST",
        RESUME_PATH,
        &[OWN],
        &[JSON],
        &ticket_body("x"),
        &[browser_cookie(7)],
    )?;
    let sends = [
        (
            sent(
                "POST",
                SETUP,
                &["https://evil.example"],
                &[JSON],
                b"{}",
                &[],
            )?,
            403,
        ),
        (sent("POST", SETUP, &[], &[JSON], b"{}", &[])?, 403),
        (
            sent("POST", SETUP, &[OWN], &["text/plain"], b"{}", &[])?,
            415,
        ),
        (sent("POST", SETUP, &[OWN], &[JSON], &long, &[])?, 413),
        (sent("DELETE", &remove, &[OWN], &[], b"x", &[])?, 400),
        (get("/api/v1/nope")?, 404),
        (get(SETUP)?, 405),
        (get("/login")?, 200),
        (get("/nope")?, 404),
        (get("/jwks.json")?, 200),
        (get("/.well-known/openid-configuration")?, 200),
        (get("/.well-known/oauth-authorization-server")?, 200),
        (get("/userinfo")?, 401),
        (resume, 400),
    ];
    for (n, (request, status)) in sends.into_iter().enumerate() {
        assert_eq!(send(&rig, request)?.0, status, "request {n}");
    }
    assert_eq!(asked(&rig.mem), Vec::new());
    assert_eq!(rig.mem.counted.borrow().len(), 0);

    assert_eq!(send(&rig, post(SETUP, b"x", &[])?)?, limited());
    assert_eq!(asked(&rig.mem).len(), 1);
    Ok(())
}

#[test]
fn a_read_from_another_site_and_a_scripts_authorize_are_refused_uncounted() -> Check {
    let account = || request("GET", &format!("{OWN}/api/v1/account"), &[]);
    let authorize = || authorize_request(&[("prompt", "none")], &[browser_cookie(7)]);
    let form = || posted_form(b"client_id=app", &[]);
    let token = || token_request();
    let jwks = || request("GET", &format!("{OWN}/jwks.json"), &[]);
    type Make<'a> = &'a dyn Fn() -> Result<Request<Vec<u8>>, String>;
    let cases: [(Make<'_>, [&str; 3], u16, usize); 15] = [
        (&account, ["cross-site", "no-cors", "image"], 403, 0),
        (&account, ["cross-site", "navigate", "document"], 403, 0),
        (&account, ["same-origin", "cors", "empty"], 403, 1),
        (&account, ["none", "navigate", "document"], 403, 1),
        (&authorize, ["cross-site", "no-cors", "image"], 403, 0),
        (&authorize, ["cross-site", "cors", "empty"], 403, 0),
        (&authorize, ["same-site", "no-cors", "script"], 403, 0),
        (&form, ["cross-site", "no-cors", "empty"], 403, 0),
        (&authorize, ["cross-site", "navigate", "document"], 302, 1),
        (&authorize, ["cross-site", "navigate", "iframe"], 302, 1),
        (&authorize, ["none", "navigate", "document"], 302, 1),
        (&authorize, ["", "cors", ""], 302, 1),
        (&form, ["cross-site", "navigate", "document"], 303, 1),
        (&token, ["cross-site", "cors", "empty"], 401, 1),
        (&jwks, ["cross-site", "cors", "empty"], 200, 0),
    ];
    for (n, (make, said, status, counted)) in cases.into_iter().enumerate() {
        let rig = rig()?;
        let mut request = make()?;
        let names = ["sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest"];
        let given = names.into_iter().zip(said);
        for (name, value) in given.filter(|(_, value)| !value.is_empty()) {
            request.headers_mut().insert(name, ok(value.parse())?);
        }
        let (got, _, body) = send(&rig, request)?;
        assert_eq!(got, status, "request {n}");
        assert_eq!(asked(&rig.mem).len(), counted, "request {n}");
        let origin = String::from_utf8_lossy(&body).contains("problem/origin");
        assert_eq!(origin, status == 403 && counted == 0, "request {n}");
    }
    Ok(())
}

#[test]
fn every_route_names_its_limit() {
    let enrol = [
        Route::Setup,
        Route::Redeem,
        Route::EnrolPasskeyStart,
        Route::EnrolPasskeyFinish,
        Route::EnrolPairStart,
        Route::EnrolPairFinish,
    ];
    let login = [
        Route::PasskeyStart,
        Route::LoginPasskey,
        Route::LoginPair,
        Route::StepUpPasskey,
        Route::StepUpPair,
    ];
    let recover = [Route::RecoverCode, Route::RecoverEmail];
    for &(route, _, _) in TABLE {
        let want = if enrol.contains(&route) {
            LimitName::Enrol
        } else if login.contains(&route) {
            LimitName::Login
        } else if recover.contains(&route) {
            LimitName::Recover
        } else if route == Route::DeviceVerify {
            LimitName::Device
        } else if [Route::ServiceLogo, Route::ServicePicture].contains(&route) {
            LimitName::Logo
        } else {
            LimitName::Account
        };
        assert_eq!(route.limit(), want, "{route:?}");
    }
    assert_eq!(TABLE.len(), 81);
}

#[test]
fn an_ipv6_address_counts_by_its_64() -> Check {
    for (address, key) in [
        ("192.0.2.7", "192.0.2.7"),
        ("192.0.2.8", "192.0.2.8"),
        ("2001:db8:1:2::", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"),
        ("2001:db8:1:2:ffff:ffff:ffff:ffff", "2001:db8:1:2::/64"),
        ("2001:db8:1:3::", "2001:db8:1:3::/64"),
        ("2001:db9:1:2::", "2001:db9:1:2::/64"),
        ("::1", "::/64"),
        ("::ffff:192.0.2.7", "192.0.2.7"),
        ("::ffff:192.0.2.8", "192.0.2.8"),
    ] {
        assert_eq!(LimitKey::address(ip(address)?).as_str(), key, "{address}");
    }

    let rig = rig()?;
    rig.mem.room.set(Some(1));
    for (address, status) in [
        ("2001:db8:1:2:3:4:5:6", 400),
        ("2001:db8:1:2:6:5:4:3", 429),
        ("2001:db8:1:3:3:4:5:6", 400),
    ] {
        rig.mem.client.set(ip(address)?);
        let got = send(&rig, post(SETUP, b"x", &[])?)?;
        assert_eq!(got.0, status, "{address}");
    }

    for seed in [1, 2] {
        let account = AccountId::generate(&mut seeded(seed));
        let key = LimitKey::account(&account);
        assert_eq!(key.as_str(), account.to_string());
    }
    Ok(())
}

#[test]
fn an_unknown_answer_passes_and_is_counted() -> Check {
    assert_eq!(Counter::LimitUnknown.name(), "limit-unknown");
    for n in 0..26 {
        let (request, limit, status) = counted(n)?;
        let rig = rig()?;
        assert_eq!(rig.mem.room.get(), None);
        assert_eq!(send(&rig, request)?.0, status, "request {n}");
        assert_eq!(
            asked(&rig.mem),
            [(limit, "192.0.2.7".to_owned(), 0)],
            "request {n}"
        );
        assert_eq!(
            *rig.mem.counted.borrow(),
            [Counter::LimitUnknown],
            "request {n}"
        );
    }

    Ok(())
}
