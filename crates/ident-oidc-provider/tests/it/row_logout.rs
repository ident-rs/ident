use crate::common;
use crate::token_rig;

use common::rig::{
    CB, CLIENT, GENERATION, ISSUER, NOW, Rig, browser, es_kid, flipped, registration, response,
    session_claim, signed, signed_es, signed_with,
};
use common::{Result, a2_pair, published, rsa_pair, synthetic};
use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, LOCATION};
use http::{Method, Request, Response};
use ident_base::{BrowserBinding, Rows, Secret, UnixTime};
use ident_oidc_provider::{
    Browser, Client, ErrorKind, KeyLead, KeyPurpose, NeedLogout, Outcome, PublishedKey,
    RedirectUri, Refresh, SigningKeys, Step,
};
use ident_testkit::seeded;

const OUT: &str = "https://app.example/out";
const OUT_QUERY: &str = "https://app.example/out?a=1";
const LOOPBACK: &str = "http://127.0.0.1:7/out";
const OTHER: &str = "other";
const OTHER_OUT: &str = "https://other.example/out";
const SIGNED_OUT: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signed out</title></head><body><p>You are signed out.</p></body></html>";
const REFUSED: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Sign-out cannot go on</title></head><body><main><h1>Sign-out cannot go on</h1><p>An application asked to sign you out in a way that this service does not accept, so you were not signed out.</p><p>If this page comes back, tell the person who runs the application.</p></main></body></html>";

fn uris(list: &[&str]) -> Result<Vec<RedirectUri>> {
    list.iter().map(|u| Ok(RedirectUri::parse(u)?)).collect()
}

fn add(rig: &mut Rig, id: &str, out: &[&str]) -> Result {
    let r = registration(id, &[CB], Refresh::Denied)?.with_logout_uris(uris(out)?)?;
    rig.add(Client::public(r))
}

fn with_clients(mut rig: Rig) -> Result<Rig> {
    add(&mut rig, CLIENT, &[OUT, OUT_QUERY, LOOPBACK])?;
    add(&mut rig, OTHER, &[OTHER_OUT])?;
    Ok(rig)
}

fn rig() -> Result<Rig> {
    with_clients(Rig::new()?)
}

fn alice() -> Result<Browser> {
    Ok(Browser::new(
        BrowserBinding::from(&Secret::new([7; 32])),
        Some(session_claim("alice", 1_699_999_990, GENERATION)?),
    ))
}

fn payload(iss: &str, aud: &str, sub: &str, rest: &str) -> String {
    format!(r#"{{"iss":"{iss}","sub":"{sub}","aud":"{aud}","exp":1000,"iat":900{rest}}}"#)
}

const SID: &str = r#","sid":"sid-1""#;

fn own() -> Result<String> {
    signed(&payload(ISSUER, CLIENT, "alice", SID))
}

fn encode(params: &[(&str, &str)]) -> String {
    let escape = |text: &str| -> String {
        text.bytes()
            .map(|b| format!("%{b:02X}"))
            .collect::<Vec<_>>()
            .concat()
    };
    params
        .iter()
        .map(|(n, v)| format!("{n}={}", escape(v)))
        .collect::<Vec<_>>()
        .join("&")
}

fn get(query: &str) -> Result<Request<Vec<u8>>> {
    Ok(Request::builder()
        .uri(format!("{ISSUER}/end_session?{query}"))
        .body(Vec::new())?)
}

fn post(form: &str) -> Result<Request<Vec<u8>>> {
    Ok(Request::builder()
        .method(Method::POST)
        .uri(format!("{ISSUER}/end_session"))
        .body(form.as_bytes().to_vec())?)
}

fn sent(rig: &mut Rig, request: &Request<Vec<u8>>, b: &Browser) -> Result<Outcome> {
    let before = rig.rows(NOW);
    let step = rig.provider.end_session(request, b, NOW);
    let outcome = rig.run(step, NOW)?;
    assert!(before == rig.rows(NOW), "a sign-out request writes nothing");
    Ok(outcome)
}

fn ask(rig: &mut Rig, params: &[(&str, &str)]) -> Result<Outcome> {
    sent(rig, &get(&encode(params))?, &alice()?)
}

fn asked(outcome: Outcome) -> Result<NeedLogout> {
    match outcome {
        Outcome::NeedLogout(need) => Ok(need),
        other => Err(format!("the person is not asked: {other:?}").into()),
    }
}

fn ended(outcome: Outcome) -> Result<String> {
    match outcome {
        Outcome::EndSession(end) => place(&end.into_response()),
        other => Err(format!("the session does not end at once: {other:?}").into()),
    }
}

fn confirmed(outcome: Outcome) -> Result<(Option<String>, String)> {
    let need = asked(outcome)?;
    let client = need.client().map(|id| id.as_str().to_owned());
    Ok((client, place(&need.confirmed().into_response())?))
}

const HERE: &str = "the provider's page";

fn place(r: &Response<Vec<u8>>) -> Result<String> {
    let header = |name| r.headers().get(name).map(|v| v.to_str()).transpose();
    assert_eq!(header(CACHE_CONTROL)?, Some("no-store"));
    if let Some(to) = header(LOCATION)? {
        assert_eq!((r.status().as_u16(), r.body().len()), (303, 0));
        return Ok(to.to_owned());
    }
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(
        header(CONTENT_SECURITY_POLICY)?,
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    assert_eq!(std::str::from_utf8(r.body())?, SIGNED_OUT);
    Ok(HERE.to_owned())
}

fn refused(outcome: Outcome) -> Result {
    let r = response(outcome)?;
    assert_eq!(r.status().as_u16(), 400);
    assert_eq!(r.headers().get(LOCATION), None);
    assert_eq!(std::str::from_utf8(r.body())?, REFUSED);
    Ok(())
}

fn client(id: &str, to: &str) -> (Option<String>, String) {
    (Some(id.to_owned()), to.to_owned())
}

fn nobody() -> (Option<String>, String) {
    (None, HERE.to_owned())
}

#[test]
fn a_hint_of_the_browsers_own_session_ends_it_with_no_question() -> Result {
    let mut rig = rig()?;
    let token = own()?;
    let all = [
        ("id_token_hint", token.as_str()),
        ("client_id", CLIENT),
        ("post_logout_redirect_uri", OUT),
        ("state", "a b&c"),
    ];
    let back = format!("{OUT}?state=a%20b%26c");
    assert_eq!(ended(ask(&mut rig, &all)?)?, back);
    let form = sent(&mut rig, &post(&encode(&all))?, &alice()?)?;
    assert_eq!(ended(form)?, back);
    assert_eq!(ended(ask(&mut rig, &all[..1])?)?, HERE);
    let es = signed_es(&payload(ISSUER, CLIENT, "alice", SID))?;
    assert_eq!(ended(ask(&mut rig, &[("id_token_hint", &es)])?)?, HERE);
    Ok(())
}

#[test]
fn an_id_token_this_provider_issued_ends_the_session_it_names() -> Result {
    let mut f = token_rig::Fixture::new()?;
    f.session = true;
    let token = f.issue(&[])?.id_token;
    let q = get(&encode(&[("id_token_hint", &token)]))?;
    assert_eq!(ended(sent(&mut f.rig, &q, &alice()?)?)?, HERE);
    f.session = false;
    let token = f.issue(&[])?.id_token;
    let q = get(&encode(&[("id_token_hint", &token)]))?;
    let outcome = sent(&mut f.rig, &q, &alice()?)?;
    assert_eq!(confirmed(outcome)?, client(CLIENT, HERE));
    Ok(())
}

#[test]
fn a_request_without_a_hint_asks_the_person_first() -> Result {
    let mut rig = rig()?;
    assert_eq!(confirmed(ask(&mut rig, &[])?)?, nobody());
    let named = [("client_id", CLIENT), ("post_logout_redirect_uri", OUT)];
    assert_eq!(confirmed(ask(&mut rig, &named)?)?, client(CLIENT, OUT));
    let form = sent(&mut rig, &post(&encode(&named))?, &alice()?)?;
    assert_eq!(confirmed(form)?, client(CLIENT, OUT));
    let unknown = [("client_id", "nobody"), ("post_logout_redirect_uri", OUT)];
    assert_eq!(confirmed(ask(&mut rig, &unknown)?)?, nobody());
    let unnamed = [("post_logout_redirect_uri", OUT), ("state", "s")];
    assert_eq!(confirmed(ask(&mut rig, &unnamed)?)?, nobody());
    Ok(())
}

#[test]
fn a_hint_of_another_subject_or_session_asks_the_person_first() -> Result {
    let mut rig = rig()?;
    for (sub, rest) in [
        ("bob", SID),
        ("alice", r#","sid":"sid-2""#),
        ("alice", ""),
        ("alice", r#","sid":null"#),
    ] {
        let token = signed(&payload(ISSUER, CLIENT, sub, rest))?;
        let q = [
            ("id_token_hint", token.as_str()),
            ("post_logout_redirect_uri", OUT),
        ];
        let got = confirmed(ask(&mut rig, &q)?)?;
        assert_eq!(got, client(CLIENT, OUT), "{sub} {rest}");
    }
    let token = own()?;
    let q = get(&encode(&[("id_token_hint", &token)]))?;
    let late = Browser::new(
        BrowserBinding::from(&Secret::new([7; 32])),
        Some(session_claim("alice", NOW.secs() + 1, GENERATION)?),
    );
    for b in [
        browser(None)?,
        browser(Some(("alice", 1_699_999_990)))?,
        late,
    ] {
        let got = confirmed(sent(&mut rig, &q, &b)?)?;
        assert_eq!(got, client(CLIENT, HERE), "{b:?}");
    }
    Ok(())
}

#[test]
fn a_hint_this_provider_did_not_issue_asks_the_person_and_returns_nowhere() -> Result {
    let mut rig = rig()?;
    let good = own()?;
    let (body, _) = good.rsplit_once('.').ok_or("compact")?;
    let mine = payload(ISSUER, CLIENT, "alice", SID);
    for token in [
        signed(&payload("https://other.example", CLIENT, "alice", SID))?,
        flipped(&good)?,
        format!("{body}."),
        signed_with("frodo", &mine)?,
        signed_with(&es_kid()?, &mine)?,
        signed(&payload(ISSUER, "nobody", "alice", SID))?,
        signed(&payload(ISSUER, "", "alice", SID))?,
        signed(&payload(ISSUER, CLIENT, "", SID))?,
        "a.b.c".to_owned(),
    ] {
        let q = [
            ("id_token_hint", token.as_str()),
            ("post_logout_redirect_uri", OUT),
            ("state", "s"),
        ];
        assert_eq!(confirmed(ask(&mut rig, &q)?)?, nobody(), "{token}");
    }
    let foreign = signed(&payload("https://other.example", CLIENT, "alice", SID))?;
    let q = [
        ("id_token_hint", foreign.as_str()),
        ("client_id", CLIENT),
        ("post_logout_redirect_uri", OUT),
    ];
    assert_eq!(confirmed(ask(&mut rig, &q)?)?, nobody());
    Ok(())
}

#[test]
fn a_hint_under_a_retired_key_counts_for_as_long_as_the_key_is_published() -> Result {
    let newer = PublishedKey::new(
        a2_pair()?.public,
        KeyPurpose::IdToken,
        KeyLead::Standard,
        UnixTime::new(1_690_000_000),
    )?;
    let retired = published(&rsa_pair()?, KeyPurpose::IdToken)?;
    let access = || synthetic(1, KeyPurpose::AccessToken);
    let token = own()?;
    let q = [("id_token_hint", token.as_str())];
    let held = SigningKeys::new(vec![newer.clone(), retired, access()?])?;
    let mut rig = with_clients(Rig::with_keys(held)?)?;
    assert_eq!(ended(ask(&mut rig, &q)?)?, HERE);
    let gone = SigningKeys::new(vec![newer, access()?])?;
    let mut rig = with_clients(Rig::with_keys(gone)?)?;
    assert_eq!(confirmed(ask(&mut rig, &q)?)?, nobody());
    Ok(())
}

#[test]
fn a_client_id_that_differs_from_the_hints_client_is_refused() -> Result {
    let mut rig = rig()?;
    let token = own()?;
    for id in [OTHER, "nobody"] {
        for uri in [OUT, OTHER_OUT] {
            let q = [
                ("id_token_hint", token.as_str()),
                ("client_id", id),
                ("post_logout_redirect_uri", uri),
                ("state", "s"),
            ];
            refused(ask(&mut rig, &q)?)?;
        }
    }
    Ok(())
}

#[test]
fn the_browser_returns_only_to_an_address_the_client_registered_for_sign_out() -> Result {
    let mut rig = rig()?;
    let token = own()?;
    for (asked, want) in [
        (OUT, format!("{OUT}?state=s")),
        (OUT_QUERY, format!("{OUT_QUERY}&state=s")),
        (LOOPBACK, format!("{LOOPBACK}?state=s")),
        ("http://127.0.0.1:8/out", HERE.to_owned()),
        ("https://app.example/ou", HERE.to_owned()),
        ("https://app.example/out/", HERE.to_owned()),
        ("https://app.example/out/more", HERE.to_owned()),
        ("https://app.example/out?a=2", HERE.to_owned()),
        ("https://APP.example/out", HERE.to_owned()),
        ("https://evil.example/out", HERE.to_owned()),
        (OTHER_OUT, HERE.to_owned()),
        (CB, HERE.to_owned()),
        ("not a uri", HERE.to_owned()),
    ] {
        let q = [
            ("id_token_hint", token.as_str()),
            ("post_logout_redirect_uri", asked),
            ("state", "s"),
        ];
        assert_eq!(ended(ask(&mut rig, &q)?)?, want, "{asked}");
        let q = [
            ("client_id", CLIENT),
            ("post_logout_redirect_uri", asked),
            ("state", "s"),
        ];
        let got = confirmed(ask(&mut rig, &q)?)?;
        assert_eq!(got, client(CLIENT, &want), "{asked}");
    }
    Ok(())
}

#[test]
fn a_request_that_cannot_be_read_is_refused() -> Result {
    let mut rig = rig()?;
    let long = "s".repeat(4_097);
    for name in [
        "client_id",
        "id_token_hint",
        "post_logout_redirect_uri",
        "state",
    ] {
        refused(ask(&mut rig, &[(name, "a"), (name, "a")])?)?;
    }
    refused(ask(&mut rig, &[("client_id", "a\u{1}")])?)?;
    refused(ask(&mut rig, &[("state", "a\nb")])?)?;
    refused(ask(&mut rig, &[("state", &long)])?)?;
    refused(sent(&mut rig, &post("state=%zz")?, &alice()?)?)?;
    let mut put = get("")?;
    *put.method_mut() = Method::PUT;
    refused(sent(&mut rig, &put, &alice()?)?)
}

#[test]
fn a_logout_hint_and_ui_locales_change_nothing() -> Result {
    let mut rig = rig()?;
    let token = own()?;
    let q = [
        ("id_token_hint", token.as_str()),
        ("logout_hint", "bob"),
        ("logout_hint", "carol"),
        ("ui_locales", "fr-CA fr"),
        ("ui_locales", "\u{1}"),
    ];
    assert_eq!(ended(ask(&mut rig, &q)?)?, HERE);
    assert_eq!(confirmed(ask(&mut rig, &q[1..])?)?, nobody());
    Ok(())
}

#[test]
fn a_client_row_that_is_corrupt_or_was_not_loaded_is_a_server_error() -> Result {
    let rig = rig()?;
    let q = get(&encode(&[("client_id", CLIENT)]))?;
    for corrupt in [false, true] {
        let Step::Load(load) = rig.provider.end_session(&q, &alice()?, NOW) else {
            return Err("no load".into());
        };
        let mut rows = Rows::new();
        assert_eq!(load.keys().len(), 1);
        for key in load.keys().iter().filter(|_| corrupt) {
            rows.corrupt(*key);
        }
        let Step::Done(outcome) = load.resume(rows, &mut seeded(1)) else {
            return Err("not done".into());
        };
        let r = response(outcome)?;
        assert_eq!(
            std::str::from_utf8(r.body())?,
            r#"{"error":"server_error"}"#
        );
    }
    Ok(())
}

#[test]
fn debug_shows_the_client_and_never_where_the_browser_goes() -> Result {
    let mut rig = rig()?;
    let q = [
        ("client_id", CLIENT),
        ("post_logout_redirect_uri", OUT),
        ("state", "secret"),
    ];
    let outcome = ask(&mut rig, &q)?;
    assert_eq!(
        format!("{outcome:?}"),
        r#"NeedLogout(NeedLogout { client: Some((ClientId("s6BhdRkqt3"), None)), end: EndSession { .. } })"#
    );
    let token = own()?;
    let outcome = ask(&mut rig, &[("id_token_hint", &token)])?;
    assert_eq!(format!("{outcome:?}"), "EndSession(EndSession { .. })");
    Ok(())
}

#[test]
fn sign_out_addresses_are_registered_under_the_rules_of_redirect_uris() -> Result {
    let kind = |redirect: &[&str], out: &[&str]| -> Result<Option<ErrorKind>> {
        let r = registration("c", redirect, Refresh::Denied)?;
        Ok(r.with_logout_uris(uris(out)?).err().map(|e| e.kind()))
    };
    let long = |i: usize, n: usize| format!("https://a.example/{i}{}", "a".repeat(n - 19));
    for uri in [
        "javascript:alert(1)",
        "http://app.example/out",
        "http://localhost/out",
        "https:///out",
    ] {
        assert_eq!(kind(&[CB], &[uri])?, Some(ErrorKind::Malformed), "{uri}");
    }
    assert_eq!(kind(&[CB], &[OUT, LOOPBACK, "com.example.app:/out"])?, None);
    assert_eq!(kind(&[CB], &[])?, None);
    assert_eq!(kind(&[CB], &[OUT; 8])?, None);
    assert_eq!(kind(&[CB], &[OUT; 9])?, Some(ErrorKind::TooLarge));
    let full: Vec<String> = (0..7).map(|i| long(i, 2_048)).collect();
    let full: Vec<&str> = full.iter().map(String::as_str).collect();
    let (half, more) = (long(8, 1_024), long(8, 1_025));
    assert_eq!(kind(&full, &[&half, &half])?, None);
    assert_eq!(kind(&full, &[&half, &more])?, Some(ErrorKind::TooLarge));
    Ok(())
}
