use crate::common;

use common::Result;
use common::rig::{
    CB, CLIENT, NOW, Rig, browser, claim, code_at, grant, hint, logged_in, other_browser, query,
    response, resumed_error,
};
use http::StatusCode;
use ident_base::{BrowserBinding, Secret, SecretBytes, UnixTime};
use ident_oidc_provider::{
    Browser, ConsentPolicy, Decision, Key, NeedConsent, NeedLogin, Outcome, Pkce, Reauth, Ticket,
};

const ASK: &str = "ask";
const PUB: &str = "pub";
const AUTH_TIME: u64 = 1_699_999_990;
const LATER: UnixTime = UnixTime::new(1_700_000_005);

fn rig() -> Result<Rig> {
    let mut rig = Rig::new()?;
    for (id, consent) in [
        (CLIENT, ConsentPolicy::Preauthorized),
        (ASK, ConsentPolicy::Ask),
    ] {
        rig.confidential(
            id,
            &[CB],
            Pkce::Required,
            consent,
            ident_oidc_provider::Refresh::Allowed,
        )?;
    }
    rig.public(PUB, &[CB])?;
    Ok(rig)
}

fn login(rig: &mut Rig, extra: &[(&str, &str)]) -> Result<NeedLogin> {
    common::rig::login(rig.get(&query(extra, &[])?, &browser(None)?, NOW)?)
}

fn consent(rig: &mut Rig, extra: &[(&str, &str)]) -> Result<NeedConsent> {
    let b = browser(Some(("alice", AUTH_TIME)))?;
    common::rig::consent(rig.get(&query(extra, &[])?, &b, NOW)?)
}

fn count(rig: &Rig, f: impl Fn(&Key) -> bool) -> usize {
    rig.rows(NOW).keys().filter(|k| f(k)).count()
}

fn tickets(rig: &Rig) -> usize {
    count(rig, |k| matches!(k, Key::Ticket(_)))
}

fn codes(rig: &Rig) -> usize {
    count(rig, |k| matches!(k, Key::Code(_)))
}

fn page(outcome: Outcome) -> Result {
    let r = response(outcome)?;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    assert_eq!(r.headers().get("location"), None);
    assert_eq!(
        r.headers()
            .get("content-security-policy")
            .and_then(|v| v.to_str().ok()),
        Some("default-src 'none'; frame-ancestors 'none'")
    );
    Ok(())
}

fn code(outcome: Outcome) -> Result {
    code_at(303, outcome)
}

fn authorized(outcome: Outcome) -> Result {
    code_at(302, outcome)
}

fn asked(outcome: Outcome) -> Result<(String, Vec<String>)> {
    match outcome {
        Outcome::NeedConsent(n) => Ok((
            n.client().as_str().to_owned(),
            n.scopes().iter().map(|s| s.as_str().to_owned()).collect(),
        )),
        other => Err(format!("not a consent: {other:?}").into()),
    }
}

fn ask_for(client: &str, scopes: &[&str]) -> (String, Vec<String>) {
    (
        client.to_owned(),
        scopes.iter().map(|s| (*s).to_owned()).collect(),
    )
}

#[test]
fn a_login_for_a_preauthorized_client_gives_the_code_and_spends_the_ticket() -> Result {
    let mut rig = rig()?;
    let n = login(&mut rig, &[])?;
    assert_eq!(tickets(&rig), 1);
    let outcome = rig.resume(
        n.ticket(),
        &browser(None)?,
        logged_in("alice", NOW.secs())?,
        LATER,
    )?;
    code(outcome)?;
    assert_eq!((tickets(&rig), codes(&rig)), (0, 1));
    page(rig.resume(
        n.ticket(),
        &browser(None)?,
        logged_in("alice", NOW.secs())?,
        LATER,
    )?)?;
    assert_eq!(
        (tickets(&rig), codes(&rig)),
        (0, 1),
        "a replay writes nothing"
    );
    Ok(())
}

#[test]
fn a_login_for_a_client_that_asks_goes_on_to_a_consent_and_the_consent_to_the_code() -> Result {
    let mut rig = rig()?;
    let n = login(&mut rig, &[("client_id", ASK), ("scope", "openid profile")])?;
    let b = browser(None)?;
    let Outcome::NeedConsent(c) =
        rig.resume(n.ticket(), &b, logged_in("alice", NOW.secs())?, LATER)?
    else {
        return Err("not a consent".into());
    };
    assert_eq!(c.client().as_str(), ASK);
    let scopes: Vec<_> = c.scopes().iter().map(|s| s.as_str()).collect();
    assert_eq!(scopes, vec!["openid", "profile"]);
    assert_ne!(c.ticket().as_str(), n.ticket().as_str());
    assert_eq!(
        tickets(&rig),
        1,
        "the login ticket is spent and the consent ticket is new"
    );
    page(rig.resume(n.ticket(), &b, logged_in("alice", NOW.secs())?, LATER)?)?;
    let b = browser(Some(("alice", NOW.secs())))?;
    code(rig.resume(c.ticket(), &b, grant("openid", None)?, LATER)?)?;
    assert_eq!((tickets(&rig), codes(&rig)), (0, 1));
    Ok(())
}

#[test]
fn a_consent_remembered_by_a_confidential_client_answers_the_next_request() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let c = consent(&mut rig, &[("client_id", ASK), ("scope", "openid profile")])?;
    let until = NOW.secs() + 1_000;
    code(rig.resume(c.ticket(), &b, grant("openid profile", Some(until))?, LATER)?)?;
    assert_eq!(count(&rig, |k| matches!(k, Key::Consent(_))), 1);
    let q = query(&[("client_id", ASK), ("scope", "openid profile")], &[])?;
    authorized(rig.get(&q, &b, LATER)?)?;
    let q = query(&[("client_id", ASK), ("scope", "openid")], &[])?;
    authorized(rig.get(&q, &b, LATER)?)?;
    let q = query(&[("client_id", ASK), ("scope", "openid email")], &[])?;
    assert_eq!(
        asked(rig.get(&q, &b, LATER)?)?,
        ask_for(ASK, &["email", "openid"])
    );
    let q = query(
        &[
            ("client_id", ASK),
            ("scope", "openid profile"),
            ("prompt", "consent"),
        ],
        &[],
    )?;
    assert_eq!(
        asked(rig.get(&q, &b, LATER)?)?,
        ask_for(ASK, &["openid", "profile"]),
        "prompt=consent sets the remembered consent aside"
    );
    let q = query(&[("client_id", ASK), ("scope", "openid profile")], &[])?;
    let past = UnixTime::new(until);
    assert_eq!(
        asked(rig.get(&q, &b, past)?)?,
        ask_for(ASK, &["openid", "profile"]),
        "the consent has run out"
    );
    let other = browser(Some(("bob", AUTH_TIME)))?;
    assert_eq!(
        asked(rig.get(&q, &other, LATER)?)?,
        ask_for(ASK, &["openid", "profile"]),
        "it is alice's"
    );
    Ok(())
}

#[test]
fn a_consent_that_is_not_asked_to_be_remembered_or_is_already_past_is_not() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    for until in [None, Some(NOW.secs()), Some(LATER.secs())] {
        let c = consent(&mut rig, &[("client_id", ASK)])?;
        code(rig.resume(c.ticket(), &b, grant("openid", until)?, LATER)?)?;
    }
    assert_eq!(count(&rig, |k| matches!(k, Key::Consent(_))), 0);
    Ok(())
}

#[test]
fn a_public_clients_consent_is_never_remembered() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let c = consent(&mut rig, &[("client_id", PUB)])?;
    assert!(!c.rememberable());
    assert!(consent(&mut rig, &[("client_id", ASK)])?.rememberable());
    code(rig.resume(
        c.ticket(),
        &b,
        grant("openid", Some(NOW.secs() + 1_000))?,
        LATER,
    )?)?;
    assert_eq!(count(&rig, |k| matches!(k, Key::Consent(_))), 0);
    Ok(())
}

#[test]
fn a_denial_is_access_denied_with_state_and_iss_and_spends_the_ticket() -> Result {
    let mut rig = rig()?;
    let n = login(&mut rig, &[])?;
    let outcome = rig.resume(n.ticket(), &browser(None)?, Decision::Denied, LATER)?;
    assert_eq!(resumed_error(outcome, Some("xyz"))?, "access_denied");
    assert_eq!(tickets(&rig), 0);
    let c = consent(&mut rig, &[("client_id", ASK)])?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let outcome = rig.resume(c.ticket(), &b, Decision::Denied, LATER)?;
    assert_eq!(resumed_error(outcome, Some("xyz"))?, "access_denied");
    assert_eq!((tickets(&rig), codes(&rig)), (0, 0));
    Ok(())
}

#[test]
fn another_browser_a_wrong_decision_an_unknown_and_an_expired_ticket_are_a_page_and_write_nothing()
-> Result {
    let mut rig = rig()?;
    let n = login(&mut rig, &[])?;
    let c = consent(&mut rig, &[("client_id", ASK)])?;
    let b = browser(None)?;
    let rows = rig.rows(NOW);
    page(rig.resume(
        n.ticket(),
        &other_browser(),
        logged_in("alice", NOW.secs())?,
        LATER,
    )?)?;
    let alice = browser(Some(("alice", AUTH_TIME)))?;
    let elsewhere = Browser::new(
        BrowserBinding::from(&Secret::new([8; 32])),
        claim(Some(("alice", AUTH_TIME)))?,
    );
    page(rig.resume(c.ticket(), &elsewhere, grant("openid", None)?, LATER)?)?;
    page(rig.resume(n.ticket(), &b, grant("openid", None)?, LATER)?)?;
    let unknown = Ticket::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")?;
    page(rig.resume(&unknown, &b, Decision::Denied, LATER)?)?;
    assert_eq!(
        rig.rows(NOW),
        rows,
        "nothing was written, and the tickets remain"
    );
    code(rig.resume(n.ticket(), &b, logged_in("alice", NOW.secs())?, LATER)?)?;
    let expired = UnixTime::new(NOW.secs() + 300);
    page(rig.resume(c.ticket(), &alice, grant("openid", None)?, expired)?)?;
    Ok(())
}

#[test]
fn a_consent_ticket_is_answered_only_under_a_login_of_its_subject() -> Result {
    let mut rig = rig()?;
    let until = Some(NOW.secs() + 1_000);
    for (who, login) in [
        ("another subject", Some(("bob", AUTH_TIME))),
        ("no login", None),
        ("a login from the future", Some(("alice", LATER.secs() + 1))),
    ] {
        for (answer, decision) in [
            ("allow", grant("openid", None)?),
            ("allow and keep", grant("openid", until)?),
            ("deny", Decision::Denied),
        ] {
            let c = consent(&mut rig, &[("client_id", ASK), ("prompt", "consent")])?;
            let rows = rig.rows(LATER);
            page(rig.resume(c.ticket(), &browser(login)?, decision.clone(), LATER)?)?;
            assert_eq!(rig.rows(LATER), rows, "{who}, {answer}: nothing is written");
            assert_eq!(tickets(&rig), 1, "{who}, {answer}: the ticket is unspent");
            let own = browser(Some(("alice", LATER.secs())))?;
            let outcome = rig.resume(c.ticket(), &own, decision.clone(), LATER)?;
            if matches!(decision, Decision::Denied) {
                assert_eq!(resumed_error(outcome, Some("xyz"))?, "access_denied");
            } else {
                code(outcome)?;
            }
            assert_eq!(
                tickets(&rig),
                0,
                "{who}, {answer}: its own subject spends it"
            );
        }
    }
    Ok(())
}

#[test]
fn a_login_made_since_a_consent_was_asked_is_asked_in_place_of_the_one_before() -> Result {
    let mut rig = rig()?;
    let c = consent(&mut rig, &[("client_id", ASK), ("scope", "openid profile")])?;
    let login = logged_in("bob", LATER.secs())?;
    let outcome = rig.resume(c.ticket(), &browser(None)?, login, LATER)?;
    let theirs = common::rig::consent(outcome)?;
    assert_eq!(theirs.client().as_str(), ASK);
    assert_eq!(theirs.scopes(), c.scopes());
    assert_eq!(tickets(&rig), 1, "the ticket of the first is spent");
    let alice = browser(Some(("alice", AUTH_TIME)))?;
    page(rig.resume(theirs.ticket(), &alice, grant("openid", None)?, LATER)?)?;
    let bob = browser(Some(("bob", LATER.secs())))?;
    code(rig.resume(theirs.ticket(), &bob, grant("openid", None)?, LATER)?)
}

fn register_again(rig: &mut Rig, id: &str, consent: ConsentPolicy, uris: &[&str]) -> Result {
    let key = Key::Client(SecretBytes::new(id.as_bytes().to_vec()).digest());
    rig.remove(key)?;
    let refresh = ident_oidc_provider::Refresh::Allowed;
    rig.confidential(id, uris, Pkce::Required, consent, refresh)
}

fn compared(
    rig: &mut Rig,
    (id, consent): (&str, ConsentPolicy),
    ticket: &Ticket,
    b: &Browser,
    yes: &Decision,
) -> Result {
    register_again(rig, id, consent, &["https://app.example/cb2"])?;
    let rows = rig.rows(LATER);
    for decision in [yes.clone(), Decision::Denied] {
        page(rig.resume(ticket, b, decision, LATER)?)?;
        assert_eq!(rig.rows(LATER), rows, "nothing is written");
    }
    register_again(rig, id, consent, &["https://app.example/cb2", CB])?;
    code(rig.resume(ticket, b, yes.clone(), LATER)?)
}

#[test]
fn redirect_uri_is_compared_at_login() -> Result {
    let mut rig = rig()?;
    let n = login(&mut rig, &[])?;
    let client = (CLIENT, ConsentPolicy::Preauthorized);
    let yes = logged_in("alice", NOW.secs())?;
    compared(&mut rig, client, n.ticket(), &browser(None)?, &yes)
}

#[test]
fn redirect_uri_is_compared_at_consent() -> Result {
    let mut rig = rig()?;
    let c = consent(&mut rig, &[("client_id", ASK)])?;
    let alice = browser(Some(("alice", AUTH_TIME)))?;
    let yes = grant("openid", None)?;
    compared(
        &mut rig,
        (ASK, ConsentPolicy::Ask),
        c.ticket(),
        &alice,
        &yes,
    )
}

#[test]
fn a_fresh_login_is_one_made_since_the_ticket_and_never_one_from_the_future() -> Result {
    let mut rig = rig()?;
    for (at, now, want) in [
        (NOW.secs() - 1, LATER, Some("login_required")),
        (NOW.secs(), LATER, None),
        (LATER.secs(), LATER, None),
        (LATER.secs() + 1, LATER, Some("login_required")),
    ] {
        let n = login(&mut rig, &[("prompt", "login")])?;
        let outcome = rig.resume(n.ticket(), &browser(None)?, logged_in("alice", at)?, now)?;
        match want {
            Some(code) => assert_eq!(resumed_error(outcome, Some("xyz"))?, code, "{at}"),
            None => code(outcome)?,
        }
    }
    let n = login(&mut rig, &[])?;
    let old = rig.resume(
        n.ticket(),
        &browser(None)?,
        logged_in("alice", 1_000)?,
        LATER,
    )?;
    code(old)?;
    let n = login(&mut rig, &[])?;
    let outcome = rig.resume(
        n.ticket(),
        &browser(None)?,
        logged_in("alice", LATER.secs() + 1)?,
        LATER,
    )?;
    assert_eq!(resumed_error(outcome, Some("xyz"))?, "login_required");
    Ok(())
}

#[test]
fn a_login_of_another_subject_than_the_hint_names_is_login_required() -> Result {
    let mut rig = rig()?;
    let extra = [("id_token_hint", hint("alice")?)];
    let extra: Vec<(&str, &str)> = extra.iter().map(|(n, v)| (*n, v.as_str())).collect();
    let n = login(&mut rig, &extra)?;
    let outcome = rig.resume(
        n.ticket(),
        &browser(None)?,
        logged_in("bob", NOW.secs())?,
        LATER,
    )?;
    assert_eq!(resumed_error(outcome, Some("xyz"))?, "login_required");
    assert_eq!(tickets(&rig), 0);
    let n = login(&mut rig, &extra)?;
    code(rig.resume(
        n.ticket(),
        &browser(None)?,
        logged_in("alice", NOW.secs())?,
        LATER,
    )?)?;
    Ok(())
}

#[test]
fn a_grant_beyond_the_request_or_without_openid_is_server_error_and_keeps_the_ticket() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let c = consent(&mut rig, &[("client_id", ASK), ("scope", "openid profile")])?;
    for scopes in ["openid email", "profile", "openid profile email"] {
        let r = response(rig.resume(c.ticket(), &b, grant(scopes, None)?, LATER)?)?;
        assert_eq!(r.status(), StatusCode::INTERNAL_SERVER_ERROR, "{scopes}");
        assert_eq!(r.body().as_slice(), br#"{"error":"server_error"}"#);
    }
    assert_eq!(tickets(&rig), 1);
    code(rig.resume(c.ticket(), &b, grant("openid", None)?, LATER)?)?;
    Ok(())
}

#[test]
fn a_login_goes_straight_to_the_code_when_its_subject_remembered_the_consent() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let c = consent(&mut rig, &[("client_id", ASK)])?;
    code(rig.resume(
        c.ticket(),
        &b,
        grant("openid", Some(NOW.secs() + 1_000))?,
        LATER,
    )?)?;
    let n = login(&mut rig, &[("client_id", ASK)])?;
    let after = browser(None)?;
    code(rig.resume(n.ticket(), &after, logged_in("alice", NOW.secs())?, LATER)?)?;
    let n = login(&mut rig, &[("client_id", ASK)])?;
    let outcome = rig.resume(n.ticket(), &after, logged_in("bob", NOW.secs())?, LATER)?;
    assert_eq!(
        asked(outcome)?,
        ask_for(ASK, &["openid"]),
        "the consent is alice's"
    );
    Ok(())
}

#[test]
fn a_login_older_than_max_age_is_login_required_even_when_the_browser_held_a_current_one() -> Result
{
    let mut rig = rig()?;
    let held = browser(Some(("alice", NOW.secs() - 10)))?;
    let q = query(&[("prompt", "select_account"), ("max_age", "60")], &[])?;
    for (sub, at, want) in [
        ("bob", NOW.secs() - 3_600, Some("login_required")),
        ("bob", LATER.secs() - 61, Some("login_required")),
        ("bob", LATER.secs() - 60, None),
        ("alice", NOW.secs() - 10, None),
        ("bob", LATER.secs() + 1, Some("login_required")),
    ] {
        let Outcome::NeedLogin(n) = rig.get(&q, &held, NOW)? else {
            return Err("select_account is a login".into());
        };
        assert_eq!(n.reauth(), Reauth::NotRequired);
        let outcome = rig.resume(n.ticket(), &held, logged_in(sub, at)?, LATER)?;
        match want {
            Some(error) => assert_eq!(resumed_error(outcome, Some("xyz"))?, error, "{sub} {at}"),
            None => code(outcome)?,
        }
        assert_eq!(tickets(&rig), 0);
    }
    Ok(())
}

#[test]
fn the_published_freshness_rule_is_the_one_a_delayed_resume_applies() -> Result {
    let mut rig = rig()?;
    let held = browser(Some(("alice", NOW.secs() - 10)))?;
    let q = query(&[("prompt", "select_account"), ("max_age", "60")], &[])?;
    let at = |secs: u64| UnixTime::new(secs);
    for (auth_time, at_resume, enough) in [
        (NOW.secs() - 60, NOW, true),
        (NOW.secs() - 61, NOW, false),
        (NOW.secs() - 55, LATER, true),
        (NOW.secs() - 56, LATER, false),
    ] {
        let Outcome::NeedLogin(n) = rig.get(&q, &held, NOW)? else {
            return Err("select_account is a login".into());
        };
        assert_eq!(
            n.fresh_enough(at(auth_time), at_resume),
            enough,
            "{auth_time} weighed at {at_resume:?}"
        );
        let outcome = rig.resume(n.ticket(), &held, logged_in("bob", auth_time)?, at_resume)?;
        if enough {
            code(outcome)?;
        } else {
            assert_eq!(resumed_error(outcome, Some("xyz"))?, "login_required");
        }
    }
    Ok(())
}

#[test]
fn prompt_consent_asks_a_preauthorized_client_and_the_grant_gives_the_code() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let c = consent(
        &mut rig,
        &[("prompt", "consent"), ("scope", "openid profile")],
    )?;
    assert_eq!(c.client().as_str(), CLIENT);
    assert_eq!(codes(&rig), 0);
    code(rig.resume(c.ticket(), &b, grant("openid profile", None)?, LATER)?)?;
    assert_eq!((tickets(&rig), codes(&rig)), (0, 1));
    Ok(())
}
