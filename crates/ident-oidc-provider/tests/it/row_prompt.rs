use crate::common;

use common::Result;
use common::rig::{CB, CLIENT, NOW, Rig, browser, code_at, consent, error, hint, login, query};
use ident_base::UnixTime;
use ident_oidc_provider::{
    Browser, ConsentPolicy, Key, NeedConsent, Outcome, Pkce, Reauth, Record, Refresh,
};

const ASK: &str = "ask";
const NOREFRESH: &str = "norefresh";
const PUB: &str = "pub";
const AUTH_TIME: u64 = 1_699_999_990;

fn rig() -> Result<Rig> {
    let mut rig = Rig::new()?;
    for (id, consent, refresh) in [
        (CLIENT, ConsentPolicy::Preauthorized, Refresh::Allowed),
        (ASK, ConsentPolicy::Ask, Refresh::Allowed),
        (NOREFRESH, ConsentPolicy::Preauthorized, Refresh::Denied),
    ] {
        rig.confidential(id, &[CB], Pkce::Required, consent, refresh)?;
    }
    rig.public(PUB, &[CB])?;
    Ok(rig)
}

fn scopes_of(n: &NeedConsent) -> Vec<&str> {
    n.scopes().iter().map(|s| s.as_str()).collect()
}

fn code(outcome: Outcome) -> Result<()> {
    code_at(302, outcome)
}

fn tickets(rig: &Rig) -> usize {
    rig.rows(NOW)
        .keys()
        .filter(|k| matches!(k, Key::Ticket(_)))
        .count()
}

fn none(extra: &[(&str, &str)], client: &str) -> Result<String> {
    query(
        &[&[("prompt", "none"), ("client_id", client)], extra].concat(),
        &[],
    )
}

fn alice_at(at: u64) -> Result<Browser> {
    browser(Some(("alice", at)))
}

#[test]
fn prompt_none_with_no_login_a_stale_one_or_another_subjects_is_login_required() -> Result {
    let mut rig = rig()?;
    for (q, who) in [
        (none(&[], CLIENT)?, browser(None)?),
        (
            none(&[("max_age", "60")], CLIENT)?,
            alice_at(NOW.secs() - 61)?,
        ),
        (none(&[("max_age", "0")], CLIENT)?, alice_at(NOW.secs())?),
        (
            none(&[("id_token_hint", &hint("bob")?)], CLIENT)?,
            alice_at(AUTH_TIME)?,
        ),
        (none(&[], CLIENT)?, alice_at(NOW.secs() + 1)?),
    ] {
        let outcome = rig.get(&q, &who, NOW)?;
        assert_eq!(error(outcome, Some("xyz"))?, "login_required", "{q}");
    }
    assert_eq!(tickets(&rig), 0, "no interaction, no ticket");
    Ok(())
}

#[test]
fn prompt_none_without_a_decision_that_covers_the_request_is_consent_required() -> Result {
    let mut rig = rig()?;
    for (q, who) in [
        (none(&[], ASK)?, alice_at(AUTH_TIME)?),
        (none(&[], PUB)?, alice_at(AUTH_TIME)?),
        (
            none(&[("scope", "openid offline_access")], ASK)?,
            alice_at(AUTH_TIME)?,
        ),
    ] {
        let outcome = rig.get(&q, &who, NOW)?;
        assert_eq!(error(outcome, Some("xyz"))?, "consent_required", "{q}");
    }
    assert_eq!(tickets(&rig), 0, "no interaction, no ticket");
    Ok(())
}

#[test]
fn prompt_none_with_a_current_login_of_the_hinted_subject_and_a_decision_is_a_code() -> Result {
    let mut rig = rig()?;
    for (q, who) in [
        (none(&[], CLIENT)?, alice_at(AUTH_TIME)?),
        (
            none(&[("max_age", "60")], CLIENT)?,
            alice_at(NOW.secs() - 60)?,
        ),
        (
            none(&[("id_token_hint", &hint("alice")?)], CLIENT)?,
            alice_at(AUTH_TIME)?,
        ),
        (
            none(&[("scope", "openid offline_access")], NOREFRESH)?,
            alice_at(AUTH_TIME)?,
        ),
        (
            none(&[("scope", "openid offline_access")], CLIENT)?,
            alice_at(AUTH_TIME)?,
        ),
    ] {
        code(rig.get(&q, &who, NOW)?)?;
    }
    assert_eq!(tickets(&rig), 0, "no interaction, no ticket");
    Ok(())
}

#[test]
fn a_browser_with_no_login_is_sent_to_log_in_and_keeps_the_hint() -> Result {
    let mut rig = rig()?;
    let n = login(rig.get(&query(&[], &[])?, &browser(None)?, NOW)?)?;
    assert_eq!(
        (n.reauth(), n.login_hint(), n.ticket().as_str().len()),
        (Reauth::NotRequired, None, 43)
    );
    let q = query(&[("login_hint", "alice@example.com")], &[])?;
    let n = login(rig.get(&q, &browser(None)?, NOW)?)?;
    assert_eq!(
        (n.reauth(), n.login_hint()),
        (Reauth::NotRequired, Some("alice@example.com"))
    );
    assert_eq!(tickets(&rig), 2);
    Ok(())
}

#[test]
fn a_fresh_login_is_asked_for_by_prompt_login_and_by_an_elapsed_max_age() -> Result {
    let mut rig = rig()?;
    let now = |back: u64| Some(NOW.secs() - back);
    let bob = hint("bob")?;
    for (extra, at, want) in [
        (
            vec![("prompt", "login")],
            AUTH_TIME,
            (Reauth::Required, now(0)),
        ),
        (
            vec![("prompt", "login consent")],
            AUTH_TIME,
            (Reauth::Required, now(0)),
        ),
        (
            vec![("max_age", "0")],
            NOW.secs(),
            (Reauth::Required, now(0)),
        ),
        (
            vec![("max_age", "60")],
            NOW.secs() - 61,
            (Reauth::Required, now(0)),
        ),
        (
            vec![("prompt", "select_account")],
            AUTH_TIME,
            (Reauth::NotRequired, None),
        ),
        (
            vec![("prompt", "select_account"), ("max_age", "60")],
            NOW.secs() - 10,
            (Reauth::NotRequired, now(60)),
        ),
        (
            vec![("id_token_hint", &bob), ("max_age", "60")],
            NOW.secs() - 10,
            (Reauth::NotRequired, now(60)),
        ),
        (
            vec![("id_token_hint", &bob)],
            AUTH_TIME,
            (Reauth::NotRequired, None),
        ),
    ] {
        let n = login(rig.get(&query(&extra, &[])?, &alice_at(at)?, NOW)?)?;
        assert_eq!(n.reauth(), want.0, "{extra:?}");
        match want.1 {
            Some(floor) => {
                assert!(n.fresh_enough(UnixTime::new(floor), NOW), "{extra:?}");
                assert!(!n.fresh_enough(UnixTime::new(floor - 1), NOW), "{extra:?}");
            }
            None => assert!(n.fresh_enough(UnixTime::new(0), NOW), "{extra:?}"),
        }
    }
    code(rig.get(
        &query(&[("max_age", "60")], &[])?,
        &alice_at(NOW.secs() - 60)?,
        NOW,
    )?)?;
    code(rig.get(
        &query(&[("max_age", "1")], &[])?,
        &alice_at(NOW.secs())?,
        NOW,
    )?)?;
    Ok(())
}

#[test]
fn a_login_without_a_decision_is_sent_to_consent_for_what_it_asked() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    for client in [ASK, PUB] {
        let q = query(&[("client_id", client), ("scope", "openid profile")], &[])?;
        let n = consent(rig.get(&q, &b, NOW)?)?;
        assert_eq!(n.client().as_str(), client);
        assert_eq!(scopes_of(&n), vec!["openid", "profile"]);
        assert_eq!(n.ticket().as_str().len(), 43);
    }
    let offline = [("client_id", ASK), ("scope", "openid offline_access")];
    let n = consent(rig.get(&query(&offline, &[])?, &b, NOW)?)?;
    assert_eq!(scopes_of(&n), vec!["offline_access", "openid"]);
    assert_eq!(tickets(&rig), 3);
    Ok(())
}

#[test]
fn an_administrative_consent_covers_offline_access_and_prompt_consent_asks_anyway() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    for client in [CLIENT, NOREFRESH] {
        let asked = [("client_id", client), ("scope", "openid offline_access")];
        code(rig.get(&query(&asked, &[])?, &b, NOW)?)?;
    }
    let rows = rig.rows(NOW);
    let codes = rows
        .values()
        .filter(|r| matches!(r, Record::Code(_)))
        .count();
    assert_eq!(codes, 2);
    let asked = [("prompt", "consent"), ("scope", "openid offline_access")];
    let n = consent(rig.get(&query(&asked, &[])?, &b, NOW)?)?;
    assert_eq!(
        (n.client().as_str(), scopes_of(&n)),
        (CLIENT, vec!["offline_access", "openid"])
    );
    assert_eq!(tickets(&rig), 1);
    Ok(())
}

#[test]
fn the_defaults_ask_a_public_client_every_time_and_never_remember() -> Result {
    let mut rig = rig()?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let q = query(&[("client_id", PUB)], &[])?;
    let n = consent(rig.get(&q, &b, NOW)?)?;
    let grant = ident_oidc_provider::Grant::new(
        ident_oidc_provider::Scopes::parse("openid")?,
        Some(ident_base::UnixTime::new(NOW.secs() + 1_000)),
    );
    let outcome = rig.resume(
        n.ticket(),
        &b,
        ident_oidc_provider::Decision::Consented(grant),
        NOW,
    )?;
    code_at(303, outcome)?;
    assert!(!rig.rows(NOW).keys().any(|k| matches!(k, Key::Consent(_))));
    let none = query(&[("client_id", PUB), ("prompt", "none")], &[])?;
    let outcome = rig.get(&none, &b, NOW)?;
    assert_eq!(error(outcome, Some("xyz"))?, "consent_required");
    let again = consent(rig.get(&q, &b, NOW)?)?;
    assert_eq!(
        (again.client().as_str(), scopes_of(&again)),
        (PUB, vec!["openid"])
    );
    Ok(())
}
