use crate::common;
use crate::token_rig;

use common::Result;
use common::rig::{
    CB, NOW, Rig, browser, consent, logged_in, login, other_browser, query, registration,
};
use ident_base::UnixTime;
use ident_oidc_provider::{
    Browser, Client, ConsentPolicy, Incarnation, Key, Name, Outcome, Pkce, Refresh, Ticket,
};
use token_rig::digest_of;

const APP: &str = "added";
const AT: u64 = 1_699_999_990;
const FIRST: Incarnation = Incarnation::from_bytes([1; 16]);
const CB2: &str = "https://app.example/cb2";

fn register(rig: &mut Rig, name: Option<&str>, uri: &str, incarnation: Incarnation) -> Result {
    let key = Key::Client(digest_of(APP));
    if rig.rows(NOW).contains_key(&key) {
        rig.remove(key)?;
    }
    let mut r = registration(APP, &[uri], Refresh::Denied)?.with_incarnation(incarnation);
    if let Some(name) = name {
        r = r.with_name(Name::parse(name)?);
    }
    let (policy, secret) = (ConsentPolicy::Ask, digest_of("a secret"));
    rig.add(Client::confidential_from_digest(
        r,
        Pkce::Required,
        policy,
        secret,
    ))
}

fn named(rig: &mut Rig, ticket: &Ticket, b: &Browser, now: UnixTime) -> Result<Option<String>> {
    let rows = rig.rows(NOW);
    let step = rig.provider.asking(ticket, b, now);
    let outcome = rig.run(step, now)?;
    assert_eq!(rig.rows(NOW), rows, "nothing is written");
    match outcome {
        Outcome::Asking(asking) => Ok(asking.name.map(|name| name.as_str().to_owned())),
        other => Err(format!("not a name: {other:?}").into()),
    }
}

fn asked(rig: &mut Rig) -> Result<Ticket> {
    let q = query(&[("client_id", APP)], &[])?;
    Ok(login(rig.get(&q, &browser(None)?, NOW)?)?.ticket().clone())
}

#[test]
fn a_ticket_tells_the_name_that_its_client_has_now() -> Result {
    let mut rig = Rig::new()?;
    register(&mut rig, Some("Notes"), CB, FIRST)?;
    let b = browser(None)?;
    let ticket = asked(&mut rig)?;
    assert_eq!(named(&mut rig, &ticket, &b, NOW)?.as_deref(), Some("Notes"));
    register(&mut rig, Some("Papers"), CB, FIRST)?;
    assert_eq!(
        named(&mut rig, &ticket, &b, NOW)?.as_deref(),
        Some("Papers")
    );
    register(&mut rig, None, CB, FIRST)?;
    assert_eq!(named(&mut rig, &ticket, &b, NOW)?, None);
    Ok(())
}

#[test]
fn a_consent_that_waits_tells_the_name_to_whoever_signs_in_with_another_account() -> Result {
    let mut rig = Rig::new()?;
    register(&mut rig, Some("Notes"), CB, FIRST)?;
    let q = query(&[("client_id", APP)], &[])?;
    let need = consent(rig.get(&q, &browser(Some(("alice", AT)))?, NOW)?)?;
    let got = named(&mut rig, need.ticket(), &browser(None)?, NOW)?;
    assert_eq!(got.as_deref(), Some("Notes"));
    Ok(())
}

#[test]
fn a_ticket_that_could_not_be_answered_tells_no_name() -> Result {
    let mut rig = Rig::new()?;
    register(&mut rig, Some("Notes"), CB, FIRST)?;
    let b = browser(None)?;
    let ticket = asked(&mut rig)?;
    assert!(named(&mut rig, &ticket, &b, NOW)?.is_some());

    assert_eq!(named(&mut rig, &ticket, &other_browser(), NOW)?, None);
    let past = UnixTime::new(NOW.secs() + 300);
    assert_eq!(named(&mut rig, &ticket, &b, past)?, None, "it ran out");
    let unknown = Ticket::parse("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8")?;
    assert_eq!(named(&mut rig, &unknown, &b, NOW)?, None);

    register(&mut rig, Some("Notes"), CB2, FIRST)?;
    assert_eq!(named(&mut rig, &ticket, &b, NOW)?, None, "no way back");
    let second = Incarnation::from_bytes([2; 16]);
    register(&mut rig, Some("Impostor"), CB, second)?;
    assert_eq!(named(&mut rig, &ticket, &b, NOW)?, None, "another client");
    rig.remove(Key::Client(digest_of(APP)))?;
    assert_eq!(named(&mut rig, &ticket, &b, NOW)?, None, "the client went");

    register(&mut rig, Some("Notes"), CB, FIRST)?;
    let outcome = rig.resume(&ticket, &b, logged_in("alice", NOW.secs())?, NOW)?;
    consent(outcome)?;
    assert_eq!(named(&mut rig, &ticket, &b, NOW)?, None, "it is spent");
    Ok(())
}
