use http::StatusCode;
use ident_base::{Digest, Guard, Row, Rows, Slot, UnixTime, Version};

use super::{Freshness, OFFLINE, consent_key, granted, remembered};
use crate::client::client_digest;
use crate::fixture::{
    CB, GENERATION, NOW, PAIR, Result, Rig, browser, guards, query, resume, session_browser,
};
use crate::interaction::Browser;
use crate::names::{ClientId, Opaque, Scopes, Subject};
use crate::profile::{Acr, Amr, Sid};
use crate::record::{
    CodeRecord, ConsentPolicy, ConsentRecord, Key, Pkce, Reauth, Record, Refresh, Requested,
    Session, Stage, TicketRecord,
};
use crate::resource::ResourceId;
use crate::respond::Refused;
use crate::step::{Outcome, Step};
use crate::uri::RedirectUri;

const AUTH_TIME: u64 = 1_699_999_990;
const SHA256_OF_ALICE_NUL_C: &str =
    "19ac67a13a4201c5d43636b7acedff8afe99fdade0bcb1c1d5256205d41d5027";

const SHA256_OF_ALICE_NUL_C_NUL_API: &str =
    "024429ba70ecad59c1ebc5e96b8e8c5f3e68bf85149d7d2bf1521b5cf7e87eb2";

fn hex(text: &str) -> Result<[u8; 32]> {
    Ok(ident_testkit::unhex(text)
        .try_into()
        .map_err(|_| "32 bytes")?)
}

#[test]
fn a_consent_is_named_by_the_digest_of_the_subject_a_zero_byte_and_the_client_id() -> Result {
    assert_eq!(
        consent_key(&alice()?, &id()?, None),
        Key::Consent(Digest::from_bytes(hex(SHA256_OF_ALICE_NUL_C)?))
    );
    let api = ResourceId::parse("https://api.example/v1")?;
    assert_eq!(
        consent_key(&alice()?, &id()?, Some(&api)),
        Key::Consent(Digest::from_bytes(hex(SHA256_OF_ALICE_NUL_C_NUL_API)?))
    );
    Ok(())
}

#[test]
fn a_login_is_no_older_than_the_ticket_when_fresh_and_than_max_age_before_now() -> Result {
    let issued = NOW;
    let later = UnixTime::new(NOW.secs() + 10);
    for (reauth, now, max_age, floor) in [
        (Reauth::NotRequired, issued, None, None),
        (Reauth::Required, issued, None, Some(NOW.secs())),
        (Reauth::NotRequired, issued, Some(60), Some(NOW.secs() - 60)),
        (Reauth::NotRequired, later, Some(60), Some(NOW.secs() - 50)),
        (Reauth::Required, later, Some(60), Some(NOW.secs())),
        (Reauth::Required, later, Some(2), Some(NOW.secs() + 8)),
    ] {
        let fresh = Freshness::new(reauth, issued, max_age);
        let note =
            format!("{reauth:?} asked at {issued:?}, weighed at {now:?}, max_age {max_age:?}");
        match floor {
            Some(floor) => {
                assert!(fresh.holds(UnixTime::new(floor), now), "{note}");
                assert!(!fresh.holds(UnixTime::new(floor - 1), now), "{note}");
            }
            None => assert!(fresh.holds(UnixTime::new(0), now), "{note}"),
        }
    }
    assert!(
        Freshness::new(Reauth::NotRequired, issued, Some(60))
            .holds(UnixTime::new(0), UnixTime::new(5))
    );
    Ok(())
}

fn rig(consent: ConsentPolicy, refresh: Refresh) -> Result<Rig> {
    let mut rig = Rig::new()?;
    rig.client("c", Some((Pkce::Required, consent)), refresh)?;
    Ok(rig)
}

fn id() -> Result<ClientId> {
    Ok(ClientId::parse("c")?)
}

fn alice() -> Result<Subject> {
    Ok(Subject::parse("alice")?)
}

fn scopes(text: &str) -> Result<Scopes> {
    Ok(Scopes::parse(text)?)
}

fn one<T>(rig: &Rig, pick: impl Fn(&Record) -> Option<&T>) -> Result<T>
where
    T: Clone,
{
    let rows = rig.rows();
    let mut found = rows.values().filter_map(&pick);
    let first = found.next().ok_or("no such row")?;
    assert!(found.next().is_none(), "more than one such row");
    Ok(first.clone())
}

fn code_of(rig: &Rig) -> Result<CodeRecord> {
    one(rig, |r| {
        if let Record::Code(c) = r {
            Some(c)
        } else {
            None
        }
    })
}

fn ticket_of(rig: &Rig) -> Result<TicketRecord> {
    one(rig, |r| {
        if let Record::Ticket(t) = r {
            Some(t)
        } else {
            None
        }
    })
}

fn status(outcome: Outcome) -> Result<StatusCode> {
    match outcome {
        Outcome::Respond(r) => Ok(r.status()),
        other => Err(format!("{other:?}").into()),
    }
}

fn location(outcome: Outcome) -> Result<String> {
    match outcome {
        Outcome::Respond(r) => Ok(r
            .headers()
            .get("location")
            .ok_or("no location")?
            .to_str()?
            .to_owned()),
        other => Err(format!("{other:?}").into()),
    }
}

#[test]
fn a_code_and_a_consent_ticket_hold_the_session_of_the_login() -> Result {
    let want = Some(Session::new(
        Sid::parse("sid-1")?,
        Acr::parse("https://ident.rs/acr/pwd")?,
        vec![Amr::parse("pwd")?, Amr::parse("mfa")?],
    )?);
    let mut open = rig(ConsentPolicy::Preauthorized, Refresh::Allowed)?;
    let b = session_browser(AUTH_TIME)?;
    assert_eq!(status(open.authorize(&query(&[]), &b)?)?, StatusCode::FOUND);
    assert_eq!(code_of(&open)?.session, want);
    let mut ask = rig(ConsentPolicy::Ask, Refresh::Allowed)?;
    let outcome = ask.authorize(&query(&[]), &b)?;
    assert!(matches!(outcome, Outcome::NeedConsent(_)), "{outcome:?}");
    assert_eq!(
        ticket_of(&ask)?.authn,
        Some((alice()?, UnixTime::new(AUTH_TIME), GENERATION, want))
    );
    Ok(())
}

#[test]
fn a_code_holds_what_the_request_and_the_login_say() -> Result {
    let mut rig = rig(ConsentPolicy::Preauthorized, Refresh::Allowed)?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let q = query(&[("nonce", "n1"), ("scope", "openid profile")]);
    assert_eq!(status(rig.authorize(&q, &b)?)?, StatusCode::FOUND);
    assert_eq!(
        code_of(&rig)?,
        CodeRecord {
            client: client_digest(&id()?),
            redirect_uri: RedirectUri::parse(CB)?,
            challenge: Some(Digest::from_b64url(PAIR)?),
            nonce: Some(Opaque::parse("n1")?),
            sub: alice()?,
            auth_time: UnixTime::new(AUTH_TIME),
            generation: GENERATION,
            session: None,
            scopes: scopes("openid profile")?,
            resource: None,
            offline: false,
            expires: UnixTime::new(NOW.secs() + 60),
        }
    );
    Ok(())
}

#[test]
fn a_code_without_a_nonce_or_a_challenge_holds_neither() -> Result {
    let mut rig = Rig::new()?;
    rig.client(
        "c",
        Some((Pkce::IfSent, ConsentPolicy::Preauthorized)),
        Refresh::Denied,
    )?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let q = query(&[("code_challenge", ""), ("code_challenge_method", "")]);
    assert_eq!(status(rig.authorize(&q, &b)?)?, StatusCode::FOUND);
    let code = code_of(&rig)?;
    assert_eq!((code.nonce, code.challenge), (None, None));
    Ok(())
}

#[test]
fn offline_access_is_kept_for_a_remembered_consent_and_ignored_for_a_client_that_may_not_refresh()
-> Result {
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let q = query(&[("scope", "openid offline_access")]);
    let consent = Record::Consent(ConsentRecord {
        owner: client_digest(&id()?),
        scopes: scopes("offline_access openid")?,
        offline: true,
        expires: UnixTime::new(NOW.secs() + 100),
    });
    for (refresh, want) in [
        (Refresh::Allowed, ("offline_access openid", true)),
        (Refresh::Denied, ("openid", false)),
    ] {
        let mut rig = rig(ConsentPolicy::Ask, refresh)?;
        rig.add(consent_key(&alice()?, &id()?, None), consent.clone())?;
        let outcome = rig.authorize(&q, &b)?;
        assert_eq!(status(outcome)?, StatusCode::FOUND);
        let code = code_of(&rig)?;
        assert_eq!((code.scopes, code.offline), (scopes(want.0)?, want.1));
    }
    Ok(())
}

#[test]
fn a_preauthorized_client_is_answered_with_offline_access_only_when_it_may_refresh() -> Result {
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let q = query(&[("scope", "openid offline_access")]);
    for (refresh, want) in [
        (Refresh::Allowed, ("offline_access openid", true)),
        (Refresh::Denied, ("openid", false)),
    ] {
        let mut rig = rig(ConsentPolicy::Preauthorized, refresh)?;
        assert_eq!(status(rig.authorize(&q, &b)?)?, StatusCode::FOUND);
        let code = code_of(&rig)?;
        assert_eq!((code.scopes, code.offline), (scopes(want.0)?, want.1));
    }
    Ok(())
}

#[test]
fn a_ticket_holds_the_request_the_browser_and_when() -> Result {
    let mut rig = rig(ConsentPolicy::Ask, Refresh::Allowed)?;
    let b = browser(None)?;
    let q = query(&[
        ("nonce", "n1"),
        ("max_age", "300"),
        ("login_hint", "a@example.com"),
        ("prompt", "login consent"),
    ]);
    let Outcome::NeedLogin(n) = rig.authorize(&q, &b)? else {
        return Err("not a login".into());
    };
    assert_eq!(n.reauth(), Reauth::Required);
    assert!(n.fresh_enough(NOW, NOW));
    assert!(!n.fresh_enough(UnixTime::new(NOW.secs() - 1), NOW));
    let ticket = ticket_of(&rig)?;
    assert_eq!(
        ticket,
        TicketRecord {
            stage: Stage::Login(Reauth::Required),
            binding: b.digest(),
            request: Requested::Authorization(Box::new(crate::record::Request {
                client: id()?,
                owner: client_digest(&id()?),
                redirect_uri: RedirectUri::parse(CB)?,
                state: Some(Opaque::parse("xyz")?),
                scopes: scopes("openid")?,
                resource: None,
                nonce: Some(Opaque::parse("n1")?),
                challenge: Some(Digest::from_b64url(PAIR)?),
                max_age: Some(300),
                hint: None,
                login_hint: Some(Opaque::parse("a@example.com")?),
                force_consent: true,
            })),
            authn: None,
            issued: NOW,
            expires: UnixTime::new(NOW.secs() + 300),
        }
    );
    assert!(rig.rows().contains_key(&Key::Ticket(
        crate::names::Ticket::parse(n.ticket().as_str())?.digest()
    )));
    Ok(())
}

#[test]
fn a_consent_ticket_holds_who_logged_in_and_when() -> Result {
    let mut rig = rig(ConsentPolicy::Ask, Refresh::Allowed)?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let outcome = rig.authorize(&query(&[]), &b)?;
    let Outcome::NeedConsent(n) = outcome else {
        return Err(format!("not a consent: {outcome:?}").into());
    };
    assert_eq!(n.scopes(), &scopes("openid")?);
    let ticket = ticket_of(&rig)?;
    let Requested::Authorization(request) = ticket.request else {
        return Err("not an authorization request".into());
    };
    assert_eq!(
        (
            ticket.stage,
            ticket.authn,
            ticket.binding,
            request.force_consent
        ),
        (
            Stage::Consent,
            Some((alice()?, UnixTime::new(AUTH_TIME), GENERATION, None)),
            b.digest(),
            false
        )
    );
    Ok(())
}

fn crafted(rig: &mut Rig, b: &Browser, rows: impl Fn(&mut Rows<Key, Record>)) -> Result<Step> {
    let step = rig.provider.authorize(&rig.request(&query(&[]))?, b, NOW);
    let mut found = Rows::new();
    rows(&mut found);
    resume(step, found, &mut rig.entropy)
}

fn client_row(rig: &Rig) -> Result<(Key, Row<Record>)> {
    let rows = rig.rows();
    let (key, record) = rows
        .iter()
        .find(|(k, _)| matches!(k, Key::Client(_)))
        .ok_or("no client")?;
    Ok((*key, Row::new(record.clone(), Version::new(1))))
}

#[test]
fn a_client_row_that_is_absent_corrupt_or_of_another_kind_is_a_page() -> Result {
    let mut rig = rig(ConsentPolicy::Preauthorized, Refresh::Allowed)?;
    let b = browser(None)?;
    let (key, row) = client_row(&rig)?;
    let other = Row::new(
        Record::Consent(ConsentRecord {
            owner: client_digest(&id()?),
            scopes: scopes("openid")?,
            offline: false,
            expires: NOW,
        }),
        Version::new(1),
    );
    for (fill, why) in [
        (0, Refused::Client),
        (1, Refused::Request),
        (2, Refused::Request),
    ] {
        let step = crafted(&mut rig, &b, |rows| {
            match fill {
                0 => rows.insert(key, None),
                1 => rows.corrupt(key),
                _ => rows.insert(key, Some(other.clone())),
            };
        })?;
        let Step::Done(outcome) = step else {
            return Err("not done".into());
        };
        let Outcome::Respond(response) = outcome else {
            return Err("not a response".into());
        };
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{fill}");
        assert_eq!(response.extensions().get(), Some(&why), "{fill}");
    }
    let step = crafted(&mut rig, &b, |rows| {
        rows.insert(key, Some(row.clone()));
    })?;
    assert!(matches!(step, Step::Commit(_)), "{step:?}");
    Ok(())
}

#[test]
fn a_consent_row_that_is_corrupt_or_of_another_kind_is_server_error_to_the_client() -> Result {
    let mut rig = rig(ConsentPolicy::Preauthorized, Refresh::Allowed)?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let (key, row) = client_row(&rig)?;
    let ckey = consent_key(&alice()?, &id()?, None);
    for fill in [0, 1] {
        let step = crafted(&mut rig, &b, |rows| {
            rows.insert(key, Some(row.clone()));
            if fill == 0 {
                rows.corrupt(ckey);
            } else {
                rows.insert(ckey, Some(row.clone()));
            }
        })?;
        let Step::Done(outcome) = step else {
            return Err("not done".into());
        };
        let to = location(outcome)?;
        assert_eq!(
            to,
            "https://app.example/cb?error=server_error&state=xyz&iss=https%3A%2F%2Fop.example"
        );
    }
    Ok(())
}

#[test]
fn a_consent_a_public_client_somehow_holds_is_not_read() -> Result {
    let mut rig = Rig::new()?;
    rig.client("c", None, Refresh::Denied)?;
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let record = Record::Consent(ConsentRecord {
        owner: client_digest(&id()?),
        scopes: scopes("openid")?,
        offline: false,
        expires: UnixTime::new(NOW.secs() + 100),
    });
    rig.add(consent_key(&alice()?, &id()?, None), record.clone())?;
    let outcome = rig.authorize(&query(&[]), &b)?;
    let Outcome::NeedConsent(n) = outcome else {
        return Err(format!("not a consent: {outcome:?}").into());
    };
    assert_eq!(
        (n.client().as_str(), n.scopes()),
        ("c", &scopes("openid")?),
        "the consent row is not read, so the request is asked"
    );
    Ok(())
}

#[test]
fn what_a_client_was_remembered_for_is_read_as_the_row_says_and_never_as_absent() -> Result {
    let record = Record::Consent(ConsentRecord {
        owner: client_digest(&id()?),
        scopes: scopes("openid")?,
        offline: false,
        expires: NOW,
    });
    let row = Row::new(record.clone(), Version::new(1));
    let key = consent_key(&alice()?, &id()?, None);
    let mut rows = Rows::new();
    rows.insert(key, Some(row));
    let Record::Consent(want) = record else {
        return Err("record".into());
    };
    let owner = client_digest(&id()?);
    assert_eq!(remembered(rows.get(&key), &owner), Ok(Some(&want)));
    let another = Digest::from_bytes([1; 32]);
    assert_eq!(remembered(rows.get(&key), &another), Ok(None));
    assert_eq!(remembered(None, &owner), Ok(None));
    assert_eq!(remembered(Some(Slot::Absent), &owner), Ok(None));
    rows.corrupt(key);
    assert_eq!(remembered(rows.get(&key), &owner), Err(()));
    Ok(())
}

#[test]
fn a_decision_exists_for_the_administrator_or_for_a_remembered_consent_a_confidential_client_has()
-> Result {
    let mut ask = Rig::new()?;
    ask.client(
        "c",
        Some((Pkce::Required, ConsentPolicy::Ask)),
        Refresh::Allowed,
    )?;
    ask.client(
        "p",
        Some((Pkce::Required, ConsentPolicy::Preauthorized)),
        Refresh::Allowed,
    )?;
    ask.client("u", None, Refresh::Denied)?;
    let client = |id: &str| -> Result<crate::record::ClientRecord> {
        let want = crate::client::client_key(&ClientId::parse(id)?);
        if let Some(Record::Client(c)) = ask.rows().get(&want) {
            Ok(c.clone())
        } else {
            Err("no client".into())
        }
    };
    let row = |text: &str| -> Result<ConsentRecord> {
        Ok(ConsentRecord {
            owner: client_digest(&id()?),
            scopes: scopes(text)?,
            offline: text.contains(OFFLINE),
            expires: NOW,
        })
    };
    let covering = row("openid profile")?;
    let narrow = row("openid")?;
    let plain = scopes("openid profile")?;
    let offline = scopes("offline_access openid")?;
    let cases = [
        ("c", Some(&covering), &plain, false, true),
        ("c", Some(&covering), &plain, true, false),
        ("c", Some(&narrow), &plain, false, false),
        ("c", None, &plain, false, false),
        ("p", None, &plain, false, true),
        ("p", None, &plain, true, false),
        ("p", Some(&covering), &plain, true, false),
        ("c", None, &offline, false, false),
        ("c", Some(&narrow), &offline, false, false),
        ("p", None, &offline, false, true),
        (
            "p",
            Some(&row("offline_access openid")?),
            &offline,
            true,
            false,
        ),
        ("u", Some(&covering), &plain, false, false),
    ];
    for (id, remembered, scopes, force, want) in cases {
        assert_eq!(
            granted(&client(id)?, remembered, scopes, force),
            want,
            "client {id}, remembered {remembered:?}, scopes {scopes:?}, prompt=consent {force}"
        );
    }
    Ok(())
}

fn code_key(commit: &crate::step::Commit) -> Result<Key> {
    commit
        .effect()
        .puts()
        .find_map(|(k, r, _)| matches!(r, Record::Code(_)).then_some(*k))
        .ok_or_else(|| "no code".into())
}

#[test]
fn a_decision_guards_each_row_it_read_and_the_code_it_creates() -> Result {
    let b = browser(Some(("alice", AUTH_TIME)))?;
    let mut rig = rig(ConsentPolicy::Ask, Refresh::Allowed)?;
    let ckey = crate::client::client_key(&id()?);
    let key = consent_key(&alice()?, &id()?, None);
    let client = rig.version(ckey)?.ok_or("no client")?;
    let step = rig.provider.authorize(&rig.request(&query(&[]))?, &b, NOW);
    let commit = rig.commit(step)?;
    let got = guards(&commit);
    assert_eq!(
        got.len(),
        3,
        "an end-user with no consent row is asked, so the ticket is created: {got:?}"
    );
    assert!(got.contains(&Guard::Unchanged(ckey, client)));
    assert!(got.contains(&Guard::Absent(key)));
    let consent = Record::Consent(ConsentRecord {
        owner: client_digest(&id()?),
        scopes: scopes("openid")?,
        offline: false,
        expires: UnixTime::new(NOW.secs() + 100),
    });
    rig.add(key, consent.clone())?;
    let version = rig.version(key)?.ok_or("no consent")?;
    let step = rig.provider.authorize(&rig.request(&query(&[]))?, &b, NOW);
    let commit = rig.commit(step)?;
    let got = guards(&commit);
    assert_eq!(
        got.len(),
        3,
        "an end-user with a consent row gets a code: {got:?}"
    );
    assert!(got.contains(&Guard::Unchanged(ckey, client)));
    assert!(got.contains(&Guard::Unchanged(key, version)));
    assert!(got.contains(&Guard::Absent(code_key(&commit)?)));
    let step = rig
        .provider
        .authorize(&rig.request(&query(&[]))?, &browser(None)?, NOW);
    let got = guards(&rig.commit(step)?);
    assert_eq!(
        got.len(),
        2,
        "a browser with no login reads no consent row: {got:?}"
    );
    Ok(())
}
