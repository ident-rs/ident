use crate::common;
use crate::device_rig;
use crate::jwt_rig;
use crate::token_rig;

use common::Result;
use common::rig::{
    CB, NOW, Rig, browser, browser_under, consent, grant, logged_in, login, other_browser, query,
    redirect, registration, response,
};
use device_rig::{BOX, DeviceRig, allow, allow_for, allowed, ended, start_on, start_with};
use http::Response;
use ident_base::{BrowserBinding, Secret, UnixTime};
use ident_oidc_provider::{
    Browser, Client, ConsentPolicy, Decision, DeviceEnd, DeviceGrant, FreshLogin, Generation,
    Grant, Key, MAX_DEVICE_SECS, MAX_LOGIN_AGE_SECS, NeedConsent, Outcome, Pkce, Reauth, Record,
    Refresh, ResourceId, Scopes, Step, Ticket, UserCode,
};
use token_rig::{digest_of, error_of, secret_digest, text};

const TV: &str = "tv";
const FRESH: &str = "fresh";
const LIFE: u64 = 900;
const TICKET_LIFE: u64 = 300;
const T: u64 = NOW.secs();

struct Device {
    code: UserCode,
    user: Key,
    row: Key,
    client: Key,
}

fn rig() -> Result<Rig> {
    let mut rig = Rig::new()?;
    let tv = registration(TV, &[CB], Refresh::Denied)?;
    let fresh = registration(FRESH, &[CB], Refresh::Denied)?.with_fresh_login(FreshLogin::Required);
    for r in [tv, fresh] {
        let consent = ConsentPolicy::Preauthorized;
        let (client, _) = Client::confidential(r, Pkce::IfSent, consent, &mut rig.entropy);
        rig.add(client)?;
    }
    Ok(rig)
}

fn start(rig: &mut Rig, scope: &str) -> Result<Device> {
    let got = start_on(rig, None, "box", scope)?;
    Ok(Device {
        code: UserCode::parse(&got.user_code)?,
        user: Key::UserCode(digest_of(&got.user_code.replace('-', ""))),
        row: got.key()?,
        client: Key::Client(digest_of("box")),
    })
}

fn started(scope: &str) -> Result<(Rig, Device)> {
    let mut rig = rig()?;
    rig.add(allowed("box", DeviceGrant::Allowed)?)?;
    let device = start(&mut rig, scope)?;
    Ok((rig, device))
}

struct Walk {
    loaded: Vec<Key>,
    guards: Vec<(Key, &'static str)>,
    outcome: Outcome,
}

fn walk(rig: &mut Rig, step: Step, now: UnixTime) -> Result<Walk> {
    let mut taken = token_rig::Walk::new(now)?;
    let host_asked = |step: &Step| matches!(step, Step::Subject(_) | Step::Sign(_));
    let end = taken.until(step, &mut rig.store, &mut rig.entropy, host_asked)?;
    let Step::Done(outcome) = end else {
        return Err(format!("not a device step: {end:?}").into());
    };
    assert!(
        taken.loads.iter().all(|keys| !keys.is_empty()),
        "a load names a key"
    );
    Ok(Walk {
        loaded: taken.loads.concat(),
        guards: taken.guards.pop().unwrap_or_default(),
        outcome,
    })
}

fn verify(rig: &mut Rig, code: &UserCode, b: &Browser, now: UnixTime) -> Result<Walk> {
    let step = rig.provider.device_verify(code, b, now);
    walk(rig, step, now)
}

fn resume(rig: &mut Rig, t: &Ticket, b: &Browser, d: Decision, now: UnixTime) -> Result<Walk> {
    let step = rig.provider.resume(t, b, d, now);
    walk(rig, step, now)
}

fn alice() -> Result<Browser> {
    browser(Some(("alice", T)))
}

fn asked(rig: &mut Rig, device: &Device) -> Result<NeedConsent> {
    consent(verify(rig, &device.code, &alice()?, NOW)?.outcome)
}

fn stored(rig: &Rig, now: UnixTime) -> Vec<(Key, Vec<u8>)> {
    let rows = rig.rows(now).into_iter();
    rows.map(|(key, record): (Key, Record)| (key, record.encode()))
        .collect()
}

fn row_bytes(scopes: &[&str], offline: bool, state: &[u8]) -> Result<Vec<u8>> {
    let mut out = vec![1, 11];
    out.extend_from_slice(digest_of("box").as_bytes());
    out.push(u8::try_from(scopes.len())?);
    for scope in scopes {
        out.extend(text(scope));
    }
    out.push(0);
    out.push(u8::from(offline));
    out.extend_from_slice(&(T + LIFE).to_be_bytes());
    out.extend(text("box"));
    out.extend_from_slice(state);
    Ok(out)
}

fn device_row(rig: &Rig, device: &Device) -> Result<Vec<u8>> {
    let rows = rig.rows(NOW);
    Ok(rows.get(&device.row).ok_or("no device row")?.encode())
}

fn refused(rig: &Rig, walk: Walk, before: &[(Key, Vec<u8>)]) -> Result<Response<Vec<u8>>> {
    let page = response(walk.outcome)?;
    assert_eq!(page.status().as_u16(), 400);
    assert_eq!(walk.guards, Vec::new());
    assert_eq!(stored(rig, NOW), before);
    Ok(page)
}

fn unknown(rig: &Rig, walk: Walk, before: &[(Key, Vec<u8>)]) -> Result {
    assert_eq!(ended(walk.outcome)?, DeviceEnd::Unknown);
    assert_eq!(walk.guards, Vec::new());
    assert_eq!(stored(rig, NOW), before);
    Ok(())
}

fn ticket_key(t: &Ticket) -> Key {
    Key::Ticket(secret_digest(t.as_str()))
}

fn sorted(mut keys: Vec<(Key, &'static str)>) -> Vec<(Key, &'static str)> {
    keys.sort();
    keys
}

#[test]
fn a_code_is_looked_up_only_for_a_login_no_older_than_the_bound_and_not_in_the_future() -> Result {
    assert_eq!(MAX_LOGIN_AGE_SECS, 300);
    for (at, fresh) in [
        (None, false),
        (Some(T - 301), false),
        (Some(T - 300), true),
        (Some(T), true),
        (Some(T + 1), false),
    ] {
        let (mut rig, device) = started("openid")?;
        let b = browser(at.map(|at| ("alice", at)))?;
        let walk = verify(&mut rig, &device.code, &b, NOW)?;
        let looked = walk
            .loaded
            .iter()
            .any(|key| matches!(key, Key::UserCode(_) | Key::Device(_)));
        assert_eq!(looked, fresh, "{at:?}");
        if fresh {
            consent(walk.outcome)?;
        } else {
            login(walk.outcome)?;
        }
    }
    Ok(())
}

#[test]
fn without_a_fresh_login_any_code_is_one_answer_and_the_ticket_holds_its_digest() -> Result {
    let (mut rig, device) = started("openid")?;
    let unknown = UserCode::parse("BBBB-BBBB")?;
    for (code, digest) in [
        (&device.code, device.user),
        (&unknown, Key::UserCode(digest_of("BBBBBBBB"))),
    ] {
        let b = browser(None)?;
        let walk = verify(&mut rig, code, &b, NOW)?;
        let n = login(walk.outcome)?;
        assert_eq!((n.reauth(), n.login_hint()), (Reauth::Required, None));
        assert!(n.fresh_enough(NOW, NOW));
        assert!(!n.fresh_enough(UnixTime::new(T - 1), NOW));
        assert!(n.fresh_enough(NOW, UnixTime::new(T + 300)));
        assert!(!n.fresh_enough(NOW, UnixTime::new(T + 301)));
        let key = ticket_key(n.ticket());
        let binding = Key::Ticket(BrowserBinding::from(&Secret::new([7; 32])).digest());
        assert_eq!(walk.loaded, [binding]);
        assert_eq!(
            walk.guards,
            sorted(vec![(key, "absent"), (binding, "absent")])
        );
        let Key::UserCode(digest) = digest else {
            return Err("not a user code".into());
        };
        let mut want = vec![1, 6, 3];
        want.extend_from_slice(
            BrowserBinding::from(&Secret::new([7; 32]))
                .digest()
                .as_bytes(),
        );
        want.extend_from_slice(digest.as_bytes());
        want.push(0);
        want.extend_from_slice(&T.to_be_bytes());
        want.extend_from_slice(&(T + TICKET_LIFE).to_be_bytes());
        let rows = rig.rows(NOW);
        assert_eq!(rows.get(&key).ok_or("no ticket")?.encode(), want);
    }
    Ok(())
}

#[test]
fn a_pending_code_is_asked_for_by_name_and_scopes_whatever_was_consented_to() -> Result {
    let (mut rig, device) = started("email openid")?;
    let walk = verify(&mut rig, &device.code, &alice()?, NOW)?;
    let n = consent(walk.outcome)?;
    assert_eq!(n.client().as_str(), "box");
    assert_eq!(n.scopes(), &Scopes::parse("email openid")?);
    assert_eq!(n.resource(), None);
    assert!(n.is_device());
    assert_eq!(n.device_expires(), Some(UnixTime::new(T + LIFE)));
    assert!(!n.rememberable());
    assert_eq!(
        walk.guards,
        sorted(vec![
            (device.client, "unchanged"),
            (device.user, "unchanged"),
            (device.row, "unchanged"),
            (ticket_key(n.ticket()), "absent"),
        ])
    );

    for (id, policy) in [
        ("pre", ConsentPolicy::Preauthorized),
        ("kept", ConsentPolicy::Ask),
    ] {
        let r = registration(id, &[CB], Refresh::Allowed)?.with_device_grant(DeviceGrant::Allowed);
        let (client, secret) = Client::confidential(r, Pkce::IfSent, policy, &mut rig.entropy);
        let secret = secret.to_text();
        rig.add(client)?;
        let browse = query(&[("client_id", id), ("scope", "openid")], &[])?;
        if policy == ConsentPolicy::Ask {
            let n = consent(rig.get(&browse, &alice()?, NOW)?)?;
            assert!(!n.is_device());
            let before = stored(&rig, NOW);
            let walk = resume(
                &mut rig,
                n.ticket(),
                &alice()?,
                allow_for(id, "openid")?,
                NOW,
            )?;
            refused(&rig, walk, &before)?;
            let remember = Some(UnixTime::new(T + 9_000));
            let kept = Decision::Consented(Grant::new(Scopes::parse("openid")?, remember));
            let kept = response(rig.resume(n.ticket(), &alice()?, kept, NOW)?)?;
            assert_eq!(kept.status().as_u16(), 303);
        }
        let answer = redirect(rig.get(&browse, &alice()?, NOW)?)?;
        assert!(answer.param("code").is_some(), "{id} is not asked there");

        let basic = token_rig::basic(id, &secret);
        let got = start_on(&mut rig, Some(&basic), id, "openid offline_access")?;
        let code = UserCode::parse(&got.user_code)?;
        let n = consent(verify(&mut rig, &code, &alice()?, NOW)?.outcome)?;
        assert_eq!(n.client().as_str(), id);
    }
    Ok(())
}

#[test]
fn a_code_that_is_not_pending_ends_as_unknown_and_writes_nothing() -> Result {
    let (mut rig, device) = started("openid")?;
    let (approved, denied) = (start(&mut rig, "openid")?, start(&mut rig, "openid")?);
    for (one, decision, end) in [
        (&approved, allow("openid")?, DeviceEnd::Allowed),
        (&denied, Decision::Denied, DeviceEnd::Denied),
    ] {
        let n = asked(&mut rig, one)?;
        let done = resume(&mut rig, n.ticket(), &alice()?, decision, NOW)?;
        assert_eq!(ended(done.outcome)?, end);
    }
    let mistyped = UserCode::parse("BBBB-BBBB")?;
    for code in [&approved.code, &denied.code, &mistyped] {
        let before = stored(&rig, NOW);
        let walk = verify(&mut rig, code, &alice()?, NOW)?;
        unknown(&rig, walk, &before)?;

        let n = login(verify(&mut rig, code, &browser(None)?, NOW)?.outcome)?;
        let before = stored(&rig, NOW);
        let walk = resume(&mut rig, n.ticket(), &alice()?, logged_in("alice", T)?, NOW)?;
        unknown(&rig, walk, &before)?;
    }
    let late = UnixTime::new(T + LIFE);
    let walk = verify(
        &mut rig,
        &device.code,
        &browser(Some(("alice", T + LIFE)))?,
        late,
    )?;
    assert_eq!(walk.guards, Vec::new());
    assert_eq!(ended(walk.outcome)?, DeviceEnd::Unknown);
    Ok(())
}

#[test]
fn a_redeemed_code_ends_as_unknown() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.approved("openid")?;
    assert_eq!(rig.poll(&code, NOW)?.status(), 200);
    let before = stored(&rig.f.rig, NOW);
    let typed = UserCode::parse(&code.user_code)?;
    let walk = verify(&mut rig.f.rig, &typed, &alice()?, NOW)?;
    unknown(&rig.f.rig, walk, &before)
}

#[test]
fn a_code_whose_client_is_gone_or_lost_the_grant_ends_as_unknown_at_every_answer() -> Result {
    for listed in [None, Some(allowed("box", DeviceGrant::Denied)?)] {
        let (mut rig, device) = started("openid")?;
        let n = asked(&mut rig, &device)?;
        rig.remove(device.client)?;
        if let Some(client) = listed {
            rig.add(client)?;
        }
        let before = stored(&rig, NOW);
        let walk = verify(&mut rig, &device.code, &alice()?, NOW)?;
        unknown(&rig, walk, &before)?;
        for decision in [allow("openid")?, Decision::Denied] {
            let walk = resume(&mut rig, n.ticket(), &alice()?, decision, NOW)?;
            unknown(&rig, walk, &before)?;
        }
    }
    Ok(())
}

#[test]
fn the_question_names_the_resource() -> Result {
    let mut rig = DeviceRig::bound()?;
    let asked = [("scope", "openid read"), ("resource", jwt_rig::API)];
    let answer = start_with(&mut rig.f.rig, None, BOX, &asked)?;
    let code: device_rig::Started = serde_json::from_slice(answer.body())?;
    let typed = UserCode::parse(&code.user_code)?;
    let n = consent(verify(&mut rig.f.rig, &typed, &alice()?, NOW)?.outcome)?;
    assert_eq!(n.resource().map(ResourceId::as_str), Some(jwt_rig::API));
    assert!(n.is_device());
    Ok(())
}

#[test]
fn an_approval_writes_who_when_and_the_scopes_granted_and_remembers_nothing() -> Result {
    let (mut rig, device) = started("email offline_access openid")?;
    let generation = Generation::new(9);
    let b = browser_under(Some(("alice", T - 20)), generation)?;
    let n = consent(verify(&mut rig, &device.code, &b, NOW)?.outcome)?;
    let scopes = ["email", "offline_access", "openid"];
    let mut pending = vec![0];
    pending.extend_from_slice(&5_u64.to_be_bytes());
    pending.extend_from_slice(&(T + 5).to_be_bytes());
    assert_eq!(
        device_row(&rig, &device)?,
        row_bytes(&scopes, true, &pending)?
    );
    let decision = allow("email openid")?;
    let walk = resume(&mut rig, n.ticket(), &b, decision, NOW)?;
    assert_eq!(ended(walk.outcome)?, DeviceEnd::Allowed);
    let ticket = ticket_key(n.ticket());
    assert_eq!(
        walk.guards,
        sorted(vec![
            (ticket, "consume"),
            (device.client, "unchanged"),
            (device.user, "unchanged"),
            (device.row, "unchanged"),
        ])
    );
    let mut state = vec![1];
    state.extend(text("alice"));
    state.extend_from_slice(&(T - 20).to_be_bytes());
    state.extend_from_slice(&9_u64.to_be_bytes());
    state.push(0);
    assert_eq!(
        device_row(&rig, &device)?,
        row_bytes(&["email", "openid"], false, &state)?
    );
    let rows = rig.rows(NOW);
    assert!(!rows.contains_key(&ticket));
    assert!(!rows.keys().any(|key| matches!(key, Key::Consent(_))));
    let gone = T + LIFE + MAX_DEVICE_SECS;
    assert!(rig.rows(UnixTime::new(gone - 1)).contains_key(&device.row));
    assert_eq!(rig.rows(UnixTime::new(gone)).get(&device.row), None);
    Ok(())
}

#[test]
fn a_denial_writes_that_and_ends_as_denied() -> Result {
    let (mut rig, device) = started("openid")?;
    let n = asked(&mut rig, &device)?;
    let walk = resume(&mut rig, n.ticket(), &alice()?, Decision::Denied, NOW)?;
    assert_eq!(ended(walk.outcome)?, DeviceEnd::Denied);
    assert_eq!(
        walk.guards,
        sorted(vec![
            (ticket_key(n.ticket()), "consume"),
            (device.client, "unchanged"),
            (device.user, "unchanged"),
            (device.row, "unchanged"),
        ])
    );
    assert_eq!(
        device_row(&rig, &device)?,
        row_bytes(&["openid"], false, &[2])?
    );
    Ok(())
}

#[test]
fn a_grant_wider_than_asked_or_without_openid_is_server_error_and_keeps_the_ticket() -> Result {
    let (mut rig, device) = started("email openid")?;
    let n = asked(&mut rig, &device)?;
    let before = stored(&rig, NOW);
    for scopes in ["email openid phone", "email"] {
        let walk = resume(&mut rig, n.ticket(), &alice()?, allow(scopes)?, NOW)?;
        assert_eq!(
            error_of(&response(walk.outcome)?),
            (500, r#"{"error":"server_error"}"#.to_owned())
        );
        assert_eq!(
            (walk.guards, stored(&rig, NOW)),
            (Vec::new(), before.clone())
        );
    }
    let walk = resume(&mut rig, n.ticket(), &alice()?, allow("email openid")?, NOW)?;
    assert_eq!(ended(walk.outcome)?, DeviceEnd::Allowed);
    Ok(())
}

#[test]
fn a_yes_that_does_not_name_the_client_of_the_device_allows_nothing() -> Result {
    let (mut rig, device) = started("openid")?;
    let n = asked(&mut rig, &device)?;
    let before = stored(&rig, NOW);
    for decision in [grant("openid", None)?, allow_for(TV, "openid")?] {
        let walk = resume(&mut rig, n.ticket(), &alice()?, decision, NOW)?;
        refused(&rig, walk, &before)?;
    }
    let walk = resume(&mut rig, n.ticket(), &alice()?, allow("openid")?, NOW)?;
    assert_eq!(ended(walk.outcome)?, DeviceEnd::Allowed);
    Ok(())
}

#[test]
fn a_login_that_is_not_fresh_is_asked_for_again_with_a_new_ticket() -> Result {
    for (now, at, fresh) in [
        (T + 299, T - 2, false),
        (T + 299, T - 1, false),
        (T + 299, T, true),
        (T + 299, T + 299, true),
        (T + 299, T + 300, false),
    ] {
        let (mut rig, device) = started("openid")?;
        let n = login(verify(&mut rig, &device.code, &browser(None)?, NOW)?.outcome)?;
        let old = ticket_key(n.ticket());
        let now = UnixTime::new(now);
        let decision = logged_in("alice", at)?;
        let walk = resume(&mut rig, n.ticket(), &browser(None)?, decision, now)?;
        assert!(!rig.rows(now).contains_key(&old));
        if fresh {
            assert_eq!(consent(walk.outcome)?.client().as_str(), "box");
            continue;
        }
        assert_eq!(walk.loaded, [old], "no code is looked up");
        let again = login(walk.outcome)?;
        assert_eq!(again.reauth(), Reauth::Required);
        let new = ticket_key(again.ticket());
        assert_eq!(walk.guards, sorted(vec![(old, "consume"), (new, "absent")]));
        let decision = logged_in("alice", now.secs())?;
        let walk = resume(&mut rig, again.ticket(), &browser(None)?, decision, now)?;
        assert_eq!(consent(walk.outcome)?.client().as_str(), "box");
    }
    Ok(())
}

#[test]
fn a_ticket_is_answered_only_in_its_browser_by_who_was_asked_and_for_its_stage() -> Result {
    let (mut rig, device) = started("openid")?;
    let sign_in = login(verify(&mut rig, &device.code, &browser(None)?, NOW)?.outcome)?;
    let question = asked(&mut rig, &device)?;
    let before = stored(&rig, NOW);
    let bob = browser(Some(("bob", T)))?;
    for (ticket, b, decision) in [
        (sign_in.ticket(), other_browser(), logged_in("alice", T)?),
        (sign_in.ticket(), alice()?, Decision::Denied),
        (sign_in.ticket(), alice()?, allow("openid")?),
        (question.ticket(), alice()?, logged_in("alice", T)?),
        (question.ticket(), browser(None)?, allow("openid")?),
        (question.ticket(), bob, Decision::Denied),
        (
            question.ticket(),
            browser(Some(("bob", T)))?,
            allow("openid")?,
        ),
        (question.ticket(), other_browser(), Decision::Denied),
        (
            question.ticket(),
            browser_under(Some(("alice", T)), Generation::new(2))?,
            allow("openid")?,
        ),
        (
            question.ticket(),
            browser_under(Some(("alice", T)), Generation::new(2))?,
            Decision::Denied,
        ),
        (
            question.ticket(),
            browser(Some(("alice", T - 1)))?,
            allow("openid")?,
        ),
        (
            question.ticket(),
            browser(Some(("alice", T - 301)))?,
            allow("openid")?,
        ),
    ] {
        let walk = resume(&mut rig, ticket, &b, decision, NOW)?;
        assert_eq!(walk.loaded, [ticket_key(ticket)], "no code is looked up");
        refused(&rig, walk, &before)?;
    }
    Ok(())
}

#[test]
fn a_decision_that_lost_to_another_is_made_again_and_refused() -> Result {
    let (mut rig, device) = started("openid")?;
    let (first, second) = (asked(&mut rig, &device)?, asked(&mut rig, &device)?);
    let step = rig
        .provider
        .resume(second.ticket(), &alice()?, allow("openid")?, NOW);
    let rows_only = |step: &Step| !matches!(step, Step::Load(_));
    let step =
        token_rig::Walk::new(NOW)?.until(step, &mut rig.store, &mut rig.entropy, rows_only)?;
    let walk_first = resume(&mut rig, first.ticket(), &alice()?, Decision::Denied, NOW)?;
    assert_eq!(ended(walk_first.outcome)?, DeviceEnd::Denied);
    let outcome = rig.run(step, NOW)?;
    assert_eq!(ended(outcome)?, DeviceEnd::Unknown);
    assert_eq!(
        device_row(&rig, &device)?,
        row_bytes(&["openid"], false, &[2])?
    );

    let again = resume(&mut rig, first.ticket(), &alice()?, Decision::Denied, NOW)?;
    assert_eq!(response(again.outcome)?.status().as_u16(), 400);
    Ok(())
}

#[test]
fn a_client_that_needs_a_fresh_login_is_answered_as_under_a_max_age_of_the_bound() -> Result {
    let mut rig = rig()?;
    let ask = |client, max_age: Option<&str>| {
        let mut set = vec![("client_id", client)];
        set.extend(max_age.map(|age| ("max_age", age)));
        query(&set, &[])
    };
    for (client, max_age, age, code) in [
        (FRESH, None, 300, true),
        (FRESH, None, 301, false),
        (FRESH, Some("9000"), 300, true),
        (FRESH, Some("9000"), 301, false),
        (FRESH, Some("60"), 60, true),
        (FRESH, Some("60"), 61, false),
        (TV, None, 301, true),
        (TV, Some("9000"), 301, true),
    ] {
        let b = browser(Some(("alice", T - age)))?;
        let outcome = rig.get(&ask(client, max_age)?, &b, NOW)?;
        if code {
            assert!(redirect(outcome)?.param("code").is_some(), "{client} {age}");
        } else {
            let n = login(outcome)?;
            assert_eq!(n.reauth(), Reauth::Required, "{client} {age}");
        }
    }
    let n = login(rig.get(&ask(FRESH, None)?, &browser(None)?, NOW)?)?;
    assert_eq!(n.reauth(), Reauth::NotRequired);
    assert!(n.fresh_enough(UnixTime::new(T - 300), NOW));
    assert!(!n.fresh_enough(UnixTime::new(T - 301), NOW));
    Ok(())
}
