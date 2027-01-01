use crate::common;
use crate::device_rig;
use crate::refresh_rig;
use crate::token_rig;

use common::rig::{
    CB, CLIENT, GENERATION, ISSUER, NOW, NoSign, active, browser, code_at, consent, grant,
    logged_in, login, query, redirect, registration_for, response, resumed_error, state,
};
use common::{Result, rig::Rig};
use device_rig::{BOX, DeviceRig, allow, ended};
use http::Request;
use ident_oidc_provider::{
    Admission, Browser, Client, Closed, ConsentPolicy, Decision, DeviceEnd, DeviceGrant, Email,
    ErrorKind, Generation, Group, Key, Name, Outcome, Pkce, Profile, Record, Refresh, Registration,
    Step, SubjectState, SubjectWait, Ticket, TokenAlg, UserCode, Username, drive,
};
use refresh_rig::{RC, Refreshing, refresh_key, rotation};
use token_rig::{Walk, digest_of, error_of, redemption, remove, secret_digest, tokens};

const AT: u64 = 1_699_999_990;
const INSIDE: [&str; 2] = ["ops", "staff"];
const OUTSIDE: [&str; 1] = ["ops"];

fn named(groups: &[&str]) -> Result<Vec<Group>> {
    Ok(groups
        .iter()
        .map(|group| Group::parse(group))
        .collect::<core::result::Result<_, _>>()?)
}

fn registered(id: &str, admission: Admission) -> Result<Registration> {
    registration_for(id, &[CB], Refresh::Allowed, TokenAlg::Rs256, admission)
}

fn client(id: &str, secret: &str, consent: ConsentPolicy, groups: &[&str]) -> Result<Client> {
    let admission = if groups.is_empty() {
        Admission::EVERYBODY
    } else {
        Admission::groups(named(groups)?)?
    };
    let r = registered(id, admission)?;
    let secret = digest_of(secret);
    Ok(Client::confidential_from_digest(
        r,
        Pkce::Required,
        consent,
        secret,
    ))
}

fn with(consent: ConsentPolicy, groups: &[&str]) -> Result<Rig> {
    let mut rig = Rig::new()?;
    rig.add(client(CLIENT, "secret", consent, groups)?)?;
    Ok(rig)
}

fn list(rig: &mut Rig, groups: &[&str]) -> Result {
    rig.remove(Key::Client(digest_of(CLIENT)))?;
    rig.add(client(CLIENT, "secret", ConsentPolicy::Ask, groups)?)
}

fn taken_out() -> Result<SubjectState> {
    let profile = Profile::new(
        Username::parse("alice")?,
        Email::parse("a@example.org")?,
        true,
        Name::parse("Alice Liddell")?,
        Vec::new(),
    )?;
    Ok(SubjectState::new(GENERATION, true, profile))
}

fn asked(
    rig: &mut Rig,
    set: &[(&str, &str)],
    b: &Browser,
    answer: Option<&SubjectState>,
) -> Result<(Outcome, usize)> {
    let request = Request::get(format!("{ISSUER}/authorize?{}", query(set, &[])?));
    let step = rig.provider.authorize(&request.body(Vec::new())?, b, NOW);
    let mut asked = 0;
    let mut subjects = |wait: &SubjectWait| {
        assert_eq!(wait.subject().as_str(), "alice");
        assert_eq!(wait.session(), None);
        asked += 1;
        answer.cloned()
    };
    let outcome = drive(
        step,
        &mut rig.store,
        &NoSign,
        &mut subjects,
        NOW,
        &mut rig.entropy,
    );
    Ok((outcome.map_err(|e| format!("{e:?}"))?, asked))
}

fn denied(status: u16, outcome: Outcome) -> Result {
    let r = redirect(outcome)?;
    assert_eq!((r.status, r.to.as_str()), (status, CB));
    assert_eq!(r.names(), ["error", "error_description", "state", "iss"]);
    assert_eq!(r.param("error"), Some("access_denied"));
    assert_eq!(
        r.param("error_description"),
        Some(
            "This account is not let into this application. Ask the person who runs the sign-in service."
        )
    );
    assert_eq!(r.param("state"), Some("xyz"));
    Ok(())
}

fn closed(outcome: Outcome) -> Result<Closed> {
    match outcome {
        Outcome::Closed(who) => {
            assert_eq!(who.client().as_str(), CLIENT);
            Ok(who)
        }
        other => Err(format!("let in, or not told: {other:?}").into()),
    }
}

fn only_the_client(rig: &Rig) {
    let rows = rig.rows(NOW);
    assert!(
        rows.keys().all(|key| matches!(key, Key::Client(_))),
        "{rows:?}"
    );
}

#[test]
fn a_client_names_one_to_32_groups_none_twice() -> Result {
    let named = |n: usize| {
        (0..n)
            .map(|i| Ok(Group::parse(&format!("g{i}"))?))
            .collect()
    };
    let with = |groups: Result<Vec<Group>>| -> Result<_> {
        Ok(Admission::groups(groups?).err().map(|e| e.kind()))
    };
    assert_eq!(with(named(0))?, Some(ErrorKind::Missing));
    assert_eq!(with(named(1))?, None);
    assert_eq!(with(named(32))?, None);
    assert_eq!(with(named(33))?, Some(ErrorKind::TooLarge));
    let twice = vec![Group::parse("ops")?, Group::parse("ops")?];
    assert_eq!(with(Ok(twice))?, Some(ErrorKind::Duplicate));
    Ok(())
}

#[test]
fn a_login_outside_the_groups_is_told_so_before_a_consent_is_asked_and_the_client_with_prompt_none()
-> Result {
    let b = browser(Some(("alice", AT)))?;
    let account = active()?;
    for consent in [ConsentPolicy::Preauthorized, ConsentPolicy::Ask] {
        let mut rig = with(consent, &OUTSIDE)?;
        let (outcome, times) = asked(&mut rig, &[("prompt", "none")], &b, Some(&account))?;
        denied(302, outcome)?;
        assert_eq!(times, 1);
        only_the_client(&rig);
        let (outcome, times) = asked(&mut rig, &[], &b, Some(&account))?;
        closed(outcome)?;
        assert_eq!(times, 1);
    }
    let mut rig = with(ConsentPolicy::Preauthorized, &INSIDE)?;
    let (outcome, times) = asked(&mut rig, &[("prompt", "none")], &b, Some(&account))?;
    code_at(302, outcome)?;
    assert_eq!(times, 1);
    let mut rig = with(ConsentPolicy::Ask, &INSIDE)?;
    consent(asked(&mut rig, &[], &b, Some(&account))?.0)?;
    Ok(())
}

#[test]
fn a_client_that_names_no_group_takes_every_login_and_the_host_is_not_asked() -> Result {
    let b = browser(Some(("alice", AT)))?;
    let mut rig = with(ConsentPolicy::Preauthorized, &[])?;
    let (outcome, times) = asked(&mut rig, &[], &b, None)?;
    code_at(302, outcome)?;
    assert_eq!(times, 0);
    Ok(())
}

#[test]
fn a_client_that_nobody_may_enter_yet_refuses_every_login() -> Result {
    let b = browser(Some(("alice", AT)))?;
    for answer in [Some(active()?), Some(taken_out()?), None] {
        let mut rig = Rig::new()?;
        rig.add(Client::confidential_from_digest(
            registered(CLIENT, Admission::NOBODY)?,
            Pkce::Required,
            ConsentPolicy::Preauthorized,
            digest_of("secret"),
        ))?;
        closed(asked(&mut rig, &[], &b, answer.as_ref())?.0)?;
    }
    Ok(())
}

#[test]
fn an_account_that_its_login_no_longer_stands_for_is_in_no_group() -> Result {
    let b = browser(Some(("alice", AT)))?;
    for answer in [
        None,
        Some(state(GENERATION, false)?),
        Some(state(Generation::new(8), true)?),
    ] {
        let mut rig = with(ConsentPolicy::Preauthorized, &INSIDE)?;
        closed(asked(&mut rig, &[], &b, answer.as_ref())?.0)?;
    }
    Ok(())
}

#[test]
fn a_login_resumed_outside_the_groups_is_told_so_and_spends_the_ticket() -> Result {
    let b = browser(None)?;
    for policy in [ConsentPolicy::Preauthorized, ConsentPolicy::Ask] {
        let mut rig = with(policy, &OUTSIDE)?;
        let need = login(rig.get(&query(&[], &[])?, &b, NOW)?)?;
        let login = logged_in("alice", AT)?;
        closed(rig.resume(need.ticket(), &b, login.clone(), NOW)?)?;
        let again = response(rig.resume(need.ticket(), &b, login, NOW)?)?;
        assert_eq!(again.status().as_u16(), 400);
    }
    let mut rig = with(ConsentPolicy::Preauthorized, &INSIDE)?;
    let need = login(rig.get(&query(&[], &[])?, &b, NOW)?)?;
    code_at(
        303,
        rig.resume(need.ticket(), &b, logged_in("alice", AT)?, NOW)?,
    )
}

#[test]
fn a_consent_given_or_kept_opens_no_client_whose_list_has_changed() -> Result {
    let b = browser(Some(("alice", AT)))?;
    let kept = || grant("openid", Some(NOW.secs() + 100));
    let mut rig = with(ConsentPolicy::Ask, &INSIDE)?;
    let need = consent(rig.get(&query(&[], &[])?, &b, NOW)?)?;
    list(&mut rig, &OUTSIDE)?;
    denied(303, rig.resume(need.ticket(), &b, kept()?, NOW)?)?;
    only_the_client(&rig);

    let mut rig = with(ConsentPolicy::Ask, &INSIDE)?;
    let need = consent(rig.get(&query(&[], &[])?, &b, NOW)?)?;
    code_at(303, rig.resume(need.ticket(), &b, kept()?, NOW)?)?;
    code_at(302, rig.get(&query(&[], &[])?, &b, NOW)?)?;
    list(&mut rig, &OUTSIDE)?;
    closed(rig.get(&query(&[], &[])?, &b, NOW)?)?;
    Ok(())
}

#[test]
fn whoever_is_told_so_sends_the_client_the_refusal_alone_or_makes_way_for_another_login() -> Result
{
    let resumed = |rig: &mut Rig, ticket: &Ticket, who: Option<&str>, decision| {
        let b = browser(who.map(|who| (who, NOW.secs())))?;
        let step = rig.provider.resume(ticket, &b, decision, NOW);
        let (outside, inside) = (taken_out()?, active()?);
        let mut subjects = |wait: &SubjectWait| {
            let alice = wait.subject().as_str() == "alice";
            Some(if alice { &outside } else { &inside }.clone())
        };
        let (store, entropy) = (&mut rig.store, &mut rig.entropy);
        let outcome = drive(step, store, &NoSign, &mut subjects, NOW, entropy);
        Result::Ok(outcome.map_err(|e| format!("{e:?}"))?)
    };
    let told = || -> Result<(Rig, Closed)> {
        let mut rig = with(ConsentPolicy::Ask, &INSIDE)?;
        let b = browser(Some(("alice", AT)))?;
        let who = closed(asked(&mut rig, &[], &b, Some(&taken_out()?))?.0)?;
        Ok((rig, who))
    };
    let alice = Some("alice");
    for decision in [Decision::Denied, grant("openid", None)?] {
        let (mut rig, who) = told()?;
        for other in [Some("bob"), None] {
            let page = resumed(&mut rig, who.ticket(), other, decision.clone())?;
            assert_eq!(response(page)?.status().as_u16(), 400, "{other:?}");
        }
        denied(303, resumed(&mut rig, who.ticket(), alice, decision)?)?;
        only_the_client(&rig);
    }
    let (mut rig, who) = told()?;
    let again = logged_in("alice", NOW.secs())?;
    let who = closed(resumed(&mut rig, who.ticket(), None, again)?)?;
    let bob = logged_in("bob", NOW.secs())?;
    let need = consent(resumed(&mut rig, who.ticket(), None, bob)?)?;
    let yes = grant("openid", None)?;
    code_at(303, resumed(&mut rig, need.ticket(), Some("bob"), yes)?)?;
    // a login that was there before is not the other one that is asked for
    let (mut rig, who) = told()?;
    let outcome = resumed(&mut rig, who.ticket(), None, logged_in("bob", AT)?)?;
    assert_eq!(resumed_error(outcome, Some("xyz"))?, "login_required");
    Ok(())
}

fn changed_at(
    r: &mut Refreshing,
    request: &Request<Vec<u8>>,
    answer: SubjectState,
    (at, groups): (usize, &[&str]),
) -> Result<(u16, String)> {
    let mut step = r.f.rig.provider.token(request, NOW);
    let mut walk = Walk::new(NOW)?;
    walk.answer = Some(answer);
    loop {
        if matches!(step, Step::Load(_)) && walk.loads.len() == at {
            remove(&mut r.f, Key::Client(digest_of(RC)))?;
            let policy = ConsentPolicy::Preauthorized;
            r.f.rig.add(client(RC, &r.secret, policy, groups)?)?;
        }
        step = match step {
            Step::Done(outcome) => return Ok(error_of(&common::rig::response(outcome)?)),
            step => walk.take(step, &mut r.f.rig.store, &mut r.f.rig.entropy)?,
        };
    }
}

fn gone() -> (u16, String) {
    (400, r#"{"error":"invalid_grant"}"#.to_owned())
}

type Change = (usize, &'static [&'static str]);

fn refusals() -> Result<[(SubjectState, Change); 3]> {
    Ok([
        (taken_out()?, (0, &INSIDE)),
        (active()?, (0, &OUTSIDE)),
        (active()?, (1, &OUTSIDE)),
    ])
}

#[test]
fn a_code_of_an_end_user_outside_the_groups_is_spent_and_gives_no_token() -> Result {
    for (account, change) in refusals()? {
        let mut r = Refreshing::new()?;
        let code = r.code_for("openid")?;
        let request = redemption(RC, &r.secret, &code)?;
        assert_eq!(changed_at(&mut r, &request, account, change)?, gone());
        let rows = r.f.rows(NOW);
        assert!(!rows.keys().any(|key| matches!(key, Key::Access(_))));
        let row = rows.get(&Key::Code(secret_digest(&code)));
        assert!(matches!(row, Some(Record::CodeSpent(_))), "{row:?}");
    }
    let mut r = Refreshing::new()?;
    let code = r.code_for("openid")?;
    let request = redemption(RC, &r.secret, &code)?;
    assert_eq!(
        changed_at(&mut r, &request, active()?, (0, &INSIDE))?.0,
        200
    );
    Ok(())
}

#[test]
fn a_refresh_by_an_end_user_outside_the_groups_ends_the_family() -> Result {
    for (account, change) in refusals()? {
        let mut r = Refreshing::new()?;
        let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
        let request = rotation(RC, &r.secret, &token, None)?;
        assert_eq!(changed_at(&mut r, &request, account, change)?, gone());
        let rows = r.f.rows(NOW);
        assert!(!rows.keys().any(|key| {
            let row = rows.get(key);
            matches!(row, Some(Record::Refresh(_)))
        }));
        let row = rows.get(&refresh_key(&token));
        assert!(matches!(row, Some(Record::Tombstone(_))), "{row:?}");
        let back = changed_at(&mut r, &request, active()?, (0, &INSIDE))?;
        assert_eq!(back, gone(), "a new login is needed");
    }
    let mut r = Refreshing::new()?;
    let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
    let request = rotation(RC, &r.secret, &token, None)?;
    assert_eq!(
        changed_at(&mut r, &request, active()?, (0, &INSIDE))?.0,
        200
    );
    Ok(())
}

#[test]
fn without_a_secret_that_refusal_ends_the_last_access_token_too() -> Result {
    let mut r = Refreshing::public()?;
    let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
    r.f.rig.remove(Key::Client(digest_of(RC)))?;
    let admission = Admission::groups(named(&OUTSIDE)?)?;
    r.f.rig.add(Client::public(registered(RC, admission)?))?;
    let request = rotation(RC, "", &token, None)?;
    let (answer, _) = r.asking(&request, Some(active()?), NOW)?;
    assert_eq!(error_of(&answer), gone());
    let rows = r.f.rows(NOW);
    assert!(!rows.keys().any(|key| matches!(key, Key::Access(_))));
    Ok(())
}

#[test]
fn without_a_secret_refusal_for_an_ended_account_or_session_ends_the_last_access_token_too()
-> Result {
    let ended = ident_oidc_provider::SubjectState::new(
        ident_oidc_provider::Generation::new(common::rig::GENERATION.get() + 1),
        true,
        common::rig::profile()?,
    );
    let disabled = ident_oidc_provider::SubjectState::new(
        common::rig::GENERATION,
        false,
        common::rig::profile()?,
    );
    for state in [None, Some(ended), Some(disabled)] {
        let mut r = Refreshing::public()?;
        let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
        let request = rotation(RC, "", &token, None)?;
        let (answer, _) = r.asking(&request, state, NOW)?;
        assert_eq!(error_of(&answer), gone());
        let rows = r.f.rows(NOW);
        assert!(!rows.keys().any(|key| matches!(key, Key::Access(_))));
    }
    Ok(())
}

#[test]
fn a_device_code_approved_by_an_end_user_outside_the_groups_gives_no_token() -> Result {
    for (groups, status) in [(&OUTSIDE[..], 400), (&INSIDE, 200)] {
        let mut rig = DeviceRig::new()?;
        let r = registered(BOX, Admission::groups(named(groups)?)?)?;
        let code = rig.approved("openid")?;
        rig.replace(Client::public(r.with_device_grant(DeviceGrant::Allowed)))?;
        let response = rig.poll(&code, NOW)?;
        assert_eq!(response.status(), status);
        if status == 200 {
            tokens(&response)?;
        } else {
            assert_eq!(error_of(&response), gone());
        }
        let rows = rig.f.rows(NOW);
        let row = rows.get(&code.key()?);
        assert!(matches!(row, Some(Record::CodeSpent(_))), "{row:?}");
    }
    Ok(())
}

fn waiting(groups: &[&str]) -> Result<(DeviceRig, UserCode)> {
    let mut rig = DeviceRig::new()?;
    admits(&mut rig, Admission::groups(named(groups)?)?)?;
    let code = rig.start("openid")?;
    Ok((rig, UserCode::parse(&code.user_code)?))
}

fn admits(rig: &mut DeviceRig, admission: Admission) -> Result {
    let r = registered(BOX, admission)?.with_device_grant(DeviceGrant::Allowed);
    rig.replace(Client::public(r))
}

fn answered(
    rig: &mut DeviceRig,
    step: Step,
    answer: Option<&SubjectState>,
) -> Result<(Outcome, Vec<String>)> {
    let mut asked = Vec::new();
    let mut subjects = |wait: &SubjectWait| {
        assert_eq!(wait.session(), None);
        asked.push(wait.subject().as_str().to_owned());
        answer.cloned()
    };
    let rig = &mut rig.f.rig;
    let outcome = drive(
        step,
        &mut rig.store,
        &NoSign,
        &mut subjects,
        NOW,
        &mut rig.entropy,
    );
    Ok((outcome.map_err(|e| format!("{e:?}"))?, asked))
}

fn decided(
    rig: &mut DeviceRig,
    ticket: &Ticket,
    sub: &str,
    decision: Decision,
    account: &SubjectState,
) -> Result<(DeviceEnd, usize)> {
    let b = browser(Some((sub, AT)))?;
    let step = rig.f.rig.provider.resume(ticket, &b, decision, NOW);
    let (outcome, asked) = answered(rig, step, Some(account))?;
    Ok((ended(outcome)?, asked.len()))
}

#[test]
fn a_person_in_no_group_is_told_so_in_place_of_the_question_and_another_may_still_allow_it()
-> Result {
    let (mut rig, code) = waiting(&INSIDE)?;
    let before = rig.f.rows(NOW);
    for answer in [
        Some(taken_out()?),
        None,
        Some(state(GENERATION, false)?),
        Some(state(Generation::new(8), true)?),
    ] {
        let b = browser(Some(("bob", AT)))?;
        let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
        let (outcome, asked) = answered(&mut rig, step, answer.as_ref())?;
        assert_eq!(ended(outcome)?, DeviceEnd::Closed);
        assert_eq!(asked, ["bob"]);
        assert_eq!(rig.f.rows(NOW), before);
    }
    let b = browser(None)?;
    let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
    let need = login(answered(&mut rig, step, None)?.0)?;
    let before = rig.f.rows(NOW);
    let decision = logged_in("bob", NOW.secs())?;
    let step = rig.f.rig.provider.resume(need.ticket(), &b, decision, NOW);
    let (outcome, asked) = answered(&mut rig, step, Some(&taken_out()?))?;
    assert_eq!(
        (ended(outcome)?, asked),
        (DeviceEnd::Closed, vec!["bob".to_owned()])
    );
    assert_eq!(rig.f.rows(NOW), before);

    let b = browser(Some(("alice", AT)))?;
    let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
    let (outcome, asked) = answered(&mut rig, step, Some(&active()?))?;
    assert_eq!(asked, ["alice"]);
    let need = consent(outcome)?;
    let end = decided(
        &mut rig,
        need.ticket(),
        "alice",
        allow("openid")?,
        &active()?,
    )?;
    assert_eq!(end, (DeviceEnd::Allowed, 1));
    Ok(())
}

#[test]
fn a_person_taken_out_between_the_question_and_the_answer_can_deny_and_not_allow() -> Result {
    let (mut rig, code) = waiting(&INSIDE)?;
    let b = browser(Some(("alice", AT)))?;
    let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
    let need = consent(answered(&mut rig, step, Some(&active()?))?.0)?;
    let before = rig.f.rows(NOW);
    let account = taken_out()?;
    let yes = allow("openid")?;
    let end = decided(&mut rig, need.ticket(), "alice", yes, &account)?;
    assert_eq!(end, (DeviceEnd::Closed, 1));
    assert_eq!(rig.f.rows(NOW), before);
    let end = decided(&mut rig, need.ticket(), "alice", Decision::Denied, &account)?;
    assert_eq!(end, (DeviceEnd::Denied, 0), "no group is asked for");
    Ok(())
}

#[test]
fn a_code_that_is_decided_asks_the_host_nothing() -> Result {
    let (mut rig, code) = waiting(&INSIDE)?;
    let b = browser(Some(("alice", AT)))?;
    let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
    let need = consent(answered(&mut rig, step, Some(&active()?))?.0)?;
    decided(
        &mut rig,
        need.ticket(),
        "alice",
        Decision::Denied,
        &active()?,
    )?;
    let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
    let (outcome, asked) = answered(&mut rig, step, Some(&active()?))?;
    assert_eq!((ended(outcome)?, asked.len()), (DeviceEnd::Unknown, 0));
    Ok(())
}

#[test]
fn an_application_that_nobody_may_enter_allows_a_device_for_nobody() -> Result {
    let (mut rig, code) = waiting(&INSIDE)?;
    let b = browser(Some(("alice", AT)))?;
    let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
    let need = consent(answered(&mut rig, step, Some(&active()?))?.0)?;
    admits(&mut rig, Admission::NOBODY)?;
    let before = rig.f.rows(NOW);
    let yes = allow("openid")?;
    let end = decided(&mut rig, need.ticket(), "alice", yes, &active()?)?;
    assert_eq!(end, (DeviceEnd::Closed, 1));
    let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
    let (outcome, asked) = answered(&mut rig, step, Some(&active()?))?;
    assert_eq!((ended(outcome)?, asked.len()), (DeviceEnd::Closed, 1));
    assert_eq!(rig.f.rows(NOW), before);
    Ok(())
}
