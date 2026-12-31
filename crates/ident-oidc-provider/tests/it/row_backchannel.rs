use crate::common;
use crate::device_rig;
use crate::row_profile_claims::in_groups;
use crate::token_rig;

use common::rig::{
    CB, GENERATION, ISSUER, NOW, active, code_of, es_kid, kid, query, registration_for,
};
use common::{Host, Result, es_pair, golden, rsa_pair};
use device_rig::{BOX, DeviceRig};
use http::StatusCode;
use ident_base::{BrowserBinding, Rows, Secret, Store, UnixTime};
use ident_jose::Jws;
use ident_oidc_provider::{
    Acr, Admission, Amr, AuthnClaim, BackchannelLogout, Browser, Client, ConsentPolicy, Decision,
    Delivery, DeviceGrant, Ended, Grant, Group, Incarnation, Key, LogoutNotice, LogoutRequest,
    Outcome, Pkce, Record, Refresh, RoleClaim, Sid, Step, Subject, SubjectState, TokenAlg, drive,
};
use ident_testkit::{Seeded, seeded};
use token_rig::{
    Fixture, Walk, digest_of, guards, header_of, id_payload, redemption, redemption_with, remove,
    tokens,
};

const SECRET: &str = "secret";
const YEAR: u64 = 31_536_000;

type Told = (String, String, Option<String>);

fn told(client: &str, sid: Option<&str>) -> Told {
    let address = format!("https://{client}.example/bye");
    (client.to_owned(), address, sid.map(str::to_owned))
}

fn client(id: &str, required: bool, alg: TokenAlg, admission: Admission) -> Result<Client> {
    let address = BackchannelLogout::new(&format!("https://{id}.example/bye"), required)?;
    let r = registration_for(id, &[CB], Refresh::Allowed, alg, admission)?
        .with_backchannel_logout(address)?;
    let (pkce, consent) = (Pkce::Required, ConsentPolicy::Preauthorized);
    let secret = digest_of(SECRET);
    Ok(Client::confidential_from_digest(r, pkce, consent, secret))
}

fn files_of(n: u8) -> Result<Client> {
    let address = BackchannelLogout::new("https://files.example/bye", false)?;
    let everybody = Admission::EVERYBODY;
    let r = registration_for("files", &[CB], Refresh::Allowed, TokenAlg::Rs256, everybody)?
        .with_backchannel_logout(address)?
        .with_incarnation(Incarnation::from_bytes([n; 16]));
    let (pkce, consent) = (Pkce::Required, ConsentPolicy::Preauthorized);
    let secret = digest_of(SECRET);
    Ok(Client::confidential_from_digest(r, pkce, consent, secret))
}

fn fixture() -> Result<Fixture> {
    let mut f = Fixture::new()?;
    for (id, required) in [("files", false), ("photos", false), ("sheets", true)] {
        let everybody = Admission::EVERYBODY;
        f.rig
            .add(client(id, required, TokenAlg::Rs256, everybody)?)?;
    }
    let everybody = Admission::EVERYBODY;
    let plain = registration_for("plain", &[CB], Refresh::Denied, TokenAlg::Rs256, everybody)?;
    let (pkce, consent) = (Pkce::Required, ConsentPolicy::Preauthorized);
    let secret = digest_of(SECRET);
    f.rig.add(Client::confidential_from_digest(
        plain, pkce, consent, secret,
    ))?;
    Ok(f)
}

fn device_rig(required: bool) -> Result<DeviceRig> {
    let mut d = DeviceRig::new()?;
    let address = BackchannelLogout::new("https://box.example/bye", required)?;
    let everybody = Admission::EVERYBODY;
    let r = registration_for(BOX, &[CB], Refresh::Allowed, TokenAlg::Rs256, everybody)?;
    let r = r.with_backchannel_logout(address)?;
    d.replace(Client::public(r.with_device_grant(DeviceGrant::Allowed)))?;
    Ok(d)
}

fn code(f: &mut Fixture, client: &str, sid: &str, now: UnixTime) -> Result<String> {
    let claim = AuthnClaim::new(Subject::parse("alice")?, now, GENERATION).with_session(
        Sid::parse(sid)?,
        Acr::parse("https://ident.rs/acr/pwd")?,
        vec![Amr::parse("pwd")?],
    )?;
    let b = Browser::new(BrowserBinding::from(&Secret::new([7; 32])), Some(claim));
    let mut outcome = f.rig.get(
        &query(&[("client_id", client), ("scope", "groups openid")], &[])?,
        &b,
        now,
    )?;
    if let Outcome::NeedConsent(ask) = outcome {
        let grant = Decision::Consented(Grant::new(ask.scopes().clone(), None));
        outcome = f.rig.resume(ask.ticket(), &b, grant, now)?;
    }
    code_of(outcome)
}

fn enter(f: &mut Fixture, client: &str, sid: &str, now: UnixTime) -> Result {
    let code = code(f, client, sid, now)?;
    let response = f.redeem_as(client, SECRET, &code, now)?;
    assert_eq!(response.status(), StatusCode::OK);
    Ok(())
}

fn notices(f: &mut Fixture, ended: Ended, now: UnixTime) -> Result<Vec<LogoutNotice>> {
    let alice = Subject::parse("alice")?;
    let step = f.rig.provider.signed_out(&alice, ended, now);
    match f.rig.run(step, now)? {
        Outcome::LogoutNotices(notices) => Ok(notices),
        other => Err(format!("no notices: {other:?}").into()),
    }
}

fn who(f: &mut Fixture, ended: Ended) -> Result<Vec<Told>> {
    let notices = notices(f, ended, NOW)?;
    assert!(notices.iter().all(|n| n.subject().as_str() == "alice"));
    let told = |n: &LogoutNotice| {
        (
            n.client().as_str().to_owned(),
            n.uri().to_owned(),
            n.session().map(|sid| sid.as_str().to_owned()),
        )
    };
    Ok(notices.iter().map(told).collect())
}

fn session(sid: &str) -> Result<Ended> {
    Ok(Ended::Session(Sid::parse(sid)?))
}

fn request(f: &mut Fixture, notice: &LogoutNotice, now: UnixTime) -> Result<LogoutRequest> {
    let rig = &mut f.rig;
    let step = rig.provider.logout_request(notice, now, &mut rig.entropy);
    let (store, signer) = (&mut rig.store, &Host::new()?);
    let ended = drive(step, store, signer, &mut |_| None, now, &mut rig.entropy);
    match ended.map_err(|e| format!("{e:?}"))? {
        Outcome::LogoutRequest(request) => Ok(request),
        other => Err(format!("no request: {other:?}").into()),
    }
}

fn token(request: &LogoutRequest) -> Result<String> {
    let body = core::str::from_utf8(request.body())?;
    Ok(body
        .strip_prefix("logout_token=")
        .ok_or("no token")?
        .to_owned())
}

#[test]
fn the_effect_that_spends_the_code_records_the_client_only_when_it_is_told() -> Result {
    let mut f = fixture()?;
    let reached = Key::Reached(digest_of("alice"));
    for (client, first, again) in [
        ("files", Some("absent"), Some("unchanged")),
        ("plain", None, None),
    ] {
        for want in [first, again] {
            let code = code(&mut f, client, "s1", NOW)?;
            let request = redemption(client, SECRET, &code)?;
            let commit = f.commit_of(&request, NOW, &mut seeded(5))?;
            let guards = guards(&commit);
            let held = guards.iter().find(|(key, _)| *key == reached);
            assert_eq!(held.map(|(_, kind)| *kind), want, "{client}");
            enter(&mut f, client, "s1", NOW)?;
        }
    }
    Ok(())
}

#[test]
fn the_end_of_a_session_is_told_to_the_clients_it_reached_with_its_sid() -> Result {
    let mut f = fixture()?;
    assert_eq!(who(&mut f, Ended::All)?, vec![]);
    for (client, sid) in [
        ("files", "s1"),
        ("plain", "s1"),
        ("sheets", "s1"),
        ("photos", "s2"),
        ("files", "s2"),
    ] {
        enter(&mut f, client, sid, NOW)?;
    }
    let of_s1 = vec![told("sheets", Some("s1")), told("files", Some("s1"))];
    assert_eq!(who(&mut f, session("s1")?)?, of_s1);
    let of_s2 = vec![told("photos", Some("s2")), told("files", Some("s2"))];
    assert_eq!(who(&mut f, session("s2")?)?, of_s2);
    assert_eq!(who(&mut f, session("s3")?)?, vec![]);
    assert_eq!(
        who(&mut f, session("s1")?)?,
        of_s1,
        "asking changes nothing"
    );
    let mallory = Subject::parse("mallory")?;
    let step = f.rig.provider.signed_out(&mallory, Ended::All, NOW);
    let Outcome::LogoutNotices(none) = f.rig.run(step, NOW)? else {
        return Err("no notices".into());
    };
    assert_eq!(none, vec![]);
    Ok(())
}

#[test]
fn the_end_of_all_sessions_is_told_by_sub_alone_but_by_each_sid_to_a_client_that_needs_one()
-> Result {
    let mut f = fixture()?;
    for (client, sid) in [
        ("files", "s1"),
        ("files", "s2"),
        ("sheets", "s1"),
        ("sheets", "s2"),
    ] {
        enter(&mut f, client, sid, NOW)?;
    }
    let want = vec![
        told("files", None),
        told("sheets", Some("s1")),
        told("sheets", Some("s2")),
        told("sheets", None),
    ];
    assert_eq!(who(&mut f, Ended::All)?, want);
    Ok(())
}

#[test]
fn a_session_past_the_bound_is_still_told_and_all_sessions_by_sub_too() -> Result {
    let mut f = fixture()?;
    let everybody = Admission::EVERYBODY;
    f.rig
        .add(client("wiki", true, TokenAlg::Rs256, everybody)?)?;
    // files in sid-1 and sid-2, photos without a session alone, wiki in sid-2, without one and in one past the bound
    let row = Record::decode(&golden("reached")?)?;
    f.rig.put(Key::Reached(digest_of("alice")), row)?;
    let unnamed = vec![told("wiki", Some("s0"))];
    assert_eq!(who(&mut f, session("s0")?)?, unnamed);
    let all = vec![
        told("files", None),
        told("photos", None),
        told("wiki", Some("sid-2")),
        told("wiki", None),
    ];
    assert_eq!(who(&mut f, Ended::All)?, all);
    Ok(())
}

#[test]
fn a_lost_group_is_told_to_the_clients_that_no_longer_let_the_person_in() -> Result {
    let mut f = fixture()?;
    let groups = |names: &[&str]| -> Result<Vec<Group>> {
        let parsed = names.iter().map(|name| Group::parse(name));
        Ok(parsed.collect::<core::result::Result<_, _>>()?)
    };
    for (id, names) in [
        ("editors", &["staff"][..]),
        ("either", &["admin", "staff"][..]),
    ] {
        let admission = Admission::groups(groups(names)?)?;
        f.rig.add(client(id, false, TokenAlg::Rs256, admission)?)?;
        enter(&mut f, id, "s1", NOW)?;
    }
    enter(&mut f, "files", "s1", NOW)?;
    let mut left = |now: &[&str]| -> Result<Vec<Told>> {
        let now = groups(now)?;
        who(&mut f, Ended::Groups(now))
    };
    let (editors, either) = (told("editors", None), told("either", None));
    assert_eq!(left(&["admin"])?, vec![editors.clone()]);
    assert_eq!(left(&["ops"])?, vec![editors, either]);
    assert_eq!(left(&["staff"])?, vec![]);
    let ops = Admission::groups(groups(&["ops"])?)?;
    remove(&mut f, Key::Client(digest_of("files")))?;
    f.rig.add(client("files", false, TokenAlg::Rs256, ops)?)?;
    let staff = Ended::Groups(groups(&["staff"])?);
    assert_eq!(who(&mut f, staff.clone())?, vec![told("files", None)]);
    assert_eq!(who(&mut f, staff)?, vec![told("files", None)], "again");
    Ok(())
}

#[test]
fn a_client_that_went_is_not_told_and_one_reached_a_year_ago_has_lapsed() -> Result {
    let mut f = fixture()?;
    enter(&mut f, "photos", "s1", NOW)?;
    enter(&mut f, "files", "s1", NOW)?;
    remove(&mut f, Key::Client(digest_of("photos")))?;
    assert_eq!(who(&mut f, Ended::All)?, vec![told("files", None)]);
    let before = NOW.saturating_add(YEAR - 1);
    assert_eq!(notices(&mut f, Ended::All, before)?.len(), 1);
    let at = NOW.saturating_add(YEAR);
    assert_eq!(notices(&mut f, Ended::All, at)?, vec![]);
    Ok(())
}

#[test]
fn a_damaged_row_of_who_was_reached_is_a_server_error_and_not_nobody_to_tell() -> Result {
    let f = fixture()?;
    let alice = Subject::parse("alice")?;
    let Step::Load(load) = f.rig.provider.signed_out(&alice, Ended::All, NOW) else {
        return Err("no load".into());
    };
    let mut rows = Rows::new();
    rows.corrupt(Key::Reached(digest_of("alice")));
    let Step::Done(Outcome::Respond(response)) = load.resume(rows, &mut seeded(1)) else {
        return Err("not refused".into());
    };
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    Ok(())
}

#[test]
fn a_client_added_under_the_id_of_another_is_not_told_of_who_reached_that_one() -> Result {
    let mut f = fixture()?;
    let files = Key::Client(digest_of("files"));
    f.rig.remove(files)?;
    f.rig.add(files_of(1)?)?;
    enter(&mut f, "files", "s-1", NOW)?;
    f.rig.remove(files)?;
    f.rig.add(files_of(1)?)?;
    assert_eq!(who(&mut f, Ended::All)?, [told("files", None)]);

    f.rig.remove(files)?;
    f.rig.add(files_of(2)?)?;
    assert_eq!(who(&mut f, Ended::All)?, []);
    enter(&mut f, "files", "s-2", NOW)?;
    assert_eq!(who(&mut f, session("s-1")?)?, []);
    let own = [told("files", Some("s-2"))];
    assert_eq!(who(&mut f, session("s-2")?)?, own);
    Ok(())
}

#[test]
fn a_device_is_told_when_all_sessions_end_and_not_when_the_browser_that_approved_it_signs_out()
-> Result {
    let mut d = device_rig(false)?;
    let code = d.approved("openid")?;
    assert_eq!(d.poll(&code, NOW)?.status(), StatusCode::OK);
    assert_eq!(who(&mut d.f, session("sid-1")?)?, vec![]);
    assert_eq!(who(&mut d.f, Ended::All)?, vec![told(BOX, None)]);
    Ok(())
}

#[test]
fn a_device_is_told_though_a_browser_reached_the_client_too_and_it_needs_a_sid() -> Result {
    let mut d = device_rig(true)?;
    let device = d.approved("openid")?;
    assert_eq!(d.poll(&device, NOW)?.status(), StatusCode::OK);
    let code = code(&mut d.f, BOX, "s1", NOW)?;
    let request = redemption_with(None, &code, &[("client_id", BOX)])?;
    assert_eq!(d.f.exchange(&request, NOW)?.status(), StatusCode::OK);
    let s1 = vec![told(BOX, Some("s1"))];
    assert_eq!(who(&mut d.f, session("s1")?)?, s1);
    assert_eq!(who(&mut d.f, session("sid-1")?)?, vec![], "it goes on");
    let all = vec![told(BOX, Some("s1")), told(BOX, None)];
    assert_eq!(who(&mut d.f, Ended::All)?, all);
    Ok(())
}

#[test]
fn a_notice_is_spare_only_when_the_others_name_every_session_there_is() -> Result {
    let spare = |f: &mut Fixture| -> Result<Vec<bool>> {
        let told = notices(f, Ended::All, NOW)?;
        Ok(told.iter().map(LogoutNotice::is_spare).collect())
    };
    let mut d = device_rig(true)?;
    let boxed = |d: &mut DeviceRig, sid: &str| -> Result {
        let code = code(&mut d.f, BOX, sid, NOW)?;
        let request = redemption_with(None, &code, &[("client_id", BOX)])?;
        assert_eq!(d.f.exchange(&request, NOW)?.status(), StatusCode::OK);
        Ok(())
    };
    boxed(&mut d, "s1")?;
    assert_eq!(spare(&mut d.f)?, [false, true]);
    let device = d.approved("openid")?;
    assert_eq!(d.poll(&device, NOW)?.status(), StatusCode::OK);
    assert_eq!(spare(&mut d.f)?, [false, false], "the device has no sid");
    boxed(&mut d, "s2")?;
    assert_eq!(spare(&mut d.f)?, [false, false, false], "and stays");

    let mut past = device_rig(true)?;
    for n in 0..97 {
        boxed(&mut past, &format!("s{n}"))?;
    }
    assert!(spare(&mut past.f)?.iter().all(|spare| !spare));
    let mut optional = fixture()?;
    enter(&mut optional, "files", "s1", NOW)?;
    assert_eq!(spare(&mut optional)?, [false], "it is the only one");
    Ok(())
}

fn overtaken(
    f: &mut Fixture,
    request: &http::Request<Vec<u8>>,
    stop: fn(&Step) -> bool,
    after: Option<SubjectState>,
    entropy: &mut Seeded,
) -> Result<http::Response<Vec<u8>>> {
    let step = f.rig.provider.token(request, NOW);
    let mut walk = Walk::new(NOW)?;
    let step = walk.until(step, &mut f.rig.store, entropy, stop)?;
    assert!(stop(&step));
    assert_eq!(who(f, Ended::All)?, vec![], "it is not in the row yet");
    walk.answer = after;
    match walk.until(step, &mut f.rig.store, entropy, |_| false)? {
        Step::Done(Outcome::Respond(response)) => Ok(response),
        other => Err(format!("not answered: {other:?}").into()),
    }
}

#[test]
fn an_exchange_that_a_sign_out_overtakes_asks_the_host_again() -> Result {
    let stops: [fn(&Step) -> bool; 2] = [
        |step| matches!(step, Step::Sign(_)),
        |step| matches!(step, Step::Commit(_)),
    ];
    for stop in stops {
        for (after, status, reached) in [
            (None, StatusCode::BAD_REQUEST, false),
            (Some(active()?), StatusCode::OK, true),
        ] {
            let mut f = fixture()?;
            let code = code(&mut f, "files", "s1", NOW)?;
            let request = redemption("files", SECRET, &code)?;
            let answer = overtaken(&mut f, &request, stop, after.clone(), &mut seeded(9))?;
            assert_eq!(answer.status(), status);
            assert_eq!(!who(&mut f, Ended::All)?.is_empty(), reached);

            let mut d = device_rig(false)?;
            let device = d.approved("openid")?;
            let request = d.request(&device)?;
            let answer = overtaken(&mut d.f, &request, stop, after, &mut seeded(9))?;
            assert_eq!(answer.status(), status);
            assert_eq!(!who(&mut d.f, Ended::All)?.is_empty(), reached);
        }
    }
    Ok(())
}

#[test]
fn an_address_added_while_an_exchange_runs_is_seen_before_it_ends() -> Result {
    let mut f = fixture()?;
    let code = code(&mut f, "plain", "s1", NOW)?;
    let request = redemption("plain", SECRET, &code)?;
    let mut walk = Walk::new(NOW)?;
    let entropy = &mut seeded(9);
    let step = f.rig.provider.token(&request, NOW);
    let signing = |step: &Step| matches!(step, Step::Sign(_));
    let step = walk.until(step, &mut f.rig.store, entropy, signing)?;
    remove(&mut f, Key::Client(digest_of("plain")))?;
    let everybody = Admission::EVERYBODY;
    f.rig
        .add(client("plain", false, TokenAlg::Rs256, everybody)?)?;
    let end = walk.until(step, &mut f.rig.store, entropy, |_| false)?;
    assert!(matches!(end, Step::Done(Outcome::Respond(r)) if r.status() == StatusCode::OK));
    assert_eq!(who(&mut f, Ended::All)?, vec![told("plain", None)]);
    Ok(())
}

#[test]
fn a_role_after_a_sign_out_is_that_of_the_new_answer_and_the_client_is_recorded() -> Result {
    let (lead, editor) = (Group::parse("admin")?, Group::parse("staff")?);
    let roles = vec![(lead, "Lead".to_owned()), (editor, "Editor".to_owned())];
    let mut d = DeviceRig::new()?;
    let address = BackchannelLogout::new("https://box.example/bye", false)?;
    let everybody = Admission::EVERYBODY;
    let r = registration_for(BOX, &[CB], Refresh::Denied, TokenAlg::Rs256, everybody)?;
    let r = r.with_backchannel_logout(address)?;
    let r = r.with_role_claim(RoleClaim::new("app_role", roles)?);
    d.replace(Client::public(r.with_device_grant(DeviceGrant::Allowed)))?;
    let device = d.approved("groups openid")?;
    let code = code(&mut d.f, BOX, "s1", NOW)?;
    let entropy = &mut seeded(9);
    for request in [
        redemption_with(None, &code, &[("client_id", BOX)])?,
        d.request(&device)?,
    ] {
        let after = Some(in_groups(&["staff"])?);
        let signing = |step: &Step| matches!(step, Step::Sign(_));
        let answer = overtaken(&mut d.f, &request, signing, after, entropy)?;
        let payload = id_payload(&tokens(&answer)?.id_token)?;
        let told_role = r#""groups":["staff"],"app_role":"Editor"}"#;
        assert!(payload.ends_with(told_role), "{payload}");
        assert_eq!(who(&mut d.f, Ended::All)?, vec![told(BOX, None)]);
        let alice = Subject::parse("alice")?;
        let forget = d.f.rig.provider.forget_reached(&alice, NOW);
        assert!(matches!(d.f.rig.run(forget, NOW)?, Outcome::Forgotten));
    }
    Ok(())
}

#[test]
fn a_deleted_person_is_forgotten_and_an_exchange_begun_before_is_still_refused() -> Result {
    let mut f = fixture()?;
    let code = code(&mut f, "files", "s2", NOW)?;
    let request = redemption("files", SECRET, &code)?;
    let mut walk = Walk::new(NOW)?;
    let entropy = &mut seeded(9);
    let step = f.rig.provider.token(&request, NOW);
    let signing = |step: &Step| matches!(step, Step::Sign(_));
    let step = walk.until(step, &mut f.rig.store, entropy, signing)?;
    enter(&mut f, "files", "s1", NOW)?;
    assert_eq!(who(&mut f, Ended::All)?, vec![told("files", None)]);
    let alice = Subject::parse("alice")?;
    let forget = f.rig.provider.forget_reached(&alice, NOW);
    assert!(matches!(f.rig.run(forget, NOW)?, Outcome::Forgotten));
    walk.answer = None;
    let end = walk.until(step, &mut f.rig.store, entropy, |_| false)?;
    let Step::Done(Outcome::Respond(response)) = end else {
        return Err("not answered".into());
    };
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let key = Key::Reached(digest_of("alice"));
    let (before, day) = (NOW.saturating_add(86_399), NOW.saturating_add(86_400));
    assert!(f.rows(before).contains_key(&key));
    assert!(!f.rows(day).contains_key(&key), "the mark lapses");
    assert_eq!(who(&mut f, Ended::All)?, vec![]);
    Ok(())
}

#[test]
fn a_mark_that_lapsed_and_was_made_again_is_not_the_one_read_before() -> Result {
    let mut f = fixture()?;
    let day = NOW.saturating_add(86_400);
    let (began, later) = (NOW.saturating_add(86_390), day.saturating_add(1));
    assert_eq!(notices(&mut f, Ended::All, NOW)?.len(), 0);
    let code = code(&mut f, "files", "s1", began)?;
    let request = redemption("files", SECRET, &code)?;
    let mut walk = Walk::new(began)?;
    let entropy = &mut seeded(9);
    let step = f.rig.provider.token(&request, began);
    let signing = |step: &Step| matches!(step, Step::Sign(_));
    let step = walk.until(step, &mut f.rig.store, entropy, signing)?;
    assert_eq!(notices(&mut f, Ended::All, later)?.len(), 0);
    walk.answer = None;
    let end = walk.until(step, &mut f.rig.store, entropy, |_| false)?;
    let Step::Done(Outcome::Respond(response)) = end else {
        return Err("not answered".into());
    };
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(notices(&mut f, Ended::All, later)?.len(), 0);
    Ok(())
}

#[test]
fn two_exchanges_of_one_person_at_once_record_both_clients() -> Result {
    let mut f = fixture()?;
    let codes = [
        ("files", code(&mut f, "files", "s1", NOW)?),
        ("photos", code(&mut f, "photos", "s1", NOW)?),
    ];
    let mut held = Vec::new();
    for ((client, code), seed) in codes.iter().zip(5..) {
        let request = redemption(client, SECRET, code)?;
        held.push(f.commit_of(&request, NOW, &mut seeded(seed))?);
    }
    let failed = [vec![], vec![Key::Reached(digest_of("alice"))]];
    for (commit, failed) in held.into_iter().zip(failed) {
        let applied = f.rig.store.apply(commit.effect(), NOW);
        let applied = applied.map_err(|e| format!("{e:?}"))?;
        let keys = applied.as_ref().err().map(|c| c.failures().to_vec());
        let keys = keys.unwrap_or_default().into_iter().map(|(key, _)| key);
        assert_eq!(keys.collect::<Vec<_>>(), failed);
        let answer = f.finish(commit.resume(applied), &Host::new()?, NOW)?;
        assert_eq!(answer.status(), StatusCode::OK);
    }
    let both = vec![told("files", Some("s1")), told("photos", Some("s1"))];
    assert_eq!(who(&mut f, session("s1")?)?, both);
    Ok(())
}

#[test]
fn the_token_is_typed_signed_as_an_id_token_and_names_the_event_the_person_and_the_session()
-> Result {
    let mut f = fixture()?;
    let everybody = Admission::EVERYBODY;
    f.rig
        .add(client("curves", false, TokenAlg::Es256, everybody)?)?;
    enter(&mut f, "files", "s1", NOW)?;
    enter(&mut f, "curves", "s1", NOW)?;
    let now = NOW.saturating_add(50_000);
    for (at, client, alg, kid, pair) in [
        (0, "files", TokenAlg::Rs256, kid()?, rsa_pair()?),
        (1, "curves", TokenAlg::Es256, es_kid()?, es_pair()?),
    ] {
        for (ended, sid) in [(session("s1")?, r#""sid":"s1","#), (Ended::All, "")] {
            let notice = notices(&mut f, ended, NOW)?.remove(at);
            let sent = request(&mut f, &notice, now)?;
            assert_eq!(sent.uri(), format!("https://{client}.example/bye"));
            let token = token(&sent)?;
            let header = format!(
                r#"{{"alg":"{}","kid":"{kid}","typ":"logout+jwt"}}"#,
                alg.name()
            );
            assert_eq!(header_of(&token)?, header);
            let payload = id_payload(&token)?;
            let jti = payload.split(r#""jti":""#).nth(1).and_then(|r| r.get(..43));
            let jti = jti.ok_or("no jti")?;
            assert_eq!(
                payload,
                format!(
                    r#"{{"iss":"{ISSUER}","sub":"alice","aud":"{client}","iat":1700050000,"exp":1700050120,"jti":"{jti}",{sid}"events":{{"http://schemas.openid.net/event/backchannel-logout":{{}}}}}}"#
                )
            );
            let key = ident_jose::AnyVerifyKey::from_jwk_for(&pair.public, alg.signing_alg())?;
            Jws::parse(&token)?.verify_any(&key)?;
            let again = token_of(&mut f, &notice, now)?;
            assert_ne!(id_payload(&again)?, payload, "each try has its own jti");
        }
    }
    Ok(())
}

fn token_of(f: &mut Fixture, notice: &LogoutNotice, now: UnixTime) -> Result<String> {
    token(&request(f, notice, now)?)
}

#[test]
fn a_logout_token_is_no_id_token_hint() -> Result {
    let mut f = fixture()?;
    enter(&mut f, "files", "s1", NOW)?;
    let notice = notices(&mut f, session("s1")?, NOW)?.remove(0);
    let token = token_of(&mut f, &notice, NOW)?;
    let uri = format!("{ISSUER}/end_session?id_token_hint={token}");
    let request = http::Request::builder().uri(uri).body(Vec::new())?;
    let browser = common::rig::browser(None)?;
    let step = f.rig.provider.end_session(&request, &browser, NOW);
    let Outcome::NeedLogout(asked) = f.rig.run(step, NOW)? else {
        return Err("not asked".into());
    };
    assert_eq!(asked.client(), None);
    Ok(())
}

#[test]
fn a_try_is_told_refused_or_to_be_made_again() {
    use Delivery::{Again, Refused, Told};
    for (status, want) in [
        (Some(StatusCode::OK), Told),
        (Some(StatusCode::NO_CONTENT), Told),
        (Some(StatusCode::BAD_REQUEST), Refused),
        (Some(StatusCode::FOUND), Again),
        (Some(StatusCode::NOT_FOUND), Again),
        (Some(StatusCode::TOO_MANY_REQUESTS), Again),
        (Some(StatusCode::SERVICE_UNAVAILABLE), Again),
        (None, Again),
    ] {
        assert_eq!(Delivery::of(status), want, "{status:?}");
    }
}

#[test]
fn a_notice_has_its_golden_bytes_and_no_other_reads_as_one() -> Result {
    for (name, sid, spare) in [
        ("notice", None, false),
        ("notice-session", Some("sid-1"), false),
        ("notice-spare", None, true),
    ] {
        let bytes = golden(name)?;
        let notice = LogoutNotice::decode(&bytes)?;
        assert_eq!(notice.client().as_str(), "files");
        assert_eq!(notice.uri(), "https://app.example/bye?from=id");
        assert_eq!(notice.subject().as_str(), "user-1");
        assert_eq!(notice.session().map(Sid::as_str), sid);
        assert_eq!(notice.is_spare(), spare);
        assert_eq!(notice.encode(), bytes);
        for len in 0..bytes.len() {
            assert_eq!(LogoutNotice::decode(&bytes[..len]).ok(), None, "{len}");
        }
        let mut long = bytes.clone();
        long.push(0);
        assert_eq!(LogoutNotice::decode(&long).ok(), None);
        let mut other = bytes.clone();
        other[0] = 2;
        assert_eq!(LogoutNotice::decode(&other).ok(), None);
        let http = String::from_utf8_lossy(&bytes).replace("https://app", "http://xapp");
        assert_eq!(LogoutNotice::decode(http.as_bytes()).ok(), None);
    }
    Ok(())
}

#[test]
fn debug_names_the_client_and_never_the_person_the_session_or_the_token() -> Result {
    let mut f = fixture()?;
    enter(&mut f, "files", "s1", NOW)?;
    let notice = notices(&mut f, session("s1")?, NOW)?.remove(0);
    let sent = request(&mut f, &notice, NOW)?;
    let shown = r#"LogoutNotice { client: ClientId("files"), .. }"#;
    assert_eq!(format!("{notice:?}"), shown);
    assert_eq!(format!("{sent:?}"), "LogoutRequest { .. }");
    assert_eq!(format!("{:?}", session("s1")?), "Session");
    let row = f.rows(NOW).remove(&Key::Reached(digest_of("alice")));
    let row = row.ok_or("no row")?;
    assert!(matches!(row, Record::Reached(_)));
    assert_eq!(
        format!("{row:?}"),
        "Reached(ReachedRecord { clients: 1, .. })"
    );
    Ok(())
}
