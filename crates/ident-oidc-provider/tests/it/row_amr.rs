use crate::common;
use crate::device_rig;
use crate::refresh_rig;
use crate::token_rig;

use common::rig::{
    CB, CLIENT, GENERATION, NOW, code_at, consent, error, grant, login, query, registration,
};
use common::{Result, rig::Rig};
use device_rig::{BOX, DeviceRig, allow, ended};
use ident_base::{BrowserBinding, Secret};
use ident_oidc_provider::{
    Acr, Amr, AuthnClaim, Browser, Client, ConsentPolicy, Decision, DeviceEnd, DeviceGrant, Key,
    Outcome, Pkce, Reauth, Record, Refresh, Sid, Subject, UserCode,
};
use refresh_rig::{RC, Refreshing, refresh_key};
use token_rig::{digest_of, error_of, gone, secret_digest, tokens};

const PASSWORD: &str = "pwd";
const PASSKEY: &str = "pop";

fn by(amr: &str) -> Result<AuthnClaim> {
    let claim = AuthnClaim::new(Subject::parse("alice")?, NOW, GENERATION);
    let (sid, acr) = (
        Sid::parse("sid-2")?,
        Acr::parse("https://ident.rs/acr/mfa")?,
    );
    Ok(claim.with_session(sid, acr, vec![Amr::parse(amr)?, Amr::parse("mfa")?])?)
}

fn browser(claim: Option<AuthnClaim>) -> Browser {
    Browser::new(BrowserBinding::from(&Secret::new([7; 32])), claim)
}

fn put(rig: &mut Rig, id: &str, policy: ConsentPolicy, amr: Option<&str>) -> Result {
    let key = Key::Client(digest_of(id));
    if rig.rows(NOW).contains_key(&key) {
        rig.remove(key)?;
    }
    let mut r = registration(id, &[CB], Refresh::Allowed)?;
    if let Some(amr) = amr {
        r = r.with_amr(Amr::parse(amr)?);
    }
    let secret = digest_of("secret");
    rig.add(Client::confidential_from_digest(
        r,
        Pkce::Required,
        policy,
        secret,
    ))
}

fn wanting(policy: ConsentPolicy) -> Result<Rig> {
    let mut rig = Rig::new()?;
    put(&mut rig, CLIENT, policy, Some(PASSKEY))?;
    Ok(rig)
}

fn turned_away(outcome: Outcome) -> Result {
    match outcome {
        Outcome::NeedAmr(amr) => {
            assert_eq!(amr.as_str(), PASSKEY);
            Ok(())
        }
        other => Err(format!("another login was not asked for: {other:?}").into()),
    }
}

#[test]
fn a_login_without_the_amr_is_asked_for_another_and_one_with_it_goes_in() -> Result {
    let mut rig = wanting(ConsentPolicy::Preauthorized)?;
    let (ask, silent) = (query(&[], &[])?, query(&[("prompt", "none")], &[])?);
    let bare = AuthnClaim::new(Subject::parse("alice")?, NOW, GENERATION);
    for claim in [by(PASSWORD)?, bare] {
        let b = browser(Some(claim));
        let need = login(rig.get(&ask, &b, NOW)?)?;
        assert_eq!(need.reauth(), Reauth::NotRequired);
        let outcome = rig.get(&silent, &b, NOW)?;
        assert_eq!(error(outcome, Some("xyz"))?, "login_required");
    }
    for q in [ask, silent] {
        code_at(302, rig.get(&q, &browser(Some(by(PASSKEY)?)), NOW)?)?;
    }
    Ok(())
}

#[test]
fn a_ticket_waits_through_a_login_without_the_amr_for_one_with_it() -> Result {
    let b = browser(None);
    for policy in [ConsentPolicy::Preauthorized, ConsentPolicy::Ask] {
        let mut rig = wanting(policy)?;
        let need = login(rig.get(&query(&[], &[])?, &b, NOW)?)?;
        let before = rig.rows(NOW);
        for _ in 0..2 {
            let password = Decision::LoggedIn(by(PASSWORD)?);
            turned_away(rig.resume(need.ticket(), &b, password, NOW)?)?;
            assert_eq!(rig.rows(NOW), before);
        }
        let passkey = Decision::LoggedIn(by(PASSKEY)?);
        let outcome = rig.resume(need.ticket(), &b, passkey, NOW)?;
        if policy == ConsentPolicy::Preauthorized {
            code_at(303, outcome)?;
        } else {
            consent(outcome)?;
        }
    }
    Ok(())
}

#[test]
fn a_consent_to_a_client_that_wants_the_amr_since_leads_to_another_login() -> Result {
    let mut rig = Rig::new()?;
    put(&mut rig, CLIENT, ConsentPolicy::Ask, None)?;
    let b = browser(Some(by(PASSWORD)?));
    let asked = consent(rig.get(&query(&[], &[])?, &b, NOW)?)?;
    put(&mut rig, CLIENT, ConsentPolicy::Ask, Some(PASSKEY))?;
    let need = login(rig.resume(asked.ticket(), &b, grant("openid", None)?, NOW)?)?;
    let passkey = Decision::LoggedIn(by(PASSKEY)?);
    let asked = consent(rig.resume(need.ticket(), &b, passkey, NOW)?)?;
    let b = browser(Some(by(PASSKEY)?));
    code_at(
        303,
        rig.resume(asked.ticket(), &b, grant("openid", None)?, NOW)?,
    )
}

#[test]
fn a_consent_checks_the_current_sessions_amr_for_code_and_device_grants() -> Result {
    let mut rig = wanting(ConsentPolicy::Ask)?;
    let (passkey, password) = (browser(Some(by(PASSKEY)?)), browser(Some(by(PASSWORD)?)));
    let asked = consent(rig.get(&query(&[], &[])?, &passkey, NOW)?)?;
    let need = login(rig.resume(asked.ticket(), &password, grant("openid", None)?, NOW)?)?;
    assert_eq!(need.reauth(), Reauth::NotRequired);

    let mut d = DeviceRig::new()?;
    device_wants(&mut d, PASSKEY)?;
    let code = UserCode::parse(&d.start("openid")?.user_code)?;
    let step = d.f.rig.provider.device_verify(&code, &passkey, NOW);
    let asked = consent(d.f.rig.run(step, NOW)?)?;
    let before = d.f.rows(NOW);
    turned_away(
        d.f.rig
            .resume(asked.ticket(), &password, allow("openid")?, NOW)?,
    )?;
    assert_eq!(d.f.rows(NOW), before);
    let end =
        d.f.rig
            .resume(asked.ticket(), &passkey, allow("openid")?, NOW)?;
    assert_eq!(ended(end)?, DeviceEnd::Allowed);
    Ok(())
}

#[test]
fn the_page_that_signs_in_learns_the_amr_of_a_client_without_a_name() -> Result {
    for amr in [None, Some(PASSKEY)] {
        let mut rig = Rig::new()?;
        put(&mut rig, CLIENT, ConsentPolicy::Ask, amr)?;
        let b = browser(None);
        let need = login(rig.get(&query(&[], &[])?, &b, NOW)?)?;
        let step = rig.provider.asking(need.ticket(), &b, NOW);
        let Outcome::Asking(asking) = rig.run(step, NOW)? else {
            return Err("nothing was told".into());
        };
        assert_eq!(asking.name, None);
        assert_eq!(asking.amr.map(Amr::as_str), amr);
    }
    Ok(())
}

fn device_wants(rig: &mut DeviceRig, amr: &str) -> Result {
    let r = registration(BOX, &[CB], Refresh::Allowed)?.with_device_grant(DeviceGrant::Allowed);
    rig.replace(Client::public(r.with_amr(Amr::parse(amr)?)))
}

#[test]
fn a_device_is_allowed_only_by_a_login_with_the_amr_and_denied_by_any() -> Result {
    let (password, passkey) = (browser(Some(by(PASSWORD)?)), browser(Some(by(PASSKEY)?)));
    let mut rig = DeviceRig::new()?;
    let code = UserCode::parse(&rig.start("openid")?.user_code)?;
    let verified = |rig: &mut DeviceRig, b: &Browser| {
        let step = rig.f.rig.provider.device_verify(&code, b, NOW);
        rig.f.rig.run(step, NOW)
    };
    let before_it = consent(verified(&mut rig, &password)?)?;
    device_wants(&mut rig, PASSKEY)?;
    let before = rig.f.rows(NOW);
    turned_away(verified(&mut rig, &password)?)?;
    let yes = || allow("openid");
    turned_away(
        rig.f
            .rig
            .resume(before_it.ticket(), &password, yes()?, NOW)?,
    )?;
    assert_eq!(rig.f.rows(NOW), before);

    let asked = consent(verified(&mut rig, &passkey)?)?;
    let end = rig.f.rig.resume(asked.ticket(), &passkey, yes()?, NOW)?;
    assert_eq!(ended(end)?, DeviceEnd::Allowed);

    let mut rig = DeviceRig::new()?;
    let code = UserCode::parse(&rig.start("openid")?.user_code)?;
    let step = rig.f.rig.provider.device_verify(&code, &password, NOW);
    let asked = consent(rig.f.rig.run(step, NOW)?)?;
    device_wants(&mut rig, PASSKEY)?;
    let no = rig
        .f
        .rig
        .resume(asked.ticket(), &password, Decision::Denied, NOW)?;
    assert_eq!(ended(no)?, DeviceEnd::Denied);
    Ok(())
}

// the logins of these rigs are by password
#[test]
fn what_a_login_without_the_amr_was_given_before_opens_nothing_any_more() -> Result {
    let policy = ConsentPolicy::Preauthorized;
    for (amr, opens) in [(PASSKEY, false), (PASSWORD, true)] {
        let mut r = Refreshing::new()?;
        r.secret = "secret".to_owned();
        put(&mut r.f.rig, RC, policy, None)?;
        let token = r.issue()?.refresh_token.ok_or("no refresh_token")?;
        let code = r.code_for("openid")?;
        put(&mut r.f.rig, RC, policy, Some(amr))?;
        let redeemed = r.f.redeem_as(RC, "secret", &code, NOW)?;
        let refreshed = r.rotate(&token, None, NOW)?;

        let mut d = DeviceRig::new()?;
        let device = d.approved("openid")?;
        device_wants(&mut d, amr)?;
        let polled = d.poll(&device, NOW)?;
        for response in [&redeemed, &refreshed, &polled] {
            if opens {
                tokens(response)?;
            } else {
                assert_eq!(error_of(response), gone());
            }
        }
        let rows = r.f.rows(NOW);
        let row = rows.get(&Key::Code(secret_digest(&code)));
        assert!(matches!(row, Some(Record::CodeSpent(_))), "{row:?}");
        if !opens {
            let row = rows.get(&refresh_key(&token));
            assert!(matches!(row, Some(Record::Tombstone(_))), "{row:?}");
        }
    }
    Ok(())
}
