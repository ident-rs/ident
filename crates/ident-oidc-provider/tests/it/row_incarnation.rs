use crate::common;
use crate::device_rig;
use crate::token_rig;

use common::Result;
use common::rig::{
    CB, NOW, browser, code_at, code_of, consent, grant, logged_in, query, registration, response,
};
use device_rig::{BOX, DeviceRig, Started, allow, ended};
use ident_oidc_provider::{
    Client, ClientId, ConsentPolicy, DeviceEnd, DeviceGrant, Incarnation, Key, Outcome, Pkce,
    Record, Refresh, UserCode,
};
use token_rig::{Fixture, bearer, digest_of, error_of, gone, tokens};

const APP: &str = "added";
const SECRET: &str = "a secret";
const AT: u64 = 1_699_999_990;
const FIRST: Option<Incarnation> = Some(Incarnation::from_bytes([1; 16]));
const THEN: [(Option<Incarnation>, bool); 3] = [
    (FIRST, true),
    (Some(Incarnation::from_bytes([2; 16])), false),
    (None, false),
];

fn client(policy: ConsentPolicy, incarnation: Option<Incarnation>) -> Result<Client> {
    let mut r = registration(APP, &[CB], Refresh::Allowed)?;
    if let Some(incarnation) = incarnation {
        r = r.with_incarnation(incarnation);
    }
    let secret = digest_of(SECRET);
    Ok(Client::confidential_from_digest(
        r,
        Pkce::Required,
        policy,
        secret,
    ))
}

fn with(policy: ConsentPolicy) -> Result<Fixture> {
    let mut f = Fixture::new()?;
    f.rig.add(client(policy, FIRST)?)?;
    Ok(f)
}

fn again(f: &mut Fixture, policy: ConsentPolicy, incarnation: Option<Incarnation>) -> Result {
    f.rig.remove(Key::Client(digest_of(APP)))?;
    f.rig.add(client(policy, incarnation)?)
}

#[test]
fn a_code_a_refresh_token_and_an_access_token_are_of_one_registration() -> Result {
    let policy = ConsentPolicy::Preauthorized;
    let set = [("client_id", APP), ("scope", "openid offline_access")];
    for (then, same) in THEN {
        let mut f = with(ConsentPolicy::Ask)?;
        let b = browser(Some(("alice", AT)))?;
        let asked = |f: &mut Fixture| -> Result<String> {
            let need = consent(f.rig.get(&query(&set, &[])?, &b, NOW)?)?;
            let yes = grant("openid offline_access", None)?;
            code_of(f.rig.resume(need.ticket(), &b, yes, NOW)?)
        };
        let (code, spent) = (asked(&mut f)?, asked(&mut f)?);
        let had = tokens(&f.redeem_as(APP, SECRET, &spent, NOW)?)?;
        again(&mut f, policy, then)?;

        let step = f.rig.provider.userinfo(&bearer(&had.access_token)?, NOW);
        let told = response(f.rig.run(step, NOW)?)?;
        assert_eq!(told.status().as_u16(), if same { 200 } else { 401 });

        let token = had.refresh_token.ok_or("no refresh token")?;
        let request = crate::refresh_rig::rotation(APP, SECRET, &token, None)?;
        for (what, answer) in [
            ("a code", f.redeem_as(APP, SECRET, &code, NOW)?),
            ("a refresh token", f.exchange(&request, NOW)?),
        ] {
            if same {
                assert!(tokens(&answer)?.refresh_token.is_some(), "{what}");
            } else {
                assert_eq!(error_of(&answer), gone(), "{what} under {then:?}");
            }
        }
        if !same {
            let rows = f.rows(NOW);
            let live = rows.get(&crate::refresh_rig::refresh_key(&token));
            assert!(matches!(live, Some(Record::Refresh(_))), "not its to end");
        }
    }
    Ok(())
}

#[test]
fn a_ticket_and_a_kept_consent_are_of_one_registration() -> Result {
    let ask = ConsentPolicy::Ask;
    let asked = query(&[("client_id", APP)], &[])?;
    for (then, same) in THEN {
        for (b, decision) in [
            (browser(None)?, logged_in("alice", AT)?),
            (browser(Some(("alice", AT)))?, grant("openid", None)?),
        ] {
            let mut f = with(ask)?;
            let ticket = match f.rig.get(&asked, &b, NOW)? {
                Outcome::NeedLogin(need) => need.ticket().clone(),
                other => consent(other)?.ticket().clone(),
            };
            again(&mut f, ConsentPolicy::Preauthorized, then)?;
            let outcome = f.rig.resume(&ticket, &b, decision, NOW)?;
            if same {
                code_at(303, outcome)?;
            } else {
                assert_eq!(response(outcome)?.status().as_u16(), 400, "a page");
                let rows = f.rows(NOW);
                assert!(!rows.keys().any(|key| matches!(key, Key::Code(_))));
            }
        }

        let mut f = with(ask)?;
        let b = browser(Some(("alice", AT)))?;
        let need = consent(f.rig.get(&asked, &b, NOW)?)?;
        let keep = grant("openid", Some(NOW.secs() + 100))?;
        code_at(303, f.rig.resume(need.ticket(), &b, keep, NOW)?)?;
        let rows = f.rows(NOW);
        let Some(Record::Consent(kept)) = rows
            .values()
            .find(|record| matches!(record, Record::Consent(_)))
        else {
            return Err("no consent was kept".into());
        };
        let id = ClientId::parse(APP)?;
        assert_eq!(kept.given_to(&id, then.as_ref()), same);
        assert!(!kept.given_to(&ClientId::parse("other")?, then.as_ref()));

        again(&mut f, ask, then)?;
        let outcome = f.rig.get(&asked, &b, NOW)?;
        if same {
            code_at(302, outcome)?;
        } else {
            let need = consent(outcome)?;
            let keep = grant("openid", Some(NOW.secs() + 100))?;
            code_at(303, f.rig.resume(need.ticket(), &b, keep, NOW)?)?;
            code_at(302, f.rig.get(&asked, &b, NOW)?)?;
        }
    }
    Ok(())
}

#[test]
fn a_device_code_is_of_one_registration() -> Result {
    let first = |incarnation: Option<Incarnation>| -> Result<Client> {
        let mut r = registration(BOX, &[CB], Refresh::Allowed)?;
        if let Some(incarnation) = incarnation {
            r = r.with_incarnation(incarnation);
        }
        Ok(Client::public(r.with_device_grant(DeviceGrant::Allowed)))
    };
    for (then, same) in THEN {
        let mut rig = DeviceRig::new()?;
        rig.replace(first(FIRST)?)?;
        let both = "offline_access openid";
        let (approved, exchanged) = (rig.approved("openid")?, rig.approved(both)?);
        let had = tokens(&rig.poll(&exchanged, NOW)?)?;
        let token = had.refresh_token.ok_or("no refresh token")?;
        let (waiting, shown) = (rig.start("openid")?, rig.start("openid")?);
        let b = browser(Some(("alice", NOW.secs())))?;
        let ask = |rig: &mut DeviceRig, code: &Started| -> Result<Outcome> {
            let code = UserCode::parse(&code.user_code)?;
            let step = rig.f.rig.provider.device_verify(&code, &b, NOW);
            rig.f.rig.run(step, NOW)
        };
        let need = consent(ask(&mut rig, &shown)?)?;
        rig.replace(first(then)?)?;

        let refresh = [
            ("grant_type", "refresh_token"),
            ("refresh_token", token.as_str()),
            ("client_id", BOX),
        ];
        let refresh = crate::token_rig::request(None, &refresh)?;
        for (what, answer) in [
            ("an approved code", rig.poll(&approved, NOW)?),
            ("a refresh token", rig.send(&refresh, NOW)?),
        ] {
            if same {
                tokens(&answer)?;
            } else {
                assert_eq!(error_of(&answer), gone(), "{what} under {then:?}");
            }
        }
        let yes = rig.f.rig.resume(need.ticket(), &b, allow("openid")?, NOW)?;
        let outcome = ask(&mut rig, &waiting)?;
        if same {
            assert_eq!(ended(yes)?, DeviceEnd::Allowed);
            consent(outcome)?;
        } else {
            assert_eq!(ended(yes)?, DeviceEnd::Unknown);
            assert_eq!(ended(outcome)?, DeviceEnd::Unknown);
        }
    }
    Ok(())
}
