use crate::common;
use crate::device_rig;
use crate::jwt_rig;
use crate::refresh_rig;
use crate::token_rig;

use common::rig::{CB, GENERATION, ISSUER, NOW, active, profile_of, registration, state};
use common::{Host, Result, keys};
use device_rig::{BOX, DeviceRig, LIFE, OTHER, T, TV, allowed};
use http::Response;
use ident_base::UnixTime;
use ident_jose::{JwkEntry, JwkSet, Jwt, Rs256};
use ident_oidc_provider::{
    Client, DeviceGrant, Generation, Group, IssuerUrl, Key, Lifetimes, MAX_DEVICE_SECS, Outcome,
    Provider, Record, Refresh, RoleClaim, Route, SubjectState, drive,
};
use jwt_rig::{API, MCP, named, parts, resource_key};
use refresh_rig::{DEADLINE, spent_naming};
use token_rig::{
    AUTH_TIME, basic, digest_of, error_of, gone, guards, half_hash, headers, id_payload, refused,
    secret_digest, spent_bytes, tokens,
};

fn at(secs: u64) -> UnixTime {
    UnixTime::new(T + secs)
}

fn pending(interval: u64, next: u64) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&interval.to_be_bytes());
    out.extend_from_slice(&(T + next).to_be_bytes());
    out
}

fn spent_for_nothing() -> Vec<u8> {
    let mut out = vec![1, 4];
    out.extend_from_slice(digest_of(BOX).as_bytes());
    out.extend_from_slice(&[0, 0]);
    out.extend_from_slice(&(T + LIFE).to_be_bytes());
    out
}

fn rotation(token: &str, resources: &[&str]) -> Result<http::Request<Vec<u8>>> {
    let mut params = vec![
        ("grant_type", "refresh_token"),
        ("refresh_token", token),
        ("client_id", BOX),
    ];
    params.extend(resources.iter().map(|r| ("resource", *r)));
    token_rig::request(None, &params)
}

fn unrefreshing() -> Result<Client> {
    let r = registration(BOX, &[CB], Refresh::Denied)?;
    Ok(Client::public(r.with_device_grant(DeviceGrant::Allowed)))
}

fn access_rows(rig: &DeviceRig, now: UnixTime) -> usize {
    let rows = rig.f.rows(now);
    rows.keys().filter(|k| matches!(k, Key::Access(_))).count()
}

#[test]
fn a_poll_at_its_time_is_pending_and_an_early_one_slows_every_later_one_down() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.start("openid")?;
    for (secs, answer, interval, next) in [
        (4, "slow_down", 10, 14),
        (14, "authorization_pending", 10, 24),
        (23, "slow_down", 15, 38),
        (37, "slow_down", 20, 57),
        (58, "authorization_pending", 20, 78),
    ] {
        let response = rig.poll(&code, at(secs))?;
        assert_eq!(error_of(&response), refused(400, answer), "{secs}");
        let row = rig.row(&code, NOW)?.ok_or("no device row")?;
        assert!(row.ends_with(&pending(interval, next)), "{secs}: {row:?}");
    }
    let code = rig.start("openid")?;
    let response = rig.poll(&code, at(5))?;
    assert_eq!(error_of(&response), refused(400, "authorization_pending"));
    Ok(())
}

#[test]
fn a_pending_poll_guards_the_client_and_the_row_it_rewrites() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.start("openid")?;
    let commit = rig.commit(&rig.request(&code)?, at(5))?;
    let mut want = vec![
        (Key::Client(digest_of(BOX)), "unchanged"),
        (rig.key(&code)?, "unchanged"),
    ];
    want.sort();
    assert_eq!(guards(&commit), want);
    let deadline = Some(at(LIFE + MAX_DEVICE_SECS));
    let puts: Vec<_> = commit.effect().puts().map(|(k, _, e)| (*k, e)).collect();
    assert_eq!(puts, [(rig.key(&code)?, deadline)]);
    Ok(())
}

#[test]
fn the_client_is_authenticated_before_the_code_is_read() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.start_as(TV, "openid")?;
    let before = rig.row(&code, NOW)?;
    let unknown = (401, "{\"error\":\"invalid_client\"}".to_owned());
    let secret = rig.secret.clone();
    let wrong = basic(TV, "wrong");
    for (auth, client_id, late) in [
        (Some(wrong.as_str()), None, 5),
        (None, Some(TV), 5),
        (None, None, 5),
        (Some(wrong.as_str()), None, 1),
        (Some(wrong.as_str()), None, LIFE),
    ] {
        let request = rig.request_as(auth, client_id, &code)?;
        let got = rig.send(&request, at(late))?;
        assert_eq!(error_of(&got), unknown, "{client_id:?} {late}");
    }
    assert_eq!(rig.row(&code, NOW)?, before);
    let request = rig.request_as(Some(&basic(TV, &secret)), None, &code)?;
    let got = rig.send(&request, at(5))?;
    assert_eq!(error_of(&got), refused(400, "authorization_pending"));
    Ok(())
}

#[test]
fn a_client_that_lost_the_grant_is_unauthorized_and_its_code_stays() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.approved("openid")?;
    let before = rig.row(&code, NOW)?;
    rig.replace(allowed(BOX, DeviceGrant::Denied)?)?;
    let got = rig.poll(&code, at(5))?;
    assert_eq!(error_of(&got), refused(400, "unauthorized_client"));
    assert_eq!(rig.row(&code, NOW)?, before);
    Ok(())
}

#[test]
fn a_code_that_is_denied_expired_unknown_or_anothers_says_so_and_writes_nothing() -> Result {
    let mut rig = DeviceRig::new()?;
    let open = rig.start("openid")?;
    let denied = rig.start("openid")?;
    rig.deny(&denied)?;
    let approved = rig.approved("openid")?;
    let other = rig.start_as(OTHER, "openid")?;
    let others = rig.start_as(OTHER, "openid")?;
    rig.approve_as(OTHER, &others, "openid")?;
    let unknown = "A".repeat(43);
    let gone = LIFE + MAX_DEVICE_SECS;
    let before = rig.f.rows(NOW);
    for (code, secs, want) in [
        (denied.device.as_str(), 1, "access_denied"),
        (&open.device, LIFE, "expired_token"),
        (&denied.device, LIFE, "expired_token"),
        (&approved.device, LIFE, "expired_token"),
        (&open.device, gone - 1, "expired_token"),
        (&denied.device, gone - 1, "expired_token"),
        (&approved.device, gone - 1, "expired_token"),
        (&open.device, gone, "invalid_grant"),
        (&denied.device, gone, "invalid_grant"),
        (&approved.device, gone, "invalid_grant"),
        (&others.device, LIFE, "invalid_grant"),
        (&other.device, 5, "invalid_grant"),
        (&others.device, 5, "invalid_grant"),
        (&unknown, 5, "invalid_grant"),
        ("short", 5, "invalid_grant"),
    ] {
        let request = rig.request_as(None, Some(BOX), &device_rig::Started::bare(code))?;
        let got = rig.send(&request, at(secs))?;
        assert_eq!(error_of(&got), refused(400, want), "{code} {secs}");
    }
    assert_eq!(rig.f.rows(NOW), before);
    let request = token_rig::request(
        None,
        &[("client_id", BOX), ("grant_type", device_rig::GRANT)],
    )?;
    let got = rig.send(&request, NOW)?;
    assert_eq!(error_of(&got), refused(400, "invalid_request"));
    Ok(())
}

#[test]
fn an_approved_code_gives_the_tokens_of_its_approval_once() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.approved("email openid")?;
    let request = rig.request(&code)?;
    let commit = rig.commit(&request, NOW)?;
    let mut keys: Vec<_> = guards(&commit).into_iter().map(|(_, kind)| kind).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["absent", "unchanged", "unchanged"]);
    assert_eq!(commit.effect().puts().count(), 2);

    let answer = SubjectState::new(GENERATION, true, profile_of("new@example.org", true)?);
    let response = rig.answered(&request, NOW, Some(answer))?;
    assert_eq!(response.status(), 200);
    assert_eq!(
        headers(&response),
        headers(
            &Response::builder()
                .header("content-type", "application/json")
                .header("cache-control", "no-store")
                .header("pragma", "no-cache")
                .body(Vec::new())?
        )
    );
    let got = tokens(&response)?;
    assert_eq!((got.token_type.as_str(), got.expires_in), ("Bearer", 3_600));
    assert_eq!(got.scope, "email openid");
    assert_eq!(got.refresh_token, None);
    let claims = format!(
        "{{\"iss\":\"{ISSUER}\",\"sub\":\"alice\",\"aud\":\"{BOX}\",\"exp\":{},\"iat\":{T},\"auth_time\":{AUTH_TIME},\"at_hash\":\"{}\",\"acr\":\"https://ident.rs/acr/pwd\",\"amr\":[\"pwd\",\"mfa\"],\"sid\":\"sid-1\",\"email\":\"new@example.org\",\"email_verified\":true}}",
        T + 600,
        half_hash(&got.access_token)
    );
    assert_eq!(id_payload(&got.id_token)?, claims);
    let spent = spent_bytes(BOX, &secret_digest(&got.access_token), T + 3_600);
    assert_eq!(rig.row(&code, NOW)?, Some(spent.clone()));
    let rows = rig.f.rows(NOW);
    let access = rows.get(&Key::Access(secret_digest(&got.access_token)));
    let Some(Record::Access(_)) = access else {
        return Err("no access row".into());
    };
    assert!(rows.keys().all(|k| !matches!(k, Key::Refresh(_))));

    let again = rig.answered(&request, at(1), Some(active()?))?;
    assert_eq!(error_of(&again), refused(400, "invalid_grant"));
    assert_eq!(access_rows(&rig, NOW), 0);
    assert_eq!(rig.row(&code, NOW)?, Some(spent));
    Ok(())
}

#[test]
fn the_id_token_of_a_device_tells_what_userinfo_does() -> Result {
    let mut rig = DeviceRig::new()?;
    let roles = vec![(Group::parse("staff")?, "Editor".to_owned())];
    let r = registration(BOX, &[CB], Refresh::Denied)?.with_device_grant(DeviceGrant::Allowed);
    rig.replace(Client::public(
        r.with_role_claim(RoleClaim::new("app_role", roles)?),
    ))?;
    let code = rig.approved("email groups openid profile")?;
    let request = rig.request(&code)?;
    let got = tokens(&rig.answered(&request, NOW, Some(active()?))?)?;
    assert_eq!(
        rig.f.tells_the_same(&got, NOW)?,
        r#","name":"Alice Liddell","preferred_username":"alice","email":"a@example.org","email_verified":true,"groups":["admin","staff"],"app_role":"Editor"}"#
    );
    Ok(())
}

#[test]
fn a_spent_code_of_another_client_keeps_its_access_row() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.approved("openid")?;
    let request = rig.request(&code)?;
    let response = rig.answered(&request, NOW, Some(state(GENERATION, true)?))?;
    assert_eq!(response.status(), 200);
    let request = rig.request_as(None, Some(OTHER), &code)?;
    let got = rig.send(&request, NOW)?;
    assert_eq!(error_of(&got), refused(400, "invalid_grant"));
    assert_eq!(access_rows(&rig, NOW), 1);
    Ok(())
}

#[test]
fn a_code_for_a_resource_gives_a_jwt_that_verifies_under_the_jwks() -> Result {
    let mut rig = DeviceRig::bound()?;
    let code = rig.approved_at("groups openid profile read write", API)?;
    let request = rig.request_at(&code, &[API])?;
    let commit = rig.commit(&request, NOW)?;
    let mut want = vec![
        (Key::Client(digest_of(BOX)), "unchanged"),
        (code.key()?, "unchanged"),
        (resource_key(API), "unchanged"),
    ];
    want.sort();
    assert_eq!(guards(&commit), want);

    let got = tokens(&rig.send(&request, NOW)?)?;
    assert_eq!(
        (got.scope.as_str(), got.refresh_token),
        ("read write", None)
    );
    let served = rig.f.rig.provider.respond(Route::Jwks).ok_or("no JWKS")?;
    let set = JwkSet::decode_public(served.body())?;
    let jwt = Jwt::parse(&got.access_token)?;
    let Some(JwkEntry::Public(jwk)) = set.find(jwt.kid().ok_or("no kid")?) else {
        return Err("the kid is not published".into());
    };
    jwt.verify(&jwk.verify_key::<Rs256>()?)?;
    let (header, payload) = parts(&got.access_token)?;
    assert!(header.ends_with(r#""typ":"at+jwt"}"#), "{header}");
    let jti = named(&got.access_token)?.jti;
    assert_eq!(
        payload,
        format!(
            r#"{{"iss":"{ISSUER}","sub":"alice","aud":"{API}","exp":{},"iat":{T},"jti":"{jti}","client_id":"{BOX}","scope":"read write","groups":["admin","staff"]}}"#,
            T + 3_600
        )
    );
    let id = id_payload(&got.id_token)?;
    assert!(id.contains(&half_hash(&got.access_token)), "{id}");
    let account =
        r#""name":"Alice Liddell","preferred_username":"alice","groups":["admin","staff"]}"#;
    assert!(id.ends_with(account), "the consented scopes are told: {id}");
    let spent = spent_bytes(BOX, &secret_digest(&jti), T + 3_600);
    assert_eq!(rig.row(&code, NOW)?, Some(spent));
    assert_eq!(access_rows(&rig, NOW), 0);
    Ok(())
}

#[test]
fn a_poll_is_for_the_resource_that_was_approved_named_or_not_and_for_no_other() -> Result {
    let mut rig = DeviceRig::bound()?;
    let bound = rig.approved_at("openid read", API)?;
    let silent = rig.approved_at("openid read", API)?;
    let free = rig.approved("openid")?;
    let before = rig.f.rows(NOW);
    for (code, resources) in [(&bound, &[MCP][..]), (&bound, &[API, API]), (&free, &[API])] {
        let request = rig.request_at(code, resources)?;
        let got = rig.send(&request, NOW)?;
        assert_eq!(error_of(&got), refused(400, "invalid_target"));
        assert_eq!(rig.f.rows(NOW), before, "{resources:?}");
    }
    for (code, resources) in [(&bound, &[API][..]), (&silent, &[])] {
        let request = rig.request_at(code, resources)?;
        let got = tokens(&rig.send(&request, NOW)?)?;
        assert_eq!(named(&got.access_token)?.aud, API, "{resources:?}");
    }
    let request = rig.request_at(&free, &[])?;
    let got = tokens(&rig.send(&request, NOW)?)?;
    assert_eq!(got.access_token.len(), 43);
    Ok(())
}

#[test]
fn a_client_that_lost_its_grant_for_the_resource_gets_no_token_for_it() -> Result {
    let mut rig = DeviceRig::bound()?;
    let code = rig.approved_at("openid read", API)?;
    rig.replace(allowed(BOX, DeviceGrant::Allowed)?)?;
    let request = rig.request_at(&code, &[API])?;
    let got = rig.send(&request, NOW)?;
    assert_eq!(error_of(&got), refused(400, "invalid_target"));
    Ok(())
}

#[test]
fn offline_access_gives_a_refresh_token_that_keeps_what_was_approved() -> Result {
    let mut rig = DeviceRig::bound()?;
    let code = rig.approved_at("offline_access openid read", API)?;
    let request = rig.request_at(&code, &[API])?;
    let first = tokens(&rig.send(&request, NOW)?)?;
    let token = first.refresh_token.ok_or("no refresh_token")?;
    let jti = secret_digest(&named(&first.access_token)?.jti);
    let spent = spent_naming(BOX, &jti, &secret_digest(&token), DEADLINE);
    assert_eq!(rig.row(&code, NOW)?, Some(spent));

    let later = at(1_000);
    let before = rig.f.rows(later);
    let got = rig.send(&rotation(&token, &[MCP])?, later)?;
    assert_eq!(error_of(&got), refused(400, "invalid_target"));
    assert_eq!(rig.f.rows(later), before);
    let second = tokens(&rig.send(&rotation(&token, &[API])?, later)?)?;
    let successor = second.refresh_token.ok_or("no refresh_token")?;
    assert_ne!(successor, token);
    assert_eq!(named(&second.access_token)?.aud, API);
    let id = id_payload(&second.id_token)?;
    for kept in [
        format!(r#""auth_time":{AUTH_TIME},"#),
        r#""sid":"sid-1""#.to_owned(),
    ] {
        assert!(id.contains(&kept), "{id}");
    }
    let end = UnixTime::new(DEADLINE);
    let last = rig.f.rows(at(1_000));
    assert!(last.values().any(|r| matches!(r, Record::Refresh(_))));
    assert!(!rig.f.rows(end).keys().any(|k| matches!(k, Key::Refresh(_))));

    let third = tokens(&rig.send(&rotation(&successor, &[])?, later)?)?;
    assert_eq!(named(&third.access_token)?.aud, API);
    let live = third.refresh_token.ok_or("no refresh_token")?;
    for old in [&token, &live] {
        assert_eq!(error_of(&rig.send(&rotation(old, &[])?, later)?), gone());
    }
    Ok(())
}

#[test]
fn without_offline_access_or_for_a_client_that_may_not_refresh_there_is_no_refresh_token() -> Result
{
    for (scope, may) in [("openid", true), ("offline_access openid", false)] {
        let mut rig = DeviceRig::new()?;
        let code = rig.approved(scope)?;
        if !may {
            rig.replace(unrefreshing()?)?;
        }
        let got = tokens(&rig.poll(&code, NOW)?)?;
        assert_eq!((got.scope.as_str(), got.refresh_token), ("openid", None));
        let rows = rig.f.rows(NOW);
        assert!(!rows.keys().any(|k| matches!(k, Key::Refresh(_))));
        let access = rows.get(&Key::Access(secret_digest(&got.access_token)));
        let bytes = access.ok_or("no access row")?.encode();
        assert!(!bytes.windows(7).any(|w| w == b"offline"));
    }
    Ok(())
}

#[test]
fn a_replayed_code_ends_the_family_at_any_time_and_after_a_rotation() -> Result {
    for (secs, rotated) in [(1, false), (660, false), (660, true), (80_000, true)] {
        let mut rig = DeviceRig::new()?;
        let code = rig.approved("offline_access openid")?;
        let first = tokens(&rig.poll(&code, NOW)?)?;
        let mut live = first.refresh_token.ok_or("no refresh_token")?;
        let now = at(secs);
        if rotated {
            let next = tokens(&rig.send(&rotation(&live, &[])?, now)?)?;
            live = next.refresh_token.ok_or("no refresh_token")?;
        }
        let before = rig.f.rows(now);
        let request = rig.request_as(None, Some(OTHER), &code)?;
        assert_eq!(error_of(&rig.send(&request, now)?), gone());
        assert_eq!(rig.f.rows(now), before);

        assert_eq!(error_of(&rig.poll(&code, now)?), gone());
        assert_eq!(access_rows(&rig, now), 0, "{secs} {rotated}");
        let got = rig.send(&rotation(&live, &[])?, now)?;
        assert_eq!(error_of(&got), gone(), "{secs} {rotated}");
    }
    Ok(())
}

#[test]
fn a_spent_code_is_kept_until_it_would_have_expired_when_its_access_token_ends_first() -> Result {
    let mut rig = DeviceRig::new()?;
    let code = rig.approved("openid")?;
    let lifetimes = Lifetimes::builder()
        .code(60)
        .access_token(300)
        .id_token(300)
        .ticket(300)
        .refresh(86_400)
        .machine_token(240)
        .device_code(LIFE)
        .build()?;
    rig.f.rig.provider = Provider::new(IssuerUrl::parse(ISSUER)?, lifetimes, keys()?)?;
    let got = tokens(&rig.poll(&code, NOW)?)?;
    let spent = spent_bytes(BOX, &secret_digest(&got.access_token), T + LIFE);
    assert_eq!(rig.row(&code, NOW)?, Some(spent));
    Ok(())
}

#[test]
fn a_subject_the_host_refuses_between_approval_and_poll_spends_the_code() -> Result {
    for answer in [
        None,
        Some(state(GENERATION, false)?),
        Some(state(Generation::new(8), true)?),
        Some(state(Generation::new(6), true)?),
    ] {
        let mut rig = DeviceRig::new()?;
        let code = rig.approved("openid")?;
        let request = rig.request(&code)?;
        let got = rig.answered(&request, NOW, answer)?;
        assert_eq!(error_of(&got), refused(400, "invalid_grant"));
        assert_eq!(access_rows(&rig, NOW), 0);
        assert_eq!(rig.row(&code, NOW)?, Some(spent_for_nothing()));
        let before = rig.f.rows(NOW);
        let active = Some(state(GENERATION, true)?);
        let again = rig.answered(&request, NOW, active)?;
        assert_eq!(error_of(&again), refused(400, "invalid_grant"));
        assert_eq!(rig.f.rows(NOW), before);
    }
    Ok(())
}

#[test]
fn the_host_is_asked_for_the_approver_and_only_for_an_approved_code() -> Result {
    let mut rig = DeviceRig::new()?;
    let open = rig.start("openid")?;
    let denied = rig.start("openid")?;
    rig.deny(&denied)?;
    let approved = rig.approved("openid")?;
    for (code, want) in [
        (&open, vec![]),
        (&denied, vec![]),
        (&approved, vec!["alice"]),
    ] {
        let step = rig.f.rig.provider.token(&rig.request(code)?, at(5));
        let mut asked = Vec::new();
        let answer = state(GENERATION, true)?;
        let outcome = drive(
            step,
            &mut rig.f.rig.store,
            &Host::new()?,
            &mut |wait| {
                assert_eq!(wait.session(), None);
                asked.push(wait.subject().as_str().to_owned());
                Some(answer.clone())
            },
            NOW,
            &mut rig.f.rig.entropy,
        )
        .map_err(|e| format!("{e:?}"))?;
        assert!(matches!(outcome, Outcome::Respond(_)));
        assert_eq!(asked, want);
    }
    Ok(())
}
