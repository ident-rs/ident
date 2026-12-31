use crate::assertion_rig;
use crate::common;
use crate::device_rig;
use crate::jwt_rig;
use crate::token_rig;

use assertion_rig::{MACHINE, TYPE, assertion, spent, spent_key};
use common::rig::{CB, ISSUER, NOW, NoSign, Rig, registration, response};
use common::{Result, assert_members};
use device_rig::{BOX, DeviceRig, start_with};
use http::header::CONTENT_TYPE;
use http::{Method, Request, Response};
use ident_base::{Entropy, Secret, Store, UnixTime, b64url_decode};
use ident_oidc_provider::{
    CODE_ALPHABET, Client, DeviceGrant, Key, MAX_DEVICE_SECS, Record, Refresh, Step, UserCode,
    drive,
};
use jwt_rig::{API, MCP, resource_key};
use serde::Deserialize;
use token_rig::{basic, body, digest_of, error_of, guards, headers, pairs, refused, request, text};

const FULL: &str = "email offline_access openid";
const TV: &str = "tv";
const LIFE: u64 = 900;

#[derive(Deserialize)]
struct Started {
    device_code: String,
    user_code: String,
    verification_uri: String,
    expires_in: u64,
    interval: u64,
}

fn rig() -> Result<(Rig, String)> {
    let mut rig = Rig::new()?;
    for (id, refresh) in [(TV, Refresh::Allowed), ("plain", Refresh::Denied)] {
        let r = registration(id, &[CB], refresh)?.with_device_grant(DeviceGrant::Allowed);
        rig.add(Client::public(r))?;
    }
    rig.add(Client::public(registration(
        "web",
        &[CB],
        Refresh::Allowed,
    )?))?;
    let (client, secret) = Client::confidential(
        registration("box", &[CB], Refresh::Denied)?.with_device_grant(DeviceGrant::Allowed),
        ident_oidc_provider::Pkce::Required,
        ident_oidc_provider::ConsentPolicy::Ask,
        &mut rig.entropy,
    );
    let secret = secret.to_text();
    rig.add(client)?;
    Ok((rig, secret))
}

fn send(rig: &mut Rig, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>> {
    let step = rig.provider.device_authorization(request, NOW);
    let outcome = rig.run(step, NOW)?;
    response(outcome)
}

fn ask(rig: &mut Rig, params: &[(&str, &str)]) -> Result<Response<Vec<u8>>> {
    send(rig, &request(None, params)?)
}

fn started(response: &Response<Vec<u8>>) -> Result<Started> {
    assert_eq!(response.status().as_u16(), 200);
    Ok(serde_json::from_slice(response.body())?)
}

fn written(rig: &Rig, now: UnixTime) -> Vec<(Key, Vec<u8>)> {
    rig.rows(now)
        .into_iter()
        .filter(|(key, _)| matches!(key, Key::Device(_) | Key::UserCode(_)))
        .map(|(key, record): (Key, Record)| (key, record.encode()))
        .collect()
}

fn device_key(code: &str) -> Result<Key> {
    let bytes: [u8; 32] = b64url_decode(code)?.try_into().map_err(|_| "32 bytes")?;
    Ok(Key::Device(Secret::new(bytes).digest()))
}

fn user_key(shown: &str) -> Key {
    Key::UserCode(digest_of(&shown.replace('-', "")))
}

fn device_bytes(client: &str, scopes: &[&str], offline: bool, expires: u64) -> Vec<u8> {
    let mut out = vec![1, 11];
    out.extend_from_slice(digest_of(client).as_bytes());
    out.push(u8::try_from(scopes.len()).unwrap_or(0));
    for scope in scopes {
        out.extend(text(scope));
    }
    out.push(0);
    out.push(u8::from(offline));
    out.extend_from_slice(&expires.to_be_bytes());
    out.extend(text(client));
    out.push(0);
    out.extend_from_slice(&5_u64.to_be_bytes());
    out.extend_from_slice(&(NOW.secs() + 5).to_be_bytes());
    out
}

#[test]
fn the_answer_holds_the_two_codes_and_where_to_type_one() -> Result {
    let (mut rig, _) = rig()?;
    let response = ask(&mut rig, &[("client_id", TV), ("scope", FULL)])?;
    assert_eq!(
        headers(&response),
        pairs(&[
            ("cache-control", "no-store"),
            ("content-type", "application/json"),
            ("pragma", "no-cache"),
        ])
    );
    assert_members(
        core::str::from_utf8(response.body())?,
        &[
            "device_code",
            "expires_in",
            "interval",
            "user_code",
            "verification_uri",
        ],
    )?;
    let got = started(&response)?;
    assert_eq!(got.verification_uri, format!("{ISSUER}/device"));
    assert_eq!((got.expires_in, got.interval), (LIFE, 5));
    assert_eq!(got.device_code.len(), 43);
    assert_eq!(got.user_code.len(), 9);
    assert_eq!(got.user_code.find('-'), Some(4));
    let code: String = got.user_code.split('-').collect();
    assert_eq!(UserCode::parse(&got.user_code)?, UserCode::parse(&code)?);
    Ok(())
}

#[test]
fn a_device_shows_the_address_that_the_host_names() -> Result {
    let (mut rig, _) = rig()?;
    let page = "https://signin.example/code";
    rig.provider = rig.provider.with_verification_uri(page.to_owned());
    let response = ask(&mut rig, &[("client_id", TV), ("scope", FULL)])?;
    assert_eq!(started(&response)?.verification_uri, page);
    Ok(())
}

#[test]
fn the_two_rows_are_named_by_digest_and_the_device_row_outlives_the_codes() -> Result {
    let (mut rig, _) = rig()?;
    let got = started(&ask(&mut rig, &[("client_id", TV), ("scope", FULL)])?)?;
    let expires = NOW.secs() + LIFE;
    let device = device_key(&got.device_code)?;
    let Key::Device(digest) = device else {
        return Err("not a device key".into());
    };
    let mut named = vec![1, 13];
    named.extend_from_slice(digest.as_bytes());
    named.extend_from_slice(digest_of(TV).as_bytes());
    named.extend_from_slice(&expires.to_be_bytes());
    let scopes = ["email", "offline_access", "openid"];
    let want = vec![
        (device, device_bytes(TV, &scopes, true, expires)),
        (user_key(&got.user_code), named),
    ];
    assert_eq!(written(&rig, NOW), want);
    assert_eq!(written(&rig, UnixTime::new(expires - 1)), want);
    let kept: Vec<_> = want.into_iter().take(1).collect();
    let gone = expires + MAX_DEVICE_SECS;
    assert_eq!(written(&rig, UnixTime::new(expires)), kept);
    assert_eq!(written(&rig, UnixTime::new(gone - 1)), kept);
    assert_eq!(written(&rig, UnixTime::new(gone)), Vec::new());
    Ok(())
}

#[test]
fn a_scope_is_recorded_when_it_means_something_here_and_offline_access_for_a_client_that_may_refresh()
-> Result {
    let (mut rig, _) = rig()?;
    let expires = NOW.secs() + LIFE;
    for (id, asked, scopes, offline) in [
        ("plain", "offline_access openid", vec!["openid"], false),
        (TV, "openid", vec!["openid"], false),
        (TV, "openid nonsense", vec!["openid"], false),
        (
            TV,
            "openid offline_access",
            vec!["offline_access", "openid"],
            true,
        ),
    ] {
        let got = started(&ask(&mut rig, &[("client_id", id), ("scope", asked)])?)?;
        let rows = rig.rows(NOW);
        let row = rows
            .get(&device_key(&got.device_code)?)
            .ok_or("no device row")?;
        assert_eq!(row.encode(), device_bytes(id, &scopes, offline, expires));
    }
    Ok(())
}

#[test]
fn a_client_is_authenticated_as_at_the_token_endpoint() -> Result {
    let (mut rig, secret) = rig()?;
    let scope = ("scope", "openid");
    let good = request(Some(&basic("box", &secret)), &[scope])?;
    started(&send(&mut rig, &good)?)?;
    let before = written(&rig, NOW);
    for bad in [
        request(Some(&basic("box", "wrong")), &[scope])?,
        request(None, &[scope, ("client_id", "box")])?,
        request(Some(&basic(TV, "secret")), &[scope])?,
        request(None, &[scope, ("client_id", "nobody")])?,
        request(None, &[scope])?,
    ] {
        let response = send(&mut rig, &bad)?;
        assert_eq!(error_of(&response), refused(401, "invalid_client"));
    }
    assert_eq!(written(&rig, NOW), before);
    Ok(())
}

#[test]
fn a_client_without_the_grant_is_unauthorized_whatever_it_asks() -> Result {
    let (mut rig, _) = rig()?;
    for params in [
        &[("client_id", "web"), ("scope", "openid")][..],
        &[("client_id", "web")],
        &[("client_id", "web"), ("scope", "email")],
    ] {
        let response = ask(&mut rig, params)?;
        assert_eq!(error_of(&response), refused(400, "unauthorized_client"));
    }
    assert_eq!(written(&rig, NOW), Vec::new());
    Ok(())
}

#[test]
fn a_machine_client_is_unauthorized_and_its_assertion_is_spent() -> Result {
    let mut f = assertion_rig::fixture()?;
    let sent = assertion("j1", &[])?;
    let params = [
        ("client_assertion_type", TYPE),
        ("client_assertion", sent.as_str()),
        ("scope", "openid"),
    ];
    let response = ask(&mut f.rig, &params)?;
    assert_eq!(error_of(&response), refused(400, "unauthorized_client"));
    let keys: Vec<Key> = spent(&f, NOW).into_iter().map(|(key, _)| key).collect();
    assert_eq!(keys, [spent_key(MACHINE, "j1")]);
    let again = ask(&mut f.rig, &params)?;
    assert_eq!(error_of(&again), refused(401, "invalid_client"));
    assert_eq!(written(&f.rig, NOW), Vec::new());
    Ok(())
}

#[test]
fn a_request_without_openid_is_invalid_scope_once_the_client_is_known() -> Result {
    let (mut rig, _) = rig()?;
    for scope in [
        None,
        Some(""),
        Some("email"),
        Some("offline_access"),
        Some("openid \"x\""),
    ] {
        let mut params = vec![("client_id", TV)];
        params.extend(scope.map(|s| ("scope", s)));
        let response = ask(&mut rig, &params)?;
        assert_eq!(
            error_of(&response),
            refused(400, "invalid_scope"),
            "{scope:?}"
        );
        params[0] = ("client_id", "nobody");
        let response = ask(&mut rig, &params)?;
        assert_eq!(
            error_of(&response),
            refused(401, "invalid_client"),
            "{scope:?}"
        );
    }
    assert_eq!(written(&rig, NOW), Vec::new());
    Ok(())
}

#[test]
fn a_parameter_is_read_once_and_an_unknown_one_not_at_all() -> Result {
    let (mut rig, _) = rig()?;
    let good = [("client_id", TV), ("scope", "openid")];
    for more in [("scope", ""), ("client_id", ""), ("x", "1")] {
        let mut params = good.to_vec();
        params.push(more);
        params.push(more);
        started(&ask(&mut rig, &params)?)?;
    }
    let before = written(&rig, NOW);
    for twice in [("scope", "openid"), ("client_id", TV)] {
        let mut params = good.to_vec();
        params.push(twice);
        let response = ask(&mut rig, &params)?;
        assert_eq!(error_of(&response), refused(400, "invalid_request"));
    }
    assert_eq!(written(&rig, NOW), before);
    Ok(())
}

#[test]
fn only_a_posted_form_is_read() -> Result {
    let (mut rig, _) = rig()?;
    let form = body(&[("client_id", TV), ("scope", "openid")]);
    let build = |method: Method, media: &str| {
        Request::builder()
            .method(method)
            .uri(format!("{ISSUER}/device_authorization"))
            .header(CONTENT_TYPE, media)
            .body(form.clone().into_bytes())
    };
    let named = "Application/X-WWW-Form-Urlencoded; charset=UTF-8";
    started(&send(&mut rig, &build(Method::POST, named)?)?)?;
    let json = send(&mut rig, &build(Method::POST, "application/json")?)?;
    assert_eq!(error_of(&json), refused(400, "invalid_request"));
    let get = send(&mut rig, &build(Method::GET, named)?)?;
    assert_eq!(error_of(&get), refused(405, "invalid_request"));
    assert!(headers(&get).contains(&("allow".to_owned(), "POST".to_owned())));
    Ok(())
}

struct Scripted {
    letters: std::vec::IntoIter<u8>,
    draws: u8,
}

impl Scripted {
    fn new(letters: Vec<u8>, draws: u8) -> Self {
        Self {
            letters: letters.into_iter(),
            draws,
        }
    }
}

impl Entropy for Scripted {
    fn fill(&mut self, out: &mut [u8]) {
        if let [byte] = out {
            *byte = self.letters.next().unwrap_or(self.draws % 240);
        } else {
            out.fill(self.draws);
        }
        self.draws = self.draws.wrapping_add(1);
    }
}

fn scripted(rig: &mut Rig, letters: Vec<u8>, draws: u8) -> Result<Started> {
    let request = request(None, &[("client_id", TV), ("scope", "openid")])?;
    let step = rig.provider.device_authorization(&request, NOW);
    let outcome = drive(
        step,
        &mut rig.store,
        &NoSign,
        &mut |_| None,
        NOW,
        &mut Scripted::new(letters, draws),
    );
    started(&response(outcome.map_err(|e| format!("{e:?}"))?)?)
}

#[test]
fn a_user_code_is_each_byte_modulo_twenty_and_a_byte_of_240_or_more_is_drawn_again() -> Result {
    let (mut rig, _) = rig()?;
    let letters = vec![240, 0, 19, 255, 20, 39, 239, 250, 220, 7, 128];
    let got = scripted(&mut rig, letters, 0)?;
    let letter = |i: usize| CODE_ALPHABET.chars().nth(i);
    let want: Option<String> = [0, 19, 0, 19, 19, 0, 7, 8]
        .into_iter()
        .map(letter)
        .collect();
    assert_eq!(Some(got.user_code.replace('-', "")), want);
    assert_eq!(got.user_code, "BZBZ-ZBKL");
    Ok(())
}

#[test]
fn a_device_code_is_thirty_two_bytes_of_entropy() -> Result {
    let (mut rig, _) = rig()?;
    let got = scripted(&mut rig, vec![1; 8], 0)?;
    let bytes = b64url_decode(&got.device_code)?;
    assert_eq!(bytes, vec![0; 32]);
    Ok(())
}

#[test]
fn a_live_user_code_is_never_given_twice() -> Result {
    let (mut rig, _) = rig()?;
    let first = scripted(&mut rig, vec![1; 8], 0)?;
    let mut letters = vec![1; 8];
    letters.extend([2; 8]);
    letters.insert(0, 255);
    let second = scripted(&mut rig, letters, 100)?;
    assert_eq!(first.user_code, "CCCC-CCCC");
    assert_eq!(second.user_code, "DDDD-DDDD");
    assert_ne!(first.device_code, second.device_code);
    assert_eq!(written(&rig, NOW).len(), 4);
    Ok(())
}

#[test]
fn one_effect_creates_both_rows_and_holds_the_client() -> Result {
    let (mut rig, _) = rig()?;
    let request = request(None, &[("client_id", TV), ("scope", "openid")])?;
    let Step::Load(load) = rig.provider.device_authorization(&request, NOW) else {
        return Err("no load".into());
    };
    let client = Key::Client(digest_of(TV));
    assert_eq!(load.keys(), [client]);
    let rows = rig
        .store
        .load(load.keys(), NOW)
        .map_err(|e| format!("{e:?}"))?;
    let Step::Commit(commit) = load.resume(rows, &mut Scripted::new(vec![1; 8], 0)) else {
        return Err("no commit".into());
    };
    let device = Key::Device(Secret::new([0; 32]).digest());
    assert_eq!(
        guards(&commit),
        [
            (client, "unchanged"),
            (device, "absent"),
            (user_key("CCCC-CCCC"), "absent"),
        ]
    );
    Ok(())
}

#[test]
fn a_resource_is_kept_in_the_device_row_which_guards_the_resources() -> Result {
    let mut rig = DeviceRig::bound()?;
    let params = [
        ("client_id", BOX),
        ("scope", "openid nonsense read"),
        ("resource", API),
    ];
    let request = request(None, &params)?;
    let Step::Load(load) = rig.f.rig.provider.device_authorization(&request, NOW) else {
        return Err("no load".into());
    };
    let (client, resource) = (Key::Client(digest_of(BOX)), resource_key(API));
    assert_eq!(load.keys(), [client, resource]);
    let rows = rig.f.rig.store.load(load.keys(), NOW);
    let rows = rows.map_err(|e| format!("{e:?}"))?;
    let Step::Commit(commit) = load.resume(rows, &mut Scripted::new(vec![1; 8], 0)) else {
        return Err("no commit".into());
    };
    let guards = guards(&commit);
    assert_eq!(guards.len(), 4, "{guards:?}");
    assert!(guards.contains(&(client, "unchanged")));
    assert!(guards.contains(&(resource, "unchanged")));

    let mut want = vec![2];
    want.extend(["openid", "read"].into_iter().flat_map(text));
    want.push(1);
    want.extend(text(API));
    let device = commit
        .effect()
        .puts()
        .find_map(|(_, record, _)| match record {
            Record::Device(_) => Some(record.encode()),
            _ => None,
        });
    let device = device.ok_or("no device row")?;
    let (_, scopes_on) = device.split_at_checked(2 + 32).ok_or("a short row")?;
    assert!(scopes_on.starts_with(&want));
    Ok(())
}

#[test]
fn a_resource_that_the_client_may_not_ask_for_so_is_refused_and_writes_no_row() -> Result {
    let mut rig = DeviceRig::bound()?;
    for (scope, resources, error) in [
        (
            "openid read",
            &["https://other.example"][..],
            "invalid_target",
        ),
        ("openid read", &["http://api.example/v1"], "invalid_target"),
        ("openid read", &[API, MCP], "invalid_target"),
        ("openid", &[API], "invalid_scope"),
        ("openid write", &[MCP], "invalid_scope"),
    ] {
        let mut params = vec![("scope", scope)];
        params.extend(resources.iter().map(|r| ("resource", *r)));
        let response = start_with(&mut rig.f.rig, None, BOX, &params)?;
        assert_eq!(
            error_of(&response),
            refused(400, error),
            "{scope} {resources:?}"
        );
    }
    assert_eq!(written(&rig.f.rig, NOW), Vec::new());
    Ok(())
}
