use crate::common;
use crate::jwt_rig;

use common::rig::{CB, CLIENT, ISSUER, NOW, Rig, browser, error, query, registration};
use common::{Result, golden, kind};
use http::StatusCode;
use ident_base::{Digest, Effect, Failure, Guard, SecretBytes, Store};
use ident_oidc_provider::{
    Client, ConsentPolicy, ErrorKind, Key, Outcome, Pkce, Record, Refresh, Resource, ResourceGrant,
    ResourceId, Scopes, Step, TokenAlg, register,
};
use ident_testkit::{seeded, unhex};

const API: &str = "https://api.example/v1";
const MCP: &str = "https://mcp.example";
// computed outside this crate
const API_DIGEST: &str = "ca596ae86d2e18746b0c83440bfa88150cb12b64e2a32554882cdfb442c2fd69";

fn grant(id: &str, scopes: &str) -> Result<ResourceGrant> {
    Ok(ResourceGrant::new(
        ResourceId::parse(id)?,
        Scopes::parse(scopes)?,
    ))
}

fn resource(id: &str, alg: TokenAlg) -> Result<Resource> {
    Ok(Resource::new(
        ResourceId::parse(id)?,
        Scopes::parse("write read")?,
        alg,
    ))
}

fn digest(text: &str) -> Digest {
    SecretBytes::new(text.as_bytes().to_vec()).digest()
}

fn apply(rig: &mut Rig, effect: &Effect<Key, Record>) -> Result<Vec<(Key, Failure)>> {
    let applied = rig.store.apply(effect, NOW).map_err(|e| format!("{e:?}"))?;
    Ok(applied
        .err()
        .map(|c| c.failures().to_vec())
        .unwrap_or_default())
}

fn client(rig: &mut Rig, id: &str, grants: Vec<ResourceGrant>) -> Result<String> {
    let (client, secret) = Client::confidential(
        registration(id, &[CB], Refresh::Denied)?.with_resources(grants)?,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut rig.entropy,
    );
    let effect = register(client, &mut rig.entropy);
    assert_eq!(apply(rig, &effect)?, []);
    Ok(secret.to_text())
}

fn serve(rig: &mut Rig, id: &str) -> Result {
    let effect = rig
        .provider
        .register_resource(resource(id, TokenAlg::Rs256)?, &mut rig.entropy)?;
    assert_eq!(apply(rig, &effect)?, []);
    Ok(())
}

#[test]
fn an_https_uri_with_a_host_names_a_resource_and_is_kept_as_given() -> Result {
    let base = "https://api.example/";
    let longest = format!("{base}{}", "a".repeat(2_048 - base.len()));
    for text in [
        API,
        MCP,
        "https://mcp.example/",
        "https://api.example:8443",
        "https://api.example:8443/mcp/",
        "https://localhost/a//b",
        "https://api.example/a%2Fb/~user;v=1,2@x:y",
        &longest,
    ] {
        assert_eq!(ResourceId::parse(text)?.as_str(), text);
    }
    assert_eq!(
        kind(ResourceId::parse(&format!("{longest}a"))),
        Some(ErrorKind::TooLarge)
    );
    Ok(())
}

#[test]
fn any_other_text_names_no_resource() {
    for text in [
        "",
        "api",
        "/v1",
        "//api.example/v1",
        "api.example/v1",
        "https:",
        "https:api.example",
        "https:///v1",
        "http://api.example/v1",
        "HTTPS://api.example/v1",
        "urn:example:api",
        "https://api.example/v1#f",
        "https://api.example#",
        "https://api.example/v1?x=1",
        "https://api.example?x=1",
        "https://api.example/v1?",
        "https://user@api.example/v1",
        "https://user:pw@api.example/v1",
        "https://Api.example/v1",
        "https://api.example./v1",
        "https://127.0.0.1/v1",
        "https://[::1]/v1",
        "https://api.example:/v1",
        "https://api.example:0/v1",
        "https://api.example:443/v1",
        "https://api.example:65536/v1",
        "https://api.example/a b",
        "https://api.example/a%2",
        "https://api.example/[a",
        "https://api.example/a]",
        "https://api.example/\u{e9}",
    ] {
        assert_eq!(
            kind(ResourceId::parse(text)),
            Some(ErrorKind::Malformed),
            "{text:?}"
        );
    }
}

#[test]
fn two_identifiers_are_equal_only_byte_for_byte() -> Result {
    let id = ResourceId::parse("https://api.example/a%2fb")?;
    assert_eq!(id, ResourceId::parse("https://api.example/a%2fb")?);
    for other in [
        "https://api.example/a%2Fb",
        "https://api.example/a%2fb/",
        "https://api.example/A%2fb",
        "https://api.example:8443/a%2fb",
        "https://api.example/a/b",
    ] {
        assert_ne!(id, ResourceId::parse(other)?, "{other}");
    }
    Ok(())
}

#[test]
fn a_resource_is_registered_in_one_effect_with_its_scopes_and_its_algorithm() -> Result {
    let rig = Rig::with_keys(jwt_rig::es_access_published_now()?)?;
    let resource = resource(API, TokenAlg::Es256)?;
    assert_eq!(resource.id().as_str(), API);
    let effect = rig.provider.register_resource(resource, &mut seeded(1))?;
    let d = Digest::from_bytes(unhex(API_DIGEST).try_into().map_err(|_| "32 bytes")?);
    let puts: Vec<_> = effect
        .puts()
        .map(|(key, record, expiry)| (*key, record.encode(), expiry))
        .collect();
    assert_eq!(puts, [(Key::Resource(d), golden("resource")?, None)]);
    assert_eq!(
        effect.guards().collect::<Vec<_>>(),
        [
            Guard::Absent(&Key::Client(d)),
            Guard::Absent(&Key::Resource(d))
        ]
    );
    assert_eq!(effect.deletes().count(), 0);
    Ok(())
}

#[test]
fn the_issuer_and_an_algorithm_without_an_access_token_key_are_refused() -> Result {
    let rig = Rig::new()?;
    let refused = |id: &str, alg| -> Result<Option<ErrorKind>> {
        let resource = resource(id, alg)?;
        Ok(kind(
            rig.provider.register_resource(resource, &mut seeded(1)),
        ))
    };
    assert_eq!(refused(API, TokenAlg::Rs256)?, None);
    assert_eq!(
        refused(ISSUER, TokenAlg::Rs256)?,
        Some(ErrorKind::Duplicate)
    );
    assert_eq!(refused(&format!("{ISSUER}/api"), TokenAlg::Rs256)?, None);
    assert_eq!(refused(API, TokenAlg::Es256)?, Some(ErrorKind::Missing));
    assert_eq!(refused(API, TokenAlg::MlDsa65)?, Some(ErrorKind::Missing));
    Ok(())
}

#[test]
fn a_client_holds_up_to_two_grants_each_for_another_resource() -> Result {
    let with =
        |grants| registration("c", &[CB], Refresh::Allowed).map(|r| r.with_resources(grants));
    let (api, mcp) = (grant(API, "read")?, grant(MCP, "read write")?);
    let third = grant("https://c.example", "read")?;
    assert_eq!(kind(with(vec![])?), None);
    assert_eq!(
        kind(with(vec![api.clone(), mcp.clone(), third])?),
        Some(ErrorKind::TooLarge)
    );
    assert_eq!(
        kind(with(vec![api.clone(), grant(API, "write")?])?),
        Some(ErrorKind::Duplicate)
    );
    let effect = register(Client::public(with(vec![api, mcp])??), &mut seeded(1));
    let [(_, record, None)] = effect.puts().collect::<Vec<_>>()[..] else {
        return Err("not one put without an expiry".into());
    };
    assert_eq!(record.encode(), golden("client-resources")?);
    Ok(())
}

#[test]
fn a_text_names_a_client_or_a_resource_and_never_both() -> Result {
    let taken = |key| vec![(key, Failure::Present)];
    let d = digest(API);
    let as_client = register(
        Client::public(registration(API, &[CB], Refresh::Denied)?),
        &mut seeded(1),
    );
    let mut rig = Rig::new()?;
    let as_resource = rig
        .provider
        .register_resource(resource(API, TokenAlg::Rs256)?, &mut seeded(2))?;
    let again = rig
        .provider
        .register_resource(resource(API, TokenAlg::Rs256)?, &mut seeded(3))?;
    assert_eq!(apply(&mut rig, &as_resource)?, []);
    assert_eq!(apply(&mut rig, &as_client)?, taken(Key::Resource(d)));
    assert_eq!(apply(&mut rig, &again)?, taken(Key::Resource(d)));
    let mut rig = Rig::new()?;
    assert_eq!(apply(&mut rig, &as_client)?, []);
    assert_eq!(apply(&mut rig, &as_resource)?, taken(Key::Client(d)));
    Ok(())
}

fn asked(rig: &mut Rig, resources: &[&str]) -> Result<Option<String>> {
    let named = resources.iter().map(|r| ("resource", *r));
    let set: Vec<_> = named.chain([("scope", "openid read")]).collect();
    let b = browser(Some(("alice", NOW.secs())))?;
    let outcome = rig.get(&query(&set, &[])?, &b, NOW)?;
    if let Outcome::Respond(r) = &outcome
        && r.headers()
            .get("location")
            .is_some_and(|l| l.to_str().is_ok_and(|l| l.contains("code=")))
    {
        assert_eq!(r.status(), StatusCode::FOUND);
        return Ok(None);
    }
    error(outcome, Some("xyz")).map(Some)
}

#[test]
fn a_request_for_a_resource_is_answered_only_when_it_names_one_registered_and_granted() -> Result {
    const UNREGISTERED: &str = "https://gone.example";
    const UNGRANTED: &str = "https://other.example";
    let mut rig = Rig::new()?;
    serve(&mut rig, API)?;
    serve(&mut rig, UNGRANTED)?;
    client(
        &mut rig,
        CLIENT,
        vec![grant(API, "read")?, grant(UNREGISTERED, "read")?],
    )?;
    for resources in [&[][..], &[""][..], &[API][..], &["", API][..]] {
        assert_eq!(asked(&mut rig, resources)?, None, "{resources:?}");
    }
    for resources in [
        &[API, API][..],
        &[API, UNGRANTED][..],
        &[UNREGISTERED][..],
        &[UNGRANTED][..],
        &["https://api.example/v1/"][..],
        &["https://api.example/v1#f"][..],
        &["api"][..],
    ] {
        assert_eq!(
            asked(&mut rig, resources)?.as_deref(),
            Some("invalid_target"),
            "{resources:?}"
        );
    }
    let mut rig = Rig::new()?;
    serve(&mut rig, API)?;
    client(
        &mut rig,
        CLIENT,
        vec![grant("https://api.example/v1/", "read")?],
    )?;
    assert_eq!(asked(&mut rig, &[API])?.as_deref(), Some("invalid_target"));
    Ok(())
}

#[test]
fn the_resource_is_checked_after_every_other_parameter() -> Result {
    let mut rig = Rig::new()?;
    client(&mut rig, CLIENT, vec![])?;
    let mut answer = |set: &[(&str, &str)], drop: &[&str]| -> Result<String> {
        let set = [set, &[("resource", API)]].concat();
        let outcome = rig.get(&query(&set, drop)?, &browser(None)?, NOW)?;
        error(outcome, Some("xyz"))
    };
    assert_eq!(answer(&[("scope", "email")], &[])?, "invalid_scope");
    assert_eq!(answer(&[("prompt", "never")], &[])?, "invalid_request");
    let bare = ["code_challenge", "code_challenge_method"];
    assert_eq!(answer(&[], &bare)?, "invalid_request");
    assert_eq!(answer(&[("prompt", "none")], &[])?, "invalid_target");
    Ok(())
}

#[test]
fn a_decision_guards_the_resource_row_it_read() -> Result {
    let mut rig = Rig::new()?;
    serve(&mut rig, API)?;
    client(&mut rig, CLIENT, vec![grant(API, "read")?])?;
    let request = http::Request::builder()
        .uri(format!(
            "{ISSUER}/authorize?{}",
            query(&[("resource", API), ("scope", "openid read")], &[])?
        ))
        .body(Vec::new())?;
    let step = rig.provider.authorize(&request, &browser(None)?, NOW);
    let Step::Load(load) = step else {
        return Err("not a load".into());
    };
    let (own, other) = (Key::Client(digest(CLIENT)), Key::Resource(digest(API)));
    assert_eq!(load.keys(), [own, other]);
    let rows = rig
        .store
        .load(load.keys(), NOW)
        .map_err(|e| format!("{e:?}"))?;
    let Step::Commit(commit) = load.resume(rows, &mut rig.entropy) else {
        return Err("not a commit".into());
    };
    let unchanged: Vec<Key> = commit
        .effect()
        .guards()
        .filter_map(|g| match g {
            Guard::Unchanged(key, _) => Some(*key),
            _ => None,
        })
        .collect();
    assert_eq!(unchanged, [own, other]);
    Ok(())
}
