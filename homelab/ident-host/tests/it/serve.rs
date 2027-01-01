use crate::common;

use common::ring::{access, es, full, with_ring};
use common::ring::{head_key, loads, row_of};
use common::{
    Check, Mem, Object0, Rig, Script, T0, address, at, bare, block_on, ok, pages, provider,
    request, shape, undressed,
};
use http::{HeaderValue, Method, Request, Response};
use ident_base::{Effect, Store};
use ident_host::{
    API_PREFIX, Deployment, ProviderKey, RESUME_PATH, Ring, RingEntry, RpcError, default_lifetimes,
    public_metadata, serve, unrouted,
};
use ident_oidc_provider::{ErrorKind, IssuerUrl, MAX_BODY, MAX_TARGET, MAX_TOKEN_SECS, Provider};
use ident_testkit::seeded;

const ID: &str = "https://id.example.org";

fn moved(entries: &[RingEntry], seed: u64) -> Result<Script, String> {
    let head = ok(Ring::new(1, entries.to_vec()))?.head_row();
    Ok(Script::Hook(Box::new(move |store: &mut Object0| {
        let row = row_of(store, &head_key())?;
        let effect = Effect::<ProviderKey, Vec<u8>>::updated(
            &mut seeded(seed),
            head_key(),
            &row,
            head,
            None,
        );
        ok(ok(store.apply(&effect, at(T0)))?)?;
        Ok(())
    })))
}

fn deployment() -> Result<Deployment, String> {
    Ok(Deployment::new(
        address(ID)?,
        provider()?.lifetimes(),
        pages::none()?,
    ))
}

fn made(mem: &Mem) -> Result<Provider, String> {
    let ring = ok(block_on(Ring::read(mem, mem.clock()))?)?.ok_or("no ring")?;
    let provider = ok(Provider::new(
        ok(IssuerUrl::parse(ID))?,
        provider()?.lifetimes(),
        ok(ring.signing_keys())?,
    ))?;
    ok(ok(provider.with_end_session())?.with_backchannel_logout())
}

fn get(path: &str) -> Result<Request<Vec<u8>>, String> {
    request("GET", &format!("{ID}{path}"), &[])
}

fn send(rig: &Rig, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
    undressed(block_on(serve(
        &rig.mem,
        &rig.core,
        &deployment()?,
        request,
    ))?)
}

fn text(response: &Response<Vec<u8>>) -> String {
    String::from_utf8_lossy(response.body()).into_owned()
}

#[test]
fn a_provider_route_is_answered_over_the_ring_read_in_the_request() -> Check {
    let rig = with_ring(&full()?)?;
    let own_made = made(&rig.mem)?;
    rig.mem.forget();
    let got = send(&rig, get("/.well-known/openid-configuration")?)?;
    let want = public_metadata(&own_made, &get("/.well-known/openid-configuration")?);
    assert_eq!(shape(&got), shape(&want));
    assert_eq!(got.status().as_u16(), 200);
    assert!(
        text(&got).contains(r#""issuer":"https://id.example.org""#),
        "{}",
        text(&got)
    );
    let other = public_metadata(&rig.provider, &get("/.well-known/openid-configuration")?);
    assert_ne!(shape(&got), shape(&other));
    assert_eq!(rig.mem.calls(), loads(2));

    rig.mem.forget();
    let server = send(&rig, get("/.well-known/oauth-authorization-server")?)?;
    assert_eq!(shape(&server), shape(&want));
    assert_eq!(rig.mem.calls(), loads(2));

    rig.mem.forget();
    let first = send(&rig, get("/jwks.json")?)?;
    assert_eq!(rig.mem.calls(), loads(2));
    assert_eq!(
        shape(&first),
        shape(&public_metadata(&own_made, &get("/jwks.json")?))
    );
    assert_eq!(first.status().as_u16(), 200);

    let ring = ok(block_on(Ring::read(&rig.mem, rig.mem.clock()))?)?.ok_or("no ring")?;
    let change = ok(ring.change(vec![es(2)?], &[], &mut seeded(10)))?;
    ok(ok(rig.mem.store.borrow_mut().apply(&change, at(T0)))?)?;
    let after = made(&rig.mem)?;
    rig.mem.forget();
    let next = send(&rig, get("/jwks.json")?)?;
    assert_eq!(
        shape(&next),
        shape(&public_metadata(&after, &get("/jwks.json")?))
    );
    assert_ne!(shape(&next), shape(&first));
    Ok(())
}

#[test]
fn a_request_that_needs_no_key_is_answered_before_the_ring_is_read() -> Check {
    let rig = Rig::new()?;
    rig.mem.forget();
    let long = format!("/authorize?state={}", "a".repeat(MAX_TARGET));
    let mut large = request("POST", &format!("{ID}/token"), &[])?;
    *large.body_mut() = vec![b'a'; MAX_BODY + 1];
    for (request, status) in [
        (get("/nope")?, 404),
        (request("PUT", &format!("{ID}/token"), &[])?, 404),
        (large, 413),
        (get(&long)?, 414),
    ] {
        let got = send(&rig, request)?;
        assert_eq!((got.status().as_u16(), got.body().len()), (status, 0));
    }
    let mut script = get("/authorize")?;
    for (name, value) in [("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "cors")] {
        let value = HeaderValue::from_static(value);
        script.headers_mut().insert(name, value);
    }
    assert_eq!(send(&rig, script)?.status().as_u16(), 403);
    assert_eq!(rig.mem.calls(), []);
    assert_eq!(rig.mem.asked.borrow().len(), 0);
    Ok(())
}

#[test]
fn no_ring_answers_unavailable_and_a_moved_head_is_read_again() -> Check {
    let jwks = || get("/jwks.json");

    let none = Rig::new()?;
    none.mem.forget();
    assert_eq!(shape(&send(&none, jwks()?)?), bare(503));
    assert_eq!(none.mem.calls(), loads(1));

    let (e1, a) = (es(1)?, access()?);
    let short = with_ring(&[e1, a])?;
    short.mem.forget();
    assert_eq!(shape(&send(&short, jwks()?)?), bare(503));
    assert_eq!(short.mem.calls(), loads(2));

    let ring = full()?;
    let once = with_ring(&ring)?;
    once.mem.forget();
    once.mem.script(1, moved(&ring, 900)?);
    let got = send(&once, jwks()?)?;
    assert_eq!(once.mem.calls(), loads(4));
    assert_eq!(got.status().as_u16(), 200);
    let want = public_metadata(&made(&once.mem)?, &jwks()?);
    assert_eq!(shape(&got), shape(&want));

    let twice = with_ring(&ring)?;
    twice.mem.forget();
    twice.mem.script(1, moved(&ring, 900)?);
    twice.mem.script(3, moved(&ring, 901)?);
    assert_eq!(shape(&send(&twice, jwks()?)?), bare(503));
    assert_eq!(twice.mem.calls(), loads(4));

    let failed = with_ring(&ring)?;
    failed.mem.forget();
    failed.mem.script(0, Script::Fail(RpcError::Store));
    assert_eq!(shape(&send(&failed, jwks()?)?), bare(503));
    assert_eq!(failed.mem.calls(), loads(3));
    Ok(())
}

#[test]
fn a_request_no_entry_serves_is_refused_by_its_kind() -> Check {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    let put = request("PUT", &format!("{ID}{RESUME_PATH}"), &[])?;
    let want = unrouted(&Method::PUT, RESUME_PATH).ok_or("unrouted answers no 405")?;
    let got = send(&rig, put)?;
    assert_eq!(shape(&got), shape(&want));
    assert_eq!(got.status().as_u16(), 405);
    assert_eq!(
        got.headers().get("allow").map(HeaderValue::as_bytes),
        Some(b"POST".as_slice())
    );

    let path = format!("{API_PREFIX}/nope");
    let want = unrouted(&Method::GET, &path).ok_or("unrouted answers no 404")?;
    let got = send(&rig, get(&path)?)?;
    assert_eq!(shape(&got), shape(&want));
    assert_eq!(got.status().as_u16(), 404);
    assert!(text(&got).contains("missing"), "{}", text(&got));

    assert_eq!(shape(&send(&rig, get("/login")?)?), bare(501));
    assert_eq!(rig.mem.calls(), Vec::new());
    Ok(())
}

#[test]
fn the_default_token_lifetimes() -> Check {
    let held = ok(default_lifetimes().build())?;
    assert_eq!(held.code(), 60);
    assert_eq!(held.access_token(), 600);
    assert_eq!(held.id_token(), 600);
    assert_eq!(held.ticket(), 600);
    assert_eq!(held.refresh(), 2_592_000);
    assert_eq!(held.machine_token(), 300);
    assert_eq!(held.device_code(), 600);

    let own = ok(default_lifetimes().access_token(300).build())?;
    assert_eq!((own.access_token(), own.id_token()), (300, 600));
    for (secs, want) in [
        (0, ErrorKind::Malformed),
        (MAX_TOKEN_SECS + 1, ErrorKind::TooLarge),
    ] {
        let refused = default_lifetimes().access_token(secs).build();
        assert_eq!(refused.map_err(|error| error.kind()), Err(want));
    }
    Ok(())
}
