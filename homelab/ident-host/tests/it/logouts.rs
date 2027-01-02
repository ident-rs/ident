use crate::common;
use crate::token::{Site, registered};

use common::passkey::login;
use common::site::json;
use common::{Check, Script, Shape, address, at, block_on, ok, pages, provider, request, shape};
use http::Request;
use ident_accounts::BrowserToken;
use ident_base::b64url_decode;
use ident_host::{
    Counter, Deployment, Halt, LOGOUT_AGAIN_SECS, LOGOUT_SECS, RpcError, SignIn, Tried,
    UNTOLD_SECS, run_notice, tell_applications,
};
use ident_jose::{AnyVerifyKey, JwkEntry, JwkSet, Jws};
use ident_oidc_provider::{BackchannelLogout, Ended, Sid, TokenAlg};
use ident_testkit::seeded;
use serde::Deserialize;

const ID: &str = "https://example.org";
pub(crate) const OUTSIDE: &str = "https://files.example/bye";

#[derive(Deserialize)]
pub(crate) struct Claims {
    pub(crate) iss: String,
    pub(crate) aud: String,
    pub(crate) sub: String,
    pub(crate) sid: Option<String>,
    iat: u64,
    exp: u64,
    jti: String,
    nonce: Option<String>,
}

pub(crate) fn deployment() -> Result<Deployment, String> {
    let (address, pages) = (address(ID)?, pages::none()?);
    Ok(Deployment::new(address, provider()?.lifetimes(), pages))
}

pub(crate) fn reached(uri: &str, required: bool) -> Result<Site, String> {
    let mut site = Site::new()?;
    let told = ok(BackchannelLogout::new(uri, required))?;
    let files = registered(&mut site.rig, "files", TokenAlg::Es256, Some(told), 33)?;
    site.clients.push(files);
    let code = site.code("files")?;
    let redeemed = site.redeem("files", &code)?;
    let got = site.answered(&redeemed)?;
    assert_eq!(got.status().as_u16(), 200);
    site.rig.mem.post.open(&[1]);
    site.rig.mem.counted.take();
    Ok(site)
}

fn told(site: &Site, ended: Ended, after: SignIn) -> Result<Vec<Vec<u8>>, String> {
    site.rig.mem.seed.set(site.seed());
    let (shell, deployment) = (site.shell(), deployment()?);
    let asked = tell_applications(&shell, &deployment, &site.account, ended, after);
    let count = ok(block_on(asked)?)?;
    let queued = site.rig.mem.post.notices.take();
    assert_eq!(queued.len(), count);
    Ok(queued)
}

fn tried(site: &Site, sealed: &[u8], attempts: u32) -> Result<Tried, String> {
    site.rig.mem.seed.set(site.seed());
    block_on(run_notice(&site.shell(), &deployment()?, sealed, attempts))
}

pub(crate) fn sent(site: &Site) -> Result<(String, Claims), String> {
    let (uri, media, form) = site
        .rig
        .mem
        .post
        .told
        .borrow_mut()
        .pop()
        .ok_or("not sent")?;
    assert_eq!(media, "application/x-www-form-urlencoded");
    let token = form.strip_prefix("logout_token=").ok_or("another form")?;
    let got = site.send(
        &request("GET", &format!("{ID}/jwks.json"), &[])?,
        site.seed(),
    )?;
    let keys = ok(JwkSet::decode_public(got.body()))?;
    let jws = ok(Jws::parse(token))?;
    let [kid] = jws.kids() else {
        return Err("no key is named".to_owned());
    };
    let Some(JwkEntry::Public(jwk)) = keys.find(kid) else {
        return Err("the key is not published".to_owned());
    };
    ok(jws.verify_any(&ok(AnyVerifyKey::from_jwk(jwk))?))?;
    let payload = token.split('.').nth(1).ok_or("no payload")?;
    let claims = ok(serde_json::from_slice(&ok(b64url_decode(payload))?))?;
    Ok((uri, claims))
}

fn untold(site: &Site) -> Result<Shape, String> {
    let (mem, core, now) = (&site.rig.mem, &site.rig.core, site.rig.mem.now.get());
    let browser = BrowserToken::generate(&mut seeded(7));
    let mut device = site.device.borrow_mut();
    let seed = ok(u8::try_from(100 + site.seed() % 150))?;
    let live = login(mem, core, &browser, &mut device, &site.account, seed, now)?;
    let cookie = site.rig.session_cookie(live.token());
    let asked: Request<_> = request("GET", &format!("{ID}/api/v1/admin/untold"), &[cookie])?;
    Ok(shape(&site.send(&asked, site.seed())?))
}

fn listed(site: &Site, at: u64, why: &str) -> Shape {
    json(format!(
        r#"{{"untold":[{{"client_id":"files","account":"{}","at":{at},"why":"{why}"}}]}}"#,
        site.account
    ))
}

#[test]
fn each_application_gets_a_signed_token_of_its_own_for_what_ended() -> Check {
    let site = reached(OUTSIDE, true)?;
    let sid = site.live.context().session().to_string();
    let one = told(&site, Ended::Session(ok(Sid::parse(&sid))?), SignIn::Open)?;
    assert_eq!(one.len(), 1);
    let all = told(&site, Ended::All, SignIn::Open)?;
    assert_eq!(
        all.len(),
        2,
        "one by the person's name and one by the session"
    );
    for sealed in one.iter().chain(&all) {
        for shown in ["files", site.account.to_string().as_str()] {
            let found = sealed.windows(shown.len()).any(|w| w == shown.as_bytes());
            assert!(!found, "{shown} is in clear");
        }
    }

    site.rig.mem.post.hears.set(Some(200));
    let now = site.rig.mem.now.get();
    let mut ids = Vec::new();
    let mut named = Vec::new();
    for sealed in one.iter().chain(&all) {
        assert_eq!(tried(&site, sealed, 1)?, Tried::Done);
        let (uri, claims) = sent(&site)?;
        assert_eq!(uri, OUTSIDE);
        assert_eq!((claims.iss.as_str(), claims.aud.as_str()), (ID, "files"));
        assert_eq!(claims.sub, site.account.to_string());
        assert_eq!((claims.iat, claims.exp > now), (now, true));
        assert_eq!(claims.nonce, None);
        ids.push(claims.jti);
        named.push(claims.sid);
    }
    assert_eq!(
        named
            .iter()
            .filter(|held| **held == Some(sid.clone()))
            .count(),
        2
    );
    assert_eq!(named.iter().filter(|held| held.is_none()).count(), 1);
    ids.sort();
    ids.dedup();
    assert_eq!(ids.len(), 3);
    assert_eq!(untold(&site)?, json(r#"{"untold":[]}"#.to_owned()));
    Ok(())
}

#[test]
fn a_notice_is_tried_again_until_its_time_is_over_and_then_written_down() -> Check {
    for (ended, after, within) in [
        (true, SignIn::Shut, LOGOUT_SECS),
        (true, SignIn::Open, LOGOUT_AGAIN_SECS),
        (false, SignIn::Open, LOGOUT_SECS),
    ] {
        let site = reached(OUTSIDE, true)?;
        let sid = site.live.context().session().to_string();
        let ended = if ended {
            Ended::All
        } else {
            Ended::Session(ok(Sid::parse(&sid))?)
        };
        let queued = told(&site, ended, after)?;
        let mem = &site.rig.mem;
        let start = mem.now.get();
        let mut sealed = None;
        for one in queued {
            tried(&site, &one, 1)?;
            if sent(&site)?.1.sid.is_none()
                == (within == LOGOUT_AGAIN_SECS || after == SignIn::Shut)
            {
                sealed = Some(one);
            }
        }
        let sealed = sealed.ok_or("no such notice")?;
        let mut last = start;
        for attempts in 1.. {
            mem.post.hears.set((attempts % 2 == 0).then_some(503));
            match tried(&site, &sealed, attempts)? {
                Tried::Again(wait) => mem.now.set(mem.now.get() + u64::from(wait)),
                Tried::Done => break,
            }
            let (_, claims) = sent(&site)?;
            assert_eq!(claims.iat, last, "a token made for this try");
            last = mem.now.get();
        }
        assert!(
            last > start + within / 2 && last <= start + within,
            "{last}"
        );
        let counted = mem.counted.take();
        assert!(counted.contains(&Counter::LogoutUnreached));
        assert_eq!(untold(&site)?, listed(&site, last, "unreached"));
        mem.now.set(last + UNTOLD_SECS);
        assert!(
            !mem.store
                .borrow()
                .contents(at(last + UNTOLD_SECS))
                .contains_key(&ident_host::ProviderKey::Untold)
        );
    }
    Ok(())
}

#[test]
fn a_refusal_is_final_and_one_that_asks_for_a_session_is_no_alarm() -> Check {
    let site = reached(OUTSIDE, true)?;
    let mem = &site.rig.mem;
    mem.post.hears.set(Some(400));
    let queued = told(&site, Ended::All, SignIn::Shut)?;
    let mut kept = 0;
    for sealed in &queued {
        mem.counted.take();
        assert_eq!(tried(&site, sealed, 1)?, Tried::Done);
        let alarm = mem.counted.take().contains(&Counter::LogoutRefused);
        assert_eq!(alarm, sent(&site)?.1.sid.is_some());
        kept += usize::from(alarm);
    }
    assert_eq!(kept, 1);
    assert_eq!(untold(&site)?, listed(&site, mem.now.get(), "refused"));

    let site = reached(OUTSIDE, false)?;
    let mem = &site.rig.mem;
    mem.post.hears.set(Some(400));
    let queued = told(&site, Ended::All, SignIn::Shut)?;
    let [sealed] = &queued[..] else {
        return Err(format!("{} notices", queued.len()));
    };
    assert_eq!(tried(&site, sealed, 1)?, Tried::Done);
    assert_eq!(sent(&site)?.1.sid, None);
    assert_eq!(untold(&site)?, listed(&site, mem.now.get(), "refused"));
    Ok(())
}

#[test]
fn a_notice_to_the_deployment_itself_is_never_sent() -> Check {
    let site = reached("https://EXAMPLE.org:8443/bye", false)?;
    site.rig.mem.post.hears.set(Some(200));
    for sealed in told(&site, Ended::All, SignIn::Shut)? {
        assert_eq!(tried(&site, &sealed, 1)?, Tried::Again(30));
    }
    assert!(site.rig.mem.post.told.borrow().is_empty());
    Ok(())
}

#[test]
fn an_application_that_an_older_release_opened_to_everybody_is_still_told() -> Check {
    let site = reached(OUTSIDE, false)?;
    let before = told(&site, Ended::All, SignIn::Shut)?.len();
    common::open_client(&site.rig.mem, "files")?;
    assert_eq!(told(&site, Ended::All, SignIn::Shut)?.len(), before);
    Ok(())
}

#[test]
fn a_notice_not_sealed_so_is_dropped_and_one_delivered_days_late_is_listed_unsent() -> Check {
    let site = reached(OUTSIDE, true)?;
    let mem = &site.rig.mem;
    let queued = told(&site, Ended::All, SignIn::Shut)?;
    let sealed = queued.first().ok_or("no notice")?;
    let mut bent = sealed.clone();
    if let Some(byte) = bent.last_mut() {
        *byte ^= 1;
    }
    mem.counted.take();
    for bytes in [&bent[..], &[]] {
        assert_eq!(tried(&site, bytes, 1)?, Tried::Done);
        assert_eq!(mem.counted.take(), [Counter::LogoutUnopenable]);
    }
    mem.now.set(mem.now.get() + 3 * 86_400);
    assert_eq!(tried(&site, sealed, 1)?, Tried::Done);
    assert_eq!(mem.counted.take(), [Counter::LogoutUnreached]);
    assert!(mem.post.told.borrow().is_empty());
    assert_eq!(untold(&site)?, listed(&site, mem.now.get(), "unreached"));
    Ok(())
}

#[test]
fn what_is_not_queued_or_written_down_is_asked_again() -> Check {
    let site = reached(OUTSIDE, true)?;
    let mem = &site.rig.mem;
    let queued = told(&site, Ended::All, SignIn::Shut)?;
    mem.post.takes.set(false);
    let (shell, deployment) = (site.shell(), deployment()?);
    let ask = || {
        let (shut, all) = (SignIn::Shut, Ended::All);
        block_on(tell_applications(
            &shell,
            &deployment,
            &site.account,
            all,
            shut,
        ))
    };
    assert!(matches!(ask()?, Err(Halt::Unsent)));
    mem.forget();
    mem.script(0, Script::Fail(RpcError::Store));
    assert!(matches!(ask()?, Err(Halt::Undecided)));
    mem.stuck.borrow_mut().clear();

    mem.now.set(mem.now.get() + LOGOUT_SECS + 1);
    mem.forget();
    mem.script(0, Script::Fail(RpcError::Store));
    let sealed = queued.first().ok_or("no notice")?;
    assert_eq!(tried(&site, sealed, 13)?, Tried::Again(900));
    mem.stuck.borrow_mut().clear();
    assert_eq!(tried(&site, sealed, 14)?, Tried::Done);
    assert_eq!(untold(&site)?, listed(&site, mem.now.get(), "unreached"));
    Ok(())
}

#[test]
fn a_multi_app_logout_retries_transient_errors_until_recovery() -> Check {
    let mut site = reached("https://files.example/bye", false)?;
    let notes_uri = "https://notes.example/bye";
    let notes = registered(
        &mut site.rig,
        "notes",
        TokenAlg::Es256,
        Some(ok(BackchannelLogout::new(notes_uri, false))?),
        34,
    )?;
    site.clients.push(notes);
    let code = site.code("notes")?;
    let redeemed = site.redeem("notes", &code)?;
    assert_eq!(site.answered(&redeemed)?.status().as_u16(), 200);
    site.rig.mem.counted.take();

    let queued = told(&site, Ended::All, SignIn::Shut)?;
    assert_eq!(queued.len(), 2);

    // Identify which sealed notice belongs to files vs notes on attempt 1:
    // files returns 204 immediately (Done); notes sees transient 429 (Again(30)).
    let mem = &site.rig.mem;
    let mut pending_notes = None;
    for sealed in queued {
        mem.post.hears.set(Some(503));
        assert_eq!(tried(&site, &sealed, 1)?, Tried::Again(30));
        let (uri, _) = sent(&site)?;
        if uri == notes_uri {
            pending_notes = Some(sealed);
        } else {
            mem.post.hears.set(Some(204));
            assert_eq!(tried(&site, &sealed, 2)?, Tried::Done);
            let (ok_uri, _) = sent(&site)?;
            assert_eq!(ok_uri, "https://files.example/bye");
        }
    }
    let notes_sealed = pending_notes.ok_or("missing notes notice")?;

    // Drive notes through transient 429, 500, 502, 503, and network outage (None)
    // verifying exponential backoff and fresh jti/iat on every retry.
    let mut jtis = Vec::new();
    for (idx, (status, expected_wait)) in [
        (Some(429), 30),
        (Some(500), 60),
        (Some(502), 120),
        (Some(503), 240),
        (None, 480),
    ]
    .into_iter()
    .enumerate()
    {
        let attempt = ok(u32::try_from(idx + 1))?;
        let before = mem.now.get();
        mem.post.hears.set(status);
        assert_eq!(
            tried(&site, &notes_sealed, attempt)?,
            Tried::Again(expected_wait)
        );
        let (uri, claims) = sent(&site)?;
        assert_eq!(uri, notes_uri);
        assert_eq!(claims.iat, before);
        jtis.push(claims.jti);
        mem.now.set(before + u64::from(expected_wait));
    }

    // Recovery on attempt 6 with 204 completes cleanly and leaves untold empty.
    mem.post.hears.set(Some(204));
    assert_eq!(tried(&site, &notes_sealed, 6)?, Tried::Done);
    let (uri, final_claims) = sent(&site)?;
    assert_eq!(uri, notes_uri);
    jtis.push(final_claims.jti);
    let total = jtis.len();
    jtis.sort();
    jtis.dedup();
    assert_eq!(jtis.len(), total, "every retry mints a fresh jti");
    assert_eq!(untold(&site)?, json(r#"{"untold":[]}"#.to_owned()));
    Ok(())
}
