use http::header::{CACHE_CONTROL, COOKIE, LOCATION};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use ident_accounts::{BrowserToken, Core, Visit};
use ident_base::{BrowserBinding, Secret, UnixTime};
use ident_oidc_provider::{
    AuthnClaim, Browser, Form, MAX_TARGET, NeedLogin, Outcome, Provider, Route, Step,
};

use crate::client::Clients;
use crate::consents::{address, closed};
use crate::jar::{Carry, carry};
use crate::start::{known, minted};
use crate::token::subject;
use crate::visit::{Given, Seen, give};
use crate::{Cause, Deployment, Shell, again, cookie, rpc, sessions};

pub(crate) fn bare(status: StatusCode, no_store: bool) -> Response<Vec<u8>> {
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    if no_store {
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

pub(crate) fn unsupported() -> Response<Vec<u8>> {
    bare(StatusCode::NOT_IMPLEMENTED, true)
}

#[track_caller]
pub(crate) fn unavailable() -> Response<Vec<u8>> {
    let mut response = bare(StatusCode::SERVICE_UNAVAILABLE, true);
    response.extensions_mut().insert(Cause::here());
    response
}

pub(crate) fn login(need: &NeedLogin) -> String {
    format!("/login#ticket={}", need.ticket().as_str())
}

fn sent(to: String) -> Response<Vec<u8>> {
    onward(StatusCode::FOUND, to)
}

pub(crate) fn moved(to: String) -> Response<Vec<u8>> {
    onward(StatusCode::SEE_OTHER, to)
}

fn onward(status: StatusCode, to: String) -> Response<Vec<u8>> {
    match HeaderValue::try_from(to) {
        Ok(location) => {
            let mut response = bare(status, true);
            response.headers_mut().insert(LOCATION, location);
            response
        }
        Err(_) => unavailable(),
    }
}

pub(crate) fn lines(request: &Request<Vec<u8>>) -> impl Iterator<Item = &[u8]> {
    request
        .headers()
        .get_all(COOKIE)
        .iter()
        .map(HeaderValue::as_bytes)
}

fn greeted(response: Response<Vec<u8>>, fresh: Option<&BrowserToken>) -> Response<Vec<u8>> {
    let no_store = response.headers().contains_key(CACHE_CONTROL)
        && response
            .headers()
            .get_all(CACHE_CONTROL)
            .iter()
            .all(|line| line.as_bytes() == b"no-store");
    match (carry(fresh.is_some(), no_store), fresh) {
        (Carry::Nothing, _) => response,
        (Carry::Cookie, Some(token)) => cookie::onto(response, [minted(token)], false),
        _ => unavailable(),
    }
}

pub(crate) fn unbound() -> BrowserBinding {
    BrowserBinding::from(&Secret::new([0; 32]))
}

fn page(provider: &Provider, now: UnixTime) -> Response<Vec<u8>> {
    let nobody = Browser::new(unbound(), None);
    match provider.authorize(&Request::new(Vec::new()), &nobody, now) {
        Step::Done(Outcome::Respond(response)) => response,
        _ => unsupported(),
    }
}

fn sent_back(provider: &Provider, request: &Request<Vec<u8>>, now: UnixTime) -> Response<Vec<u8>> {
    let target = Form::parse(request.body())
        .ok()
        .and_then(|_| again::target(request.uri().path(), request.body(), MAX_TARGET));
    match target.map(HeaderValue::try_from) {
        Some(Ok(location)) => {
            let mut response = bare(StatusCode::SEE_OTHER, true);
            response.headers_mut().insert(LOCATION, location);
            response
        }
        _ => page(provider, now),
    }
}

pub async fn authorize<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    provider: &Provider,
    request: Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    if !matches!(provider.route(&request), Route::Authorize) {
        return bare(StatusCode::NOT_FOUND, false);
    }
    let now = shell.now();
    let held = known(&request);
    if held.is_none() && request.method() == Method::POST {
        return sent_back(provider, &request, now);
    }
    let mut e = shell.entropy();
    let (token, minted) = match held {
        Some(token) => (token, false),
        None => (BrowserToken::generate(&mut e), true),
    };
    let response = match claimed(shell, core, &request, now, &mut e).await {
        Ok(claim) => {
            let browser = Browser::new(token.binding(), claim);
            let step = provider.authorize(&request, &browser, now);
            answer(shell, core, &deployment.clients, step, e, now).await
        }
        Err(answer) => answer,
    };
    greeted(response, minted.then_some(&token))
}

pub(crate) async fn claimed<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Option<AuthnClaim>, Response<Vec<u8>>> {
    let (seen, held) = match sessions::held(request) {
        None => (Seen::Absent, None),
        Some(session) => match rpc::visit(shell, core, &session, now, e).await {
            Ok(Visit::Session(live)) => {
                let claim = live.context().claim().ok();
                (
                    Seen::Session {
                        claimed: claim.is_some(),
                    },
                    claim,
                )
            }
            Ok(Visit::Anonymous) => (Seen::Anonymous, None),
            Ok(Visit::Busy) => (Seen::Busy, None),
            Ok(_) => (Seen::Unknown, None),
            Err(_) => (Seen::Failed, None),
        },
    };
    match (give(seen), held) {
        (Given::Claim, Some(claim)) => Ok(Some(claim)),
        (Given::Nothing, _) => Ok(None),
        _ => Err(unavailable()),
    }
}

async fn answer<S: Shell>(
    shell: &S,
    core: &Core,
    clients: &Clients,
    mut step: Step,
    mut e: S::Entropy,
    now: UnixTime,
) -> Response<Vec<u8>> {
    loop {
        step = match step {
            Step::Load(load) => match rpc::entry_load(shell, load.keys(), now).await {
                Ok(rows) => load.resume(rows, &mut e),
                Err(failed) => return rpc::lost_to(&failed),
            },
            Step::Commit(commit) => match rpc::provider_apply(shell, commit.effect(), now).await {
                Ok(result) => commit.resume(result),
                Err(failed) => return rpc::lost_to(&failed),
            },
            Step::Subject(wait) => match subject(shell, core, wait, now, &mut e).await {
                Some(next) => next,
                None => return unavailable(),
            },
            Step::Done(Outcome::Respond(response)) => return response,
            Step::Done(Outcome::NeedLogin(need)) => {
                return sent(login(&need));
            }
            Step::Done(Outcome::NeedConsent(need)) => {
                return sent(address(shell, clients, &need).await);
            }
            Step::Done(Outcome::Closed(who)) => return sent(closed(&who)),
            _ => return unsupported(),
        };
    }
}

#[cfg(test)]
mod tests {
    use http::header::{CACHE_CONTROL, SET_COOKIE};
    use http::{HeaderValue, Response, StatusCode};
    use ident_accounts::BrowserToken;
    use ident_testkit::seeded;

    use super::greeted;

    fn page(lines: &[&'static str]) -> Response<Vec<u8>> {
        let mut response = Response::new(b"page".to_vec());
        for &line in lines {
            response
                .headers_mut()
                .append(CACHE_CONTROL, HeaderValue::from_static(line));
        }
        response
    }

    #[test]
    fn a_fresh_cookie_never_rides_an_answer_a_cache_may_store() {
        let token = BrowserToken::generate(&mut seeded(3));
        let line = format!(
            "__Host-ident-browser={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=34560000",
            token.display()
        );
        let got = greeted(page(&["no-store"]), Some(&token));
        assert_eq!(got.status(), StatusCode::OK);
        assert_eq!(got.body(), b"page");
        assert_eq!(got.headers().len(), 2);
        assert_eq!(
            got.headers().get(CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert_eq!(
            got.headers().get(SET_COOKIE).map(HeaderValue::as_bytes),
            Some(line.as_bytes())
        );
        let none = greeted(page(&["no-store"]), None);
        assert_eq!(none.headers().get(SET_COOKIE), None);
        assert_eq!(none.headers().len(), 1);
        assert_eq!(none.body(), b"page");
        let cached: [&[&'static str]; 4] = [
            &[],
            &["public, max-age=300"],
            &["no-store", "public"],
            &["no-store, public"],
        ];
        for lines in cached {
            let refused = greeted(page(lines), Some(&token));
            assert_eq!(
                refused.status(),
                StatusCode::SERVICE_UNAVAILABLE,
                "{lines:?}"
            );
            assert!(refused.body().is_empty(), "{lines:?}");
            assert_eq!(refused.headers().len(), 1, "{lines:?}");
            assert_eq!(
                refused.headers().get(CACHE_CONTROL),
                Some(&HeaderValue::from_static("no-store")),
                "{lines:?}"
            );
            let kept = greeted(page(lines), None);
            assert_eq!(kept.status(), StatusCode::OK, "{lines:?}");
            assert_eq!(kept.body(), b"page", "{lines:?}");
            assert_eq!(kept.headers().len(), lines.len(), "{lines:?}");
            assert_eq!(kept.headers().get(SET_COOKIE), None, "{lines:?}");
        }
    }
}
