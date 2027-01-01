use http::{Request, Response, StatusCode};
use ident_accounts::{
    Core, Refusal, SESSION_COOKIE, Session, SessionId, SessionInfo, SessionToken, Step, Visit,
};
use ident_base::UnixTime;
use ident_webauthn_rp::AuthenticationResponse;

use crate::authorize::{bare, lines, unavailable};
use crate::ended::{Cookie, Ended};
use crate::login::entered;
use crate::posted::Posted;
use crate::problem::{refused, refusing};
use crate::services::beside;
use crate::start::{known, offered};
use crate::{CookieName, ProblemType, SetCookie, Shell, api, cookie, ended, groups, layer, rpc};

pub(crate) fn held(request: &Request<Vec<u8>>) -> Option<SessionToken> {
    SessionToken::parse(cookie::one(lines(request), SESSION_COOKIE)?).ok()
}

async fn live<S: Shell>(
    shell: &S,
    core: &Core,
    token: &SessionToken,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Session, Response<Vec<u8>>> {
    match rpc::visit(shell, core, token, now, e).await {
        Ok(Visit::Session(live)) => Ok(live),
        Ok(Visit::Anonymous) => Err(refused(ProblemType::Anonymous)),
        Ok(_) => Err(unavailable()),
        Err(halt) => Err(halt.answer()),
    }
}

pub(crate) async fn holder<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Session, Response<Vec<u8>>> {
    match held(request) {
        Some(token) => live(shell, core, &token, now, e).await,
        None => Err(refused(ProblemType::Anonymous)),
    }
}

pub(crate) fn cleared(response: Response<Vec<u8>>) -> Response<Vec<u8>> {
    cookie::onto(response, [SetCookie::clear(CookieName::Session)], true)
}

fn gone(ended: Ended) -> Response<Vec<u8>> {
    let response = bare(StatusCode::NO_CONTENT, true);
    match ended::cookie(ended) {
        Cookie::Clear => cleared(response),
        Cookie::Keep => response,
    }
}

pub(crate) async fn run<S: Shell, T: 'static>(
    shell: &S,
    step: Step<Result<T, Refusal>>,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<T, Response<Vec<u8>>> {
    match rpc::operate(shell, step, now, e).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(refusal)) => Err(refusing(refusal)),
        Err(halt) => Err(halt.answer()),
    }
}

pub(crate) async fn asked<S: Shell, T: 'static>(
    shell: &S,
    request: &Request<Vec<u8>>,
    step: impl FnOnce(&SessionToken, UnixTime) -> Step<Result<T, Refusal>>,
) -> Result<T, Response<Vec<u8>>> {
    let Some(token) = held(request) else {
        return Err(refused(ProblemType::Anonymous));
    };
    let now = shell.now();
    run(shell, step(&token, now), now, &mut shell.entropy()).await
}

pub(crate) async fn logout<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    if !layer::empty(posted.body()) {
        return refused(ProblemType::Malformed);
    }
    let Some(token) = held(posted.request()) else {
        return gone(Ended::Held);
    };
    let now = shell.now();
    let step = core.logout(&token, now);
    match run(shell, step, now, &mut shell.entropy()).await {
        Ok(()) => gone(Ended::Held),
        Err(answer) => answer,
    }
}

pub(crate) async fn session_revoke<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let named = posted.request().uri().path().rsplit('/').next();
    let Some(id) = named.and_then(|text| SessionId::parse(text).ok()) else {
        return refused(ProblemType::Malformed);
    };
    let Some(token) = held(posted.request()) else {
        return refused(ProblemType::Anonymous);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let own = match live(shell, core, &token, now, &mut e).await {
        Ok(session) => session.id() == &id,
        Err(answer) => return answer,
    };
    match run(shell, core.session_revoke(&token, &id, now), now, &mut e).await {
        Ok(()) => gone(Ended::Named { held: own }),
        Err(answer) => answer,
    }
}

pub(crate) async fn sessions_end<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let step = |token: &SessionToken, now| core.sessions_end(token, now);
    match asked(shell, posted.request(), step).await {
        Ok(()) => gone(Ended::Held),
        Err(answer) => answer,
    }
}

pub(crate) async fn account<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let step = |token: &SessionToken, now| core.overview(token, now);
    let read = beside(asked(shell, request, step), groups::regroup(shell)).await;
    match read.map(|(view, regroup)| groups::as_of(view, regroup.as_ref())) {
        Ok(view) => offered(
            api::Account::of(&view).and_then(|body| serde_json::to_vec(&body).ok()),
            None,
        ),
        Err(answer) => answer,
    }
}

pub(crate) async fn sessions<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let Some(token) = held(request) else {
        return refused(ProblemType::Anonymous);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let list = match run(shell, core.sessions(&token, now), now, &mut e).await {
        Ok(list) => list,
        Err(answer) => return answer,
    };
    let seen = list.iter().map(SessionInfo::last_seen).fold(now, Ord::min);
    match live(shell, core, &token, seen, &mut e).await {
        Ok(own) => offered(
            api::Sessions::of(&list, Some(own.id()))
                .and_then(|body| serde_json::to_vec(&body).ok()),
            None,
        ),
        Err(answer) => answer,
    }
}

pub(crate) async fn step_up<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Ok(response) = serde_json::from_slice::<AuthenticationResponse>(posted.body()) else {
        return refused(ProblemType::Malformed);
    };
    let Some(browser) = known(posted.request()) else {
        return refused(ProblemType::Rejected);
    };
    let Some(token) = held(posted.request()) else {
        return refused(ProblemType::Anonymous);
    };
    let now = shell.now();
    let step = core.step_up_passkey(&token, response, &browser, now);
    match run(shell, step, now, &mut shell.entropy()).await {
        Ok(logged) => entered(&logged, now, None),
        Err(answer) => answer,
    }
}
