use http::header::LOCATION;
use http::{Method, Request, Response};
use ident_accounts::Core;
use ident_base::UnixTime;
use ident_oidc_provider::{
    AuthnClaim, Browser, EndSession, MAX_TARGET, NeedLogout, Outcome, Provider,
    Route as ProviderRoute, Step,
};

use crate::authorize::{claimed, moved, unavailable, unbound, unsupported};
use crate::consents::{called, spelt};
use crate::ended::{Next, Place, Said, next};
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::{cleared, held, run};
use crate::start::offered;
use crate::told::{Told, told};
use crate::{Page, ProblemType, Shell, again, api, rpc};

enum Reply {
    End(EndSession),
    Ask(NeedLogout),
    Refuse(Response<Vec<u8>>),
}

impl Reply {
    const fn said(&self) -> Said {
        match self {
            Self::End(_) => Said::End,
            Self::Ask(_) => Said::Ask,
            Self::Refuse(_) => Said::Refuse,
        }
    }
}

async fn reply<S: Shell>(
    shell: &S,
    provider: &Provider,
    request: &Request<Vec<u8>>,
    login: Option<AuthnClaim>,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Reply, Response<Vec<u8>>> {
    let browser = Browser::new(unbound(), login);
    let mut step = provider.end_session(request, &browser, now);
    loop {
        step = match step {
            Step::Load(load) => match rpc::provider_load(shell, load.keys(), now).await {
                Ok(rows) => load.resume(rows, e),
                Err(_) => return Err(unavailable()),
            },
            Step::Done(Outcome::EndSession(end)) => return Ok(Reply::End(end)),
            Step::Done(Outcome::NeedLogout(need)) => return Ok(Reply::Ask(need)),
            Step::Done(Outcome::Respond(response)) => return Ok(Reply::Refuse(response)),
            _ => return Err(unsupported()),
        };
    }
}

async fn ended<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
    end: EndSession,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Response<Vec<u8>>, Response<Vec<u8>>> {
    if let Some(token) = held(request) {
        run(shell, core.logout(&token, now), now, e).await?;
    }
    Ok(end.into_response())
}

fn address(need: &NeedLogout, request: &Request<Vec<u8>>) -> Option<String> {
    let form = if request.method() == Method::POST {
        request.body().as_slice()
    } else {
        request.uri().query().unwrap_or_default().as_bytes()
    };
    let target = again::target(request.uri().path(), form, MAX_TARGET)?;
    let fields = target.split_once('?').map_or("", |(_, fields)| fields);
    let mut to = format!("{}#request={}", Page::SignOut.path(), spelt(fields));
    if let Some(client) = need.client() {
        to.push_str("&client_id=");
        to.push_str(&spelt(client.as_str()));
        to.push_str(&called(need.client_name()));
    }
    Some(to)
}

pub(crate) async fn end_session<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let now = shell.now();
    let mut e = shell.entropy();
    let login = match claimed(shell, core, request, now, &mut e).await {
        Ok(login) => login,
        Err(answer) => return answer,
    };
    let reply = match reply(shell, provider, request, login, now, &mut e).await {
        Ok(reply) => reply,
        Err(answer) => return answer,
    };
    match (next(Place::Endpoint, reply.said()), reply) {
        (Next::End, Reply::End(end)) => match ended(shell, core, request, end, now, &mut e).await {
            Ok(response) if response.headers().contains_key(LOCATION) => cleared(response),
            Ok(_) => cleared(moved(format!("{}?out", Page::Login.path()))),
            Err(answer) => answer,
        },
        (Next::Ask, Reply::Ask(need)) => match address(&need, request) {
            Some(to) => moved(to),
            None => provider
                .respond(ProviderRoute::TargetTooLong)
                .unwrap_or_else(unsupported),
        },
        (Next::Refuse, Reply::Refuse(response)) => response,
        _ => unsupported(),
    }
}

fn answer_of(posted: &Posted) -> Option<(String, bool)> {
    let (fields, confirm) = body::<api::SignOut>(posted)?.read();
    (fields.len() <= MAX_TARGET).then_some((fields, confirm))
}

fn written(said: &api::SignedOut) -> Response<Vec<u8>> {
    offered(serde_json::to_vec(said).ok(), None)
}

pub(crate) async fn sign_out<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some((fields, confirm)) = answer_of(posted) else {
        return refused(ProblemType::Malformed);
    };
    if !confirm {
        return written(&api::SignedOut::kept());
    }
    let now = shell.now();
    let mut e = shell.entropy();
    let login = match claimed(shell, core, posted.request(), now, &mut e).await {
        Ok(login) => login,
        Err(answer) => return answer,
    };
    let mut again = Request::new(fields.into_bytes());
    *again.method_mut() = Method::POST;
    let reply = match reply(shell, provider, &again, login, now, &mut e).await {
        Ok(reply) => reply,
        Err(answer) => return answer,
    };
    let end = match (next(Place::Confirmed, reply.said()), reply) {
        (Next::End, Reply::End(end)) => end,
        (Next::End, Reply::Ask(need)) => need.confirmed(),
        (Next::Refuse, Reply::Refuse(response)) => {
            return match told(response.status().as_u16(), 0) {
                Told::Refused(kind) => refused(kind),
                Told::Go => unsupported(),
            };
        }
        _ => return unsupported(),
    };
    let response = match ended(shell, core, posted.request(), end, now, &mut e).await {
        Ok(response) => response,
        Err(answer) => return answer,
    };
    let to = response.headers().get(LOCATION);
    let to = to.and_then(|line| line.to_str().ok()).map(str::to_owned);
    cleared(written(&api::SignedOut::ended(to)))
}
