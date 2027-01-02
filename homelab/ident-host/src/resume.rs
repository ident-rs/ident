use http::Response;
use http::header::LOCATION;
use ident_accounts::Core;
use ident_base::UnixTime;
use ident_oidc_provider::{
    Asking, Browser, Decision, Grant, Outcome, Provider, Scopes, Step, Ticket,
};

use crate::authorize::{claimed, login, unavailable, unsupported};
use crate::client::Clients;
use crate::consent::{Choice, choice, until};
use crate::consents::{address, alike, closed};
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::{application_wants_passkey, refused};
use crate::start::{known, offered};
use crate::token::subject;
use crate::told::{Told, told};
use crate::{ProblemType, Shell, api, rpc};

pub const RESUME_PATH: &str = "/login/resume";

fn ticket_of(posted: &Posted) -> Option<Ticket> {
    body::<api::Resume>(posted)?.read()
}

enum Said {
    Login,
    Allowed(Scopes, bool),
    Denied,
}

fn decision_of(posted: &Posted) -> Option<(Ticket, Said)> {
    let (ticket, scopes, remember) = body::<api::Consent>(posted)?.read()?;
    match (choice(scopes.is_some(), remember), scopes) {
        (Choice::Deny, _) => Some((ticket, Said::Denied)),
        (Choice::Once, Some(scopes)) => Some((ticket, Said::Allowed(scopes, false))),
        (Choice::Keep, Some(scopes)) => Some((ticket, Said::Allowed(scopes, true))),
        _ => None,
    }
}

fn onward(to: String) -> Response<Vec<u8>> {
    let body = api::Resumed { location: to };
    offered(serde_json::to_vec(&body).ok(), None)
}

fn answered(response: &Response<Vec<u8>>) -> Response<Vec<u8>> {
    let locations = response.headers().get_all(LOCATION).iter().count();
    match told(response.status().as_u16(), locations) {
        Told::Go => {
            let to = response.headers().get(LOCATION);
            let to = to.and_then(|line| line.to_str().ok()).map(str::to_owned);
            let body = to.map(|location| api::Resumed { location });
            offered(body.and_then(|body| serde_json::to_vec(&body).ok()), None)
        }
        Told::Refused(kind) => refused(kind),
    }
}

pub(crate) async fn asking<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(ticket) = ticket_of(posted) else {
        return refused(ProblemType::Malformed);
    };
    let asking = match known(posted.request()) {
        None => Asking::default(),
        Some(browser) => {
            let (now, mut e) = (shell.now(), shell.entropy());
            let step = provider.asking(&ticket, &Browser::new(browser.binding(), None), now);
            match carried(shell, core, step, now, &mut e).await {
                Ok(Outcome::Asking(asking)) => asking,
                Ok(_) => return unsupported(),
                Err(answer) => return answer,
            }
        }
    };
    let body = api::Asking {
        client_name: asking.name.map(|name| name.as_str().to_owned()),
        passkey_only: asking.amr.is_some(),
    };
    offered(serde_json::to_vec(&body).ok(), None)
}

pub(crate) async fn consent_question<S: Shell>(
    shell: &S,
    core: &Core,
    clients: &Clients,
    provider: &Provider,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(ticket) = ticket_of(posted) else {
        return refused(ProblemType::Malformed);
    };
    let Some(browser) = known(posted.request()) else {
        return refused(ProblemType::Rejected);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let claim = match claimed(shell, core, posted.request(), now, &mut e).await {
        Ok(Some(claim)) => claim,
        Ok(None) => return refused(ProblemType::Anonymous),
        Err(answer) => return answer,
    };
    let asked = Browser::new(browser.binding(), Some(claim));
    let step = provider.consent_question(&ticket, &asked, now);
    let body = match carried(shell, core, step, now, &mut e).await {
        Ok(Outcome::NeedConsent(need)) => {
            let scopes: Vec<&str> = need.scopes().iter().map(|s| s.as_str()).collect();
            api::ConsentQuestion {
                client_id: need.client().as_str().to_owned(),
                client_name: need.client_name().map(|name| name.as_str().to_owned()),
                alike: alike(shell, clients, need.client(), need.client_name()).await,
                scope: Some(scopes.join(" ")),
                resource: need.resource().map(|r| r.as_str().to_owned()),
                remember: need.rememberable(),
            }
        }
        Ok(Outcome::Closed(who)) => api::ConsentQuestion {
            client_id: who.client().as_str().to_owned(),
            client_name: who.client_name().map(|name| name.as_str().to_owned()),
            alike: false,
            scope: None,
            resource: None,
            remember: false,
        },
        Ok(Outcome::Respond(response)) => {
            return match told(response.status().as_u16(), 0) {
                Told::Refused(kind) => refused(kind),
                Told::Go => unsupported(),
            };
        }
        Ok(_) => return unsupported(),
        Err(answer) => return answer,
    };
    offered(serde_json::to_vec(&body).ok(), None)
}

pub(crate) async fn resumed<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(ticket) = ticket_of(posted) else {
        return refused(ProblemType::Malformed);
    };
    told_of(shell, core, provider, posted, &ticket, Said::Login).await
}

pub(crate) async fn decided<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some((ticket, said)) = decision_of(posted) else {
        return refused(ProblemType::Malformed);
    };
    told_of(shell, core, provider, posted, &ticket, said).await
}

pub(crate) async fn carried<S: Shell>(
    shell: &S,
    core: &Core,
    mut step: Step,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<Outcome, Response<Vec<u8>>> {
    loop {
        step = match step {
            Step::Load(load) => match rpc::entry_load(shell, load.keys(), now).await {
                Ok(rows) => load.resume(rows, e),
                Err(failed) => return Err(rpc::lost_to(&failed)),
            },
            Step::Commit(commit) => match rpc::provider_apply(shell, commit.effect(), now).await {
                Ok(result) => commit.resume(result),
                Err(failed) => return Err(rpc::lost_to(&failed)),
            },
            Step::Subject(wait) => match subject(shell, core, wait, now, e).await {
                Some(next) => next,
                None => return Err(unavailable()),
            },
            Step::Done(outcome) => return Ok(outcome),
            _ => return Err(unsupported()),
        };
    }
}

async fn told_of<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    posted: &Posted,
    ticket: &Ticket,
    said: Said,
) -> Response<Vec<u8>> {
    let Some(browser) = known(posted.request()) else {
        return refused(ProblemType::Rejected);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let claim = match claimed(shell, core, posted.request(), now, &mut e).await {
        Ok(Some(claim)) => claim,
        Ok(None) => return refused(ProblemType::Anonymous),
        Err(answer) => return answer,
    };
    let (who, decision) = match said {
        Said::Login => (None, Decision::LoggedIn(claim)),
        Said::Allowed(scopes, remember) => {
            let kept = remember
                .then(|| until(now.secs(), provider.lifetimes().refresh()))
                .flatten();
            let grant = Grant::new(scopes, kept.map(UnixTime::new));
            (Some(claim), Decision::Consented(grant))
        }
        Said::Denied => (Some(claim), Decision::Denied),
    };
    let asked = Browser::new(browser.binding(), who);
    let step = provider.resume(ticket, &asked, decision, now);
    match carried(shell, core, step, now, &mut e).await {
        Ok(Outcome::Respond(response)) => answered(&response),
        Ok(Outcome::NeedLogin(need)) => onward(login(&need)),
        Ok(Outcome::NeedAmr(_)) => application_wants_passkey(),
        Ok(Outcome::NeedConsent(need)) => onward(address(&need)),
        Ok(Outcome::Closed(who)) => onward(closed(&who)),
        Ok(_) => unsupported(),
        Err(answer) => answer,
    }
}
