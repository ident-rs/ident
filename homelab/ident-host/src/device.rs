use http::{Request, Response, StatusCode};
use ident_accounts::{Core, Freshness, Relying};
use ident_oidc_provider::{
    Browser, ClientId, Decision, DeviceEnd, Grant, NeedConsent, Outcome, Provider, Scopes, Ticket,
    UserCode,
};

use crate::authorize::{bare, claimed, unavailable, unsupported};
use crate::limits::{LimitKey, past};
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::{application_wants_passkey, refused};
use crate::resume::carried;
use crate::sessions::{held, holder, run};
use crate::start::{known, offered};
use crate::told::{Told, told};
use crate::{LimitName, ProblemType, Ring, Shell, api, token};

pub(crate) async fn authorization<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    ring: &Ring,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let now = shell.now();
    let step = provider.device_authorization(request, now);
    token::answer(shell, core, ring, step, now).await
}

fn told_of(outcome: &Outcome) -> Response<Vec<u8>> {
    match outcome {
        Outcome::Device(DeviceEnd::Allowed | DeviceEnd::Denied) => {
            bare(StatusCode::NO_CONTENT, true)
        }
        Outcome::Device(DeviceEnd::Closed) => refused(ProblemType::Forbidden),
        Outcome::Device(DeviceEnd::Unknown) => refused(ProblemType::Missing),
        Outcome::NeedLogin(_) => refused(ProblemType::StepUp),
        Outcome::NeedAmr(_) => application_wants_passkey(),
        Outcome::Respond(response) => match told(response.status().as_u16(), 0) {
            Told::Refused(kind) => refused(kind),
            Told::Go => unsupported(),
        },
        _ => unsupported(),
    }
}

fn question(need: &NeedConsent, life: u64) -> Option<Vec<u8>> {
    let scopes: Vec<&str> = need.scopes().iter().map(|scope| scope.as_str()).collect();
    let expires = need.device_expires()?.secs();
    let body = api::DeviceQuestion {
        ticket: need.ticket().as_str(),
        client_id: need.client().as_str(),
        client_name: need.client_name().map(|name| name.as_str()),
        scope: scopes.join(" "),
        resource: need.resource().map(|resource| resource.as_str()),
        started: expires.saturating_sub(life),
        expires,
    };
    serde_json::to_vec(&body).ok()
}

pub(crate) async fn verify<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(typed) = body::<api::DeviceCode>(posted) else {
        return refused(ProblemType::Malformed);
    };
    let Some(browser) = known(posted.request()) else {
        return refused(ProblemType::Rejected);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let session = match holder(shell, core, posted.request(), now, &mut e).await {
        Ok(session) => session,
        Err(answer) => return answer,
    };
    if session.context().freshness(now) != Freshness::Fresh {
        return refused(ProblemType::StepUp);
    }
    let Ok(claim) = session.context().claim() else {
        return unavailable();
    };
    let Ok(code) = UserCode::parse(&typed.user_code) else {
        return refused(ProblemType::Missing);
    };
    let key = LimitKey::account(session.account());
    if let Some(refusal) = past(shell, LimitName::Device, &key).await {
        return refusal;
    }
    let browser = Browser::new(browser.binding(), Some(claim));
    let step = provider.device_verify(&code, &browser, now);
    match carried(shell, core, step, now, &mut e).await {
        Ok(Outcome::NeedConsent(need)) => {
            offered(question(&need, provider.lifetimes().device_code()), None)
        }
        Ok(outcome) => told_of(&outcome),
        Err(answer) => answer,
    }
}

enum Said {
    Allow(ClientId, Relying, Scopes),
    Deny,
}

fn decision_of(posted: &Posted) -> Option<(Ticket, Said)> {
    let body = body::<api::DeviceDecision>(posted)?;
    let said = match (&body.client_id, &body.scope) {
        (Some(client), Some(scope)) => Said::Allow(
            ClientId::parse(client).ok()?,
            Relying::parse(client).ok()?,
            Scopes::parse(scope).ok()?,
        ),
        (None, None) => Said::Deny,
        _ => return None,
    };
    Some((Ticket::parse(&body.ticket).ok()?, said))
}

pub(crate) async fn approve<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some((ticket, said)) = decision_of(posted) else {
        return refused(ProblemType::Malformed);
    };
    let Some(browser) = known(posted.request()) else {
        return refused(ProblemType::Rejected);
    };
    let Some(token) = held(posted.request()) else {
        return refused(ProblemType::Anonymous);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let (claim, decision) = match said {
        Said::Allow(client, relying, scopes) => {
            let step = core.witness(&token, &relying, now);
            let context = match run(shell, step, now, &mut e).await {
                Ok(context) => context,
                Err(answer) => return answer,
            };
            let Ok(claim) = context.claim() else {
                return unavailable();
            };
            let grant = Grant::for_device(scopes, client);
            (claim, Decision::Consented(grant))
        }
        Said::Deny => match claimed(shell, core, posted.request(), now, &mut e).await {
            Ok(Some(claim)) => (claim, Decision::Denied),
            Ok(None) => return refused(ProblemType::Anonymous),
            Err(answer) => return answer,
        },
    };
    let browser = Browser::new(browser.binding(), Some(claim));
    let step = provider.resume(&ticket, &browser, decision, now);
    match carried(shell, core, step, now, &mut e).await {
        Ok(outcome) => told_of(&outcome),
        Err(answer) => answer,
    }
}
