use http::Response;
use ident_accounts::Core;

use crate::enrol::{completed, finished, holder};
use crate::login::{entered, replaced};
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::{held, run};
use crate::start::{browser, offered};
use crate::{ProblemType, Shell, agent, api, layer};

pub(crate) fn body<T: serde::de::DeserializeOwned>(posted: &Posted) -> Option<T> {
    if !layer::object(posted.body()) {
        return None;
    }
    serde_json::from_slice(posted.body()).ok()
}

pub(crate) async fn login<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(form) = body::<api::PairForm>(posted).and_then(|form| form.read()) else {
        return refused(ProblemType::Malformed);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let name = agent::named(posted.request().headers());
    let (browser, fresh) = browser(posted.request(), &mut e);
    let step = core.login_pair(&form, &browser, name, now);
    match run(shell, step, now, &mut e).await {
        Ok(logged) => {
            replaced(shell, core, posted, now, &mut e).await;
            entered(&logged, now, fresh.then_some(&browser))
        }
        Err(answer) => answer,
    }
}

pub(crate) async fn step_up<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(form) = body::<api::PairForm>(posted).and_then(|form| form.read()) else {
        return refused(ProblemType::Malformed);
    };
    let Some(token) = held(posted.request()) else {
        return refused(ProblemType::Anonymous);
    };
    let now = shell.now();
    let step = core.step_up_pair(&token, &form, now);
    match run(shell, step, now, &mut shell.entropy()).await {
        Ok(logged) => entered(&logged, now, None),
        Err(answer) => answer,
    }
}

pub(crate) async fn enrol_start<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(choice) = body::<api::EnrolPairStart>(posted).and_then(|body| body.read()) else {
        return refused(ProblemType::Malformed);
    };
    let (enrol, browser) = match holder(posted.request()) {
        Ok(held) => held,
        Err(kind) => return refused(kind),
    };
    let now = shell.now();
    let step = core.enrol_pair_start(&enrol, choice, &browser, now);
    match run(shell, step, now, &mut shell.entropy()).await {
        Ok(offer) => {
            let uri = offer.uri().to_string();
            let body = api::EnrolPairStarted { uri };
            offered(serde_json::to_vec(&body).ok(), None)
        }
        Err(answer) => answer,
    }
}

pub(crate) async fn enrol_finish<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some((code, older)) = body::<api::EnrolPairFinish>(posted).and_then(|body| body.read())
    else {
        return refused(ProblemType::Malformed);
    };
    let (enrol, browser) = match holder(posted.request()) {
        Ok(held) => held,
        Err(kind) => return refused(kind),
    };
    let finish = async {
        let now = shell.now();
        let step = core.enrol_pair_finish(&enrol, code, older, &browser, now);
        run(shell, step, now, &mut shell.entropy()).await
    };
    match finished(shell, core, posted, (&enrol, &browser), finish).await {
        Ok(enrolled) => completed(&enrolled),
        Err(answer) => answer,
    }
}
