use http::{Request, Response};
use ident_accounts::{BrowserToken, Cause, Core, ENROL_COOKIE, EnrolToken, Enrolled};

use crate::audit::{Act, Deed, On, Who, recorded_as, settled};
use crate::authorize::lines;
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::services::Answer;
use crate::sessions::run;
use crate::start::{known, offered};
use crate::{CookieName, ProblemType, SetCookie, Shell, agent, api, cookie, layer};

pub(crate) fn holder(
    request: &Request<Vec<u8>>,
) -> Result<(EnrolToken, BrowserToken), ProblemType> {
    let browser = known(request).ok_or(ProblemType::Cookieless)?;
    let enrol = cookie::one(lines(request), ENROL_COOKIE).ok_or(ProblemType::Gone)?;
    let enrol = EnrolToken::parse(enrol).map_err(|_| ProblemType::Gone)?;
    Ok((enrol, browser))
}

pub(crate) fn completed(enrolled: &Enrolled) -> Response<Vec<u8>> {
    let codes: Option<Vec<String>> = enrolled.codes().map(|codes| {
        codes
            .iter()
            .map(|code| format!("{}", code.display()))
            .collect()
    });
    let older = enrolled.before().as_ref().map(api::Before::of);
    let body = api::EnrolPasskeyFinished { codes, older };
    let response = offered(serde_json::to_vec(&body).ok(), None);
    cookie::onto(response, [SetCookie::clear(CookieName::Enrol)], true)
}

/// The setup and a recovery are in the log of the deployment, for neither is an administrator's.
pub(crate) async fn finished<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
    (enrol, browser): (&EnrolToken, &BrowserToken),
    finish: impl Future<Output = Answer<Enrolled>>,
) -> Answer<Enrolled> {
    let now = shell.now();
    let step = core.enrolling(enrol, browser, now);
    let Ok(under) = settled(run(shell, step, now, &mut shell.entropy()).await)? else {
        return finish.await;
    };
    let act = match under.cause() {
        Cause::Setup => Act::SetUp,
        _ if under.recovers() => Act::Recovered,
        _ => return finish.await,
    };
    let (person, name) = (enrol.account(), agent::named(posted.request().headers()));
    let who = Who::person(person, under.username(), name.as_ref());
    let on = On::person(person, Some(under.username()));
    recorded_as(shell, who, Deed::new(act, on, Vec::new()), finish).await
}

pub(crate) async fn enrol_start<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    if !layer::empty(posted.body()) {
        return refused(ProblemType::Malformed);
    }
    let (enrol, browser) = match holder(posted.request()) {
        Ok(held) => held,
        Err(kind) => return refused(kind),
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let step = core.enrol_passkey_start(&enrol, &browser, now);
    match run(shell, step, now, &mut e).await {
        Ok(offer) => offered(serde_json::to_vec(offer.options()).ok(), None),
        Err(answer) => answer,
    }
}

pub(crate) async fn enrol_finish<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let read = body::<api::EnrolPasskeyFinish>(posted);
    let Some((label, response, older)) = read.and_then(api::EnrolPasskeyFinish::read) else {
        return refused(ProblemType::Malformed);
    };
    let (enrol, browser) = match holder(posted.request()) {
        Ok(held) => held,
        Err(kind) => return refused(kind),
    };
    let finish = async {
        let now = shell.now();
        let step = core.enrol_passkey_finish(&enrol, response, label, older, &browser, now);
        run(shell, step, now, &mut shell.entropy()).await
    };
    match finished(shell, core, posted, (&enrol, &browser), finish).await {
        Ok(enrolled) => completed(&enrolled),
        Err(answer) => answer,
    }
}
