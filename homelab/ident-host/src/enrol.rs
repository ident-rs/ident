use http::{Request, Response};
use ident_accounts::{BrowserToken, Core, ENROL_COOKIE, EnrolToken, Enrolled};

use crate::authorize::lines;
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::run;
use crate::start::{known, offered};
use crate::{CookieName, ProblemType, SetCookie, Shell, api, cookie, layer};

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
    let now = shell.now();
    let mut e = shell.entropy();
    let step = core.enrol_passkey_finish(&enrol, response, label, older, &browser, now);
    match run(shell, step, now, &mut e).await {
        Ok(enrolled) => completed(&enrolled),
        Err(answer) => answer,
    }
}
