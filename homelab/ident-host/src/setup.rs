use http::Response;
use ident_accounts::{BrowserToken, Cause, Core, ENROL_SECS, Enrolment};

use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::run;
use crate::start::{browser, minted, offered};
use crate::{CookieName, Later, ProblemType, SetCookie, Shell, api, cookie};

pub(crate) fn opened(enrolment: &Enrolment, fresh: Option<&BrowserToken>) -> Response<Vec<u8>> {
    let enrol = SetCookie::set(
        CookieName::Enrol,
        &format!("{}", enrolment.token().display()),
        ENROL_SECS,
    );
    let cookies = [Some(enrol), fresh.map(minted)];
    let body = api::EnrolOpened {
        username: enrolment.username().as_str().to_owned(),
        recovery: enrolment.recovers(),
        device: enrolment.cause() == Cause::Device,
        until: enrolment.until().map(|end| end.secs()),
    };
    let response = offered(serde_json::to_vec(&body).ok(), None);
    cookie::onto(response, cookies.into_iter().flatten(), false)
}

pub(crate) async fn setup<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some((token, founder)) = body::<api::Setup>(posted).and_then(|body| body.read()) else {
        return refused(ProblemType::Malformed);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let (browser, fresh) = browser(posted.request(), &mut e);
    let step = core.setup(&token, founder, &browser, now);
    match run(shell, step, now, &mut e).await {
        Ok(enrolment) => {
            shell.after(Later::first_keys());
            opened(&enrolment, fresh.then_some(&browser))
        }
        Err(answer) => answer,
    }
}
