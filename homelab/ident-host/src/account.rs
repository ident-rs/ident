use http::{Request, Response, StatusCode};
use ident_accounts::{Core, SessionToken};
use ident_base::b64url_decode;
use ident_webauthn_rp::CredentialId;

use crate::authorize::bare;
use crate::followup::mailed;
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::{asked, held, run};
use crate::setup::opened;
use crate::start::{browser, offered};
use crate::{ProblemType, Shell, api, layer};

fn named(request: &Request<Vec<u8>>) -> Option<CredentialId> {
    let text = request.uri().path().rsplit('/').next()?;
    CredentialId::from_bytes(&b64url_decode(text).ok()?).ok()
}

pub(crate) fn changed(outcome: Result<(), Response<Vec<u8>>>) -> Response<Vec<u8>> {
    match outcome {
        Ok(()) => bare(StatusCode::NO_CONTENT, true),
        Err(answer) => answer,
    }
}

pub(crate) async fn redeem<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(link) = body::<api::Redeem>(posted).and_then(|body| body.read()) else {
        return refused(ProblemType::Malformed);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let (browser, fresh) = browser(posted.request(), &mut e);
    match run(shell, core.redeem(&link, &browser, now), now, &mut e).await {
        Ok(enrolment) => opened(&enrolment, fresh.then_some(&browser)),
        Err(answer) => answer,
    }
}

pub(crate) async fn enrol_open<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    if !layer::empty(posted.body()) {
        return refused(ProblemType::Malformed);
    }
    let Some(token) = held(posted.request()) else {
        return refused(ProblemType::Anonymous);
    };
    let now = shell.now();
    let mut e = shell.entropy();
    let (browser, fresh) = browser(posted.request(), &mut e);
    match run(shell, core.enrol_open(&token, &browser, now), now, &mut e).await {
        Ok(enrolment) => opened(&enrolment, fresh.then_some(&browser)),
        Err(answer) => answer,
    }
}

pub(crate) async fn rename<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(name) = body::<api::Name>(posted).and_then(|body| body.read()) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.rename(token, name, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn passkey_rename<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let label = body::<api::PasskeyRename>(posted).and_then(|body| body.read());
    let (Some(passkey), Some(label)) = (named(posted.request()), label) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.passkey_rename(token, &passkey, label, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn passkey_remove<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(passkey) = named(posted.request()) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.passkey_remove(token, &passkey, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn pair_remove<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let step = |token: &SessionToken, now| core.pair_remove(token, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn codes_renew<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    if !layer::empty(posted.body()) {
        return refused(ProblemType::Malformed);
    }
    let step = |token: &SessionToken, now| core.codes_renew(token, now);
    match asked(shell, posted.request(), step).await {
        Ok(codes) => {
            let texts = codes.iter().map(|code| format!("{}", code.display()));
            let codes = texts.collect();
            let body = api::Codes { codes };
            offered(serde_json::to_vec(&body).ok(), None)
        }
        Err(answer) => answer,
    }
}

pub(crate) async fn device_link<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    if !layer::empty(posted.body()) {
        return refused(ProblemType::Malformed);
    }
    let step = |token: &SessionToken, now| core.device_link(token, now);
    match asked(shell, posted.request(), step).await {
        Ok(link) => {
            let link = mailed(&link).to_string();
            offered(serde_json::to_vec(&api::Link { link }).ok(), None)
        }
        Err(answer) => answer,
    }
}
