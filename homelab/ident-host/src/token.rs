use http::{Request, Response};
use ident_accounts::{AccountId, Core, SessionId};
use ident_base::UnixTime;
use ident_oidc_provider::{ErrorCode, Outcome, Provider, SignRequest, Step, SubjectWait};

use crate::authorize::{unavailable, unsupported};
use crate::wait::{Read, Told, tell};
use crate::{KeyCustody, Ring, Shell, rpc, signer};

pub(crate) async fn token<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    ring: &Ring,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let now = shell.now();
    answer(shell, core, ring, provider.token(request, now), now).await
}

pub(crate) async fn userinfo<S: Shell>(
    shell: &S,
    core: &Core,
    provider: &Provider,
    ring: &Ring,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let now = shell.now();
    answer(shell, core, ring, provider.userinfo(request, now), now).await
}

pub(crate) async fn answer<S: Shell>(
    shell: &S,
    core: &Core,
    ring: &Ring,
    step: Step,
    now: UnixTime,
) -> Response<Vec<u8>> {
    let mut e = shell.entropy();
    let mut step = step;
    loop {
        step = match step {
            Step::Load(load) => match rpc::provider_load(shell, load.keys(), now).await {
                Ok(rows) => load.resume(rows, &mut e),
                Err(_) => return unavailable(),
            },
            Step::Commit(commit) => match rpc::provider_apply(shell, commit.effect(), now).await {
                Ok(result) => commit.resume(result),
                Err(_) => return unavailable(),
            },
            Step::Subject(wait) => match subject(shell, core, wait, now, &mut e).await {
                Some(next) => next,
                None => return unavailable(),
            },
            Step::Sign(request) => match signature(shell, ring, &request, &mut e).await {
                Some(signature) => request.resume(&signature),
                None => return ErrorCode::ServerError.response(),
            },
            Step::Done(Outcome::Respond(response)) => return response,
            _ => return unsupported(),
        };
    }
}

pub(crate) async fn subject<S: Shell>(
    shell: &S,
    core: &Core,
    wait: SubjectWait,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Option<Step> {
    let session = wait.session().map(|sid| SessionId::parse(sid.as_str()));
    let id = AccountId::parse(wait.subject().as_str());
    let named = id.and_then(|id| Ok((id, session.transpose()?)));
    let (read, state) = match named {
        Err(_) => (Read::Unnamed, None),
        Ok((id, session)) => {
            match rpc::operate(shell, core.subject(&id, session.as_ref(), now), now, e).await {
                Ok(Some(view)) => {
                    let state = view.state().ok();
                    let stated = state.is_some();
                    (Read::Found { stated }, state)
                }
                Ok(None) => (Read::Absent, None),
                Err(_) => (Read::Failed, None),
            }
        }
    };
    match (tell(read), state) {
        (Told::Unknown, _) => Some(wait.resume(None)),
        (Told::State, Some(state)) => Some(wait.resume(Some(state))),
        (Told::State, None) | (Told::Nothing, _) => None,
    }
}

pub(crate) async fn signature<S: Shell>(
    shell: &S,
    ring: &Ring,
    request: &SignRequest,
    e: &mut S::Entropy,
) -> Option<Vec<u8>> {
    let alg = request.alg().signing_alg();
    let entry = signer::named(ring, Some(request.kid()), alg).ok()?;
    let input = request.signing_input();
    shell.custody().sign(entry, input, e).await.ok()
}
