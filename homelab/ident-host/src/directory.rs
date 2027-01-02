use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{HeaderValue, Request, Response, StatusCode};
use ident_accounts::{
    AccountView, Core, Group, Groups, Refusal, Regroup, RosterPage, Standing, Username,
};
use ident_base::{SecretBytes, UnixTime};
use ident_jose::{AnyVerifyKey, Audience, Issuer, Jwt, Leeway, Policy, TokenKind, Typ};
use ident_oidc_provider::KeyPurpose;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::admin::viewed;
use crate::audit::{Act, Change, Deed, On, Who, recorded_as};
use crate::authorize::unavailable;
use crate::problem::refused;
use crate::{Deployment, ProblemType, Ring, RingError, Shell, groups, rpc};

const MAX_BEARER_LEN: usize = 16_384;
const MAX_DIRECTORY_BODY: usize = 8_192;
const MAX_ROSTER_PAGES: usize = 50;
const READ_SCOPE: &str = "directory:read";
const WRITE_SCOPE: &str = "groups:write";
const TOKEN_LEEWAY_SECS: u64 = 30;
const ROSTER_AUD_SUFFIX: &str = "/api/v1/directory";

#[derive(Deserialize)]
struct MachineClaims {
    sub: String,
    client_id: String,
    scope: String,
    #[serde(default)]
    iat: Option<u64>,
}

struct MachineAccessToken;

impl TokenKind for MachineAccessToken {
    const TYP: Typ = Typ::ACCESS_TOKEN;
    type Claims = MachineClaims;
}

#[derive(Serialize)]
struct RosterBody {
    users: Vec<RosterUser>,
}

#[derive(Serialize)]
struct RosterUser {
    username: String,
    name: String,
    email: String,
    active: bool,
    groups: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct GroupNameBody {
    name: String,
}

#[derive(Serialize)]
struct GroupCreatedBody {
    name: String,
}

#[derive(Serialize)]
struct GroupRenamedBody {
    from: String,
    to: String,
}

#[derive(Serialize)]
struct GroupRemovedBody {
    removed: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipsBody {
    groups: Vec<String>,
}

#[derive(Serialize)]
struct MembershipsReply {
    username: String,
    groups: Vec<String>,
}

fn json_response(status: StatusCode, body: Vec<u8>) -> Response<Vec<u8>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn unauthorized() -> Response<Vec<u8>> {
    let mut response = json_response(
        StatusCode::UNAUTHORIZED,
        br#"{"error":"invalid_token"}"#.to_vec(),
    );
    response
        .headers_mut()
        .insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn forbidden() -> Response<Vec<u8>> {
    json_response(
        StatusCode::FORBIDDEN,
        br#"{"error":"insufficient_scope"}"#.to_vec(),
    )
}

fn extract_bearer(request: &Request<Vec<u8>>) -> Option<&str> {
    let mut headers = request.headers().get_all(AUTHORIZATION).iter();
    let value = headers.next()?;
    if headers.next().is_some() {
        return None;
    }
    let text = value.to_str().ok()?;
    let (scheme, token) = text.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() || token.len() > MAX_BEARER_LEN || token.contains(' ') {
        return None;
    }
    Some(token)
}

fn verify_machine_token(
    ring: &Ring,
    issuer_str: &str,
    token: &str,
    now: UnixTime,
    required_scope: &str,
) -> Result<String, Response<Vec<u8>>> {
    let jwt = Jwt::parse(token).map_err(|_| unauthorized())?;
    let kid = jwt.kid().ok_or_else(unauthorized)?;
    let entry = ring
        .entries()
        .iter()
        .find(|e| e.purpose() == KeyPurpose::AccessToken && e.kid() == kid)
        .ok_or_else(unauthorized)?;
    let jwk = entry.jwk().map_err(|_| unauthorized())?;
    let key =
        AnyVerifyKey::from_jwk_for(&jwk, entry.alg().signing_alg()).map_err(|_| unauthorized())?;
    let issuer = Issuer::new(issuer_str).map_err(|_| unauthorized())?;
    let aud_str = format!("{issuer_str}{ROSTER_AUD_SUFFIX}");
    let audience = Audience::new(&aud_str).map_err(|_| unauthorized())?;
    let leeway = Leeway::new(TOKEN_LEEWAY_SECS).map_err(|_| unauthorized())?;
    let policy =
        Policy::<MachineAccessToken>::new(issuer, audience, leeway).map_err(|_| unauthorized())?;
    let verified = jwt.verify_any(&key).map_err(|_| unauthorized())?;
    let claims = verified.claims(&policy, now).map_err(|_| unauthorized())?;

    // Reject tokens claiming an issued-at timestamp in the future beyond leeway.
    if let Some(iat) = claims.iat
        && iat > now.saturating_add(TOKEN_LEEWAY_SECS).secs()
    {
        return Err(unauthorized());
    }

    // Refuse user-delegated tokens: only client_credentials machine tokens may access directory endpoints.
    let sub_secret = SecretBytes::new(claims.sub.as_bytes().to_vec());
    let client_secret = SecretBytes::new(claims.client_id.as_bytes().to_vec());
    if !sub_secret.ct_eq(&client_secret) {
        return Err(forbidden());
    }

    if !claims
        .scope
        .split_ascii_whitespace()
        .any(|s| s == required_scope)
    {
        return Err(forbidden());
    }

    Ok(claims.client_id)
}

async fn authorize_machine<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
    required_scope: &str,
) -> Result<String, Response<Vec<u8>>> {
    let Some(token) = extract_bearer(request) else {
        return Err(unauthorized());
    };
    let now = shell.now();
    let ring = match Ring::read(shell, now).await {
        Err(RingError::Moved) => Ring::read(shell, now).await,
        read => read,
    };
    let Ok(Some(ring)) = ring else {
        return Err(unavailable());
    };
    verify_machine_token(&ring, deployment.issuer(), token, now, required_scope)
}

fn read_json_body<T: DeserializeOwned>(request: &Request<Vec<u8>>) -> Result<T, Response<Vec<u8>>> {
    let mut types = request.headers().get_all(CONTENT_TYPE).iter();
    let Some(ct) = types.next() else {
        return Err(refused(ProblemType::MediaType));
    };
    if types.next().is_some() {
        return Err(refused(ProblemType::MediaType));
    }
    let ct_str = ct.to_str().map_err(|_| refused(ProblemType::MediaType))?;
    let media = ct_str.split(';').next().unwrap_or("").trim();
    if !media.eq_ignore_ascii_case("application/json") {
        return Err(refused(ProblemType::MediaType));
    }
    if request.body().len() > MAX_DIRECTORY_BODY {
        return Err(refused(ProblemType::TooLarge));
    }
    serde_json::from_slice(request.body()).map_err(|_| refused(ProblemType::Malformed))
}

fn last_segment(request: &Request<Vec<u8>>) -> Option<&str> {
    request.uri().path().rsplit('/').next()
}

fn is_active(view: &AccountView, now: UnixTime) -> bool {
    view.standing() == Standing::Active && view.end().is_none_or(|end| end > now)
}

/// Serves `GET /api/v1/directory/roster` for authenticated machine clients.
pub(crate) async fn roster<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    if let Err(response) = authorize_machine(shell, deployment, request, READ_SCOPE).await {
        return response;
    }
    let now = shell.now();

    let mut users = Vec::new();
    let mut page = RosterPage::first();
    let mut finished = false;
    for _ in 0..MAX_ROSTER_PAGES {
        let mut e = shell.entropy();
        let step = Core::roster(page, now);
        let roster = match rpc::operate(shell, step, now, &mut e).await {
            Ok(Ok(roster)) => roster,
            Ok(Err(refusal)) => return refused(ProblemType::of(refusal)),
            Err(halt) => return halt.answer(),
        };
        let next = roster.next();
        let views = match viewed(shell, core, &roster).await {
            Ok(views) => views,
            Err(answer) => return answer,
        };
        for view in views {
            match view {
                Ok(Ok(view)) => users.push(RosterUser {
                    username: view.username().as_str().to_owned(),
                    name: view.name().as_str().to_owned(),
                    email: view.email().as_str().to_owned(),
                    active: is_active(&view, now),
                    groups: view
                        .groups()
                        .iter()
                        .map(|g| g.as_str().to_owned())
                        .collect(),
                }),
                Ok(Err(Refusal::Missing)) => continue,
                Ok(Err(refusal)) => return refused(ProblemType::of(refusal)),
                Err(halt) => return halt.answer(),
            }
        }
        match next {
            Some(next_page) => page = next_page,
            None => {
                finished = true;
                break;
            }
        }
    }
    if !finished {
        return refused(ProblemType::Server);
    }

    let Ok(body) = serde_json::to_vec(&RosterBody { users }) else {
        return refused(ProblemType::Server);
    };
    json_response(StatusCode::OK, body)
}

/// Serves `POST /api/v1/directory/groups` for machine clients with `groups:write`.
pub(crate) async fn group_make<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let client_id = match authorize_machine(shell, deployment, request, WRITE_SCOPE).await {
        Ok(id) => id,
        Err(response) => return response,
    };
    let form: GroupNameBody = match read_json_body(request) {
        Ok(form) => form,
        Err(response) => return response,
    };
    let Ok(name) = Group::parse(&form.name) else {
        return refused(ProblemType::Malformed);
    };
    let deed = Deed::new(Act::GroupMade, On::group(&name), Vec::new());
    let outcome = recorded_as(
        shell,
        Who::machine(&client_id),
        deed,
        groups::make_machine(shell, deployment, &name),
    )
    .await;
    match outcome {
        Ok(()) => match serde_json::to_vec(&GroupCreatedBody {
            name: name.as_str().to_owned(),
        }) {
            Ok(body) => json_response(StatusCode::CREATED, body),
            Err(_) => refused(ProblemType::Server),
        },
        Err(response) => response,
    }
}

/// Serves `PATCH /api/v1/directory/groups/{name}` for machine clients with `groups:write`.
pub(crate) async fn group_rename<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let client_id = match authorize_machine(shell, deployment, request, WRITE_SCOPE).await {
        Ok(id) => id,
        Err(response) => return response,
    };
    let Some(from_raw) = last_segment(request) else {
        return refused(ProblemType::Malformed);
    };
    let Ok(from) = Group::parse(from_raw) else {
        return refused(ProblemType::Malformed);
    };
    let form: GroupNameBody = match read_json_body(request) {
        Ok(form) => form,
        Err(response) => return response,
    };
    let Ok(to) = Group::parse(&form.name) else {
        return refused(ProblemType::Malformed);
    };
    let changes = vec![Change::name(Some(from.as_str()), Some(to.as_str()))];
    let deed = Deed::new(Act::GroupRenamed, On::group(&from), changes);
    let regroup = Regroup::new(from.clone(), Some(to.clone()));
    let outcome = recorded_as(
        shell,
        Who::machine(&client_id),
        deed,
        groups::regroup_machine(shell, deployment, &regroup),
    )
    .await;
    match outcome {
        Ok(()) => match serde_json::to_vec(&GroupRenamedBody {
            from: from.as_str().to_owned(),
            to: to.as_str().to_owned(),
        }) {
            Ok(body) => json_response(StatusCode::OK, body),
            Err(_) => refused(ProblemType::Server),
        },
        Err(response) => response,
    }
}

/// Serves `DELETE /api/v1/directory/groups/{name}` for machine clients with `groups:write`.
pub(crate) async fn group_remove<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let client_id = match authorize_machine(shell, deployment, request, WRITE_SCOPE).await {
        Ok(id) => id,
        Err(response) => return response,
    };
    if !request.body().is_empty() {
        return refused(ProblemType::Malformed);
    }
    let Some(from_raw) = last_segment(request) else {
        return refused(ProblemType::Malformed);
    };
    let Ok(from) = Group::parse(from_raw) else {
        return refused(ProblemType::Malformed);
    };
    let deed = Deed::new(Act::GroupRemoved, On::group(&from), Vec::new());
    let regroup = Regroup::new(from.clone(), None);
    let outcome = recorded_as(
        shell,
        Who::machine(&client_id),
        deed,
        groups::regroup_machine(shell, deployment, &regroup),
    )
    .await;
    match outcome {
        Ok(()) => match serde_json::to_vec(&GroupRemovedBody {
            removed: from.as_str().to_owned(),
        }) {
            Ok(body) => json_response(StatusCode::OK, body),
            Err(_) => refused(ProblemType::Server),
        },
        Err(response) => response,
    }
}

/// Serves `PUT /api/v1/directory/memberships/{username}` for machine clients with `groups:write`.
pub(crate) async fn set_memberships<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let client_id = match authorize_machine(shell, deployment, request, WRITE_SCOPE).await {
        Ok(id) => id,
        Err(response) => return response,
    };
    let Some(user_raw) = last_segment(request) else {
        return refused(ProblemType::Malformed);
    };
    let Ok(username) = Username::parse(user_raw) else {
        return refused(ProblemType::Malformed);
    };
    let form: MembershipsBody = match read_json_body(request) {
        Ok(form) => form,
        Err(response) => return response,
    };
    let mut parsed_groups = Vec::with_capacity(form.groups.len());
    for g in &form.groups {
        match Group::parse(g) {
            Ok(group) => parsed_groups.push(group),
            Err(_) => return refused(ProblemType::Malformed),
        }
    }
    let Ok(desired) = Groups::new(parsed_groups) else {
        return refused(ProblemType::Malformed);
    };

    if let Err(response) = groups::defined(shell, deployment, desired.iter()).await {
        return response;
    }
    if let Err(response) = groups::settled(shell).await {
        return response;
    }

    let now = shell.now();
    let mut e = shell.entropy();
    let account_id = match rpc::operate(shell, Core::named(&username, now), now, &mut e).await {
        Ok(Ok(id)) => id,
        Ok(Err(refusal)) => return refused(ProblemType::of(refusal)),
        Err(halt) => return halt.answer(),
    };
    let mut e = shell.entropy();
    let current =
        match rpc::operate(shell, Core::account_groups(&account_id, now), now, &mut e).await {
            Ok(Ok(groups)) => groups,
            Ok(Err(refusal)) => return refused(ProblemType::of(refusal)),
            Err(halt) => return halt.answer(),
        };

    let deed = Deed::new(
        Act::GroupsChanged,
        On::person(&account_id, Some(&username)),
        vec![Change::groups(Some(&current), Some(&desired))],
    );
    let act = async {
        let mut e = shell.entropy();
        let step = Core::set_account_groups(&account_id, current, desired.clone(), now);
        match rpc::operate(shell, step, now, &mut e).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(refusal)) => Err(refused(ProblemType::of(refusal))),
            Err(halt) => Err(halt.answer()),
        }
    };
    match recorded_as(shell, Who::machine(&client_id), deed, act).await {
        Ok(()) => {
            let reply = MembershipsReply {
                username: username.as_str().to_owned(),
                groups: desired.iter().map(|g| g.as_str().to_owned()).collect(),
            };
            match serde_json::to_vec(&reply) {
                Ok(body) => json_response(StatusCode::OK, body),
                Err(_) => refused(ProblemType::Server),
            }
        }
        Err(response) => response,
    }
}
