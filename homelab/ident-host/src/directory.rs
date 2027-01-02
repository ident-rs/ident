use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{HeaderValue, Request, Response, StatusCode};
use ident_accounts::{AccountView, Core, Refusal, RosterPage, Standing};
use ident_base::{SecretBytes, UnixTime};
use ident_jose::{AnyVerifyKey, Audience, Issuer, Jwt, Leeway, Policy, TokenKind, Typ};
use ident_oidc_provider::KeyPurpose;
use serde::{Deserialize, Serialize};

use crate::admin::viewed;
use crate::authorize::unavailable;
use crate::problem::refused;
use crate::{Deployment, ProblemType, Ring, RingError, Shell, rpc};

const MAX_BEARER_LEN: usize = 16_384;
const MAX_ROSTER_PAGES: usize = 50;
const REQUIRED_SCOPE: &str = "directory:read";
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

fn unauthorized() -> Response<Vec<u8>> {
    let mut response = Response::new(br#"{"error":"invalid_token"}"#.to_vec());
    *response.status_mut() = StatusCode::UNAUTHORIZED;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"));
    response
}

fn forbidden() -> Response<Vec<u8>> {
    let mut response = Response::new(br#"{"error":"insufficient_scope"}"#.to_vec());
    *response.status_mut() = StatusCode::FORBIDDEN;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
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
) -> Result<(), Response<Vec<u8>>> {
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

    // Refuse user-delegated tokens: only client_credentials machine tokens may read the roster.
    let sub_secret = SecretBytes::new(claims.sub.as_bytes().to_vec());
    let client_secret = SecretBytes::new(claims.client_id.as_bytes().to_vec());
    if !sub_secret.ct_eq(&client_secret) {
        return Err(forbidden());
    }

    if !claims
        .scope
        .split_ascii_whitespace()
        .any(|s| s == REQUIRED_SCOPE)
    {
        return Err(forbidden());
    }

    Ok(())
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
    let Some(token) = extract_bearer(request) else {
        return unauthorized();
    };
    let now = shell.now();
    let ring = match Ring::read(shell, now).await {
        Err(RingError::Moved) => Ring::read(shell, now).await,
        read => read,
    };
    let Ok(Some(ring)) = ring else {
        return unavailable();
    };
    if let Err(response) = verify_machine_token(&ring, deployment.issuer(), token, now) {
        return response;
    }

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
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::OK;
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}
