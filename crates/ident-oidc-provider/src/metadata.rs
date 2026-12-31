use serde::Serialize;

use crate::alg::TokenAlg;
use crate::assertion;
use crate::error::{Error, ErrorKind};
use crate::issuer::IssuerUrl;
use crate::token::{CLIENT_GRANT, DEVICE_GRANT, GRANT, REFRESH_GRANT};

pub(crate) const AUTHORIZE: &str = "/authorize";
pub(crate) const TOKEN: &str = "/token";
pub(crate) const DEVICE_AUTHORIZATION: &str = "/device_authorization";
pub(crate) const USERINFO: &str = "/userinfo";
pub(crate) const END_SESSION: &str = "/end_session";
pub(crate) const JWKS: &str = "/jwks.json";
pub(crate) const SCOPES: [&str; 5] = ["openid", "profile", "email", "groups", "offline_access"];
pub(crate) const DISCOVERY: &str = "/.well-known/openid-configuration";

#[derive(Clone, Copy, Default)]
pub(crate) struct Served {
    pub(crate) device_authorization: bool,
    pub(crate) end_session: bool,
    pub(crate) backchannel_logout: bool,
}

#[derive(Serialize)]
struct Metadata<'a> {
    issuer: &'a str,
    authorization_endpoint: String,
    token_endpoint: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    device_authorization_endpoint: Option<String>,
    userinfo_endpoint: String,
    jwks_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    end_session_endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_supported: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    backchannel_logout_session_supported: Option<bool>,
    scopes_supported: [&'static str; SCOPES.len()],
    response_types_supported: [&'static str; 1],
    response_modes_supported: [&'static str; 1],
    grant_types_supported: Vec<&'static str>,
    subject_types_supported: [&'static str; 1],
    id_token_signing_alg_values_supported: Vec<&'static str>,
    token_endpoint_auth_methods_supported: [&'static str; 4],
    token_endpoint_auth_signing_alg_values_supported: [&'static str; 3],
    code_challenge_methods_supported: [&'static str; 1],
    claims_supported: [&'static str; 16],
    request_parameter_supported: bool,
    request_uri_parameter_supported: bool,
    claims_parameter_supported: bool,
    authorization_response_iss_parameter_supported: bool,
}

pub(crate) fn document(
    issuer: &IssuerUrl,
    id_token_algs: &[TokenAlg],
    served: Served,
) -> Result<Vec<u8>, Error> {
    let at = |suffix: &str| format!("{}{suffix}", issuer.as_str());
    let mut grants = vec![GRANT, REFRESH_GRANT, CLIENT_GRANT];
    grants.extend(served.device_authorization.then_some(DEVICE_GRANT));
    serde_json::to_vec(&Metadata {
        issuer: issuer.as_str(),
        authorization_endpoint: at(AUTHORIZE),
        token_endpoint: at(TOKEN),
        device_authorization_endpoint: served
            .device_authorization
            .then(|| at(DEVICE_AUTHORIZATION)),
        userinfo_endpoint: at(USERINFO),
        jwks_uri: at(JWKS),
        end_session_endpoint: served.end_session.then(|| at(END_SESSION)),
        backchannel_logout_supported: served.backchannel_logout.then_some(true),
        backchannel_logout_session_supported: served.backchannel_logout.then_some(true),
        scopes_supported: SCOPES,
        response_types_supported: ["code"],
        response_modes_supported: ["query"],
        grant_types_supported: grants,
        subject_types_supported: ["public"],
        id_token_signing_alg_values_supported: id_token_algs.iter().map(|alg| alg.name()).collect(),
        token_endpoint_auth_methods_supported: [
            "private_key_jwt",
            "client_secret_basic",
            "client_secret_post",
            "none",
        ],
        token_endpoint_auth_signing_alg_values_supported: assertion::ALGS.map(|alg| alg.name()),
        code_challenge_methods_supported: ["S256"],
        claims_supported: [
            "iss",
            "sub",
            "aud",
            "exp",
            "iat",
            "auth_time",
            "nonce",
            "at_hash",
            "acr",
            "amr",
            "sid",
            "email",
            "email_verified",
            "name",
            "preferred_username",
            "groups",
        ],
        request_parameter_supported: false,
        request_uri_parameter_supported: false,
        claims_parameter_supported: false,
        authorization_response_iss_parameter_supported: true,
    })
    .map_err(|_| Error::new(ErrorKind::Malformed))
}
