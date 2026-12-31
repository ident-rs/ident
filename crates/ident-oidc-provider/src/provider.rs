use core::fmt;
use std::sync::Arc;

use http::header::{CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use ident_jose::JwkSet;

use crate::as_metadata;
use crate::error::{Error, ErrorKind};
use crate::issuer::IssuerUrl;
use crate::keys::SigningKeys;
use crate::lifetimes::Lifetimes;
use crate::metadata::{
    self, AUTHORIZE, DEVICE_AUTHORIZATION, DISCOVERY, END_SESSION, JWKS, Served, TOKEN, USERINFO,
};

const JWKS_CACHE_CONTROL: &str = "public, max-age=300";

pub const MAX_BODY: usize = 16_384;
pub const MAX_TARGET: usize = 8_192;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Authorize,
    Token,
    DeviceAuthorization,
    Userinfo,
    EndSession,
    Metadata,
    /// RFC 8414.
    AuthorizationServer,
    Jwks,
    NotFound,
    TargetTooLong,
    BodyTooLarge,
}

impl Route {
    pub fn of(issuer: &IssuerUrl, request: &Request<Vec<u8>>) -> Route {
        let target = request
            .uri()
            .path_and_query()
            .map_or(0, |t| t.as_str().len());
        if target > MAX_TARGET {
            return Route::TargetTooLong;
        }
        if request.body().len() > MAX_BODY {
            return Route::BodyTooLarge;
        }
        let path = request.uri().path();
        if request.method() == Method::GET && as_metadata::is_at(path, issuer.path()) {
            return Route::AuthorizationServer;
        }
        let Some(rest) = path.strip_prefix(issuer.path()) else {
            return Route::NotFound;
        };
        match (request.method(), rest) {
            (&Method::GET | &Method::POST, AUTHORIZE) => Route::Authorize,
            (&Method::POST, TOKEN) => Route::Token,
            (&Method::POST, DEVICE_AUTHORIZATION) => Route::DeviceAuthorization,
            (&Method::GET | &Method::POST, USERINFO) => Route::Userinfo,
            (&Method::GET | &Method::POST, END_SESSION) => Route::EndSession,
            (&Method::GET, DISCOVERY) => Route::Metadata,
            (&Method::GET, JWKS) => Route::Jwks,
            _ => Route::NotFound,
        }
    }

    pub fn refusal(self) -> Option<Response<Vec<u8>>> {
        let code = match self {
            Route::NotFound => StatusCode::NOT_FOUND,
            Route::TargetTooLong => StatusCode::URI_TOO_LONG,
            Route::BodyTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            _ => return None,
        };
        let mut response = Response::new(Vec::new());
        *response.status_mut() = code;
        Some(response)
    }
}

pub struct Provider {
    pub(crate) issuer: IssuerUrl,
    pub(crate) lifetimes: Lifetimes,
    pub(crate) keys: Arc<SigningKeys>,
    verification: String,
    served: Served,
    metadata: Vec<u8>,
    jwks: Vec<u8>,
}

impl Provider {
    pub fn new(issuer: IssuerUrl, lifetimes: Lifetimes, keys: SigningKeys) -> Result<Self, Error> {
        let served = Served::default();
        Ok(Self {
            metadata: metadata::document(&issuer, &keys.id_token_algs(), served)?,
            served,
            jwks: serde_json::to_vec(keys.set()).map_err(|_| Error::new(ErrorKind::Malformed))?,
            verification: format!("{}/device", issuer.as_str()),
            issuer,
            lifetimes,
            keys: Arc::new(keys),
        })
    }

    /// Names the logout endpoint in discovery, for a host that serves it.
    pub fn with_end_session(self) -> Result<Self, Error> {
        let served = Served {
            end_session: true,
            ..self.served
        };
        self.with(served)
    }

    /// Names the device authorization endpoint and its grant in discovery, for a host that serves them.
    pub fn with_device_authorization(self) -> Result<Self, Error> {
        let served = Served {
            device_authorization: true,
            ..self.served
        };
        self.with(served)
    }

    pub fn with_verification_uri(self, uri: String) -> Self {
        Self {
            verification: uri,
            ..self
        }
    }

    pub(crate) fn verification(&self) -> &str {
        &self.verification
    }

    /// Says in discovery that clients are told of a sign-out, for a host that sends what [`Provider::signed_out`] answers.
    pub fn with_backchannel_logout(self) -> Result<Self, Error> {
        let served = Served {
            backchannel_logout: true,
            ..self.served
        };
        self.with(served)
    }

    fn with(self, served: Served) -> Result<Self, Error> {
        Ok(Self {
            metadata: metadata::document(&self.issuer, &self.keys.id_token_algs(), served)?,
            served,
            ..self
        })
    }

    pub const fn issuer(&self) -> &IssuerUrl {
        &self.issuer
    }

    pub const fn lifetimes(&self) -> Lifetimes {
        self.lifetimes
    }

    pub fn jwks(&self) -> &JwkSet {
        self.keys.set()
    }

    pub fn metadata_json(&self) -> &[u8] {
        &self.metadata
    }

    pub fn route(&self, request: &Request<Vec<u8>>) -> Route {
        Route::of(&self.issuer, request)
    }

    pub fn respond(&self, route: Route) -> Option<Response<Vec<u8>>> {
        match route {
            Route::Metadata | Route::AuthorizationServer => Some(json(self.metadata.clone())),
            Route::Jwks => {
                let mut response = json(self.jwks.clone());
                response
                    .headers_mut()
                    .insert(CACHE_CONTROL, HeaderValue::from_static(JWKS_CACHE_CONTROL));
                Some(response)
            }
            _ => route.refusal(),
        }
    }
}

fn json(body: Vec<u8>) -> Response<Vec<u8>> {
    let mut response = Response::new(body);
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Provider")
            .field("issuer", &self.issuer.as_str())
            .field("keys", &self.keys)
            .field("lifetimes", &self.lifetimes)
            .finish_non_exhaustive()
    }
}
