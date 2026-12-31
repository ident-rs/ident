use core::fmt::Write as _;

use http::header::{CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, LOCATION, PRAGMA};
use http::{HeaderMap, HeaderValue, Response, StatusCode};
use serde::Serialize;

use crate::error::ErrorCode;
use crate::uri::RedirectUri;

const SIGNED_OUT: &str = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Signed out</title></head><body><p>You are signed out.</p></body></html>";

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Client,
    Redirect,
    Request,
    Logout,
}

impl Refused {
    pub const fn title(self) -> &'static str {
        match self {
            Self::Client | Self::Redirect | Self::Request => "Sign-in cannot go on",
            Self::Logout => "Sign-out cannot go on",
        }
    }

    /// With `this service` in it once.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Client => "The application that sent you here is not known to this service.",
            Self::Redirect => {
                "The application wants you sent back to an address that this service does not have for it."
            }
            Self::Request => {
                "The request that came to this service is not complete, or it is over."
            }
            Self::Logout => {
                "An application asked to sign you out in a way that this service does not accept, so you were not signed out."
            }
        }
    }

    pub const fn advice(self) -> &'static str {
        match self {
            Self::Client => {
                "Tell the person who runs the application: its client_id has to be the one registered here, letter for letter."
            }
            Self::Redirect => {
                "Tell the person who runs the application: its redirect_uri has to be registered here, letter for letter."
            }
            Self::Request => {
                "Go back to the application and start again. If this page comes back, tell the person who runs it."
            }
            Self::Logout => "If this page comes back, tell the person who runs the application.",
        }
    }
}

pub(crate) fn page(why: Refused) -> Response<Vec<u8>> {
    let (title, reason, advice) = (why.title(), why.reason(), why.advice());
    let text = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{title}</title></head><body><main><h1>{title}</h1><p>{reason}</p><p>{advice}</p></main></body></html>"
    );
    let mut response = html(StatusCode::BAD_REQUEST, &text);
    response.extensions_mut().insert(why);
    response
}

pub(crate) fn signed_out() -> Response<Vec<u8>> {
    html(StatusCode::OK, SIGNED_OUT)
}

fn html(status: StatusCode, text: &str) -> Response<Vec<u8>> {
    let mut response = Response::new(text.as_bytes().to_vec());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    uncached(headers);
    headers.insert(
        CONTENT_SECURITY_POLICY,
        HeaderValue::from_static("default-src 'none'; frame-ancestors 'none'"),
    );
    response
}

pub(crate) fn redirect(
    status: StatusCode,
    uri: &RedirectUri,
    params: &[(&str, &str)],
) -> Response<Vec<u8>> {
    let mut location = uri.as_str().to_owned();
    let mut sep = if location.contains('?') { '&' } else { '?' };
    for (name, value) in params {
        location.push(sep);
        location.push_str(name);
        location.push('=');
        encode(value, &mut location);
        sep = '&';
    }
    let Ok(location) = HeaderValue::try_from(location) else {
        return ErrorCode::ServerError.response();
    };
    let mut response = Response::new(Vec::new());
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(LOCATION, location);
    uncached(headers);
    response
}

pub(crate) fn uncached(headers: &mut HeaderMap) {
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
}

pub(crate) fn json(status: StatusCode, body: Vec<u8>) -> Response<Vec<u8>> {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    uncached(headers);
    response
}

pub(crate) fn serialized<T: Serialize>(value: &T) -> Result<Vec<u8>, Response<Vec<u8>>> {
    serde_json::to_vec(value).map_err(|_| ErrorCode::ServerError.response())
}

fn encode(text: &str, out: &mut String) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}
