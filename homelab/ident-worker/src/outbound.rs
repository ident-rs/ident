use std::fmt;

use http::StatusCode;
use ident_accounts::BreachRange;
use ident_host::{MAX_RANGE_BYTES, Outbound, OutboundError};
use ident_oidc_provider::{IssuerUrl, LogoutRequest};
use js_sys::{JsString, Uint8Array};
use wasm_bindgen::JsCast;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Response, Url};

use crate::js::{self, console_error};
use crate::logouts::LOGOUT_MILLIS;
use crate::webcrypto::object;

const RANGE_MILLIS: u32 = 5_000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RangeUrl(String);

impl RangeUrl {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        IssuerUrl::parse(text.strip_suffix('/')?).ok()?;
        Some(Self(text.to_owned()))
    }

    fn of(&self, range: &str) -> String {
        format!("{}{range}", self.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failed {
    Unset,
    NoAnswer,
    Status(u16),
    TooLong,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unset => f.write_str("the deployment names no range service"),
            Self::NoAnswer => f.write_str("the service did not answer in time or at all"),
            Self::Status(status) => write!(f, "the service answered {status}"),
            Self::TooLong => f.write_str("the answer is too long"),
        }
    }
}

impl From<js::Error> for Failed {
    fn from(_: js::Error) -> Self {
        Self::NoAnswer
    }
}

impl From<wasm_bindgen::JsValue> for Failed {
    fn from(_: wasm_bindgen::JsValue) -> Self {
        Self::NoAnswer
    }
}

#[derive(Clone)]
pub(crate) struct WorkerOutbound(Option<RangeUrl>);

impl WorkerOutbound {
    pub(crate) const fn new(at: Option<RangeUrl>) -> Self {
        Self(at)
    }

    async fn fetched(&self, range: &BreachRange) -> Result<Vec<u8>, Failed> {
        let at = self.0.as_ref().ok_or(Failed::Unset)?;
        let how = object(&[
            ("method", JsString::from("GET").into()),
            ("redirect", JsString::from("manual").into()),
            ("signal", js::abort_after(RANGE_MILLIS)?.into()),
        ])?;
        let answer: Response = JsFuture::from(js::fetch_from(&at.of(range.as_str()), &how)?)
            .await?
            .dyn_into()?;
        if answer.status() != 200 {
            unread(&answer).await?;
            return Err(Failed::Status(answer.status()));
        }
        whole(js::body_past(answer.body(), MAX_RANGE_BYTES).await?)
    }
}

async fn unread(answer: &Response) -> Result<(), wasm_bindgen::JsValue> {
    if let Some(body) = answer.body() {
        JsFuture::from(body.cancel()).await?;
    }
    Ok(())
}

async fn told(request: &LogoutRequest) -> Result<StatusCode, Failed> {
    if Url::new(request.uri())?.protocol() != "https:" {
        return Err(Failed::NoAnswer);
    }
    let headers = object(&[("content-type", LogoutRequest::CONTENT_TYPE.into())])?;
    let how = object(&[
        ("method", "POST".into()),
        ("redirect", "manual".into()),
        ("headers", headers.into()),
        ("body", Uint8Array::from(request.body()).into()),
        ("signal", js::abort_after(LOGOUT_MILLIS)?.into()),
    ])?;
    let answer: Response = JsFuture::from(js::fetch_from(request.uri(), &how)?)
        .await?
        .dyn_into()?;
    let status = StatusCode::from_u16(answer.status()).map_err(|_| Failed::NoAnswer)?;
    let _ = unread(&answer).await;
    Ok(status)
}

fn whole(body: Vec<u8>) -> Result<Vec<u8>, Failed> {
    if body.len() > MAX_RANGE_BYTES {
        return Err(Failed::TooLong);
    }
    Ok(body)
}

impl Outbound for WorkerOutbound {
    async fn range(&self, range: &BreachRange) -> Result<Vec<u8>, OutboundError> {
        self.fetched(range).await.map_err(|failed| {
            console_error(&format!("a breach range was not fetched: {failed}"));
            OutboundError::Unavailable
        })
    }

    async fn tell(&self, request: &LogoutRequest) -> Option<StatusCode> {
        told(request).await.ok()
    }
}

#[cfg(test)]
mod tests {
    use ident_host::MAX_RANGE_BYTES;

    use super::{Failed, RangeUrl, whole};

    #[test]
    fn the_range_service_is_an_https_url_that_ends_in_a_slash() {
        for (text, at) in [
            (
                "https://ranges.example.org/",
                "https://ranges.example.org/ABCDE",
            ),
            (
                "https://ranges.example.org:8443/v1/range/",
                "https://ranges.example.org:8443/v1/range/ABCDE",
            ),
        ] {
            assert_eq!(
                RangeUrl::parse(text).map(|url| url.of("ABCDE")).as_deref(),
                Some(at)
            );
        }
        for text in [
            "",
            "/",
            "http://ranges.example.org/",
            "HTTP://ranges.example.org/",
            "https://ranges.example.org",
            "https://ranges.example.org/range",
            "https://ada@ranges.example.org/",
            "https://ada:x@ranges.example.org/",
            "https://ranges.example.org/?for=/",
            "https://ranges.example.org/#/",
            "https://ranges.example.org/../",
            "https:///",
        ] {
            assert_eq!(RangeUrl::parse(text), None, "{text}");
        }
    }

    #[test]
    fn a_body_past_the_bound_is_no_range() {
        assert_eq!(
            whole(vec![b'0'; MAX_RANGE_BYTES]).map(|body| body.len()),
            Ok(MAX_RANGE_BYTES)
        );
        assert_eq!(whole(vec![b'0'; MAX_RANGE_BYTES + 1]), Err(Failed::TooLong));
    }
}
