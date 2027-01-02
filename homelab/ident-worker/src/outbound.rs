use http::{StatusCode, Uri};
use ident_accounts::BreachRange;
use ident_host::{MAX_RANGE_BYTES, Outbound, OutboundError};
use ident_oidc_provider::{IssuerUrl, LogoutRequest};
use js_sys::{JsString, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Response, Url};

use crate::js::{self, console_error};
use crate::logouts::LOGOUT_MILLIS;
use crate::webcrypto::object;

const RANGE_MILLIS: u32 = 5_000;
const MAX_REASON_CHARS: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RangeUrl(String);

impl RangeUrl {
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if !public_https(text) {
            return None;
        }
        IssuerUrl::parse(text.strip_suffix('/')?).ok()?;
        Some(Self(text.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }

    fn of(&self, range: &str) -> String {
        format!("{}{range}", self.0)
    }
}

/// Refuses non-HTTPS URLs, userinfo, IP literals (loopback, RFC 1918, link-local,
/// CGNAT, IPv6 ULA / IPv4-mapped, and WHATWG numeric IPv4 forms), and reserved
/// local hostnames (`localhost`, `.localhost`, `.local`, `.internal`, `.arpa`).
pub(crate) fn public_https(text: &str) -> bool {
    if !text.starts_with("https://") {
        return false;
    }
    let Ok(uri) = text.parse::<Uri>() else {
        return false;
    };
    let Some(authority) = uri.into_parts().authority else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }
    is_public_host(authority.host())
}

fn is_public_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.starts_with('[') || host.contains(':') {
        return false;
    }
    let mut last = "";
    for label in host.split('.') {
        if label.is_empty()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return false;
        }
        last = label;
    }
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()));
    if hex || last.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    !["localhost", "local", "internal", "arpa"]
        .iter()
        .any(|reserved| last.eq_ignore_ascii_case(reserved))
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Failed {
    Unset,
    Reason(String),
    Status(u16),
    TooLong,
}

fn error_text(name: &str, message: &str) -> String {
    match (name.trim(), message.trim()) {
        ("", "") => String::new(),
        ("", message) => message.to_owned(),
        (name, "") => name.to_owned(),
        (name, message) => format!("{name}: {message}"),
    }
}

fn js_reason(value: &JsValue) -> String {
    let mut parts = Vec::new();
    let mut current = value.clone();
    for _ in 0..4 {
        let error = js::Error::from(current.clone());
        let text = error_text(error.name(), &error.to_string());
        if !text.is_empty() && parts.last() != Some(&text) {
            parts.push(text);
        }
        match Reflect::get(&current, &"cause".into()) {
            Ok(cause) if !cause.is_undefined() && !cause.is_null() => current = cause,
            _ => break,
        }
    }
    parts.join(": ")
}

fn replace_ascii_ci(text: &str, needle: &str, with: &str) -> String {
    if needle.is_empty() {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let want = needle.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes
            .get(at..at.saturating_add(want.len()))
            .is_some_and(|part| part.eq_ignore_ascii_case(want))
        {
            out.push_str(with);
            at = at.saturating_add(want.len());
        } else if let Some(ch) = text.get(at..).and_then(|rest| rest.chars().next()) {
            out.push(ch);
            at = at.saturating_add(ch.len_utf8());
        } else {
            break;
        }
    }
    out
}

fn scrub(raw: &str, at: &RangeUrl, range: &str) -> String {
    let without_full = replace_ascii_ci(raw, &at.of(range), at.as_str());
    let without_range = replace_ascii_ci(&without_full, range, "[redacted]");
    let mut out = String::new();
    let mut chars = 0_usize;
    let mut spaced = false;
    for ch in without_range.chars() {
        let ch = if ch.is_control() { ' ' } else { ch };
        if ch.is_whitespace() {
            if !out.is_empty() {
                spaced = true;
            }
            continue;
        }
        if spaced {
            if chars >= MAX_REASON_CHARS {
                break;
            }
            out.push(' ');
            chars = chars.saturating_add(1);
            spaced = false;
        }
        if chars >= MAX_REASON_CHARS {
            break;
        }
        out.push(ch);
        chars = chars.saturating_add(1);
    }
    if out.is_empty() {
        "the service could not be reached".to_owned()
    } else {
        out
    }
}

fn log_line(at: Option<&RangeUrl>, range: &str, failed: &Failed) -> String {
    match (at, failed) {
        (None, _) | (_, Failed::Unset) => {
            "a breach range was not fetched: the deployment names no range service".to_owned()
        }
        (Some(at), Failed::Status(status)) => format!(
            "a breach range was not fetched: {}: the service answered {status}",
            at.as_str()
        ),
        (Some(at), Failed::TooLong) => format!(
            "a breach range was not fetched: {}: the answer is too long",
            at.as_str()
        ),
        (Some(at), Failed::Reason(reason)) => format!(
            "a breach range was not fetched: {}: {}",
            at.as_str(),
            scrub(reason, at, range)
        ),
    }
}

impl From<js::Error> for Failed {
    fn from(error: js::Error) -> Self {
        Self::Reason(error_text(error.name(), &error.to_string()))
    }
}

impl From<JsValue> for Failed {
    fn from(value: JsValue) -> Self {
        Self::Reason(js_reason(&value))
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
            let _ = unread(&answer).await;
            return Err(Failed::Status(answer.status()));
        }
        whole(js::body_past(answer.body(), MAX_RANGE_BYTES).await?)
    }
}

async fn unread(answer: &Response) -> Result<(), JsValue> {
    if let Some(body) = answer.body() {
        JsFuture::from(body.cancel()).await?;
    }
    Ok(())
}

async fn told(request: &LogoutRequest) -> Result<StatusCode, Failed> {
    if !public_https(request.uri()) || Url::new(request.uri())?.protocol() != "https:" {
        return Err(Failed::Unset);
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
    let status = StatusCode::from_u16(answer.status()).map_err(|_| Failed::Unset)?;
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
            console_error(&log_line(self.0.as_ref(), range.as_str(), &failed));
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

    use super::{Failed, RangeUrl, log_line, public_https, whole};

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
            "https://localhost/",
            "https://sub.localhost/",
            "https://127.0.0.1/",
            "https://10.0.0.1/",
            "https://169.254.169.254/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://metadata.google.internal/",
            "https://printer.local/",
        ] {
            assert_eq!(RangeUrl::parse(text), None, "{text}");
        }
    }

    #[test]
    fn outbound_guard_refuses_private_loopback_link_local_and_ipv6_addresses() {
        for allowed in [
            "https://api.pwnedpasswords.com/range/",
            "https://wiki.example.org/back/out",
            "https://localhost.emobix.co.uk:8443/test/a/ident/backchannel",
            "https://10.example/bye",
            "https://notlocalhost.example/bye",
        ] {
            assert!(public_https(allowed), "{allowed}");
        }
        for refused in [
            "http://wiki.example.org/bye",
            "https://user@wiki.example.org/bye",
            "https://localhost/bye",
            "https://LOCALHOST.:8443/bye",
            "https://app.localhost/bye",
            "https://%6cocalhost/bye",
            "https://printer.local/bye",
            "https://metadata.google.internal/computeMetadata/v1/",
            "https://home.arpa/bye",
            "https://127.0.0.1/bye",
            "https://127.0.0.1./bye",
            "https://127.1/bye",
            "https://0177.0.0.1/bye",
            "https://2130706433/bye",
            "https://0x7f000001/bye",
            "https://127.0.0.0x1/bye",
            "https://10.0.0.1/bye",
            "https://172.16.0.1/bye",
            "https://192.168.1.1/bye",
            "https://169.254.169.254/latest/meta-data/",
            "https://100.64.0.1/bye",
            "https://0.0.0.0/bye",
            "https://224.0.0.1/bye",
            "https://[::1]/bye",
            "https://[::]/bye",
            "https://[fe80::1]/bye",
            "https://[fc00::1]/bye",
            "https://[fd12:3456::1]/bye",
            "https://[::ffff:127.0.0.1]/bye",
            "https://[::ffff:10.0.0.1]/bye",
            "https://[::ffff:169.254.169.254]/bye",
            "https://[::ffff:7f00:1]/bye",
            "https://[2001:db8::1]/bye",
        ] {
            assert!(!public_https(refused), "{refused}");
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

    #[test]
    fn a_failure_log_names_the_service_and_why_without_the_range() -> Result<(), &'static str> {
        let at = RangeUrl::parse("https://ranges.example.org/range/").ok_or("valid url")?;
        assert_eq!(
            log_line(None, "ABF7A", &Failed::Unset),
            "a breach range was not fetched: the deployment names no range service"
        );
        assert_eq!(
            log_line(Some(&at), "ABF7A", &Failed::Status(503)),
            "a breach range was not fetched: https://ranges.example.org/range/: the service answered 503"
        );
        assert_eq!(
            log_line(Some(&at), "ABF7A", &Failed::TooLong),
            "a breach range was not fetched: https://ranges.example.org/range/: the answer is too long"
        );
        let cert = Failed::Reason(
            "TypeError: TLS certificate refused for https://ranges.example.org/range/ABF7A\nfor abf7a"
                .to_owned(),
        );
        let line = log_line(Some(&at), "ABF7A", &cert);
        assert_eq!(
            line,
            "a breach range was not fetched: https://ranges.example.org/range/: TypeError: TLS certificate refused for https://ranges.example.org/range/ for [redacted]"
        );
        assert!(!line.to_ascii_uppercase().contains("ABF7A"), "{line}");
        assert_eq!(
            log_line(Some(&at), "ABF7A", &Failed::Reason(String::new())),
            "a breach range was not fetched: https://ranges.example.org/range/: the service could not be reached"
        );
        Ok(())
    }
}
