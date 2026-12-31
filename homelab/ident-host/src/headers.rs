use http::header::{
    CACHE_CONTROL, CONTENT_SECURITY_POLICY, REFERRER_POLICY, STRICT_TRANSPORT_SECURITY,
    X_CONTENT_TYPE_OPTIONS,
};
use http::{HeaderValue, Response};

use crate::authorize::unavailable;

const POLICY: &str = "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'";

const DRAWING_POLICY: &str = "default-src 'self'; img-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'";

const PAGE_CACHE: &str = "no-store, no-transform";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class {
    Provider,
    FirstParty,
    Page,
    DrawingPage,
    Asset,
    Logo,
}

pub(crate) fn dress(class: Class, mut response: Response<Vec<u8>>) -> Response<Vec<u8>> {
    let headers = response.headers_mut();
    headers.insert(
        STRICT_TRANSPORT_SECURITY,
        HeaderValue::from_static("max-age=63072000"),
    );
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    match class {
        Class::Provider => {}
        Class::FirstParty => {
            headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        Class::Page => {
            headers.insert(CACHE_CONTROL, HeaderValue::from_static(PAGE_CACHE));
            headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(POLICY));
        }
        Class::DrawingPage => {
            headers.insert(CACHE_CONTROL, HeaderValue::from_static(PAGE_CACHE));
            headers.insert(
                CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(DRAWING_POLICY),
            );
        }
        Class::Logo => {
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("private, max-age=604800, immutable"),
            );
            headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static(POLICY));
        }
        Class::Asset => {
            headers.insert(
                CACHE_CONTROL,
                HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
        }
    }
    response
}

pub fn unanswered() -> Response<Vec<u8>> {
    dress(Class::FirstParty, unavailable())
}

#[cfg(test)]
pub(crate) fn lines(response: &Response<Vec<u8>>, name: http::header::HeaderName) -> Vec<String> {
    let lines = response.headers().get_all(name).iter();
    lines
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect()
}

#[cfg(test)]
mod tests {
    use http::header::{
        CACHE_CONTROL, REFERRER_POLICY, SET_COOKIE, STRICT_TRANSPORT_SECURITY,
        X_CONTENT_TYPE_OPTIONS,
    };
    use http::{HeaderValue, Response, StatusCode};

    use super::{Class, dress, lines};

    fn written() -> Response<Vec<u8>> {
        let mut response = Response::new(b"body".to_vec());
        *response.status_mut() = StatusCode::IM_A_TEAPOT;
        for (name, value) in [
            (REFERRER_POLICY, "unsafe-url"),
            (REFERRER_POLICY, "origin"),
            (CACHE_CONTROL, "public"),
            (SET_COOKIE, "a=b"),
        ] {
            response
                .headers_mut()
                .append(name, HeaderValue::from_static(value));
        }
        response
    }

    #[test]
    fn a_line_the_answer_has_is_replaced() {
        for (class, cache) in [(Class::FirstParty, "no-store"), (Class::Provider, "public")] {
            assert_eq!(lines(&written(), REFERRER_POLICY).len(), 2);
            let got = dress(class, written());
            assert_eq!(lines(&got, REFERRER_POLICY), ["no-referrer"], "{class:?}");
            assert_eq!(
                lines(&got, STRICT_TRANSPORT_SECURITY),
                ["max-age=63072000"],
                "{class:?}"
            );
            assert_eq!(lines(&got, X_CONTENT_TYPE_OPTIONS), ["nosniff"]);
            assert_eq!(lines(&got, CACHE_CONTROL), [cache], "{class:?}");
            assert_eq!(lines(&got, SET_COOKIE), ["a=b"], "{class:?}");
            assert_eq!(got.headers().len(), 5, "{class:?}");
            assert_eq!(got.status(), StatusCode::IM_A_TEAPOT, "{class:?}");
            assert_eq!(got.body().as_slice(), b"body", "{class:?}");
        }
    }
}
