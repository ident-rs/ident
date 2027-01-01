use http::header::ACCESS_CONTROL_ALLOW_ORIGIN;
use http::{HeaderValue, Request, Response, StatusCode};
use ident_oidc_provider::{Provider, Route};

use crate::authorize;

const fn open(route: Route) -> bool {
    matches!(
        route,
        Route::Metadata | Route::AuthorizationServer | Route::Jwks
    )
}

fn shared(answer: Option<Response<Vec<u8>>>) -> Response<Vec<u8>> {
    match answer {
        Some(mut response) => {
            response
                .headers_mut()
                .insert(ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
            response
        }
        None => authorize::unavailable(),
    }
}

pub fn public_metadata(provider: &Provider, request: &Request<Vec<u8>>) -> Response<Vec<u8>> {
    let route = provider.route(request);
    if open(route) {
        shared(provider.respond(route))
    } else {
        authorize::bare(StatusCode::NOT_FOUND, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::CACHE_CONTROL;

    #[test]
    fn only_the_three_public_documents_are_opened() {
        assert!(open(Route::Metadata));
        assert!(open(Route::AuthorizationServer));
        assert!(open(Route::Jwks));
        for route in [
            Route::Authorize,
            Route::Token,
            Route::Userinfo,
            Route::NotFound,
            Route::TargetTooLong,
            Route::BodyTooLarge,
        ] {
            assert!(!open(route), "{route:?}");
        }
    }

    fn answer(status: StatusCode, lines: &[(&'static str, &'static str)]) -> Response<Vec<u8>> {
        let mut response = Response::new(b"doc".to_vec());
        *response.status_mut() = status;
        for (name, value) in lines {
            response.headers_mut().insert(
                http::HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        response
    }

    #[test]
    fn an_opened_answer_gains_one_line_and_a_missing_one_is_unavailable() {
        let none = shared(None);
        assert_eq!(none.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(none.body().is_empty());
        assert_eq!(none.headers().len(), 1);
        assert_eq!(
            none.headers().get(CACHE_CONTROL),
            Some(&HeaderValue::from_static("no-store"))
        );
        assert!(!none.headers().contains_key(ACCESS_CONTROL_ALLOW_ORIGIN));

        let kept = shared(Some(answer(
            StatusCode::OK,
            &[("cache-control", "public, max-age=300")],
        )));
        assert_eq!(kept.status(), StatusCode::OK);
        assert_eq!(kept.body(), b"doc");
        assert_eq!(kept.headers().len(), 2);
        assert_eq!(
            kept.headers().get(CACHE_CONTROL),
            Some(&HeaderValue::from_static("public, max-age=300"))
        );
        let lines: Vec<&HeaderValue> = kept
            .headers()
            .get_all(ACCESS_CONTROL_ALLOW_ORIGIN)
            .iter()
            .collect();
        assert_eq!(lines, [&HeaderValue::from_static("*")]);

        let replaced = shared(Some(answer(
            StatusCode::OK,
            &[("access-control-allow-origin", "https://a.example")],
        )));
        let lines: Vec<&HeaderValue> = replaced
            .headers()
            .get_all(ACCESS_CONTROL_ALLOW_ORIGIN)
            .iter()
            .collect();
        assert_eq!(lines, [&HeaderValue::from_static("*")]);
        assert_eq!(replaced.headers().len(), 1);
    }
}
