use http::header::{AsHeaderName, LOCATION};
use http::{Response, StatusCode};
use ident_host::{Problem, ProblemType};

use super::{bare, problem, shape};

pub(crate) fn lines(response: &Response<Vec<u8>>, name: impl AsHeaderName) -> Vec<String> {
    response
        .headers()
        .get_all(name)
        .iter()
        .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
        .collect()
}

pub(crate) fn location(response: &Response<Vec<u8>>) -> Result<&str, String> {
    response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(|| "no Location".to_owned())
}

pub(crate) fn same(got: &Response<Vec<u8>>, want: &Response<Vec<u8>>) {
    assert_eq!(got.status(), want.status());
    assert_eq!(got.headers(), want.headers());
    assert_eq!(got.body(), want.body());
}

pub(crate) fn refused(got: &Response<Vec<u8>>, kind: ProblemType, status: u16, why: &str) {
    let body = Problem::new(kind).body();
    let want = problem(status, &String::from_utf8_lossy(&body));
    assert_eq!(shape(got), want, "{why}");
}

pub(crate) fn stated(
    got: &Response<Vec<u8>>,
    kind: ProblemType,
    status: u16,
    body: &str,
    why: &str,
) {
    assert_eq!(shape(got), problem(status, body), "{why}");
    refused(got, kind, status, why);
}

pub(crate) fn unstored(got: &Response<Vec<u8>>, status: StatusCode, why: &str) {
    assert_eq!(shape(got), bare(status.as_u16()), "{why}");
}

pub(crate) fn empty(got: &Response<Vec<u8>>, status: StatusCode, why: &str) {
    assert_eq!(
        shape(got),
        (status.as_u16(), Vec::new(), Vec::new()),
        "{why}"
    );
}

pub(crate) fn unanswered(got: &Response<Vec<u8>>, why: &str) {
    unstored(got, StatusCode::SERVICE_UNAVAILABLE, why);
}
