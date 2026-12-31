use http::{Request, Response};
use web_sys::Url;

use crate::js::{self, Result, rust};

pub(crate) async fn inbound(
    request: &web_sys::Request,
    url: &Url,
    most: usize,
) -> Result<Request<Vec<u8>>> {
    let mut built = Request::builder()
        .method(request.method().as_str())
        .uri(format!("{}{}", url.pathname(), url.search()));
    for (name, value) in js::headers(request)? {
        built = built.header(name, value);
    }
    built
        .body(js::body_past(request.body(), most).await?)
        .map_err(rust)
}

pub(crate) fn outbound(answer: &Response<Vec<u8>>) -> Result<web_sys::Response> {
    let headers = answer
        .headers()
        .iter()
        .map(|(name, value)| Ok((name.as_str(), value.to_str().map_err(rust)?)))
        .collect::<Result<Vec<_>>>()?;
    js::respond(answer.status().as_u16(), answer.body(), &headers)
}
