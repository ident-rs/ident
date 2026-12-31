use http::Request;

fn given<'a>(request: &'a Request<Vec<u8>>, name: &str) -> impl Iterator<Item = &'a [u8]> {
    let lines = request.headers().get_all(name).iter();
    lines.map(http::HeaderValue::as_bytes)
}

pub(crate) fn read_elsewhere(request: &Request<Vec<u8>>) -> bool {
    given(request, "sec-fetch-site").any(|site| site == b"cross-site")
}

pub(crate) fn by_script(request: &Request<Vec<u8>>) -> bool {
    given(request, "sec-fetch-site").next().is_some()
        && given(request, "sec-fetch-mode").any(|mode| mode != b"navigate")
}
