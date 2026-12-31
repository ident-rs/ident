use std::fmt::Write as _;
use std::io::{self, Read, Write};

use http::header::{CONNECTION, CONTENT_LENGTH, HeaderName, HeaderValue};
use http::{Method, Request, Response};
use ident_oidc_provider::MAX_BODY;

const MAX_HEAD: usize = 16_384;

#[derive(Debug)]
pub(crate) enum ReadError {
    Closed,
    Malformed,
    HeadTooLarge,
    BodyTooLarge,
    Unsupported,
    Io(io::Error),
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn head(stream: &mut impl Read) -> Result<(Vec<u8>, Vec<u8>), ReadError> {
    let mut seen = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = find(&seen, b"\r\n\r\n") {
            let rest = seen.split_off(end + 4);
            seen.truncate(end);
            return Ok((seen, rest));
        }
        if seen.len() > MAX_HEAD {
            return Err(ReadError::HeadTooLarge);
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(if seen.is_empty() {
                ReadError::Closed
            } else {
                ReadError::Malformed
            });
        }
        seen.extend_from_slice(chunk.get(..n).ok_or(ReadError::Malformed)?);
    }
}

pub(crate) fn read_request(stream: &mut impl Read) -> Result<Request<Vec<u8>>, ReadError> {
    let (head, mut body) = head(stream)?;
    let text = std::str::from_utf8(&head).map_err(|_| ReadError::Malformed)?;
    let mut lines = text.split("\r\n");
    let mut line = lines.next().ok_or(ReadError::Malformed)?.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (line.next(), line.next(), line.next(), line.next())
    else {
        return Err(ReadError::Malformed);
    };
    if !matches!(version, "HTTP/1.0" | "HTTP/1.1") || !target.starts_with('/') {
        return Err(ReadError::Malformed);
    }
    let mut builder = Request::builder()
        .method(Method::from_bytes(method.as_bytes()).map_err(|_| ReadError::Malformed)?)
        .uri(target);
    let mut length = None;
    for header in lines {
        let (name, value) = header.split_once(':').ok_or(ReadError::Malformed)?;
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|_| ReadError::Malformed)?;
        let value = HeaderValue::from_str(value.trim()).map_err(|_| ReadError::Malformed)?;
        if name == CONTENT_LENGTH {
            if length.is_some() {
                return Err(ReadError::Malformed);
            }
            length = Some(
                value
                    .to_str()
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .ok_or(ReadError::Malformed)?,
            );
        } else if name == http::header::TRANSFER_ENCODING {
            return Err(ReadError::Unsupported);
        }
        builder = builder.header(name, value);
    }
    let length = length.unwrap_or(0);
    if length > MAX_BODY {
        return Err(ReadError::BodyTooLarge);
    }
    let mut chunk = [0u8; 4096];
    while body.len() < length {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(ReadError::Malformed);
        }
        body.extend_from_slice(chunk.get(..n).ok_or(ReadError::Malformed)?);
    }
    body.truncate(length);
    builder.body(body).map_err(|_| ReadError::Malformed)
}

pub(crate) fn write_response(
    stream: &mut impl Write,
    response: &Response<Vec<u8>>,
) -> io::Result<()> {
    let mut out = String::new();
    let status = response.status();
    let _ = write!(
        out,
        "HTTP/1.1 {} {}\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("")
    );
    for (name, value) in response.headers() {
        if name == CONTENT_LENGTH || name == CONNECTION {
            continue;
        }
        let _ = write!(out, "{}: ", name.as_str());
        out.push_str(&String::from_utf8_lossy(value.as_bytes()));
        out.push_str("\r\n");
    }
    let _ = write!(
        out,
        "content-length: {}\r\nconnection: close\r\n\r\n",
        response.body().len()
    );
    stream.write_all(out.as_bytes())?;
    stream.write_all(response.body())?;
    stream.flush()
}
