use std::fmt::Write as _;
use std::io::{self, Read, Write};

use http::header::{CONNECTION, CONTENT_LENGTH, HeaderName, HeaderValue, TRANSFER_ENCODING};
use http::{Method, Request, Response};
use ident_oidc_provider::MAX_BODY;

/// Maximum allowed size of an HTTP request head, excluding the trailing CRLFCRLF.
pub const MAX_HEAD: usize = 16_384;

#[derive(Debug)]
pub enum ReadError {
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
    let limit = MAX_HEAD.saturating_add(4);
    loop {
        if let Some(end) = find(&seen, b"\r\n\r\n") {
            let split = end.saturating_add(4);
            if end > MAX_HEAD {
                return Err(ReadError::HeadTooLarge);
            }
            let rest = seen.split_off(split);
            seen.truncate(end);
            return Ok((seen, rest));
        }
        if seen.len() >= limit {
            return Err(ReadError::HeadTooLarge);
        }
        let room = limit.saturating_sub(seen.len()).min(chunk.len());
        let buf = chunk.get_mut(..room).ok_or(ReadError::Malformed)?;
        let n = stream.read(buf)?;
        if n == 0 {
            return Err(if seen.is_empty() {
                ReadError::Closed
            } else {
                ReadError::Malformed
            });
        }
        seen.extend_from_slice(buf.get(..n).ok_or(ReadError::Malformed)?);
    }
}

pub fn read_request(stream: &mut impl Read) -> Result<Request<Vec<u8>>, ReadError> {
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
        } else if name == TRANSFER_ENCODING {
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
        let remaining = length.saturating_sub(body.len()).min(chunk.len());
        let buf = chunk.get_mut(..remaining).ok_or(ReadError::Malformed)?;
        let n = stream.read(buf)?;
        if n == 0 {
            return Err(ReadError::Malformed);
        }
        body.extend_from_slice(buf.get(..n).ok_or(ReadError::Malformed)?);
    }
    body.truncate(length);
    builder.body(body).map_err(|_| ReadError::Malformed)
}

pub fn write_response(stream: &mut impl Write, response: &Response<Vec<u8>>) -> io::Result<()> {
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

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use ident_oidc_provider::MAX_BODY;

    use super::{MAX_HEAD, ReadError, read_request};

    #[test]
    fn rejects_oversized_head() {
        let header = "x".repeat(MAX_HEAD + 1);
        let raw = format!("GET / HTTP/1.1\r\nx-big: {header}\r\n\r\n");
        let err = read_request(&mut Cursor::new(raw));
        assert!(matches!(err, Err(ReadError::HeadTooLarge)));
    }

    #[test]
    fn rejects_oversized_body() {
        let raw = format!(
            "POST / HTTP/1.1\r\ncontent-length: {}\r\n\r\n",
            MAX_BODY + 1
        );
        let err = read_request(&mut Cursor::new(raw));
        assert!(matches!(err, Err(ReadError::BodyTooLarge)));
    }

    #[test]
    fn rejects_duplicate_content_length() {
        let raw = "POST / HTTP/1.1\r\ncontent-length: 1\r\ncontent-length: 1\r\n\r\na";
        let err = read_request(&mut Cursor::new(raw));
        assert!(matches!(err, Err(ReadError::Malformed)));
    }

    #[test]
    fn rejects_transfer_encoding() {
        let raw = "POST / HTTP/1.1\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n";
        let err = read_request(&mut Cursor::new(raw));
        assert!(matches!(err, Err(ReadError::Unsupported)));
    }
}
