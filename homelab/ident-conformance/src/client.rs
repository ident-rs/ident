use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;

use http::header::SET_COOKIE;
use http::{Response, StatusCode};
use ident_base::b64url_encode;

const TIMEOUT: Duration = Duration::from_secs(60);
const FORM: &str = "application/x-www-form-urlencoded";

fn parse(answer: &[u8]) -> Option<Response<Vec<u8>>> {
    let end = answer.windows(4).position(|w| w == b"\r\n\r\n")?;
    let (head, body) = answer.split_at_checked(end)?;
    let mut lines = std::str::from_utf8(head).ok()?.split("\r\n");
    let status = lines.next()?.strip_prefix("HTTP/1.1 ")?.get(..3)?;
    let mut response = Response::builder().status(status);
    for line in lines {
        let (name, value) = line.split_once(": ")?;
        response = response.header(name, value);
    }
    response.body(body.get(4..)?.to_vec()).ok()
}

/// RFC 7617 2.
pub(crate) fn basic(id: &str, secret: &str) -> String {
    let mut text = b64url_encode(format!("{id}:{secret}").as_bytes())
        .replace('-', "+")
        .replace('_', "/");
    while !text.len().is_multiple_of(4) {
        text.push('=');
    }
    format!("Basic {text}")
}

#[expect(
    clippy::disallowed_methods,
    reason = "the demo is a shell: it is where sockets are opened"
)]
fn send(
    at: SocketAddr,
    method: &str,
    target: &str,
    headers: &[(&str, &str)],
    body: Option<&str>,
) -> Result<Response<Vec<u8>>, Box<dyn Error>> {
    let body = body.unwrap_or_default();
    let mut request = format!("{method} {target} HTTP/1.1\r\n");
    write!(request, "host: {at}\r\nconnection: close\r\n")?;
    for (name, value) in headers {
        write!(request, "{name}: {value}\r\n")?;
    }
    write!(request, "content-length: {}\r\n\r\n{body}", body.len())?;
    let mut stream = TcpStream::connect(at)?;
    stream.set_read_timeout(Some(TIMEOUT))?;
    stream.write_all(request.as_bytes())?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer)?;
    parse(&answer).ok_or_else(|| format!("{target} answered no HTTP response").into())
}

fn wanted(
    target: &str,
    status: StatusCode,
    response: Response<Vec<u8>>,
) -> Result<Response<Vec<u8>>, Box<dyn Error>> {
    if response.status() == status {
        return Ok(response);
    }
    let path = target.split('?').next().unwrap_or_default();
    let body = String::from_utf8_lossy(response.body());
    Err(format!("{path} answered {}: {body}", response.status()).into())
}

#[derive(Clone, Copy)]
pub(crate) struct App {
    pub(crate) at: SocketAddr,
}

impl App {
    pub(crate) fn get(self, target: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        let response = send(self.at, "GET", target, &[], None)?;
        Ok(wanted(target, StatusCode::OK, response)?.into_body())
    }

    pub(crate) fn post_form(
        self,
        target: &str,
        credentials: &str,
        form: &str,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let headers = [("authorization", credentials), ("content-type", FORM)];
        let response = send(self.at, "POST", target, &headers, Some(form))?;
        Ok(wanted(target, StatusCode::OK, response)?.into_body())
    }
}

pub(crate) struct Browser {
    at: SocketAddr,
    origin: String,
    cookies: BTreeMap<String, String>,
}

impl Browser {
    pub(crate) fn new(at: SocketAddr, origin: &str) -> Self {
        Self {
            at,
            origin: origin.to_owned(),
            cookies: BTreeMap::new(),
        }
    }

    fn cookie(&self) -> String {
        let pairs: Vec<String> = self
            .cookies
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect();
        pairs.join("; ")
    }

    fn keep(&mut self, response: &Response<Vec<u8>>) {
        for line in response.headers().get_all(SET_COOKIE) {
            let line = line.to_str().unwrap_or_default();
            let mut parts = line.split("; ");
            let Some((name, value)) = parts.next().and_then(|pair| pair.split_once('=')) else {
                continue;
            };
            if parts.any(|attribute| attribute == "Max-Age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
    }

    pub(crate) fn redirected(&mut self, target: &str) -> Result<String, Box<dyn Error>> {
        let response = send(self.at, "GET", target, &[("cookie", &self.cookie())], None)?;
        self.keep(&response);
        let response = wanted(target, StatusCode::FOUND, response)?;
        let location = response.headers().get(http::header::LOCATION);
        Ok(location
            .ok_or("a redirect to nowhere")?
            .to_str()?
            .to_owned())
    }

    pub(crate) fn post(&mut self, target: &str, body: &str) -> Result<Vec<u8>, Box<dyn Error>> {
        self.change("POST", target, body, StatusCode::OK)
    }

    pub(crate) fn change(
        &mut self,
        method: &str,
        target: &str,
        body: &str,
        status: StatusCode,
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let headers = [
            ("origin", self.origin.as_str()),
            ("content-type", "application/json"),
            ("cookie", &self.cookie()),
        ];
        let response = send(self.at, method, target, &headers, Some(body))?;
        self.keep(&response);
        Ok(wanted(target, status, response)?.into_body())
    }
}
