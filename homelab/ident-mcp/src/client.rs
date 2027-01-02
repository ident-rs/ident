//! Native HTTPS client using `ident-tls` and Ed25519 `private_key_jwt` (RFC 7523).
//!
//! Fetches short-lived `client_credentials` machine tokens scoped strictly to what the
//! `Config` permits (`directory:read` by default; `directory:read groups:write` only when
//! `allow_groups_write = true`). Tokens and private keys are never logged.

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::Signer as _;
use ident_base::b64url_encode;
use ident_tls::rustls_pki_types::ServerName;
use ident_tls::{client_config, connect_tls};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::Config;
use crate::{Error, ErrorKind};

const MAX_HTTP_BODY: usize = 4 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const DIRECTORY_RESOURCE_SUFFIX: &str = "/api/v1/directory";
const ROSTER_PATH: &str = "/api/v1/directory/roster";
const GROUPS_PATH: &str = "/api/v1/directory/groups";
const MEMBERSHIPS_PATH: &str = "/api/v1/directory/memberships";

/// Minimal user record returned by `GET /api/v1/directory/roster`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterUser {
    pub username: String,
    pub name: String,
    pub email: String,
    pub active: bool,
    pub groups: Vec<String>,
}

/// Directory roster returned by `ident-host`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    pub users: Vec<RosterUser>,
}

#[derive(Serialize)]
struct AssertionHeader<'a> {
    alg: &'static str,
    kid: &'a str,
}

#[derive(Serialize)]
struct AssertionClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    exp: u64,
    jti: &'a str,
}

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
}

#[derive(Serialize)]
struct GroupNameBody<'a> {
    name: &'a str,
}

#[derive(Serialize)]
struct MembershipsBody<'a> {
    groups: &'a [String],
}

#[expect(
    clippy::disallowed_methods,
    reason = "native MCP shell reads OS clock for private_key_jwt exp claim"
)]
fn now_secs() -> Result<u64, Error> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::new(ErrorKind::Auth, "system clock before unix epoch"))
}

#[expect(
    clippy::disallowed_methods,
    reason = "native MCP shell reads OS CSPRNG for private_key_jwt jti"
)]
fn random_jti() -> Result<String, Error> {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw)
        .map_err(|_| Error::new(ErrorKind::Auth, "failed to generate assertion jti"))?;
    let mut out = String::with_capacity(32);
    for b in raw {
        out.push_str(&format!("{b:02x}"));
    }
    Ok(out)
}

fn build_client_assertion(cfg: &Config) -> Result<Zeroizing<String>, Error> {
    let exp = now_secs()?.saturating_add(30);
    let jti = random_jti()?;
    let header_json = serde_json::to_vec(&AssertionHeader {
        alg: "EdDSA",
        kid: &cfg.kid,
    })
    .map_err(|_| Error::new(ErrorKind::Malformed, "failed to encode assertion header"))?;
    let claims_json = serde_json::to_vec(&AssertionClaims {
        iss: &cfg.client_id,
        sub: &cfg.client_id,
        aud: &cfg.issuer,
        exp,
        jti: &jti,
    })
    .map_err(|_| Error::new(ErrorKind::Malformed, "failed to encode assertion claims"))?;
    let input = format!(
        "{}.{}",
        b64url_encode(&header_json),
        b64url_encode(&claims_json)
    );
    let sig = cfg.signing_key.sign(input.as_bytes());
    Ok(Zeroizing::new(format!(
        "{input}.{}",
        b64url_encode(&sig.to_bytes())
    )))
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), Error> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| Error::new(ErrorKind::Config, "issuer must use https://"))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => {
            let port = p
                .parse::<u16>()
                .map_err(|_| Error::new(ErrorKind::Config, "invalid port in issuer URL"))?;
            (h.trim_matches(['[', ']']).to_owned(), port)
        }
        _ => (authority.trim_matches(['[', ']']).to_owned(), 443),
    };
    if host.is_empty() {
        return Err(Error::new(ErrorKind::Config, "empty host in issuer URL"));
    }
    Ok((host, port, path))
}

fn connect_tcp(cfg: &Config, host: &str, port: u16) -> Result<TcpStream, Error> {
    let stream = match cfg.connect_addr {
        Some(addr) => TcpStream::connect_timeout(&addr, HTTP_TIMEOUT),
        None => {
            let addr = (host, port)
                .to_socket_addrs()
                .map_err(|e| Error::new(ErrorKind::Io, format!("DNS resolution failed: {e}")))?
                .next()
                .ok_or_else(|| Error::new(ErrorKind::Io, "no socket address for issuer"))?;
            TcpStream::connect_timeout(&addr, HTTP_TIMEOUT)
        }
    }
    .map_err(|e| Error::new(ErrorKind::Io, format!("TCP connect failed: {e}")))?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
    Ok(stream)
}

fn https_request(
    cfg: &Config,
    method: &str,
    path: &str,
    extra_headers: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<(u16, Vec<u8>), Error> {
    let (host, port, base_path) = parse_https_url(&cfg.issuer)?;
    let full_path = if base_path == "/" {
        path.to_owned()
    } else {
        format!("{}{path}", base_path.trim_end_matches('/'))
    };
    let sni_host = cfg.server_name.clone().unwrap_or_else(|| host.clone());
    let server_name = ServerName::try_from(sni_host)
        .map_err(|_| Error::new(ErrorKind::Tls, "invalid TLS server name"))?
        .to_owned();
    let tls_cfg = client_config(cfg.ca_roots.clone())
        .map_err(|_| Error::new(ErrorKind::Tls, "failed to configure TLS client"))?;
    let tcp = connect_tcp(cfg, &host, port)?;
    let mut tls = connect_tls(tcp, tls_cfg, server_name)
        .map_err(|_| Error::new(ErrorKind::Tls, "TLS handshake failed"))?;

    let host_header = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: ident-mcp/0.1\r\n"
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if let Some(payload) = body {
        req.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));
        let mut full = Zeroizing::new(Vec::with_capacity(req.len().saturating_add(payload.len())));
        full.extend_from_slice(req.as_bytes());
        full.extend_from_slice(payload);
        tls.write_all(&full)
            .map_err(|e| Error::new(ErrorKind::Io, format!("TLS write failed: {e}")))?;
    } else {
        req.push_str("\r\n");
        tls.write_all(req.as_bytes())
            .map_err(|e| Error::new(ErrorKind::Io, format!("TLS write failed: {e}")))?;
    }
    tls.flush()
        .map_err(|e| Error::new(ErrorKind::Io, format!("TLS flush failed: {e}")))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4_096];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > MAX_HTTP_BODY.saturating_add(65_536) {
                    return Err(Error::new(ErrorKind::TooLarge, "HTTP response too large"));
                }
                if let Some(slice) = chunk.get(..n) {
                    raw.extend_from_slice(slice);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(e) => return Err(Error::new(ErrorKind::Io, format!("TLS read failed: {e}"))),
        }
    }
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), Error> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::new(ErrorKind::Malformed, "malformed HTTP response"))?;
    let head = core::str::from_utf8(
        raw.get(..sep)
            .ok_or_else(|| Error::new(ErrorKind::Malformed, "malformed HTTP headers"))?,
    )
    .map_err(|_| Error::new(ErrorKind::Malformed, "non-UTF-8 HTTP headers"))?;
    let rest = raw
        .get(sep.saturating_add(4)..)
        .ok_or_else(|| Error::new(ErrorKind::Malformed, "missing HTTP body"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::new(ErrorKind::Malformed, "missing HTTP status line"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::new(ErrorKind::Malformed, "invalid HTTP status code"))?;
    let mut chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("transfer-encoding")
            && v.to_ascii_lowercase().contains("chunked")
        {
            chunked = true;
        }
    }
    let body = if chunked {
        decode_chunked(rest)?
    } else {
        rest.to_vec()
    };
    if body.len() > MAX_HTTP_BODY {
        return Err(Error::new(ErrorKind::TooLarge, "HTTP body too large"));
    }
    Ok((status, body))
}

fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| Error::new(ErrorKind::Malformed, "malformed chunked body"))?;
        let size_line = core::str::from_utf8(
            rest.get(..crlf)
                .ok_or_else(|| Error::new(ErrorKind::Malformed, "malformed chunk size"))?,
        )
        .map_err(|_| Error::new(ErrorKind::Malformed, "non-UTF-8 chunk size"))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| Error::new(ErrorKind::Malformed, "invalid chunk size"))?;
        rest = rest
            .get(crlf.saturating_add(2)..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed, "truncated chunk"))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > MAX_HTTP_BODY {
            return Err(Error::new(ErrorKind::TooLarge, "chunked body too large"));
        }
        let (chunk, next) = rest
            .split_at_checked(size)
            .ok_or_else(|| Error::new(ErrorKind::Malformed, "truncated chunk payload"))?;
        out.extend_from_slice(chunk);
        rest = next
            .get(2..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed, "missing chunk trailer"))?;
    }
    Ok(out)
}

fn form_encode(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn fetch_token(cfg: &Config, scope: &str) -> Result<Zeroizing<String>, Error> {
    let assertion = build_client_assertion(cfg)?;
    let resource = format!("{}{DIRECTORY_RESOURCE_SUFFIX}", cfg.issuer);
    let form = Zeroizing::new(format!(
        "grant_type=client_credentials&resource={}&scope={}&client_assertion_type={}&client_assertion={}",
        form_encode(&resource),
        form_encode(scope),
        form_encode(ASSERTION_TYPE),
        form_encode(&assertion),
    ));
    let (status, body) = https_request(
        cfg,
        "POST",
        "/token",
        &[("Content-Type", "application/x-www-form-urlencoded")],
        Some(form.as_bytes()),
    )?;
    if status == 403 {
        return Err(Error::new(
            ErrorKind::Forbidden,
            "token endpoint refused requested scope",
        ));
    }
    if status != 200 {
        return Err(Error::new(
            ErrorKind::Auth,
            format!("token endpoint returned HTTP {status}"),
        ));
    }
    let reply: TokenReply = serde_json::from_slice(&body)
        .map_err(|_| Error::new(ErrorKind::Malformed, "invalid token response JSON"))?;
    Ok(Zeroizing::new(reply.access_token))
}

pub fn validate_group_name(name: &str) -> Result<(), Error> {
    if name.len() > 32 {
        return Err(Error::new(ErrorKind::Validation, "invalid group name"));
    }
    match name.as_bytes().split_first() {
        Some((first, tail))
            if first.is_ascii_lowercase()
                && tail
                    .iter()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-') =>
        {
            Ok(())
        }
        _ => Err(Error::new(ErrorKind::Validation, "invalid group name")),
    }
}

pub fn validate_username(name: &str) -> Result<(), Error> {
    if name.len() > 32 || name.ends_with('.') || name.contains("..") {
        return Err(Error::new(ErrorKind::Validation, "invalid username"));
    }
    match name.as_bytes().split_first() {
        Some((first, tail))
            if first.is_ascii_lowercase()
                && tail.iter().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || *b == b'-'
                        || *b == b'_'
                        || *b == b'.'
                }) =>
        {
            Ok(())
        }
        _ => Err(Error::new(ErrorKind::Validation, "invalid username")),
    }
}

fn map_status_err(status: u16, body: &[u8]) -> Error {
    let text = core::str::from_utf8(body).unwrap_or("");
    let kind = match status {
        401 => ErrorKind::Auth,
        403 => ErrorKind::Forbidden,
        400 | 422 => ErrorKind::Validation,
        _ => ErrorKind::Http,
    };
    Error::new(kind, format!("HTTP {status}: {text}"))
}

/// Fetches the live roster from `<issuer>/api/v1/directory/roster`.
pub fn fetch_roster(cfg: &Config) -> Result<Roster, Error> {
    let token = fetch_token(cfg, "directory:read")?;
    let auth = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let (status, body) = https_request(
        cfg,
        "GET",
        ROSTER_PATH,
        &[("Authorization", auth.as_str())],
        None,
    )?;
    if status != 200 {
        return Err(map_status_err(status, &body));
    }
    serde_json::from_slice(&body)
        .map_err(|_| Error::new(ErrorKind::Malformed, "invalid roster JSON"))
}

/// Acquires a `groups:write` token (fails closed if the token endpoint refuses it).
pub fn acquire_write_token(cfg: &Config) -> Result<Zeroizing<String>, Error> {
    if !cfg.allow_groups_write {
        return Err(Error::new(
            ErrorKind::Forbidden,
            "groups:write is disabled in ident-mcp configuration",
        ));
    }
    fetch_token(cfg, "directory:read groups:write")
}

/// Creates a group via `POST /api/v1/directory/groups`.
pub fn create_group(cfg: &Config, token: &str, name: &str) -> Result<(), Error> {
    validate_group_name(name)?;
    let payload = serde_json::to_vec(&GroupNameBody { name })
        .map_err(|_| Error::new(ErrorKind::Malformed, "failed to encode group body"))?;
    let auth = Zeroizing::new(format!("Bearer {token}"));
    let (status, body) = https_request(
        cfg,
        "POST",
        GROUPS_PATH,
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        Some(&payload),
    )?;
    if status == 201 || status == 200 {
        Ok(())
    } else {
        Err(map_status_err(status, &body))
    }
}

/// Removes a group via `DELETE /api/v1/directory/groups/{name}`.
pub fn remove_group(cfg: &Config, token: &str, name: &str) -> Result<(), Error> {
    validate_group_name(name)?;
    let path = format!("{GROUPS_PATH}/{name}");
    let auth = Zeroizing::new(format!("Bearer {token}"));
    let (status, body) = https_request(
        cfg,
        "DELETE",
        &path,
        &[("Authorization", auth.as_str())],
        None,
    )?;
    if status == 200 || status == 204 {
        Ok(())
    } else {
        Err(map_status_err(status, &body))
    }
}

/// Sets a user's groups via `PUT /api/v1/directory/memberships/{username}`.
pub fn set_memberships(
    cfg: &Config,
    token: &str,
    username: &str,
    groups: &[String],
) -> Result<(), Error> {
    validate_username(username)?;
    for g in groups {
        validate_group_name(g)?;
    }
    let path = format!("{MEMBERSHIPS_PATH}/{username}");
    let payload = serde_json::to_vec(&MembershipsBody { groups })
        .map_err(|_| Error::new(ErrorKind::Malformed, "failed to encode memberships body"))?;
    let auth = Zeroizing::new(format!("Bearer {token}"));
    let (status, body) = https_request(
        cfg,
        "PUT",
        &path,
        &[
            ("Authorization", auth.as_str()),
            ("Content-Type", "application/json"),
        ],
        Some(&payload),
    )?;
    if status == 200 {
        Ok(())
    } else {
        Err(map_status_err(status, &body))
    }
}
