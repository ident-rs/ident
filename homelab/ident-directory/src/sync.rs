//! Native HTTPS roster sync client (using `ident-tls`) and atomic `0600` disk cache.
//!
//! Signs an Ed25519 `private_key_jwt` client assertion, exchanges it at
//! `<issuer>/token` for a `client_credentials` token scoped to `directory:read`,
//! fetches `<issuer>/api/v1/directory/roster`, and atomically persists the roster
//! on disk so LAN 802.1X continues working during WAN/remote outages.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ed25519_dalek::{Signer as _, SigningKey};
use ident_base::{Entropy, UnixTime, b64url_encode};
use ident_tls::rustls::RootCertStore;
use ident_tls::rustls_pki_types::ServerName;
use ident_tls::{client_config, connect_tls};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::eap_tls::CertIdentities;
use crate::{Error, ErrorKind};

const MAX_HTTP_BODY: usize = 4 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(10);
const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
const ROSTER_RESOURCE_SUFFIX: &str = "/api/v1/directory";
const ROSTER_PATH: &str = "/api/v1/directory/roster";

/// Minimal user record returned by `GET /api/v1/directory/roster`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosterUser {
    pub username: String,
    pub name: String,
    pub email: String,
    pub active: bool,
    pub groups: Vec<String>,
}

/// Cached directory roster stored locally on disk.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    pub users: Vec<RosterUser>,
}

impl Roster {
    /// Finds an active roster user matching any SAN email or subject CN from a client certificate.
    pub fn find_active_by_cert(&self, ids: &CertIdentities) -> Option<&RosterUser> {
        self.users.iter().find(|user| {
            if !user.active {
                return false;
            }
            if ids
                .emails
                .iter()
                .any(|e| e.eq_ignore_ascii_case(&user.email))
            {
                return true;
            }
            if let Some(ref cn) = ids.common_name
                && (cn.eq_ignore_ascii_case(&user.username) || cn.eq_ignore_ascii_case(&user.email))
            {
                return true;
            }
            false
        })
    }
}

/// Configuration for syncing the roster from a remote `ident` deployment.
pub struct SyncConfig {
    pub issuer: String,
    pub client_id: String,
    pub kid: String,
    pub signing_key: SigningKey,
    pub ca_roots: RootCertStore,
    pub cache_path: PathBuf,
    /// Optional socket address override for loopback testing without DNS.
    pub connect_addr: Option<SocketAddr>,
    /// Optional TLS server name override for loopback testing.
    pub server_name: Option<String>,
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

/// Builds a compact Ed25519 `private_key_jwt` client assertion (RFC 7523).
pub fn build_client_assertion(
    signing_key: &SigningKey,
    client_id: &str,
    kid: &str,
    issuer: &str,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Result<Zeroizing<String>, Error> {
    let mut jti_raw = [0u8; 16];
    entropy.fill(&mut jti_raw);
    let mut jti = String::with_capacity(32);
    for b in jti_raw {
        jti.push_str(&format!("{b:02x}"));
    }
    let header_json = serde_json::to_vec(&AssertionHeader { alg: "EdDSA", kid })
        .map_err(|_| Error::new(ErrorKind::Malformed))?;
    let claims_json = serde_json::to_vec(&AssertionClaims {
        iss: client_id,
        sub: client_id,
        aud: issuer,
        exp: now.saturating_add(30).secs(),
        jti: &jti,
    })
    .map_err(|_| Error::new(ErrorKind::Malformed))?;
    let input = format!(
        "{}.{}",
        b64url_encode(&header_json),
        b64url_encode(&claims_json)
    );
    let sig = signing_key.sign(input.as_bytes());
    Ok(Zeroizing::new(format!(
        "{input}.{}",
        b64url_encode(&sig.to_bytes())
    )))
}

fn parse_https_url(url: &str) -> Result<(String, u16, String), Error> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| Error::new(ErrorKind::Unsupported))?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_owned()),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => {
            let port = p
                .parse::<u16>()
                .map_err(|_| Error::new(ErrorKind::Malformed))?;
            (h.trim_matches(['[', ']']).to_owned(), port)
        }
        _ => (authority.trim_matches(['[', ']']).to_owned(), 443),
    };
    if host.is_empty() {
        return Err(Error::new(ErrorKind::Malformed));
    }
    Ok((host, port, path))
}

fn connect_tcp(
    host: &str,
    port: u16,
    override_addr: Option<SocketAddr>,
) -> Result<TcpStream, Error> {
    let stream = match override_addr {
        Some(addr) => TcpStream::connect_timeout(&addr, HTTP_TIMEOUT),
        None => {
            let addr = (host, port)
                .to_socket_addrs()
                .map_err(|_| Error::new(ErrorKind::Io))?
                .next()
                .ok_or_else(|| Error::new(ErrorKind::Io))?;
            TcpStream::connect_timeout(&addr, HTTP_TIMEOUT)
        }
    }
    .map_err(|_| Error::new(ErrorKind::Io))?;
    let _ = stream.set_read_timeout(Some(HTTP_TIMEOUT));
    let _ = stream.set_write_timeout(Some(HTTP_TIMEOUT));
    Ok(stream)
}

fn https_request(
    cfg: &SyncConfig,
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
        .map_err(|_| Error::new(ErrorKind::Malformed))?
        .to_owned();
    let tls_cfg = client_config(cfg.ca_roots.clone()).map_err(|_| Error::new(ErrorKind::Io))?;
    let tcp = connect_tcp(&host, port, cfg.connect_addr)?;
    let mut tls = connect_tls(tcp, tls_cfg, server_name).map_err(|_| Error::new(ErrorKind::Io))?;

    let host_header = if port == 443 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };
    let mut req = format!(
        "{method} {full_path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: ident-directory/0.1\r\n"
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
            .map_err(|_| Error::new(ErrorKind::Io))?;
    } else {
        req.push_str("\r\n");
        tls.write_all(req.as_bytes())
            .map_err(|_| Error::new(ErrorKind::Io))?;
    }
    tls.flush().map_err(|_| Error::new(ErrorKind::Io))?;

    let mut raw = Vec::new();
    let mut chunk = [0u8; 4_096];
    loop {
        match tls.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > MAX_HTTP_BODY.saturating_add(65_536) {
                    return Err(Error::new(ErrorKind::TooLarge));
                }
                if let Some(slice) = chunk.get(..n) {
                    raw.extend_from_slice(slice);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(_) => return Err(Error::new(ErrorKind::Io)),
        }
    }
    parse_http_response(&raw)
}

fn parse_http_response(raw: &[u8]) -> Result<(u16, Vec<u8>), Error> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let head = core::str::from_utf8(
        raw.get(..sep)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?,
    )
    .map_err(|_| Error::new(ErrorKind::Malformed))?;
    let rest = raw
        .get(sep.saturating_add(4)..)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let mut lines = head.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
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
        return Err(Error::new(ErrorKind::TooLarge));
    }
    Ok((status, body))
}

fn decode_chunked(mut rest: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    loop {
        let crlf = rest
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let size_line = core::str::from_utf8(
            rest.get(..crlf)
                .ok_or_else(|| Error::new(ErrorKind::Malformed))?,
        )
        .map_err(|_| Error::new(ErrorKind::Malformed))?;
        let size_hex = size_line.split(';').next().unwrap_or("").trim();
        let size =
            usize::from_str_radix(size_hex, 16).map_err(|_| Error::new(ErrorKind::Malformed))?;
        rest = rest
            .get(crlf.saturating_add(2)..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        if size == 0 {
            break;
        }
        if out.len().saturating_add(size) > MAX_HTTP_BODY {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let (chunk, next) = rest
            .split_at_checked(size)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        out.extend_from_slice(chunk);
        rest = next
            .get(2..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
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

/// Fetches a fresh machine token, downloads the directory roster, and caches it atomically.
pub fn sync_once(
    cfg: &SyncConfig,
    now: UnixTime,
    entropy: &mut impl Entropy,
) -> Result<Roster, Error> {
    let assertion = build_client_assertion(
        &cfg.signing_key,
        &cfg.client_id,
        &cfg.kid,
        &cfg.issuer,
        now,
        entropy,
    )?;
    let resource = format!(
        "{}{ROSTER_RESOURCE_SUFFIX}",
        cfg.issuer.trim_end_matches('/')
    );
    let form = Zeroizing::new(format!(
        "grant_type=client_credentials&resource={}&client_assertion_type={}&client_assertion={}",
        form_encode(&resource),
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
    if status != 200 {
        return Err(Error::new(ErrorKind::InvalidCredentials));
    }
    let reply: TokenReply =
        serde_json::from_slice(&body).map_err(|_| Error::new(ErrorKind::Malformed))?;
    let auth_header = Zeroizing::new(format!("Bearer {}", reply.access_token));
    let (status, roster_bytes) = https_request(
        cfg,
        "GET",
        ROSTER_PATH,
        &[("Authorization", auth_header.as_str())],
        None,
    )?;
    if status != 200 {
        return Err(Error::new(ErrorKind::InvalidCredentials));
    }
    let roster: Roster =
        serde_json::from_slice(&roster_bytes).map_err(|_| Error::new(ErrorKind::Malformed))?;
    save_cache(&cfg.cache_path, &roster)?;
    Ok(roster)
}

/// Atomically writes the roster JSON cache to disk with mode `0600` on Unix.
#[expect(
    clippy::disallowed_methods,
    reason = "sync client persists cached roster atomically via temp file + sync_all + rename"
)]
pub fn save_cache(path: &Path, roster: &Roster) -> Result<(), Error> {
    let encoded = serde_json::to_vec(roster).map_err(|_| Error::new(ErrorKind::Malformed))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|_| Error::new(ErrorKind::Io))?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file: File = opts.open(&tmp).map_err(|_| Error::new(ErrorKind::Io))?;
    file.write_all(&encoded)
        .map_err(|_| Error::new(ErrorKind::Io))?;
    file.sync_all().map_err(|_| Error::new(ErrorKind::Io))?;
    drop(file);
    fs::rename(&tmp, path).map_err(|_| Error::new(ErrorKind::Io))?;
    Ok(())
}

/// Loads a previously cached roster from disk.
#[expect(
    clippy::disallowed_methods,
    reason = "sync client loads the cached roster from disk on startup or offline fallback"
)]
pub fn load_cache(path: &Path) -> Result<Roster, Error> {
    let bytes = fs::read(path).map_err(|_| Error::new(ErrorKind::Io))?;
    if bytes.len() > MAX_HTTP_BODY {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    serde_json::from_slice(&bytes).map_err(|_| Error::new(ErrorKind::Malformed))
}

/// Helper to load a PKCS#8 PEM Ed25519 signing key from disk for `private_key_jwt`.
#[expect(
    clippy::disallowed_methods,
    reason = "loads operator-supplied Ed25519 signing key PEM file"
)]
pub fn load_ed25519_key_pem(path: &Path) -> Result<SigningKey, Error> {
    let pem = Zeroizing::new(fs::read(path).map_err(|_| Error::new(ErrorKind::Io))?);
    let key_der =
        ident_tls::parse_private_key_pem(&pem).map_err(|_| Error::new(ErrorKind::Malformed))?;
    let der = key_der.secret_der();
    ed25519_dalek::pkcs8::DecodePrivateKey::from_pkcs8_der(der)
        .map_err(|_| Error::new(ErrorKind::Malformed))
}
