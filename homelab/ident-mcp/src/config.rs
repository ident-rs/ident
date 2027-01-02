//! Configuration loading for `ident-mcp`.
//!
//! All file access in MCP tools is strictly pinned to the paths configured here.
//! Tool callers cannot pass arbitrary filesystem paths.

use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use ident_tls::parse_root_store_pem;
use ident_tls::rustls::RootCertStore;
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::{Error, ErrorKind};

const MAX_CONFIG_BYTES: usize = 65_536;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    issuer: String,
    client_id: String,
    kid: String,
    key_path: PathBuf,
    apps_path: PathBuf,
    #[serde(default)]
    directory_config_path: Option<PathBuf>,
    #[serde(default)]
    ca_cert_path: Option<PathBuf>,
    #[serde(default)]
    allow_groups_write: bool,
    #[serde(default)]
    connect_addr: Option<SocketAddr>,
    #[serde(default)]
    server_name: Option<String>,
}

/// Validated runtime configuration for `ident-mcp`.
pub struct Config {
    pub issuer: String,
    pub client_id: String,
    pub kid: String,
    pub signing_key: SigningKey,
    pub apps_path: PathBuf,
    pub directory_config_path: Option<PathBuf>,
    pub ca_roots: RootCertStore,
    pub allow_groups_write: bool,
    pub connect_addr: Option<SocketAddr>,
    pub server_name: Option<String>,
}

impl Config {
    #[expect(
        clippy::disallowed_methods,
        reason = "native MCP shell loads operator-supplied config file"
    )]
    pub fn load(path: &Path) -> Result<Self, Error> {
        let bytes = fs::read(path)
            .map_err(|e| Error::new(ErrorKind::Config, format!("cannot read config: {e}")))?;
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(Error::new(ErrorKind::TooLarge, "config file is too large"));
        }
        let raw: RawConfig = serde_json::from_slice(&bytes)
            .map_err(|e| Error::new(ErrorKind::Config, format!("invalid config JSON: {e}")))?;
        if !raw.issuer.starts_with("https://") {
            return Err(Error::new(
                ErrorKind::Config,
                "issuer must use https:// scheme",
            ));
        }
        if raw.client_id.is_empty() || raw.kid.is_empty() {
            return Err(Error::new(
                ErrorKind::Config,
                "client_id and kid must be non-empty",
            ));
        }
        let signing_key = load_ed25519_key_pem(&raw.key_path)?;
        let ca_roots = match raw.ca_cert_path {
            Some(ref cert_path) => load_ca_store(cert_path)?,
            None => RootCertStore::empty(),
        };
        Ok(Self {
            issuer: raw.issuer.trim_end_matches('/').to_owned(),
            client_id: raw.client_id,
            kid: raw.kid,
            signing_key,
            apps_path: raw.apps_path,
            directory_config_path: raw.directory_config_path,
            ca_roots,
            allow_groups_write: raw.allow_groups_write,
            connect_addr: raw.connect_addr,
            server_name: raw.server_name,
        })
    }

    pub fn requested_scope(&self) -> &'static str {
        if self.allow_groups_write {
            "directory:read groups:write"
        } else {
            "directory:read"
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "native MCP shell loads operator-supplied Ed25519 signing key PEM"
)]
pub fn load_ed25519_key_pem(path: &Path) -> Result<SigningKey, Error> {
    let pem = Zeroizing::new(
        fs::read(path)
            .map_err(|e| Error::new(ErrorKind::Config, format!("cannot read signing key: {e}")))?,
    );
    let key_der = ident_tls::parse_private_key_pem(&pem)
        .map_err(|_| Error::new(ErrorKind::Config, "invalid private key PEM"))?;
    ed25519_dalek::pkcs8::DecodePrivateKey::from_pkcs8_der(key_der.secret_der())
        .map_err(|_| Error::new(ErrorKind::Config, "signing key must be Ed25519 PKCS#8"))
}

#[expect(
    clippy::disallowed_methods,
    reason = "native MCP shell loads operator-supplied CA certificate bundle PEM"
)]
fn load_ca_store(path: &Path) -> Result<RootCertStore, Error> {
    let pem = fs::read(path)
        .map_err(|e| Error::new(ErrorKind::Config, format!("cannot read CA cert: {e}")))?;
    parse_root_store_pem(&pem)
        .map_err(|_| Error::new(ErrorKind::Config, "invalid CA certificate PEM"))
}
