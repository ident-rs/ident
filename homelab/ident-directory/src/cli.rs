//! Runnable CLI daemon (`directory --config <path>`) for LAN 802.1X EAP-TLS,
//! MAB, optional LDAPS, and background roster sync with offline cache survival.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write as _};
use std::net::{TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use ident_base::{Entropy, SecretBytes, UnixTime};
use ident_tls::{
    load_certs_pem, load_private_key_pem, load_root_store_pem, server_config, server_config_mtls,
};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::auth::DirectoryAuthenticator;
use crate::eap_tls::{EapTlsConfig, EapTlsHandler};
use crate::radius::{MAX_RADIUS_PACKET_LEN, normalize_mac};
use crate::server::{LdapConfig, handle_ldaps_connection, process_eap_or_mab_packet};
use crate::sync::{Roster, SyncConfig, load_cache, load_ed25519_key_pem, sync_once};

const USAGE: &str = "usage: directory --config <path>";

struct OsEntropy;

impl Entropy for OsEntropy {
    #[expect(
        clippy::disallowed_methods,
        reason = "CLI daemon shell sources OS randomness for RADIUS State and MPPE salts"
    )]
    fn fill(&mut self, out: &mut [u8]) {
        let _ = getrandom::fill(out);
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "CLI daemon shell reads OS wall clock for sync assertions"
)]
fn unix_now() -> UnixTime {
    UnixTime::from(SystemTime::now())
}

#[expect(
    clippy::disallowed_methods,
    reason = "CLI daemon shell reads OS monotonic clock for EAP-TLS session TTLs"
)]
fn instant_now() -> Instant {
    Instant::now()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileConfig {
    pub radius_bind: Option<String>,
    pub radius_secret_file: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub require_message_authenticator: bool,
    pub tls_cert: Option<PathBuf>,
    pub tls_key: Option<PathBuf>,
    pub client_ca: Option<PathBuf>,
    pub ldaps_bind: Option<String>,
    #[serde(default)]
    pub group_vlans: Vec<GroupVlan>,
    pub default_vlan: Option<u16>,
    #[serde(default = "default_true")]
    pub require_group_match: bool,
    #[serde(default)]
    pub mab_allowlist: Vec<MabEntry>,
    pub sync: Option<SyncFileConfig>,
    pub cache_path: Option<PathBuf>,
}

const fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupVlan {
    pub group: String,
    pub vlan: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MabEntry {
    pub mac: String,
    pub vlan: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncFileConfig {
    pub issuer: String,
    pub client_id: String,
    pub kid: String,
    pub private_key_file: PathBuf,
    pub ca_file: PathBuf,
    pub cache_path: PathBuf,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
}

const fn default_interval() -> u64 {
    300
}

#[expect(
    clippy::disallowed_methods,
    reason = "CLI daemon shell reads operator-supplied config and secret files"
)]
fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, String> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn parse_config_path(args: impl IntoIterator<Item = String>) -> Result<PathBuf, String> {
    let mut iter = args.into_iter();
    let mut path = None;
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--config" => {
                let val = iter
                    .next()
                    .ok_or_else(|| "missing value for --config".to_owned())?;
                path = Some(PathBuf::from(val));
            }
            _ => return Err(format!("unknown argument: {arg}")),
        }
    }
    path.ok_or_else(|| "--config is required".to_owned())
}

fn build_mab_map(entries: &[MabEntry]) -> Result<BTreeMap<String, Option<u16>>, String> {
    let mut map = BTreeMap::new();
    for entry in entries {
        let mac = normalize_mac(&entry.mac)
            .ok_or_else(|| format!("invalid MAC address in mab_allowlist: {}", entry.mac))?;
        map.insert(mac, entry.vlan);
    }
    Ok(map)
}

#[expect(
    clippy::disallowed_methods,
    reason = "CLI daemon shell binds configured UDP/TCP listening sockets"
)]
fn run_inner(config_path: &Path) -> Result<(), String> {
    let raw_cfg = read_file(config_path)?;
    let cfg: FileConfig =
        serde_json::from_slice(&raw_cfg).map_err(|e| format!("invalid config JSON: {e}"))?;

    let initial_cache = cfg
        .sync
        .as_ref()
        .map(|s| s.cache_path.as_path())
        .or(cfg.cache_path.as_deref());
    let initial_roster = initial_cache
        .and_then(|p| load_cache(p).ok())
        .unwrap_or_default();
    let roster = Arc::new(RwLock::new(initial_roster));

    if let Some(sync_file) = cfg.sync {
        let signing_key = load_ed25519_key_pem(&sync_file.private_key_file)
            .map_err(|e| format!("sync key: {e}"))?;
        let ca_roots =
            load_root_store_pem(&sync_file.ca_file).map_err(|e| format!("sync CA: {e}"))?;
        let interval = Duration::from_secs(sync_file.interval_secs.max(30));
        let sync_cfg = SyncConfig {
            issuer: sync_file.issuer,
            client_id: sync_file.client_id,
            kid: sync_file.kid,
            signing_key,
            ca_roots,
            cache_path: sync_file.cache_path,
            connect_addr: None,
            server_name: None,
        };
        let roster_clone = Arc::clone(&roster);
        thread::spawn(move || {
            let mut entropy = OsEntropy;
            loop {
                match sync_once(&sync_cfg, unix_now(), &mut entropy) {
                    Ok(fresh) => {
                        if let Ok(mut guard) = roster_clone.write() {
                            *guard = fresh;
                        }
                    }
                    Err(_) => {
                        let _ = writeln!(
                            io::stderr(),
                            "directory: sync failed; keeping cached roster"
                        );
                    }
                }
                thread::sleep(interval);
            }
        });
    }

    let mut handles = Vec::new();

    if let (Some(bind), Some(cert_path), Some(key_path)) = (
        cfg.ldaps_bind.as_deref(),
        cfg.tls_cert.as_deref(),
        cfg.tls_key.as_deref(),
    ) {
        let certs = load_certs_pem(cert_path).map_err(|e| format!("LDAPS cert: {e}"))?;
        let key = load_private_key_pem(key_path).map_err(|e| format!("LDAPS key: {e}"))?;
        let tls_cfg = server_config(certs, key).map_err(|e| format!("LDAPS TLS: {e}"))?;
        let listener = TcpListener::bind(bind).map_err(|e| format!("LDAPS bind {bind}: {e}"))?;
        handles.push(thread::spawn(move || {
            let ldap_cfg = LdapConfig::default();
            for incoming in listener.incoming() {
                let Ok(stream) = incoming else { continue };
                let tls = Arc::clone(&tls_cfg);
                let lcfg = ldap_cfg.clone();
                thread::spawn(move || {
                    if let Ok(mut auth) = DirectoryAuthenticator::new(ident_factor::Digits::Six) {
                        let mut rng = OsEntropy;
                        let _ = handle_ldaps_connection(
                            stream,
                            tls,
                            &mut auth,
                            &lcfg,
                            unix_now(),
                            &mut rng,
                        );
                    }
                });
            }
        }));
    }

    if let (Some(bind), Some(secret_path), Some(cert_path), Some(key_path), Some(ca_path)) = (
        cfg.radius_bind.as_deref(),
        cfg.radius_secret_file.as_deref(),
        cfg.tls_cert.as_deref(),
        cfg.tls_key.as_deref(),
        cfg.client_ca.as_deref(),
    ) {
        let secret_bytes = read_file(secret_path)?;
        let trimmed = secret_bytes.as_slice().trim_ascii_end().to_vec();
        if trimmed.is_empty() {
            return Err("RADIUS shared secret file is empty".to_owned());
        }
        let shared_secret = SecretBytes::new(trimmed);
        let certs = load_certs_pem(cert_path).map_err(|e| format!("RADIUS cert: {e}"))?;
        let key = load_private_key_pem(key_path).map_err(|e| format!("RADIUS key: {e}"))?;
        let client_ca =
            Arc::new(load_root_store_pem(ca_path).map_err(|e| format!("client CA: {e}"))?);
        let tls_cfg = server_config_mtls(
            certs,
            key,
            client_ca,
            &[
                &ident_tls::rustls::version::TLS13,
                &ident_tls::rustls::version::TLS12,
            ],
        )
        .map_err(|e| format!("RADIUS TLS: {e}"))?;
        let mut eap_cfg = EapTlsConfig::new(tls_cfg, shared_secret);
        eap_cfg.require_message_authenticator = cfg.require_message_authenticator;
        eap_cfg.group_vlans = cfg
            .group_vlans
            .into_iter()
            .map(|g| (g.group, g.vlan))
            .collect();
        eap_cfg.default_vlan = cfg.default_vlan;
        eap_cfg.require_group_match = cfg.require_group_match;
        let mab_map = build_mab_map(&cfg.mab_allowlist)?;
        let socket = UdpSocket::bind(bind).map_err(|e| format!("RADIUS bind {bind}: {e}"))?;
        let mut handler = EapTlsHandler::new(eap_cfg);
        let mut rng = OsEntropy;
        let mut buf = Zeroizing::new(vec![0u8; MAX_RADIUS_PACKET_LEN]);
        loop {
            let Ok((len, peer)) = socket.recv_from(&mut buf) else {
                continue;
            };
            let Some(raw) = buf.get(..len) else {
                continue;
            };
            let snapshot: Roster = roster.read().map(|g| g.clone()).unwrap_or_default();
            if let Some((_, reply)) = process_eap_or_mab_packet(
                raw,
                &mut handler,
                &snapshot,
                &mab_map,
                instant_now(),
                &mut rng,
            ) {
                let _ = socket.send_to(&reply, peer);
            }
        }
    }

    for handle in handles {
        let _ = handle.join();
    }
    Ok(())
}

/// CLI entrypoint for the `directory` binary.
pub fn run(args: impl IntoIterator<Item = String>) -> ExitCode {
    let path = match parse_config_path(args) {
        Ok(p) => p,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "{msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run_inner(&path) {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "directory: {msg}");
            ExitCode::FAILURE
        }
    }
}
