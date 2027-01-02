//! OpenSSL 3.x (`node:tls`) interoperability tests for `ident-tls`.
//!
//! Exercises both directions (`ident-tls` server <- `node:tls` client and
//! `ident-tls` client -> `node:tls` server) across ECDSA P-256 (PKCS#8 & SEC1),
//! ECDSA P-384, Ed25519, and ephemeral RSA-2048 keys, TLS 1.3 and TLS 1.2
//! cipher suites and key exchange groups, mutual TLS, and negative handshake
//! rejections.

use std::error::Error;
use std::io::{BufRead, BufReader, ErrorKind as IoErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ident_tls::rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ProtocolVersion, RootCertStore,
    ServerConfig, ServerConnection, StreamOwned, SupportedProtocolVersion,
};
use ident_tls::rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use ident_tls::{
    accept_tls, client_config, client_config_mtls, connect_tls, parse_private_key_pem, provider,
    server_config, server_config_mtls,
};

use super::{
    bind_loopback, connect_loopback, ed25519_pkcs8_der, ext_basic_constraints, ext_san, p256_key,
    p256_pkcs8_der, p256_sec1_key, p384_key, p384_pkcs8_der, pem_block, sign_cert_p256,
    spki_ed25519, spki_p256, spki_p384,
};

const SCRIPT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/node_interop.mjs");
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const ACCEPT_MAX_POLLS: usize = 300;

type Fail = Box<dyn Error>;

struct NodeOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

struct RsaKeypair {
    openssl_version: String,
    spki_der: Vec<u8>,
    pkcs8_pem: String,
    private_key: PrivateKeyDer<'static>,
}

struct LeafMaterial {
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
    key_pem: String,
}

struct CaBundle {
    cn: String,
    ca_key: p256::ecdsa::SigningKey,
    ca_cert: CertificateDer<'static>,
    ca_pem: String,
}

impl CaBundle {
    fn new(seed: u8, cn: &str) -> Result<Self, Fail> {
        let ca_key = p256_key(seed)?;
        let ca_cert = sign_cert_p256(
            1,
            cn,
            cn,
            spki_p256(&ca_key),
            &ca_key,
            vec![ext_basic_constraints(true)],
        );
        let ca_pem = pem_block("CERTIFICATE", ca_cert.as_ref());
        Ok(Self {
            cn: cn.to_owned(),
            ca_key,
            ca_cert,
            ca_pem,
        })
    }

    fn root_store(&self) -> Result<RootCertStore, Fail> {
        let mut roots = RootCertStore::empty();
        roots.add(self.ca_cert.clone())?;
        Ok(roots)
    }

    fn issue_server_leaf(
        &self,
        serial: u8,
        issuer_cn: &str,
        spki: Vec<u8>,
        key: PrivateKeyDer<'static>,
        key_pem: String,
    ) -> LeafMaterial {
        let cert = sign_cert_p256(
            serial,
            issuer_cn,
            "localhost",
            spki,
            &self.ca_key,
            vec![
                ext_basic_constraints(false),
                ext_san(Some("localhost"), None),
            ],
        );
        LeafMaterial { cert, key, key_pem }
    }

    fn issue_p256_client_leaf(&self, serial: u8, seed: u8) -> Result<LeafMaterial, Fail> {
        let cli_key = p256_key(seed)?;
        let key = p256_pkcs8_der(&cli_key);
        let key_pem = pem_block("PRIVATE KEY", key.secret_der());
        let cert = sign_cert_p256(
            serial,
            &self.cn,
            "alice",
            spki_p256(&cli_key),
            &self.ca_key,
            vec![
                ext_basic_constraints(false),
                ext_san(None, Some("alice@example.org")),
            ],
        );
        Ok(LeafMaterial { cert, key, key_pem })
    }

    fn issue_p256_server_leaf(&self, serial: u8, seed: u8) -> Result<LeafMaterial, Fail> {
        let srv_key = p256_key(seed)?;
        let key = p256_pkcs8_der(&srv_key);
        let key_pem = pem_block("PRIVATE KEY", key.secret_der());
        Ok(self.issue_server_leaf(serial, &self.cn, spki_p256(&srv_key), key, key_pem))
    }
}

fn decode_b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b.saturating_sub(b'A')),
        b'a'..=b'z' => Some(b.saturating_sub(b'a').saturating_add(26)),
        b'0'..=b'9' => Some(b.saturating_sub(b'0').saturating_add(52)),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64(input: &str) -> Result<Vec<u8>, Fail> {
    let bytes: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    let (chunks, remainder) = bytes.as_chunks::<4>();
    if !remainder.is_empty() {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity(chunks.len() * 3);
    for &[b0, b1, b2, b3] in chunks {
        let v0 = decode_b64_val(b0).ok_or("invalid base64 char 0")?;
        let v1 = decode_b64_val(b1).ok_or("invalid base64 char 1")?;
        out.push((v0 << 2) | (v1 >> 4));
        if b2 != b'=' {
            let v2 = decode_b64_val(b2).ok_or("invalid base64 char 2")?;
            out.push((v1 << 4) | (v2 >> 2));
            if b3 != b'=' {
                let v3 = decode_b64_val(b3).ok_or("invalid base64 char 3")?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

fn run_node_oneshot(args: &[&str], stdin_data: &str) -> Result<NodeOutput, Fail> {
    let mut child = Command::new("node")
        .arg(SCRIPT)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    if let Some(mut pipe) = child.stdin.take() {
        pipe.write_all(stdin_data.as_bytes())?;
    }
    let out = child.wait_with_output()?;
    Ok(NodeOutput {
        success: out.status.success(),
        stdout: String::from_utf8(out.stdout)?,
        stderr: String::from_utf8(out.stderr)?,
    })
}

fn generate_ephemeral_rsa() -> Result<RsaKeypair, Fail> {
    let out = run_node_oneshot(&["gen-rsa"], "")?;
    if !out.success {
        return Err(format!("node gen-rsa failed: {}", out.stderr).into());
    }
    let mut lines = out.stdout.lines();
    let openssl_line = lines.next().ok_or("missing OPENSSL line")?;
    let openssl_version = openssl_line
        .strip_prefix("OPENSSL ")
        .ok_or("malformed OPENSSL line")?
        .to_owned();
    assert!(
        openssl_version.starts_with("3."),
        "expected OpenSSL 3.x, got {openssl_version}"
    );
    let spki_line = lines.next().ok_or("missing SPKI line")?;
    let spki_b64 = spki_line
        .strip_prefix("SPKI ")
        .ok_or("malformed SPKI line")?;
    let spki_der = decode_base64(spki_b64)?;
    let pem_start = out
        .stdout
        .find("-----BEGIN PRIVATE KEY-----")
        .ok_or("missing PKCS#8 PEM in gen-rsa output")?;
    let pkcs8_pem = out
        .stdout
        .get(pem_start..)
        .ok_or("invalid PEM offset")?
        .to_owned();
    let private_key = parse_private_key_pem(pkcs8_pem.as_bytes())?;
    Ok(RsaKeypair {
        openssl_version,
        spki_der,
        pkcs8_pem,
        private_key,
    })
}

fn format_sections(ca: Option<&str>, cert: Option<&str>, key: Option<&str>) -> String {
    let mut out = String::new();
    if let Some(ca_pem) = ca {
        out.push_str("===CA===\n");
        out.push_str(ca_pem);
        if !ca_pem.ends_with('\n') {
            out.push('\n');
        }
    }
    if let Some(cert_pem) = cert {
        out.push_str("===CERT===\n");
        out.push_str(cert_pem);
        if !cert_pem.ends_with('\n') {
            out.push('\n');
        }
    }
    if let Some(key_pem) = key {
        out.push_str("===KEY===\n");
        out.push_str(key_pem);
        if !key_pem.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

fn parse_ok_line(stdout: &str) -> Result<(String, String), Fail> {
    let line = stdout
        .lines()
        .find(|l| l.starts_with("OK "))
        .ok_or_else(|| format!("missing OK line in node stdout: {stdout:?}"))?;
    let rest = line.strip_prefix("OK ").ok_or("missing OK prefix")?;
    let (proto, cipher) = rest
        .split_once(' ')
        .ok_or_else(|| format!("malformed OK line: {line:?}"))?;
    Ok((proto.to_owned(), cipher.to_owned()))
}

fn close_notify_server(tls: &mut StreamOwned<ServerConnection, TcpStream>) {
    tls.conn.send_close_notify();
    while tls.conn.wants_write() {
        match tls.conn.write_tls(&mut tls.sock) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    let _ = tls.sock.flush();
}

fn close_notify_client(tls: &mut StreamOwned<ClientConnection, TcpStream>) {
    tls.conn.send_close_notify();
    while tls.conn.wants_write() {
        match tls.conn.write_tls(&mut tls.sock) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
    }
    let _ = tls.sock.flush();
}

#[derive(Debug)]
struct ServerObservation {
    protocol: Option<ProtocolVersion>,
    suite: Option<CipherSuite>,
    kx_group: Option<NamedGroup>,
    peer_certs: Option<usize>,
}

fn expect_err<T: std::fmt::Debug, E>(res: Result<T, E>, msg: &str) -> Result<E, Fail> {
    match res {
        Ok(val) => Err(format!("{msg} (got {val:?})").into()),
        Err(err) => Ok(err),
    }
}

fn assert_contains_any(context: &str, haystack: &str, needles: &[&str]) {
    assert!(
        needles.iter().any(|needle| haystack.contains(needle)),
        "{context}: expected one of {needles:?}, got: {haystack:?}"
    );
}

fn spawn_ident_server(
    scfg: Arc<ServerConfig>,
) -> Result<(u16, thread::JoinHandle<Result<ServerObservation, String>>), Fail> {
    let listener = bind_loopback()?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let handle = thread::spawn(move || -> Result<ServerObservation, String> {
        let mut accepted = None;
        for _ in 0..ACCEPT_MAX_POLLS {
            match listener.accept() {
                Ok((stream, _)) => {
                    accepted = Some(stream);
                    break;
                }
                Err(err) if err.kind() == IoErrorKind::WouldBlock => {
                    thread::sleep(ACCEPT_POLL_INTERVAL);
                }
                Err(err) => return Err(format!("accept: {err} ({err:?})")),
            }
        }
        let tcp = accepted.ok_or_else(|| "accept: timed out waiting for peer".to_owned())?;
        tcp.set_nonblocking(false)
            .map_err(|e| format!("set_nonblocking: {e} ({e:?})"))?;
        let _ = tcp.set_read_timeout(Some(IO_TIMEOUT));
        let _ = tcp.set_write_timeout(Some(IO_TIMEOUT));
        let mut tls = accept_tls(tcp, scfg).map_err(|e| format!("accept_tls: {e} ({e:?})"))?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf)
            .map_err(|e| format!("read: {e} ({e:?})"))?;
        if &buf != b"ping" {
            return Err(format!("unexpected client payload: {buf:?}"));
        }
        let obs = ServerObservation {
            protocol: tls.conn.protocol_version(),
            suite: tls.conn.negotiated_cipher_suite().map(|s| s.suite()),
            kx_group: tls.conn.negotiated_key_exchange_group().map(|g| g.name()),
            peer_certs: tls.conn.peer_certificates().map(<[_]>::len),
        };
        tls.write_all(b"pong")
            .map_err(|e| format!("write: {e} ({e:?})"))?;
        tls.flush().map_err(|e| format!("flush: {e} ({e:?})"))?;
        close_notify_server(&mut tls);
        let _ = tls.sock.shutdown(Shutdown::Write);
        let mut drain = [0u8; 256];
        for _ in 0..16 {
            match tls.sock.read(&mut drain) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
        Ok(obs)
    });
    Ok((port, handle))
}

struct NodeClientArgs<'a> {
    servername: &'a str,
    ca_pem: &'a str,
    cert_pem: Option<&'a str>,
    key_pem: Option<&'a str>,
    min_version: Option<&'a str>,
    max_version: Option<&'a str>,
    ciphers: Option<&'a str>,
    ecdh_curve: Option<&'a str>,
}

fn run_node_client(port: u16, cfg: &NodeClientArgs<'_>) -> Result<NodeOutput, Fail> {
    let port_str = port.to_string();
    let mut args = vec![
        "client",
        "--port",
        port_str.as_str(),
        "--servername",
        cfg.servername,
    ];
    if let Some(v) = cfg.min_version {
        args.push("--min-version");
        args.push(v);
    }
    if let Some(v) = cfg.max_version {
        args.push("--max-version");
        args.push(v);
    }
    if let Some(c) = cfg.ciphers {
        args.push("--ciphers");
        args.push(c);
    }
    if let Some(g) = cfg.ecdh_curve {
        args.push("--ecdh-curve");
        args.push(g);
    }
    let stdin = format_sections(Some(cfg.ca_pem), cfg.cert_pem, cfg.key_pem);
    run_node_oneshot(&args, &stdin)
}

struct NodeServerHandle {
    port: u16,
    child: Child,
    stdout: BufReader<std::process::ChildStdout>,
}

impl NodeServerHandle {
    fn start(
        cert_pem: &str,
        key_pem: &str,
        ca_pem: Option<&str>,
        mtls: bool,
        min_version: Option<&str>,
        max_version: Option<&str>,
        ciphers: Option<&str>,
    ) -> Result<Self, Fail> {
        let mut args = vec!["server"];
        if mtls {
            args.push("--request-cert");
            args.push("--reject-unauthorized");
        }
        if let Some(v) = min_version {
            args.push("--min-version");
            args.push(v);
        }
        if let Some(v) = max_version {
            args.push("--max-version");
            args.push(v);
        }
        if let Some(c) = ciphers {
            args.push("--ciphers");
            args.push(c);
        }
        let mut child = Command::new("node")
            .arg(SCRIPT)
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdin_data = format_sections(ca_pem, Some(cert_pem), Some(key_pem));
        if let Some(mut pipe) = child.stdin.take() {
            pipe.write_all(stdin_data.as_bytes())?;
        }
        let stdout = child.stdout.take().ok_or("missing node server stdout")?;
        let mut reader = BufReader::new(stdout);
        let mut ready_line = String::new();
        reader.read_line(&mut ready_line)?;
        let port_str = ready_line.trim().strip_prefix("READY ").ok_or_else(|| {
            let mut err_buf = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut err_buf);
            }
            let _ = child.kill();
            let _ = child.wait();
            format!("node server failed to start: stdout={ready_line:?} stderr={err_buf:?}")
        })?;
        let port: u16 = port_str.parse()?;
        Ok(Self {
            port,
            child,
            stdout: reader,
        })
    }

    fn finish(mut self) -> Result<NodeOutput, Fail> {
        let mut rest_stdout = String::new();
        self.stdout.read_to_string(&mut rest_stdout)?;
        let mut stderr_text = String::new();
        if let Some(mut stderr) = self.child.stderr.take() {
            stderr.read_to_string(&mut stderr_text)?;
        }
        let status = self.child.wait()?;
        Ok(NodeOutput {
            success: status.success(),
            stdout: rest_stdout,
            stderr: stderr_text,
        })
    }
}

fn client_exchange(
    port: u16,
    ccfg: Arc<ClientConfig>,
    server_name: &str,
) -> Result<(Option<ProtocolVersion>, Option<CipherSuite>), Fail> {
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let tcp = connect_loopback(addr)?;
    tcp.set_read_timeout(Some(IO_TIMEOUT))?;
    tcp.set_write_timeout(Some(IO_TIMEOUT))?;
    let mut tls = connect_tls(tcp, ccfg, ServerName::try_from(server_name)?.to_owned())?;
    tls.write_all(b"ping")?;
    tls.flush()?;
    let mut resp = [0u8; 4];
    tls.read_exact(&mut resp)?;
    assert_eq!(&resp, b"pong");
    let proto = tls.conn.protocol_version();
    let suite = tls.conn.negotiated_cipher_suite().map(|s| s.suite());
    close_notify_client(&mut tls);
    let mut tail = Vec::new();
    tls.read_to_end(&mut tail)?;
    assert!(tail.is_empty(), "unexpected trailing bytes after pong");
    Ok((proto, suite))
}

fn build_all_leaves(
    ca: &CaBundle,
    rsa: &RsaKeypair,
) -> Result<Vec<(&'static str, LeafMaterial)>, Fail> {
    // 1. ECDSA P-256 (PKCS#8)
    let p256_k = p256_key(0x11)?;
    let p256_der = p256_pkcs8_der(&p256_k);
    let p256_pem = pem_block("PRIVATE KEY", p256_der.secret_der());
    let p256_leaf = ca.issue_server_leaf(2, "Interop CA", spki_p256(&p256_k), p256_der, p256_pem);

    // 2. ECDSA P-256 (SEC1)
    let (p256_sec1_signing, p256_sec1_der) = p256_sec1_key(0x12)?;
    let p256_sec1_pem = pem_block("EC PRIVATE KEY", p256_sec1_der.secret_der());
    let p256_sec1_leaf = ca.issue_server_leaf(
        3,
        "Interop CA",
        spki_p256(&p256_sec1_signing),
        p256_sec1_der,
        p256_sec1_pem,
    );

    // 3. ECDSA P-384
    let p384_k = p384_key(0x13)?;
    let p384_der = p384_pkcs8_der(&p384_k);
    let p384_pem = pem_block("PRIVATE KEY", p384_der.secret_der());
    let p384_leaf = ca.issue_server_leaf(4, "Interop CA", spki_p384(&p384_k), p384_der, p384_pem);

    // 4. Ed25519
    let ed_k = ed25519_dalek::SigningKey::from_bytes(&[0x14; 32]);
    let ed_der = ed25519_pkcs8_der(&ed_k);
    let ed_pem = pem_block("PRIVATE KEY", ed_der.secret_der());
    let ed_leaf = ca.issue_server_leaf(5, "Interop CA", spki_ed25519(&ed_k), ed_der, ed_pem);

    // 5. Ephemeral RSA-2048
    let rsa_leaf = ca.issue_server_leaf(
        6,
        "Interop CA",
        rsa.spki_der.clone(),
        rsa.private_key.clone_key(),
        rsa.pkcs8_pem.clone(),
    );

    Ok(vec![
        ("p256-pkcs8", p256_leaf),
        ("p256-sec1", p256_sec1_leaf),
        ("p384", p384_leaf),
        ("ed25519", ed_leaf),
        ("rsa2048", rsa_leaf),
    ])
}

#[test]
fn ident_server_node_client_key_types() -> Result<(), Fail> {
    let ca = CaBundle::new(0x21, "Interop CA")?;
    let rsa = generate_ephemeral_rsa()?;
    assert!(rsa.openssl_version.starts_with("3."));
    let leaves = build_all_leaves(&ca, &rsa)?;

    for (label, leaf) in leaves {
        let scfg = server_config(vec![leaf.cert], leaf.key)?;
        let (port, handle) = spawn_ident_server(scfg)?;
        let node_out = run_node_client(
            port,
            &NodeClientArgs {
                servername: "localhost",
                ca_pem: &ca.ca_pem,
                cert_pem: None,
                key_pem: None,
                min_version: Some("TLSv1.3"),
                max_version: Some("TLSv1.3"),
                ciphers: None,
                ecdh_curve: None,
            },
        )?;
        assert!(
            node_out.success,
            "{label}: node client failed: stdout={:?} stderr={:?}",
            node_out.stdout, node_out.stderr
        );
        let (proto, cipher) = parse_ok_line(&node_out.stdout)?;
        assert_eq!(proto, "TLSv1.3", "{label}");
        assert_eq!(cipher, "TLS_AES_256_GCM_SHA384", "{label}");

        let obs = handle
            .join()
            .map_err(|_| "server thread panicked")?
            .map_err(|e| format!("{label}: server error: {e}"))?;
        assert_eq!(obs.protocol, Some(ProtocolVersion::TLSv1_3), "{label}");
        assert_eq!(
            obs.suite,
            Some(CipherSuite::TLS13_AES_256_GCM_SHA384),
            "{label}"
        );
    }
    Ok(())
}

#[test]
fn ident_server_node_client_tls13_suites_and_kx_groups() -> Result<(), Fail> {
    let ca = CaBundle::new(0x31, "Interop CA")?;
    let p256_k = p256_key(0x32)?;
    let p256_der = p256_pkcs8_der(&p256_k);
    let leaf = ca.issue_server_leaf(2, "Interop CA", spki_p256(&p256_k), p256_der, String::new());

    let cases = [
        (
            "TLS_AES_256_GCM_SHA384",
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            "X25519",
            NamedGroup::X25519,
        ),
        (
            "TLS_AES_128_GCM_SHA256",
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            "P-256",
            NamedGroup::secp256r1,
        ),
        (
            "TLS_CHACHA20_POLY1305_SHA256",
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            "P-384",
            NamedGroup::secp384r1,
        ),
    ];

    for (openssl_suite, rust_suite, openssl_curve, rust_group) in cases {
        let scfg = server_config(vec![leaf.cert.clone()], leaf.key.clone_key())?;
        let (port, handle) = spawn_ident_server(scfg)?;
        let node_out = run_node_client(
            port,
            &NodeClientArgs {
                servername: "localhost",
                ca_pem: &ca.ca_pem,
                cert_pem: None,
                key_pem: None,
                min_version: Some("TLSv1.3"),
                max_version: Some("TLSv1.3"),
                ciphers: Some(openssl_suite),
                ecdh_curve: Some(openssl_curve),
            },
        )?;
        assert!(
            node_out.success,
            "{openssl_suite}+{openssl_curve}: node failed: stdout={:?} stderr={:?}",
            node_out.stdout, node_out.stderr
        );
        let (proto, cipher) = parse_ok_line(&node_out.stdout)?;
        assert_eq!(proto, "TLSv1.3");
        assert_eq!(cipher, openssl_suite);

        let obs = handle
            .join()
            .map_err(|_| "server thread panicked")?
            .map_err(|e| format!("{openssl_suite}+{openssl_curve}: server error: {e}"))?;
        assert_eq!(obs.protocol, Some(ProtocolVersion::TLSv1_3));
        assert_eq!(obs.suite, Some(rust_suite));
        assert_eq!(obs.kx_group, Some(rust_group));
    }
    Ok(())
}

#[test]
fn ident_server_node_client_tls12_suites() -> Result<(), Fail> {
    let ca = CaBundle::new(0x41, "Interop CA")?;
    let rsa = generate_ephemeral_rsa()?;

    let p256_k = p256_key(0x42)?;
    let p256_der = p256_pkcs8_der(&p256_k);
    let ecdsa_leaf =
        ca.issue_server_leaf(2, "Interop CA", spki_p256(&p256_k), p256_der, String::new());
    let rsa_leaf = ca.issue_server_leaf(
        3,
        "Interop CA",
        rsa.spki_der,
        rsa.private_key,
        rsa.pkcs8_pem,
    );

    let cases: [(&str, CipherSuite, &LeafMaterial); 4] = [
        (
            "ECDHE-ECDSA-AES256-GCM-SHA384",
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            &ecdsa_leaf,
        ),
        (
            "ECDHE-ECDSA-AES128-GCM-SHA256",
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            &ecdsa_leaf,
        ),
        (
            "ECDHE-RSA-AES256-GCM-SHA384",
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
            &rsa_leaf,
        ),
        (
            "ECDHE-RSA-AES128-GCM-SHA256",
            CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            &rsa_leaf,
        ),
    ];

    for (openssl_suite, rust_suite, leaf) in cases {
        let scfg = server_config(vec![leaf.cert.clone()], leaf.key.clone_key())?;
        let (port, handle) = spawn_ident_server(scfg)?;
        let node_out = run_node_client(
            port,
            &NodeClientArgs {
                servername: "localhost",
                ca_pem: &ca.ca_pem,
                cert_pem: None,
                key_pem: None,
                min_version: Some("TLSv1.2"),
                max_version: Some("TLSv1.2"),
                ciphers: Some(openssl_suite),
                ecdh_curve: None,
            },
        )?;
        assert!(
            node_out.success,
            "{openssl_suite}: node failed: stdout={:?} stderr={:?}",
            node_out.stdout, node_out.stderr
        );
        let (proto, cipher) = parse_ok_line(&node_out.stdout)?;
        assert_eq!(proto, "TLSv1.2");
        assert_eq!(cipher, openssl_suite);

        let obs = handle
            .join()
            .map_err(|_| "server thread panicked")?
            .map_err(|e| format!("{openssl_suite}: server error: {e}"))?;
        assert_eq!(obs.protocol, Some(ProtocolVersion::TLSv1_2));
        assert_eq!(obs.suite, Some(rust_suite));
    }

    // TLS 1.2 ChaCha20-Poly1305 is intentionally not offered by `ident-tls`, so handshake must fail.
    let scfg = server_config(vec![ecdsa_leaf.cert], ecdsa_leaf.key)?;
    let (port, handle) = spawn_ident_server(scfg)?;
    let node_out = run_node_client(
        port,
        &NodeClientArgs {
            servername: "localhost",
            ca_pem: &ca.ca_pem,
            cert_pem: None,
            key_pem: None,
            min_version: Some("TLSv1.2"),
            max_version: Some("TLSv1.2"),
            ciphers: Some("ECDHE-ECDSA-CHACHA20-POLY1305"),
            ecdh_curve: None,
        },
    )?;
    assert!(
        !node_out.success,
        "unsupported TLS 1.2 ChaCha20-Poly1305 unexpectedly succeeded: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for unsupported TLS 1.2 ChaCha20",
        &node_out.stderr,
        &[
            "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE",
            "ERR_SSL_SSLV3_ALERT_HANDSHAKE_FAILURE",
            "handshake failure",
        ],
    );
    let srv_err = expect_err(
        handle.join().map_err(|_| "server thread panicked")?,
        "server unexpectedly accepted unsupported TLS 1.2 suite",
    )?;
    assert_contains_any(
        "server error for unsupported TLS 1.2 ChaCha20",
        &srv_err,
        &["NoCipherSuitesInCommon", "no ciphersuites in common"],
    );

    Ok(())
}

#[test]
fn ident_server_node_client_mtls_and_negative_cases() -> Result<(), Fail> {
    let ca = CaBundle::new(0x51, "Trusted Server CA")?;
    let rogue_ca = CaBundle::new(0x61, "Rogue Untrusted CA")?;
    let srv_leaf = ca.issue_p256_server_leaf(2, 0x52)?;
    let cli_leaf = ca.issue_p256_client_leaf(3, 0x53)?;
    let rogue_cli_leaf = rogue_ca.issue_p256_client_leaf(3, 0x63)?;

    let ca_pem = ca.ca_pem.clone();
    let rogue_ca_pem = rogue_ca.ca_pem.clone();
    let client_cert_pem = pem_block("CERTIFICATE", cli_leaf.cert.as_ref());
    let client_key_pem = cli_leaf.key_pem;
    let rogue_client_cert_pem = pem_block("CERTIFICATE", rogue_cli_leaf.cert.as_ref());
    let rogue_client_key_pem = rogue_cli_leaf.key_pem;

    let client_ca = Arc::new(ca.root_store()?);

    // 1. mTLS positive: valid CA-signed client cert succeeds.
    let scfg_mtls = server_config_mtls(
        vec![srv_leaf.cert.clone()],
        srv_leaf.key.clone_key(),
        Arc::clone(&client_ca),
        &[
            &ident_tls::rustls::version::TLS13,
            &ident_tls::rustls::version::TLS12,
        ],
    )?;
    let (port, handle) = spawn_ident_server(Arc::clone(&scfg_mtls))?;
    let node_out = run_node_client(
        port,
        &NodeClientArgs {
            servername: "localhost",
            ca_pem: &ca_pem,
            cert_pem: Some(&client_cert_pem),
            key_pem: Some(&client_key_pem),
            min_version: Some("TLSv1.3"),
            max_version: Some("TLSv1.3"),
            ciphers: None,
            ecdh_curve: None,
        },
    )?;
    assert!(
        node_out.success,
        "mTLS valid client failed: stdout={:?} stderr={:?}",
        node_out.stdout, node_out.stderr
    );
    let (proto, cipher) = parse_ok_line(&node_out.stdout)?;
    assert_eq!(proto, "TLSv1.3");
    assert_eq!(cipher, "TLS_AES_256_GCM_SHA384");
    let obs = handle
        .join()
        .map_err(|_| "server thread panicked")?
        .map_err(|e| format!("mTLS server error: {e}"))?;
    assert_eq!(obs.protocol, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(obs.suite, Some(CipherSuite::TLS13_AES_256_GCM_SHA384));
    assert!(
        matches!(obs.peer_certs, Some(n) if n >= 1),
        "expected at least 1 client cert, got {:?}",
        obs.peer_certs
    );

    // 2. mTLS negative: missing client cert fails.
    let (port, handle) = spawn_ident_server(Arc::clone(&scfg_mtls))?;
    let node_out = run_node_client(
        port,
        &NodeClientArgs {
            servername: "localhost",
            ca_pem: &ca_pem,
            cert_pem: None,
            key_pem: None,
            min_version: Some("TLSv1.3"),
            max_version: Some("TLSv1.3"),
            ciphers: None,
            ecdh_curve: None,
        },
    )?;
    assert!(
        !node_out.success,
        "mTLS without client cert unexpectedly succeeded: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for mTLS missing client cert",
        &node_out.stderr,
        &[
            "ERR_SSL_TLSV13_ALERT_CERTIFICATE_REQUIRED",
            "certificate required",
            "ECONNRESET",
            "closed without clean TLS EOF",
        ],
    );
    let srv_err = expect_err(
        handle.join().map_err(|_| "server thread panicked")?,
        "server accepted connection without client cert",
    )?;
    assert_contains_any(
        "server error for mTLS missing client cert",
        &srv_err,
        &[
            "NoCertificatesPresented",
            "peer did not return a certificate",
        ],
    );

    // 3. mTLS negative: untrusted-CA client cert fails.
    let (port, handle) = spawn_ident_server(scfg_mtls)?;
    let node_out = run_node_client(
        port,
        &NodeClientArgs {
            servername: "localhost",
            ca_pem: &ca_pem,
            cert_pem: Some(&rogue_client_cert_pem),
            key_pem: Some(&rogue_client_key_pem),
            min_version: Some("TLSv1.3"),
            max_version: Some("TLSv1.3"),
            ciphers: None,
            ecdh_curve: None,
        },
    )?;
    assert!(
        !node_out.success,
        "mTLS with untrusted client cert unexpectedly succeeded: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for mTLS untrusted client cert",
        &node_out.stderr,
        &[
            "ERR_SSL_TLSV1_ALERT_UNKNOWN_CA",
            "unknown ca",
            "bad certificate",
            "ECONNRESET",
            "closed without clean TLS EOF",
        ],
    );
    let srv_err = expect_err(
        handle.join().map_err(|_| "server thread panicked")?,
        "server accepted untrusted client cert",
    )?;
    assert_contains_any(
        "server error for mTLS untrusted client cert",
        &srv_err,
        &["UnknownIssuer"],
    );

    // 4. Negative: wrong CA fails.
    let scfg_plain = server_config(vec![srv_leaf.cert], srv_leaf.key)?;
    let (port, handle) = spawn_ident_server(Arc::clone(&scfg_plain))?;
    let node_out = run_node_client(
        port,
        &NodeClientArgs {
            servername: "localhost",
            ca_pem: &rogue_ca_pem,
            cert_pem: None,
            key_pem: None,
            min_version: Some("TLSv1.3"),
            max_version: Some("TLSv1.3"),
            ciphers: None,
            ecdh_curve: None,
        },
    )?;
    assert!(
        !node_out.success,
        "wrong CA unexpectedly succeeded: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for wrong CA",
        &node_out.stderr,
        &[
            "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
            "SELF_SIGNED_CERT_IN_CHAIN",
            "DEPTH_ZERO_SELF_SIGNED_CERT",
            "CERT_UNTRUSTED",
        ],
    );
    let srv_err = expect_err(
        handle.join().map_err(|_| "server thread panicked")?,
        "server completed exchange with wrong-CA client",
    )?;
    assert_contains_any(
        "server error for wrong CA",
        &srv_err,
        &["AlertReceived(UnknownCA)", "UnknownCA", "UnexpectedEof"],
    );

    // 5. Negative: wrong servername (SAN mismatch) fails.
    let (port, handle) = spawn_ident_server(Arc::clone(&scfg_plain))?;
    let node_out = run_node_client(
        port,
        &NodeClientArgs {
            servername: "wrong.example",
            ca_pem: &ca_pem,
            cert_pem: None,
            key_pem: None,
            min_version: Some("TLSv1.3"),
            max_version: Some("TLSv1.3"),
            ciphers: None,
            ecdh_curve: None,
        },
    )?;
    assert!(
        !node_out.success,
        "wrong servername unexpectedly succeeded: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for wrong servername",
        &node_out.stderr,
        &["ERR_TLS_CERT_ALTNAME_INVALID"],
    );
    let srv_err = expect_err(
        handle.join().map_err(|_| "server thread panicked")?,
        "server completed exchange despite SAN mismatch",
    )?;
    assert_contains_any(
        "server error for wrong servername",
        &srv_err,
        &[
            "UnexpectedEof",
            "ConnectionReset",
            "AlertReceived",
            "failed to fill whole buffer",
        ],
    );

    // 6. Negative: TLS 1.1 rejected by `ident-tls` server.
    let (port, handle) = spawn_ident_server(scfg_plain)?;
    let node_out = run_node_client(
        port,
        &NodeClientArgs {
            servername: "localhost",
            ca_pem: &ca_pem,
            cert_pem: None,
            key_pem: None,
            min_version: Some("TLSv1.1"),
            max_version: Some("TLSv1.1"),
            ciphers: Some("DEFAULT:@SECLEVEL=0"),
            ecdh_curve: None,
        },
    )?;
    assert!(
        !node_out.success,
        "TLS 1.1 client unexpectedly succeeded: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for TLS 1.1 rejection",
        &node_out.stderr,
        &[
            "ERR_SSL_TLSV1_ALERT_PROTOCOL_VERSION",
            "ERR_SSL_SSL/TLS_ALERT_HANDSHAKE_FAILURE",
            "protocol version",
            "handshake failure",
        ],
    );
    let srv_err = expect_err(
        handle.join().map_err(|_| "server thread panicked")?,
        "server unexpectedly accepted TLS 1.1",
    )?;
    assert_contains_any(
        "server error for TLS 1.1 rejection",
        &srv_err,
        &["PeerIncompatible", "Tls12NotOfferedOrEnabled"],
    );

    Ok(())
}

fn client_config_for_version(
    roots: RootCertStore,
    version: &'static SupportedProtocolVersion,
) -> Result<Arc<ClientConfig>, Fail> {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[version])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

#[test]
fn ident_client_node_server_key_types_tls13_and_tls12() -> Result<(), Fail> {
    let ca = CaBundle::new(0x71, "Interop CA")?;
    let rsa = generate_ephemeral_rsa()?;
    let leaves = build_all_leaves(&ca, &rsa)?;
    let roots = ca.root_store()?;

    let versions: [(&str, &'static SupportedProtocolVersion, ProtocolVersion); 2] = [
        (
            "TLSv1.3",
            &ident_tls::rustls::version::TLS13,
            ProtocolVersion::TLSv1_3,
        ),
        (
            "TLSv1.2",
            &ident_tls::rustls::version::TLS12,
            ProtocolVersion::TLSv1_2,
        ),
    ];

    let mut failures = Vec::new();
    for (label, leaf) in &leaves {
        // p256-sec1 uses the same ECDSA P-256 leaf key type on the wire; cover the 4 distinct key types.
        if *label == "p256-sec1" {
            continue;
        }
        let cert_pem = pem_block("CERTIFICATE", leaf.cert.as_ref());
        for (node_ver, rust_ver, expected_proto) in versions {
            let (expected_suite, expected_cipher) = match expected_proto {
                ProtocolVersion::TLSv1_3 => (
                    CipherSuite::TLS13_AES_256_GCM_SHA384,
                    "TLS_AES_256_GCM_SHA384",
                ),
                _ if *label == "rsa2048" => (
                    CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                    "ECDHE-RSA-AES128-GCM-SHA256",
                ),
                _ => (
                    CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                    "ECDHE-ECDSA-AES128-GCM-SHA256",
                ),
            };
            let server = NodeServerHandle::start(
                &cert_pem,
                &leaf.key_pem,
                None,
                false,
                Some(node_ver),
                Some(node_ver),
                None,
            )?;
            let ccfg = client_config_for_version(roots.clone(), rust_ver)?;
            match client_exchange(server.port, ccfg, "localhost") {
                Ok((proto, suite)) => {
                    assert_eq!(proto, Some(expected_proto), "{label} {node_ver}");
                    assert_eq!(suite, Some(expected_suite), "{label} {node_ver}");
                    let node_out = server.finish()?;
                    assert!(
                        node_out.success,
                        "{label} {node_ver}: node server failed: stdout={:?} stderr={:?}",
                        node_out.stdout, node_out.stderr
                    );
                    let (server_proto, server_cipher) = parse_ok_line(&node_out.stdout)?;
                    assert_eq!(server_proto, node_ver, "{label} {node_ver}");
                    assert_eq!(server_cipher, expected_cipher, "{label} {node_ver}");
                }
                Err(err) => {
                    let _ = server.finish();
                    failures.push(format!("{label} {node_ver}: {err}"));
                }
            }
        }
    }
    if !failures.is_empty() {
        return Err(failures.join("\n").into());
    }
    Ok(())
}

#[test]
fn ident_client_node_server_mtls_and_negative_cases() -> Result<(), Fail> {
    let ca = CaBundle::new(0x81, "Trusted Client CA")?;
    let rogue_ca = CaBundle::new(0x91, "Rogue Client CA")?;
    let srv_leaf = ca.issue_p256_server_leaf(2, 0x82)?;
    let cli_leaf = ca.issue_p256_client_leaf(3, 0x83)?;
    let rogue_srv_leaf = rogue_ca.issue_p256_server_leaf(2, 0x92)?;
    let rogue_cli_leaf = rogue_ca.issue_p256_client_leaf(3, 0x93)?;

    let ca_pem = ca.ca_pem.clone();
    let server_cert_pem = pem_block("CERTIFICATE", srv_leaf.cert.as_ref());
    let server_key_pem = srv_leaf.key_pem;
    let rogue_server_cert_pem = pem_block("CERTIFICATE", rogue_srv_leaf.cert.as_ref());
    let rogue_server_key_pem = rogue_srv_leaf.key_pem;

    let roots = ca.root_store()?;

    // 1. mTLS positive: valid client cert accepted by `node:tls` server.
    let server = NodeServerHandle::start(
        &server_cert_pem,
        &server_key_pem,
        Some(&ca_pem),
        true,
        Some("TLSv1.3"),
        Some("TLSv1.3"),
        None,
    )?;
    let ccfg_ok = client_config_mtls(
        roots.clone(),
        vec![cli_leaf.cert],
        cli_leaf.key,
        &[&ident_tls::rustls::version::TLS13],
    )?;
    let (proto, suite) = client_exchange(server.port, ccfg_ok, "localhost")?;
    assert_eq!(proto, Some(ProtocolVersion::TLSv1_3));
    assert_eq!(suite, Some(CipherSuite::TLS13_AES_256_GCM_SHA384));
    let node_out = server.finish()?;
    assert!(
        node_out.success,
        "node mTLS server failed: stdout={:?} stderr={:?}",
        node_out.stdout, node_out.stderr
    );
    let (server_proto, server_cipher) = parse_ok_line(&node_out.stdout)?;
    assert_eq!(server_proto, "TLSv1.3");
    assert_eq!(server_cipher, "TLS_AES_256_GCM_SHA384");

    // 2. mTLS negative: untrusted client cert rejected by `node:tls` server.
    let server = NodeServerHandle::start(
        &server_cert_pem,
        &server_key_pem,
        Some(&ca_pem),
        true,
        Some("TLSv1.3"),
        Some("TLSv1.3"),
        None,
    )?;
    let ccfg_rogue = client_config_mtls(
        roots.clone(),
        vec![rogue_cli_leaf.cert],
        rogue_cli_leaf.key,
        &[&ident_tls::rustls::version::TLS13],
    )?;
    let cli_err = expect_err(
        client_exchange(server.port, ccfg_rogue, "localhost"),
        "untrusted client cert unexpectedly accepted by node server",
    )?;
    assert_contains_any(
        "client error for untrusted client cert",
        &format!("{cli_err:?}"),
        &[
            "AlertReceived(UnknownCA)",
            "AlertReceived(BadCertificate)",
            "UnknownCA",
            "BadCertificate",
            "UnexpectedEof",
            "ConnectionReset",
        ],
    );
    let node_out = server.finish()?;
    assert!(
        !node_out.success,
        "node mTLS server unexpectedly succeeded with untrusted client cert: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for untrusted client cert",
        &node_out.stderr,
        &[
            "ERR_SSL_CERTIFICATE_VERIFY_FAILED",
            "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
            "certificate verify failed",
            "unknown ca",
        ],
    );

    // 3. Negative: `ident-tls` client rejects untrusted CA.
    let server = NodeServerHandle::start(
        &rogue_server_cert_pem,
        &rogue_server_key_pem,
        None,
        false,
        Some("TLSv1.3"),
        Some("TLSv1.3"),
        None,
    )?;
    let ccfg = client_config(roots.clone())?;
    let cli_err = expect_err(
        client_exchange(server.port, ccfg, "localhost"),
        "ident-tls client unexpectedly trusted rogue CA",
    )?;
    assert_contains_any(
        "client error for untrusted CA",
        &format!("{cli_err:?}"),
        &["UnknownIssuer"],
    );
    let node_out = server.finish()?;
    assert!(
        !node_out.success,
        "node server unexpectedly succeeded despite untrusted CA: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for client untrusted CA",
        &node_out.stderr,
        &[
            "tlsClientError",
            "ERR_SSL_TLSV1_ALERT_UNKNOWN_CA",
            "unknown ca",
        ],
    );

    // 4. Negative: `ident-tls` client rejects wrong ServerName.
    let server = NodeServerHandle::start(
        &server_cert_pem,
        &server_key_pem,
        None,
        false,
        Some("TLSv1.3"),
        Some("TLSv1.3"),
        None,
    )?;
    let ccfg = client_config(roots)?;
    let cli_err = expect_err(
        client_exchange(server.port, ccfg, "wrong.example"),
        "ident-tls client unexpectedly accepted SAN mismatch",
    )?;
    assert_contains_any(
        "client error for wrong ServerName",
        &format!("{cli_err:?}"),
        &["NotValidForName"],
    );
    let node_out = server.finish()?;
    assert!(
        !node_out.success,
        "node server unexpectedly succeeded despite wrong ServerName: {}",
        node_out.stdout
    );
    assert_contains_any(
        "node stderr for client wrong ServerName",
        &node_out.stderr,
        &[
            "tlsClientError",
            "ERR_SSL_SSLV3_ALERT_BAD_CERTIFICATE",
            "bad certificate",
        ],
    );

    Ok(())
}
