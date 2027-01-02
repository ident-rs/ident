//! Interop and protocol tests for `ident-tls`.
//!
//! Tests TLS 1.3 and TLS 1.2 handshakes, all cipher suites and KX groups,
//! mTLS client authentication (positive and negative), PEM parsing,
//! synchronous `TcpStream` helpers, and EAP-TLS MSK keying material export
//! (RFC 5216 and RFC 9190).

mod node_interop;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use ident_tls::{
    EAP_TLS_MSK_LEN, ErrorKind, accept_tls, client_config, client_config_mtls, connect_tls,
    export_eap_tls_msk, parse_certs_pem, parse_private_key_pem, parse_root_store_pem, provider,
    rustls, rustls_pki_types, server_config, server_config_mtls,
};
use rustls::crypto::CryptoProvider;
use rustls::{
    CipherSuite, ClientConfig, ClientConnection, NamedGroup, ServerConfig, ServerConnection,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivateSec1KeyDer, ServerName};

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(u8::try_from(body.len()).unwrap_or(0));
    } else if body.len() < 256 {
        out.push(0x81);
        out.push(u8::try_from(body.len()).unwrap_or(0));
    } else {
        out.push(0x82);
        let len_u16 = u16::try_from(body.len()).unwrap_or(0);
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

pub(crate) fn der_seq(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    tlv(0x30, &body)
}

fn der_set(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    tlv(0x31, &body)
}

pub(crate) fn der_oid(bytes: &[u8]) -> Vec<u8> {
    tlv(0x06, bytes)
}

fn der_utf8(s: &str) -> Vec<u8> {
    tlv(0x0c, s.as_bytes())
}

fn der_ia5_ctx(tag: u8, s: &str) -> Vec<u8> {
    tlv(tag, s.as_bytes())
}

pub(crate) fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(bytes.len().saturating_add(1));
    body.push(0);
    body.extend_from_slice(bytes);
    tlv(0x03, &body)
}

fn der_cn(name: &str) -> Vec<u8> {
    // 2.5.4.3 (commonName)
    der_seq(&[der_set(&[der_seq(&[
        der_oid(&[0x55, 0x04, 0x03]),
        der_utf8(name),
    ])])])
}

fn der_validity() -> Vec<u8> {
    // 2020-01-01 to 2035-01-01 UTCTime
    der_seq(&[tlv(0x17, b"200101000000Z"), tlv(0x17, b"350101000000Z")])
}

fn alg_ecdsa_sha256() -> Vec<u8> {
    // 1.2.840.10045.4.3.2 (ecdsa-with-SHA256)
    der_seq(&[der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02])])
}

fn alg_ed25519() -> Vec<u8> {
    // 1.3.101.112 (id-Ed25519)
    der_seq(&[der_oid(&[0x2b, 0x65, 0x70])])
}

pub(crate) fn spki_p256(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let alg = der_seq(&[
        // id-ecPublicKey
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        // prime256v1
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
    ]);
    let pub_bytes = key.verifying_key().to_sec1_bytes();
    der_seq(&[alg, der_bit_string(&pub_bytes)])
}

pub(crate) fn spki_p384(key: &p384::ecdsa::SigningKey) -> Vec<u8> {
    let alg = der_seq(&[
        // id-ecPublicKey (1.2.840.10045.2.1)
        der_oid(&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
        // secp384r1 (1.3.132.0.34)
        der_oid(&[0x2b, 0x81, 0x04, 0x00, 0x22]),
    ]);
    let pub_bytes = key.verifying_key().to_sec1_bytes();
    der_seq(&[alg, der_bit_string(&pub_bytes)])
}

pub(crate) fn spki_ed25519(key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    der_seq(&[
        alg_ed25519(),
        der_bit_string(&key.verifying_key().to_bytes()),
    ])
}

pub(crate) fn ext_basic_constraints(is_ca: bool) -> Vec<u8> {
    let bc_val = if is_ca {
        der_seq(&[tlv(0x01, &[0xff])])
    } else {
        der_seq(&[])
    };
    der_seq(&[
        der_oid(&[0x55, 0x1d, 0x13]), // basicConstraints
        tlv(0x01, &[0xff]),           // critical
        tlv(0x04, &bc_val),
    ])
}

pub(crate) fn ext_san(dns: Option<&str>, email: Option<&str>) -> Vec<u8> {
    let mut names = Vec::new();
    if let Some(d) = dns {
        names.push(der_ia5_ctx(0x82, d));
    }
    if let Some(e) = email {
        names.push(der_ia5_ctx(0x81, e));
    }
    let val = der_seq(&names);
    der_seq(&[
        der_oid(&[0x55, 0x1d, 0x11]), // subjectAltName
        tlv(0x04, &val),
    ])
}

pub(crate) fn sign_cert_p256(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_spki: Vec<u8>,
    issuer_key: &p256::ecdsa::SigningKey,
    extensions: Vec<Vec<u8>>,
) -> CertificateDer<'static> {
    use p256::ecdsa::signature::Signer as _;
    let version = tlv(0xa0, &tlv(0x02, &[2])); // v3
    let exts = tlv(0xa3, &der_seq(&extensions));
    let tbs = der_seq(&[
        version,
        tlv(0x02, &[serial]),
        alg_ecdsa_sha256(),
        der_cn(issuer_cn),
        der_validity(),
        der_cn(subject_cn),
        subject_spki,
        exts,
    ]);
    let sig: p256::ecdsa::DerSignature = issuer_key.sign(&tbs);
    let cert = der_seq(&[tbs, alg_ecdsa_sha256(), der_bit_string(sig.as_bytes())]);
    CertificateDer::from(cert)
}

fn sign_cert_ed25519(
    serial: u8,
    issuer_cn: &str,
    subject_cn: &str,
    subject_spki: Vec<u8>,
    issuer_key: &ed25519_dalek::SigningKey,
    extensions: Vec<Vec<u8>>,
) -> CertificateDer<'static> {
    use ed25519_dalek::Signer as _;
    let version = tlv(0xa0, &tlv(0x02, &[2]));
    let exts = tlv(0xa3, &der_seq(&extensions));
    let tbs = der_seq(&[
        version,
        tlv(0x02, &[serial]),
        alg_ed25519(),
        der_cn(issuer_cn),
        der_validity(),
        der_cn(subject_cn),
        subject_spki,
        exts,
    ]);
    let sig = issuer_key.sign(&tbs);
    let cert = der_seq(&[tbs, alg_ed25519(), der_bit_string(&sig.to_bytes())]);
    CertificateDer::from(cert)
}

pub(crate) fn p256_key(seed: u8) -> Result<p256::ecdsa::SigningKey, ident_tls::Error> {
    p256::ecdsa::SigningKey::from_slice(&[seed; 32])
        .map_err(|_| ident_tls::Error::new(ErrorKind::Config))
}

pub(crate) fn p256_sec1_key(
    seed: u8,
) -> Result<(p256::ecdsa::SigningKey, PrivateKeyDer<'static>), ident_tls::Error> {
    let secret = p256::SecretKey::from_slice(&[seed; 32])
        .map_err(|_| ident_tls::Error::new(ErrorKind::Config))?;
    let sec1 = secret
        .to_sec1_der()
        .map_err(|_| ident_tls::Error::new(ErrorKind::Config))?;
    let signing = p256::ecdsa::SigningKey::from(&secret);
    Ok((
        signing,
        PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(sec1.to_vec())),
    ))
}

pub(crate) fn p384_key(seed: u8) -> Result<p384::ecdsa::SigningKey, ident_tls::Error> {
    p384::ecdsa::SigningKey::from_slice(&[seed; 48])
        .map_err(|_| ident_tls::Error::new(ErrorKind::Config))
}

pub(crate) fn p256_pkcs8_der(key: &p256::ecdsa::SigningKey) -> PrivateKeyDer<'static> {
    use pkcs8::EncodePrivateKey as _;
    let doc = key.to_pkcs8_der();
    PrivateKeyDer::Pkcs8(
        doc.map(|d| d.as_bytes().to_vec())
            .unwrap_or_default()
            .into(),
    )
}

pub(crate) fn p384_pkcs8_der(key: &p384::ecdsa::SigningKey) -> PrivateKeyDer<'static> {
    use pkcs8::EncodePrivateKey as _;
    let doc = key.to_pkcs8_der();
    PrivateKeyDer::Pkcs8(
        doc.map(|d| d.as_bytes().to_vec())
            .unwrap_or_default()
            .into(),
    )
}

pub(crate) fn ed25519_pkcs8_der(key: &ed25519_dalek::SigningKey) -> PrivateKeyDer<'static> {
    use pkcs8::EncodePrivateKey as _;
    let doc = key.to_pkcs8_der();
    PrivateKeyDer::Pkcs8(
        doc.map(|d| d.as_bytes().to_vec())
            .unwrap_or_default()
            .into(),
    )
}

pub(crate) fn pem_block(label: &str, der: &[u8]) -> String {
    let mut out = format!("-----BEGIN {label}-----\n");
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut line = String::new();
    for chunk in der.chunks(3) {
        let b0 = usize::from(*chunk.first().unwrap_or(&0));
        let b1 = usize::from(*chunk.get(1).unwrap_or(&0));
        let b2 = usize::from(*chunk.get(2).unwrap_or(&0));
        let triple = (b0 << 16) | (b1 << 8) | b2;
        let idx = [
            (triple >> 18) & 0x3f,
            (triple >> 12) & 0x3f,
            (triple >> 6) & 0x3f,
            triple & 0x3f,
        ];
        for (i, v) in idx.into_iter().enumerate() {
            if i == 2 && chunk.len() < 2 || i == 3 && chunk.len() < 3 {
                line.push('=');
            } else {
                line.push(char::from(*ALPHABET.get(v).unwrap_or(&b'A')));
            }
            if line.len() == 64 {
                out.push_str(&line);
                out.push('\n');
                line.clear();
            }
        }
    }
    if !line.is_empty() {
        out.push_str(&line);
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

fn drive_handshake(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    let mut buf = Vec::new();
    while client.is_handshaking() || server.is_handshaking() {
        while client.wants_write() {
            buf.clear();
            let _ = client.write_tls(&mut buf);
            let _ = server.read_tls(&mut buf.as_slice());
            server.process_new_packets()?;
        }
        while server.wants_write() {
            buf.clear();
            let _ = server.write_tls(&mut buf);
            let _ = client.read_tls(&mut buf.as_slice());
            client.process_new_packets()?;
        }
    }
    Ok(())
}

fn exchange_data(
    client: &mut ClientConnection,
    server: &mut ServerConnection,
) -> Result<(), rustls::Error> {
    let _ = client.writer().write_all(b"ping");
    let mut wire = Vec::new();
    let _ = client.write_tls(&mut wire);
    let _ = server.read_tls(&mut wire.as_slice());
    server.process_new_packets()?;
    let mut got = [0u8; 4];
    let _ = server.reader().read_exact(&mut got);
    assert_eq!(&got, b"ping");

    let _ = server.writer().write_all(b"pong");
    wire.clear();
    let _ = server.write_tls(&mut wire);
    let _ = client.read_tls(&mut wire.as_slice());
    client.process_new_packets()?;
    let _ = client.reader().read_exact(&mut got);
    assert_eq!(&got, b"pong");
    Ok(())
}

pub(crate) struct TestPki {
    pub(crate) ca_cert: CertificateDer<'static>,
    pub(crate) server_cert: CertificateDer<'static>,
    pub(crate) server_key: PrivateKeyDer<'static>,
    pub(crate) client_cert: CertificateDer<'static>,
    pub(crate) client_key: PrivateKeyDer<'static>,
}

pub(crate) fn make_p256_pki(seed_base: u8) -> Result<TestPki, ident_tls::Error> {
    let ca_key = p256_key(seed_base)?;
    let srv_key = p256_key(seed_base.saturating_add(1))?;
    let cli_key = p256_key(seed_base.saturating_add(2))?;
    let ca_cert = sign_cert_p256(
        1,
        "Test CA",
        "Test CA",
        spki_p256(&ca_key),
        &ca_key,
        vec![ext_basic_constraints(true)],
    );
    let server_cert = sign_cert_p256(
        2,
        "Test CA",
        "localhost",
        spki_p256(&srv_key),
        &ca_key,
        vec![
            ext_basic_constraints(false),
            ext_san(Some("localhost"), None),
        ],
    );
    let client_cert = sign_cert_p256(
        3,
        "Test CA",
        "alice",
        spki_p256(&cli_key),
        &ca_key,
        vec![
            ext_basic_constraints(false),
            ext_san(None, Some("alice@example.org")),
        ],
    );
    Ok(TestPki {
        ca_cert,
        server_cert,
        server_key: p256_pkcs8_der(&srv_key),
        client_cert,
        client_key: p256_pkcs8_der(&cli_key),
    })
}

fn provider_with(suite: CipherSuite, group: NamedGroup) -> Arc<CryptoProvider> {
    let base = provider();
    let cipher_suites = base
        .cipher_suites
        .iter()
        .copied()
        .filter(|s| s.suite() == suite)
        .collect();
    let kx_groups = base
        .kx_groups
        .iter()
        .copied()
        .filter(|g| g.name() == group)
        .collect();
    Arc::new(CryptoProvider {
        cipher_suites,
        kx_groups,
        signature_verification_algorithms: base.signature_verification_algorithms,
        secure_random: base.secure_random,
        key_provider: base.key_provider,
    })
}

#[test]
fn tls13_and_tls12_suites_kx_groups_and_eap_msk_match() -> Result<(), Box<dyn std::error::Error>> {
    let pki = make_p256_pki(0x10)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.ca_cert.clone())?;
    let server_name = ServerName::try_from("localhost")?.to_owned();

    let cases = [
        (
            &rustls::version::TLS13,
            CipherSuite::TLS13_AES_256_GCM_SHA384,
            NamedGroup::X25519,
        ),
        (
            &rustls::version::TLS13,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            NamedGroup::secp256r1,
        ),
        (
            &rustls::version::TLS13,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            NamedGroup::secp384r1,
        ),
        (
            &rustls::version::TLS12,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            NamedGroup::secp384r1,
        ),
        (
            &rustls::version::TLS12,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            NamedGroup::X25519,
        ),
    ];

    for (version, suite, group) in cases {
        let prov = provider_with(suite, group);
        let scfg = Arc::new(
            ServerConfig::builder_with_provider(Arc::clone(&prov))
                .with_protocol_versions(&[version])?
                .with_no_client_auth()
                .with_single_cert(vec![pki.server_cert.clone()], pki.server_key.clone_key())?,
        );
        let ccfg = Arc::new(
            ClientConfig::builder_with_provider(prov)
                .with_protocol_versions(&[version])?
                .with_root_certificates(roots.clone())
                .with_no_client_auth(),
        );
        let mut srv = ServerConnection::new(scfg)?;
        let mut cli = ClientConnection::new(ccfg, server_name.clone())?;
        drive_handshake(&mut cli, &mut srv)?;
        assert_eq!(srv.protocol_version(), Some(version.version));
        assert_eq!(
            srv.negotiated_cipher_suite().map(|s| s.suite()),
            Some(suite)
        );
        exchange_data(&mut cli, &mut srv)?;

        let srv_msk = export_eap_tls_msk(&srv)?;
        let cli_msk = export_eap_tls_msk(&cli)?;
        assert_eq!(srv_msk.len(), EAP_TLS_MSK_LEN);
        assert_eq!(*srv_msk, *cli_msk);
    }
    Ok(())
}

#[test]
fn mtls_accepts_trusted_client_and_rejects_untrusted_or_missing()
-> Result<(), Box<dyn std::error::Error>> {
    let pki = make_p256_pki(0x20)?;
    let rogue = make_p256_pki(0x50)?;
    let mut ca = rustls::RootCertStore::empty();
    ca.add(pki.ca_cert.clone())?;
    let ca_arc = Arc::new(ca.clone());
    let server_name = ServerName::try_from("localhost")?.to_owned();

    let scfg = server_config_mtls(
        vec![pki.server_cert.clone()],
        pki.server_key.clone_key(),
        Arc::clone(&ca_arc),
        &[&rustls::version::TLS13, &rustls::version::TLS12],
    )?;

    // 1. Valid client cert succeeds and peer cert is visible.
    let ccfg_ok = client_config_mtls(
        ca.clone(),
        vec![pki.client_cert.clone()],
        pki.client_key.clone_key(),
        &[&rustls::version::TLS13],
    )?;
    let mut srv = ServerConnection::new(Arc::clone(&scfg))?;
    let mut cli = ClientConnection::new(ccfg_ok, server_name.clone())?;
    drive_handshake(&mut cli, &mut srv)?;
    assert_eq!(srv.peer_certificates().map(<[_]>::len), Some(1));

    // 2. Client cert signed by untrusted CA fails.
    let ccfg_rogue = client_config_mtls(
        ca.clone(),
        vec![rogue.client_cert.clone()],
        rogue.client_key.clone_key(),
        &[&rustls::version::TLS13],
    )?;
    let mut srv = ServerConnection::new(Arc::clone(&scfg))?;
    let mut cli = ClientConnection::new(ccfg_rogue, server_name.clone())?;
    assert!(matches!(
        drive_handshake(&mut cli, &mut srv),
        Err(rustls::Error::InvalidCertificate(_))
    ));

    // 3. Missing client cert fails.
    let ccfg_none = client_config(ca)?;
    let mut srv = ServerConnection::new(scfg)?;
    let mut cli = ClientConnection::new(ccfg_none, server_name)?;
    assert!(matches!(
        drive_handshake(&mut cli, &mut srv),
        Err(rustls::Error::NoCertificatesPresented | rustls::Error::AlertReceived(_))
    ));
    Ok(())
}

#[test]
fn ed25519_cert_chain_and_pem_helpers_round_trip() -> Result<(), Box<dyn std::error::Error>> {
    let ca_key = ed25519_dalek::SigningKey::from_bytes(&[0x31; 32]);
    let srv_key = ed25519_dalek::SigningKey::from_bytes(&[0x32; 32]);
    let ca_cert = sign_cert_ed25519(
        1,
        "Ed CA",
        "Ed CA",
        spki_ed25519(&ca_key),
        &ca_key,
        vec![ext_basic_constraints(true)],
    );
    let srv_cert = sign_cert_ed25519(
        2,
        "Ed CA",
        "localhost",
        spki_ed25519(&srv_key),
        &ca_key,
        vec![
            ext_basic_constraints(false),
            ext_san(Some("localhost"), None),
        ],
    );

    let chain_pem = format!(
        "{}{}",
        pem_block("CERTIFICATE", srv_cert.as_ref()),
        pem_block("CERTIFICATE", ca_cert.as_ref())
    );
    let parsed_chain = parse_certs_pem(chain_pem.as_bytes())?;
    assert_eq!(parsed_chain.len(), 2);

    let key_pem = pem_block("PRIVATE KEY", ed25519_pkcs8_der(&srv_key).secret_der());
    let parsed_key = parse_private_key_pem(key_pem.as_bytes())?;

    let ca_pem = pem_block("CERTIFICATE", ca_cert.as_ref());
    let roots = parse_root_store_pem(ca_pem.as_bytes())?;

    assert_eq!(
        parse_certs_pem(b"not pem").err().map(|e| e.kind()),
        Some(ErrorKind::Pem)
    );
    assert_eq!(
        parse_private_key_pem(b"not pem").err().map(|e| e.kind()),
        Some(ErrorKind::Pem)
    );

    let scfg = server_config(parsed_chain, parsed_key)?;
    let ccfg = client_config(roots)?;
    let mut srv = ServerConnection::new(scfg)?;
    let mut cli = ClientConnection::new(ccfg, ServerName::try_from("localhost")?.to_owned())?;
    drive_handshake(&mut cli, &mut srv)?;
    exchange_data(&mut cli, &mut srv)?;
    Ok(())
}

#[expect(clippy::disallowed_methods, reason = "loopback test TCP listener")]
pub(crate) fn bind_loopback() -> Result<TcpListener, std::io::Error> {
    TcpListener::bind("127.0.0.1:0")
}

#[expect(clippy::disallowed_methods, reason = "loopback test TCP client")]
pub(crate) fn connect_loopback(addr: std::net::SocketAddr) -> Result<TcpStream, std::io::Error> {
    TcpStream::connect(addr)
}

#[test]
fn tcp_stream_sync_tls_loopback_round_trips() -> Result<(), Box<dyn std::error::Error>> {
    let pki = make_p256_pki(0x70)?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(pki.ca_cert.clone())?;
    let scfg = server_config(vec![pki.server_cert], pki.server_key)?;
    let ccfg = client_config(roots)?;

    let listener = bind_loopback()?;
    let addr = listener.local_addr()?;
    let handle = thread::spawn(
        move || -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
            let (tcp, _) = listener.accept()?;
            let mut tls = accept_tls(tcp, scfg)?;
            let mut buf = [0u8; 5];
            tls.read_exact(&mut buf)?;
            assert_eq!(&buf, b"hello");
            tls.write_all(b"world")?;
            tls.flush()?;
            Ok(())
        },
    );

    let tcp = connect_loopback(addr)?;
    let mut tls = connect_tls(tcp, ccfg, ServerName::try_from("localhost")?.to_owned())?;
    tls.write_all(b"hello")?;
    tls.flush()?;
    let mut resp = [0u8; 5];
    tls.read_exact(&mut resp)?;
    assert_eq!(&resp, b"world");
    handle
        .join()
        .map_err(|_| "thread panicked".to_owned())?
        .map_err(|e| e.to_string())?;
    Ok(())
}
