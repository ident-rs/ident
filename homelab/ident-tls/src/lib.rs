//! Thin pure-Rust `rustls` 0.23 `CryptoProvider` and native TLS helpers.
//!
//! Native-only (`publish = false`). Provides TLS 1.3 and TLS 1.2 cipher suites,
//! X25519/P-256/P-384 key exchange, ECDSA/Ed25519/RSA signing and WebPKI
//! verification, PEM loaders, synchronous `TcpStream` helpers, and EAP-TLS
//! keying material exporters (RFC 5216 and RFC 9190).

#![forbid(unsafe_code)]

mod aead;
mod hash;
mod kx;
mod pem;
mod sign;

use core::fmt;
use std::net::TcpStream;
use std::path::Path;
use std::sync::Arc;

pub use pem::{
    load_certs_pem, load_private_key_pem, load_root_store_pem, parse_certs_pem,
    parse_private_key_pem, parse_root_store_pem,
};
pub use rustls;
pub use rustls_pki_types;
pub use webpki;

use rustls::crypto::KeyExchangeAlgorithm;
use rustls::crypto::tls12::PrfUsingHmac;
use rustls::crypto::tls13::HkdfUsingHmac;
use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom};
use rustls::server::WebPkiClientVerifier;
use rustls::{
    CipherSuite, CipherSuiteCommon, ClientConfig, ClientConnection, ConnectionCommon,
    ProtocolVersion, RootCertStore, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
    SupportedCipherSuite, Tls12CipherSuite, Tls13CipherSuite,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use zeroize::Zeroizing;

/// EAP-TLS TLS 1.2 keying material exporter label (RFC 5216 section 2.3).
pub const EAP_TLS12_LABEL: &[u8] = b"client EAP encryption";
/// EAP-TLS TLS 1.3 keying material exporter label (RFC 9190 section 2.3).
pub const EAP_TLS13_LABEL: &[u8] = b"EXPORTER_EAP_TLS_Key_Material";
/// EAP-TLS TLS 1.3 context byte (EAP type 0x0d = EAP-TLS, RFC 9190 section 2.3).
pub const EAP_TLS13_CONTEXT: &[u8] = &[0x0d];
/// Length of exported EAP-TLS Master Session Key (MSK) in bytes.
pub const EAP_TLS_MSK_LEN: usize = 64;

/// Error kind returned by `ident-tls`.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorKind {
    Io,
    Pem,
    Tls,
    Config,
    Export,
}

/// Error returned by `ident-tls`. Contains no secret bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Error {
    kind: ErrorKind,
}

impl Error {
    pub const fn new(kind: ErrorKind) -> Self {
        Self { kind }
    }

    pub const fn kind(&self) -> ErrorKind {
        self.kind
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self.kind {
            ErrorKind::Io => "TLS I/O error",
            ErrorKind::Pem => "invalid PEM certificate, CA bundle, or private key",
            ErrorKind::Tls => "TLS protocol error",
            ErrorKind::Config => "invalid TLS configuration",
            ErrorKind::Export => "TLS keying material export failed",
        })
    }
}

impl std::error::Error for Error {}

/// OS CSPRNG wrapper for `rustls` and RustCrypto signers/KX.
#[derive(Debug)]
struct OsSecureRandom;

#[expect(
    clippy::disallowed_methods,
    reason = "ident-tls is a native shell crate providing rustls::crypto::SecureRandom"
)]
pub(crate) fn fill_random(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    getrandom::fill(buf)
}

impl SecureRandom for OsSecureRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        fill_random(buf).map_err(|_| GetRandomFailed)
    }
}

pub(crate) struct OsCryptoRng(rand_chacha::ChaCha20Rng);

impl OsCryptoRng {
    pub(crate) fn seeded() -> Result<Self, Error> {
        let mut seed = [0u8; 32];
        fill_random(&mut seed).map_err(|_| Error::new(ErrorKind::Config))?;
        let rng = rand_chacha::ChaCha20Rng::from_seed(seed);
        zeroize::Zeroize::zeroize(&mut seed);
        Ok(Self(rng))
    }
}

use rsa::rand_core::SeedableRng as _;

impl rsa::rand_core::TryRng for OsCryptoRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        self.0.try_next_u32()
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0.try_next_u64()
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
        self.0.try_fill_bytes(dest)
    }
}

impl rsa::rand_core::TryCryptoRng for OsCryptoRng {}

static OS_RANDOM: OsSecureRandom = OsSecureRandom;

const AES_GCM_CONF_LIMIT: u64 = 1 << 24;

static TLS13_AES_256_GCM_SHA384: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        confidentiality_limit: AES_GCM_CONF_LIMIT,
    },
    hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA384),
    aead_alg: &aead::TLS13_AES_256_GCM,
    quic: None,
};

static TLS13_AES_128_GCM_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: AES_GCM_CONF_LIMIT,
    },
    hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
    aead_alg: &aead::TLS13_AES_128_GCM,
    quic: None,
};

static TLS13_CHACHA20_POLY1305_SHA256: Tls13CipherSuite = Tls13CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: u64::MAX,
    },
    hkdf_provider: &HkdfUsingHmac(&hash::HMAC_SHA256),
    aead_alg: &aead::TLS13_CHACHA20_POLY1305,
    quic: None,
};

const ECDSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ECDSA_NISTP256_SHA256,
    SignatureScheme::ECDSA_NISTP384_SHA384,
    SignatureScheme::ED25519,
];

const RSA_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::RSA_PSS_SHA256,
    SignatureScheme::RSA_PSS_SHA384,
    SignatureScheme::RSA_PSS_SHA512,
    SignatureScheme::RSA_PKCS1_SHA256,
    SignatureScheme::RSA_PKCS1_SHA384,
    SignatureScheme::RSA_PKCS1_SHA512,
];

static TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        confidentiality_limit: AES_GCM_CONF_LIMIT,
    },
    prf_provider: &PrfUsingHmac(&hash::HMAC_SHA384),
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: ECDSA_SCHEMES,
    aead_alg: &aead::TLS12_AES_256_GCM,
};

static TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: AES_GCM_CONF_LIMIT,
    },
    prf_provider: &PrfUsingHmac(&hash::HMAC_SHA256),
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: ECDSA_SCHEMES,
    aead_alg: &aead::TLS12_AES_128_GCM,
};

static TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        hash_provider: &hash::SHA384,
        confidentiality_limit: AES_GCM_CONF_LIMIT,
    },
    prf_provider: &PrfUsingHmac(&hash::HMAC_SHA384),
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: RSA_SCHEMES,
    aead_alg: &aead::TLS12_AES_256_GCM,
};

static TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256: Tls12CipherSuite = Tls12CipherSuite {
    common: CipherSuiteCommon {
        suite: CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        hash_provider: &hash::SHA256,
        confidentiality_limit: AES_GCM_CONF_LIMIT,
    },
    prf_provider: &PrfUsingHmac(&hash::HMAC_SHA256),
    kx: KeyExchangeAlgorithm::ECDHE,
    sign: RSA_SCHEMES,
    aead_alg: &aead::TLS12_AES_128_GCM,
};

/// Returns the pure-Rust `rustls` `CryptoProvider` backed by RustCrypto.
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        cipher_suites: vec![
            SupportedCipherSuite::Tls13(&TLS13_AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls13(&TLS13_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls13(&TLS13_CHACHA20_POLY1305_SHA256),
            SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls12(&TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256),
            SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384),
            SupportedCipherSuite::Tls12(&TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256),
        ],
        kx_groups: vec![&kx::X25519, &kx::SECP256R1, &kx::SECP384R1],
        signature_verification_algorithms: sign::SUPPORTED_SIG_ALGS,
        secure_random: &OS_RANDOM,
        key_provider: &sign::KEY_PROVIDER,
    })
}

/// Builds a TLS server config (TLS 1.2 + TLS 1.3, no client cert auth).
pub fn server_config(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
) -> Result<Arc<ServerConfig>, Error> {
    let cfg = ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| Error::new(ErrorKind::Config))?
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)
        .map_err(|_| Error::new(ErrorKind::Config))?;
    Ok(Arc::new(cfg))
}

/// Builds a TLS server config requiring mutual TLS client certificates signed by `client_ca`.
pub fn server_config_mtls(
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    client_ca: Arc<RootCertStore>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ServerConfig>, Error> {
    let prov = provider();
    let verifier = WebPkiClientVerifier::builder_with_provider(client_ca, Arc::clone(&prov))
        .build()
        .map_err(|_| Error::new(ErrorKind::Config))?;
    let cfg = ServerConfig::builder_with_provider(prov)
        .with_protocol_versions(versions)
        .map_err(|_| Error::new(ErrorKind::Config))?
        .with_client_cert_verifier(verifier)
        .with_single_cert(cert_chain, key)
        .map_err(|_| Error::new(ErrorKind::Config))?;
    Ok(Arc::new(cfg))
}

/// Loads a TLS server config from PEM cert chain and private key paths.
pub fn server_config_from_pem_files(
    cert_path: &Path,
    key_path: &Path,
) -> Result<Arc<ServerConfig>, Error> {
    let certs = load_certs_pem(cert_path)?;
    let key = load_private_key_pem(key_path)?;
    server_config(certs, key)
}

/// Builds a TLS client config trusting `roots` (no client cert).
pub fn client_config(roots: RootCertStore) -> Result<Arc<ClientConfig>, Error> {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .map_err(|_| Error::new(ErrorKind::Config))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Builds a TLS client config trusting `roots` and presenting a client certificate.
pub fn client_config_mtls(
    roots: RootCertStore,
    cert_chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Arc<ClientConfig>, Error> {
    let cfg = ClientConfig::builder_with_provider(provider())
        .with_protocol_versions(versions)
        .map_err(|_| Error::new(ErrorKind::Config))?
        .with_root_certificates(roots)
        .with_client_auth_cert(cert_chain, key)
        .map_err(|_| Error::new(ErrorKind::Config))?;
    Ok(Arc::new(cfg))
}

/// Wraps an accepted `TcpStream` with a synchronous TLS server session.
pub fn accept_tls(
    stream: TcpStream,
    config: Arc<ServerConfig>,
) -> Result<StreamOwned<ServerConnection, TcpStream>, Error> {
    let conn = ServerConnection::new(config).map_err(|_| Error::new(ErrorKind::Tls))?;
    Ok(StreamOwned::new(conn, stream))
}

/// Connects a synchronous TLS client session over an existing `TcpStream`.
pub fn connect_tls(
    stream: TcpStream,
    config: Arc<ClientConfig>,
    server_name: ServerName<'static>,
) -> Result<StreamOwned<ClientConnection, TcpStream>, Error> {
    let conn =
        ClientConnection::new(config, server_name).map_err(|_| Error::new(ErrorKind::Tls))?;
    Ok(StreamOwned::new(conn, stream))
}

/// Exports the 64-byte EAP-TLS Master Session Key (MSK) after the TLS handshake completes.
///
/// Uses RFC 5216 section 2.3 (`"client EAP encryption"`, no context) for TLS 1.2
/// and RFC 9190 section 2.3 (`"EXPORTER_EAP_TLS_Key_Material"`, context `[0x0d]`)
/// for TLS 1.3.
pub fn export_eap_tls_msk<T>(
    conn: &ConnectionCommon<T>,
) -> Result<Zeroizing<[u8; EAP_TLS_MSK_LEN]>, Error> {
    let mut out = Zeroizing::new([0u8; EAP_TLS_MSK_LEN]);
    match conn.protocol_version() {
        Some(ProtocolVersion::TLSv1_2) => conn
            .export_keying_material(&mut *out, EAP_TLS12_LABEL, None)
            .map_err(|_| Error::new(ErrorKind::Export))?,
        Some(ProtocolVersion::TLSv1_3) => conn
            .export_keying_material(&mut *out, EAP_TLS13_LABEL, Some(EAP_TLS13_CONTEXT))
            .map_err(|_| Error::new(ErrorKind::Export))?,
        _ => return Err(Error::new(ErrorKind::Export)),
    };
    Ok(out)
}
