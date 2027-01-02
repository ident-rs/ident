use std::fs;
use std::path::Path;

use pem_rfc7468::Decoder;
use rustls::RootCertStore;
use rustls_pki_types::{
    CertificateDer, PrivateKeyDer, PrivatePkcs1KeyDer, PrivatePkcs8KeyDer, PrivateSec1KeyDer,
};
use zeroize::Zeroizing;

use crate::{Error, ErrorKind};

/// Reads a PEM file from disk as zeroizing bytes.
#[expect(
    clippy::disallowed_methods,
    reason = "ident-tls is a native shell crate that loads operator-supplied PEM files"
)]
pub(crate) fn read_pem_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, Error> {
    fs::read(path)
        .map(Zeroizing::new)
        .map_err(|_| Error::new(ErrorKind::Io))
}

/// Parses one or more `CERTIFICATE` PEM blocks into DER certificates.
pub fn parse_certs_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, Error> {
    let mut rest = pem;
    let mut certs = Vec::new();
    while let Some(pos) = find_begin(rest) {
        let slice = rest.get(pos..).ok_or_else(|| Error::new(ErrorKind::Pem))?;
        let (block, next) = split_pem_block(slice)?;
        let mut decoder = Decoder::new(block).map_err(|_| Error::new(ErrorKind::Pem))?;
        let label = decoder.type_label().to_owned();
        let mut consumed_der = Vec::new();
        decoder
            .decode_to_end(&mut consumed_der)
            .map_err(|_| Error::new(ErrorKind::Pem))?;
        rest = next;
        if label == "CERTIFICATE" {
            certs.push(CertificateDer::from(consumed_der));
        }
    }
    if certs.is_empty() {
        return Err(Error::new(ErrorKind::Pem));
    }
    Ok(certs)
}

/// Loads one or more PEM certificates from `path`.
pub fn load_certs_pem(path: &Path) -> Result<Vec<CertificateDer<'static>>, Error> {
    let raw = read_pem_file(path)?;
    parse_certs_pem(&raw)
}

/// Parses the first `PRIVATE KEY`, `EC PRIVATE KEY`, or `RSA PRIVATE KEY` PEM block.
pub fn parse_private_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>, Error> {
    let mut rest = pem;
    while let Some(pos) = find_begin(rest) {
        let slice = rest.get(pos..).ok_or_else(|| Error::new(ErrorKind::Pem))?;
        let (block, next) = split_pem_block(slice)?;
        let mut decoder = Decoder::new(block).map_err(|_| Error::new(ErrorKind::Pem))?;
        let label = decoder.type_label().to_owned();
        let mut der_buf = Zeroizing::new(Vec::new());
        decoder
            .decode_to_end(&mut der_buf)
            .map_err(|_| Error::new(ErrorKind::Pem))?;
        rest = next;
        match label.as_str() {
            "PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
                    core::mem::take(&mut *der_buf),
                )));
            }
            "EC PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Sec1(PrivateSec1KeyDer::from(
                    core::mem::take(&mut *der_buf),
                )));
            }
            "RSA PRIVATE KEY" => {
                return Ok(PrivateKeyDer::Pkcs1(PrivatePkcs1KeyDer::from(
                    core::mem::take(&mut *der_buf),
                )));
            }
            _ => {}
        }
    }
    Err(Error::new(ErrorKind::Pem))
}

/// Loads a PEM private key from `path`.
pub fn load_private_key_pem(path: &Path) -> Result<PrivateKeyDer<'static>, Error> {
    let raw = read_pem_file(path)?;
    parse_private_key_pem(&raw)
}

/// Builds a `RootCertStore` from PEM CA certificates.
pub fn parse_root_store_pem(pem: &[u8]) -> Result<RootCertStore, Error> {
    let certs = parse_certs_pem(pem)?;
    let mut store = RootCertStore::empty();
    for cert in certs {
        store.add(cert).map_err(|_| Error::new(ErrorKind::Pem))?;
    }
    Ok(store)
}

/// Loads a `RootCertStore` from a PEM CA bundle file.
pub fn load_root_store_pem(path: &Path) -> Result<RootCertStore, Error> {
    let raw = read_pem_file(path)?;
    parse_root_store_pem(&raw)
}

fn find_begin(data: &[u8]) -> Option<usize> {
    const MARKER: &[u8] = b"-----BEGIN ";
    data.windows(MARKER.len()).position(|w| w == MARKER)
}

fn split_pem_block(slice: &[u8]) -> Result<(&[u8], &[u8]), Error> {
    const END_PREFIX: &[u8] = b"-----END ";
    const DASHES: &[u8] = b"-----";
    let end_start = slice
        .windows(END_PREFIX.len())
        .position(|w| w == END_PREFIX)
        .ok_or_else(|| Error::new(ErrorKind::Pem))?;
    let after_prefix = end_start.saturating_add(END_PREFIX.len());
    let tail = slice
        .get(after_prefix..)
        .ok_or_else(|| Error::new(ErrorKind::Pem))?;
    let end_rel = tail
        .windows(DASHES.len())
        .position(|w| w == DASHES)
        .ok_or_else(|| Error::new(ErrorKind::Pem))?;
    let block_end = after_prefix
        .saturating_add(end_rel)
        .saturating_add(DASHES.len());
    slice
        .split_at_checked(block_end)
        .ok_or_else(|| Error::new(ErrorKind::Pem))
}
