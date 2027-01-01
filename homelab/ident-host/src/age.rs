use core::fmt;

use base64ct::{Base64, Base64Unpadded, Encoding as _};
use chacha20poly1305::{AeadInOut as _, ChaCha20Poly1305, KeyInit as _};
use hkdf::Hkdf;
use hmac::{Hmac, Mac as _};
use ident_base::{Entropy, Secret};
use ident_expose::Expose as _;
use sha2::Sha256;
use x_wing::{
    Decapsulate as _, DecapsulationKey, Decapsulator as _, Encapsulate as _, EncapsulationKey,
    KeyExport as _,
};
use zeroize::{Zeroize as _, Zeroizing};

use crate::custody::{Source, derived};

pub const BACKUP_INFO: &[u8] = b"backup/v1/mac";

const CHUNK: usize = 65_536;
const TAG: usize = 16;
const RECIPIENT: &str = "age1pq";
const IDENTITY: &str = "age-secret-key-pq-";
const BEGIN: &str = "-----BEGIN AGE ENCRYPTED FILE-----\n";
const END: &str = "-----END AGE ENCRYPTED FILE-----\n";
const BECH32: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const HPKE_INFO: &[u8] = b"age-encryption.org/mlkem768x25519";
/// The RFC 9180 suite of MLKEM768-X25519, HKDF-SHA256 and ChaCha20Poly1305.
const SUITE: &[u8] = b"HPKE\x64\x7a\x00\x01\x00\x03";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AgeError {
    Recipient,
    Identity,
    Cipher,
}

impl fmt::Display for AgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Recipient => "not an age1pq recipient",
            Self::Identity => "not an AGE-SECRET-KEY-PQ-1 identity",
            Self::Cipher => "the cipher refused",
        })
    }
}

impl core::error::Error for AgeError {}

#[derive(Clone, Debug)]
pub struct AgeRecipient(EncapsulationKey);

impl AgeRecipient {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, AgeError> {
        EncapsulationKey::try_from(bytes)
            .map(Self)
            .map_err(|_| AgeError::Recipient)
    }

    pub fn as_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    pub fn parse(text: &str) -> Result<Self, AgeError> {
        from_bech32(RECIPIENT, text)
            .and_then(|key| EncapsulationKey::try_from(key.as_slice()).ok())
            .map(Self)
            .ok_or(AgeError::Recipient)
    }
}

impl fmt::Display for AgeRecipient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&to_bech32(RECIPIENT, &self.0.to_bytes()))
    }
}

pub struct AgeIdentity(DecapsulationKey);

impl fmt::Debug for AgeIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgeIdentity(redacted)")
    }
}

impl AgeIdentity {
    pub fn generate(entropy: &mut dyn Entropy) -> Self {
        let mut seed = Zeroizing::new([0; 32]);
        entropy.fill(seed.as_mut_slice());
        Self(DecapsulationKey::from(*seed))
    }

    pub fn parse(line: &str) -> Result<Self, AgeError> {
        let mut text = Zeroizing::new(line.to_owned());
        text.make_ascii_lowercase();
        from_bech32(IDENTITY, &text)
            .filter(|_| !line.contains(|c: char| c.is_ascii_lowercase()))
            .and_then(|seed| {
                <[u8; 32]>::try_from(seed.as_slice())
                    .ok()
                    .map(Zeroizing::new)
            })
            .map(|seed| Self(DecapsulationKey::from(*seed)))
            .ok_or(AgeError::Identity)
    }

    /// The secret itself, as `age-keygen` writes it.
    pub fn line(&self) -> Zeroizing<String> {
        let mut line = to_bech32(IDENTITY, self.0.as_bytes());
        line.make_ascii_uppercase();
        line
    }

    pub fn recipient(&self) -> AgeRecipient {
        AgeRecipient(self.0.encapsulation_key().clone())
    }

    /// Opens a file for this one recipient, and is no general reader of age files.
    pub fn open(&self, file: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let (key, payload) = self.file_key(file)?;
        let (nonce, payload) = payload.split_first_chunk()?;
        let sealer = AgeSealer::payload(&key, *nonce, &mut Vec::new()).ok()?;
        let last = payload.len().div_ceil(CHUNK + TAG).checked_sub(1)?;
        let mut plain = Zeroizing::new(Vec::with_capacity(payload.len()));
        for (count, chunk) in payload.chunks(CHUNK + TAG).enumerate() {
            let nonce = chunk_nonce(u64::try_from(count).ok()?, count == last);
            let mut chunk = Zeroizing::new(chunk.to_vec());
            let opened = sealer
                .cipher
                .decrypt_in_place(&nonce.into(), b"", &mut *chunk);
            opened.ok()?;
            if count > 0 && chunk.is_empty() {
                return None;
            }
            plain.extend_from_slice(&chunk);
        }
        Some(plain)
    }

    fn file_key<'a>(&self, file: &'a [u8]) -> Option<(Secret<16>, &'a [u8])> {
        let end = file.windows(5).position(|five| five == b"\n--- ")?;
        let (head, payload) = file.split_at_checked(end.checked_add(5 + 43 + 1)?)?;
        let mut lines = core::str::from_utf8(head).ok()?.lines().skip(1);
        let decoded = |line: &str| Base64Unpadded::decode_vec(line).ok();
        let enc = decoded(lines.next()?.strip_prefix("-> mlkem768x25519 ")?)?;
        let body = decoded(lines.next()?)?;
        let mut shared = self
            .0
            .decapsulate(&<[u8; 1120]>::try_from(enc.as_slice()).ok()?.into());
        let hpke = hpke(&shared.0);
        shared.zeroize();
        let (cipher, nonce) = hpke?;
        let mut key = Zeroizing::new(body.clone());
        let opened = cipher.decrypt_in_place(&nonce.into(), b"", &mut *key);
        opened.ok()?;
        let key = Secret::new(key.as_slice().try_into().ok()?);
        (header(&key, &enc, &body)? == head).then_some((key, payload))
    }
}

fn chunk_nonce(count: u64, last: bool) -> [u8; 12] {
    let [_, _, _, _, nonce @ ..] = ((u128::from(count) << 8) | u128::from(last)).to_be_bytes();
    nonce
}

/// Seals a stream as one age file (`age-encryption.org/v1`). The caller hands on and clears `out`.
pub struct AgeSealer {
    cipher: ChaCha20Poly1305,
    chunk: Zeroizing<Vec<u8>>,
    count: u64,
}

impl fmt::Debug for AgeSealer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AgeSealer(redacted)")
    }
}

impl AgeSealer {
    pub fn new(
        to: &AgeRecipient,
        entropy: &mut dyn Entropy,
        out: &mut Vec<u8>,
    ) -> Result<Self, AgeError> {
        let mut entropy = entropy;
        let key = Secret::generate(&mut entropy);
        let (enc, mut shared) = to.0.encapsulate_with_rng(&mut Source(entropy));
        let hpke = hpke(&shared.0);
        shared.zeroize();
        let (cipher, nonce) = hpke.ok_or(AgeError::Cipher)?;
        let mut body = Zeroizing::new(Vec::with_capacity(key.expose().len().saturating_add(TAG)));
        body.extend_from_slice(key.expose());
        cipher
            .encrypt_in_place(&nonce.into(), b"", &mut *body)
            .map_err(|_| AgeError::Cipher)?;
        out.extend_from_slice(&header(&key, &enc, &body).ok_or(AgeError::Cipher)?);
        let mut nonce = [0; 16];
        entropy.fill(&mut nonce);
        Self::payload(&key, nonce, out)
    }

    fn payload(key: &Secret<16>, nonce: [u8; 16], out: &mut Vec<u8>) -> Result<Self, AgeError> {
        let mut payload = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&nonce), key.expose())
            .expand(b"payload", payload.as_mut_slice())
            .map_err(|_| AgeError::Cipher)?;
        out.extend_from_slice(&nonce);
        Ok(Self {
            cipher: ChaCha20Poly1305::new_from_slice(payload.as_slice())
                .map_err(|_| AgeError::Cipher)?,
            // never grown, so that no copy in clear is left behind
            chunk: Zeroizing::new(Vec::with_capacity(CHUNK.saturating_add(TAG))),
            count: 0,
        })
    }

    pub fn write(&mut self, plain: &[u8], out: &mut Vec<u8>) -> Result<(), AgeError> {
        let mut plain = plain;
        while !plain.is_empty() {
            if self.chunk.len() == CHUNK {
                self.close(false, out)?;
            }
            let room = CHUNK.saturating_sub(self.chunk.len());
            let (now, rest) = plain.split_at(plain.len().min(room));
            self.chunk.extend_from_slice(now);
            plain = rest;
        }
        Ok(())
    }

    /// Adds the last chunk, without which the file reads as cut.
    pub fn finish(mut self, out: &mut Vec<u8>) -> Result<(), AgeError> {
        self.close(true, out)
    }

    fn close(&mut self, last: bool, out: &mut Vec<u8>) -> Result<(), AgeError> {
        let nonce = chunk_nonce(self.count, last);
        self.cipher
            .encrypt_in_place(&nonce.into(), b"", &mut *self.chunk)
            .map_err(|_| AgeError::Cipher)?;
        out.extend_from_slice(&self.chunk);
        self.chunk.clear();
        self.count = self.count.checked_add(1).ok_or(AgeError::Cipher)?;
        Ok(())
    }
}

pub struct BackupMac(Hmac<Sha256>);

impl fmt::Debug for BackupMac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BackupMac(redacted)")
    }
}

impl BackupMac {
    /// `key` is a `backup_key`.
    pub fn new(key: &Secret<32>) -> Option<Self> {
        Hmac::new_from_slice(key.expose()).ok().map(Self)
    }

    pub fn update(&mut self, plain: &[u8]) {
        self.0.update(plain);
    }

    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into_bytes().into()
    }

    /// Whoever reads a backup uses nothing of it before this holds.
    #[must_use]
    pub fn verify(self, tag: &[u8]) -> bool {
        self.0.verify_slice(tag).ok().is_some()
    }
}

pub fn backup_key(kek: &Secret<32>) -> Option<Secret<32>> {
    derived(kek, BACKUP_INFO)
}

/// Strict PEM (RFC 7468).
pub fn age_armor(file: &[u8]) -> String {
    let lines = file.chunks(48).map(Base64::encode_string);
    let body: String = lines.flat_map(|line| [line, "\n".to_owned()]).collect();
    [BEGIN, &body, END].concat()
}

/// Takes what `age_armor` writes and nothing else, but for CRLF and white space around it.
pub fn age_unarmor(text: &str) -> Option<Vec<u8>> {
    let text = text.trim_ascii().replace("\r\n", "\n") + "\n";
    let body = text.strip_prefix(BEGIN)?.strip_suffix(END)?;
    let file = Base64::decode_vec(&body.replace('\n', "")).ok()?;
    (age_armor(&file) == text).then_some(file)
}

/// Bech32 (BIP 173), without its limit of length.
fn from_bech32(prefix: &str, text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let data = text.strip_prefix(prefix)?.strip_prefix('1')?;
    let mut values = Zeroizing::new(Vec::with_capacity(data.len()));
    for c in data.bytes() {
        let (value, _) = (0_u8..).zip(BECH32).find(|(_, one)| **one == c)?;
        values.push(value);
    }
    if bech32_sum(prefix, &values) != 1 {
        return None;
    }
    let (values, _) = values.split_last_chunk::<6>()?;
    let (bytes, rest, bits) = regrouped(values, 5, 8);
    (bits < 5 && rest == 0).then_some(bytes)
}

fn to_bech32(prefix: &str, bytes: &[u8]) -> Zeroizing<String> {
    let (mut values, rest, bits) = regrouped(bytes, 8, 5);
    if bits > 0 {
        values.push(rest << 5_u32.saturating_sub(bits));
    }
    let data = values.len();
    values.extend([0; 6]);
    let sum = bech32_sum(prefix, &values) ^ 1;
    values.truncate(data);
    values.extend([25, 20, 15, 10, 5, 0].map(|bit| low(sum >> bit, 5)));
    let room = prefix.len().saturating_add(1).saturating_add(values.len());
    let mut text = Zeroizing::new(String::with_capacity(room));
    text.push_str(prefix);
    text.push('1');
    let letter = |value: &u8| BECH32.get(usize::from(*value));
    text.extend(values.iter().filter_map(letter).copied().map(char::from));
    text
}

fn bech32_sum(prefix: &str, values: &[u8]) -> u32 {
    let high = prefix.bytes().map(|c| c >> 5);
    let low = prefix.bytes().map(|c| c & 31);
    high.chain([0])
        .chain(low)
        .chain(values.iter().copied())
        .fold(1_u32, |sum, value| {
            let generators = [
                0x3b6a_57b2,
                0x2650_8e6d,
                0x1ea1_19fa,
                0x3d42_33dd,
                0x2a14_62b3,
            ];
            let shifted = ((sum & 0x01ff_ffff) << 5) ^ u32::from(value);
            (25..)
                .zip(generators)
                .filter(|(bit, _)| (sum >> bit) & 1 == 1)
                .fold(shifted, |sum, (_, generator)| sum ^ generator)
        })
}

/// Groups of `from` bits as groups of `to` bits, and the bits that are left with their number.
fn regrouped(groups: &[u8], from: u32, to: u32) -> (Zeroizing<Vec<u8>>, u8, u32) {
    // never grown, so that no copy in clear is left behind
    let room = groups.len().saturating_mul(2).saturating_add(7);
    let mut out = Zeroizing::new(Vec::with_capacity(room));
    let (mut held, mut bits) = (0_u32, 0_u32);
    for group in groups {
        held = ((held << from) | u32::from(*group)) & 0xfff;
        bits = bits.saturating_add(from);
        while bits >= to {
            bits = bits.saturating_sub(to);
            out.push(low(held >> bits, to));
        }
    }
    (out, low(held, bits), bits)
}

const fn low(value: u32, bits: u32) -> u8 {
    let [byte, ..] = (value & (1_u32 << bits).saturating_sub(1)).to_le_bytes();
    byte
}

/// The one message of `SealBase` (RFC 9180 5.1).
fn hpke(shared: &[u8; 32]) -> Option<(ChaCha20Poly1305, [u8; 12])> {
    let extract = |salt: &[u8], label: &[u8], input: &[u8]| {
        let input = Zeroizing::new([b"HPKE-v1", SUITE, label, input].concat());
        Hkdf::<Sha256>::extract(Some(salt), &input)
    };
    let (psk_id, _) = extract(b"", b"psk_id_hash", b"");
    let (info, _) = extract(b"", b"info_hash", HPKE_INFO);
    let (_, secret) = extract(shared, b"secret", b"");
    let expand = |label: &[u8], out: &mut [u8]| {
        let length = u16::try_from(out.len()).ok()?.to_be_bytes();
        let info: [&[u8]; 7] = [&length, b"HPKE-v1", SUITE, label, &[0], &psk_id, &info];
        secret.expand_multi_info(&info, out).ok()
    };
    let (mut key, mut nonce) = (Zeroizing::new([0; 32]), [0; 12]);
    expand(b"key", key.as_mut_slice())?;
    expand(b"base_nonce", &mut nonce)?;
    let cipher = ChaCha20Poly1305::new_from_slice(key.as_slice()).ok()?;
    Some((cipher, nonce))
}

fn header(key: &Secret<16>, enc: &[u8], body: &[u8]) -> Option<Vec<u8>> {
    let encode = Base64Unpadded::encode_string;
    let text = format!(
        "age-encryption.org/v1\n-> mlkem768x25519 {}\n{}\n---",
        encode(enc),
        encode(body)
    );
    let mut own = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, key.expose())
        .expand(b"header", own.as_mut_slice())
        .ok()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(own.as_slice()).ok()?;
    mac.update(text.as_bytes());
    let mac = encode(&mac.finalize().into_bytes());
    Some(format!("{text} {mac}\n").into_bytes())
}

#[cfg(test)]
mod tests;
