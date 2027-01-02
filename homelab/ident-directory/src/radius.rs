//! Minimal RADIUS packet codec (RFC 2865 and RFC 2869 `Message-Authenticator`).
//!
//! Supports `Access-Request`, `Access-Accept`, and `Access-Reject` with bounded
//! packet lengths (20..=4096 bytes), PAP `User-Password` hiding/unhiding
//! (RFC 2865 section 5.2), Response Authenticator computation/verification
//! (RFC 2865 section 3), and constant-time authenticator comparison via `subtle`.

use core::fmt;

use ident_base::SecretBytes;
use ident_expose::Expose as _;
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, Zeroizing};

use crate::md5::{digest_parts, hmac_md5_parts};
use crate::{Error, ErrorKind};

pub const MIN_RADIUS_PACKET_LEN: usize = 20;
pub const MAX_RADIUS_PACKET_LEN: usize = 4_096;
pub const MAX_USER_PASSWORD_LEN: usize = 128;

pub const ATTR_USER_NAME: u8 = 1;
pub const ATTR_USER_PASSWORD: u8 = 2;
pub const ATTR_NAS_IP_ADDRESS: u8 = 4;
pub const ATTR_NAS_PORT: u8 = 5;
pub const ATTR_SERVICE_TYPE: u8 = 6;
pub const ATTR_REPLY_MESSAGE: u8 = 18;
pub const ATTR_STATE: u8 = 24;
pub const ATTR_VENDOR_SPECIFIC: u8 = 26;
pub const ATTR_CALLING_STATION_ID: u8 = 31;
pub const ATTR_TUNNEL_TYPE: u8 = 64;
pub const ATTR_TUNNEL_MEDIUM_TYPE: u8 = 65;
pub const ATTR_EAP_MESSAGE: u8 = 79;
pub const ATTR_MESSAGE_AUTHENTICATOR: u8 = 80;
pub const ATTR_TUNNEL_PRIVATE_GROUP_ID: u8 = 81;

pub const SERVICE_TYPE_CALL_CHECK: u32 = 10;
pub const VENDOR_ID_MICROSOFT: u32 = 311;
pub const MS_MPPE_SEND_KEY: u8 = 16;
pub const MS_MPPE_RECV_KEY: u8 = 17;
pub const TUNNEL_TYPE_VLAN: u32 = 13;
pub const TUNNEL_MEDIUM_TYPE_IEEE802: u32 = 6;
pub const MAX_EAP_ATTR_LEN: usize = 253;

/// RADIUS packet codes handled by this helper (RFC 2865 section 3).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PacketCode {
    AccessRequest = 1,
    AccessAccept = 2,
    AccessReject = 3,
    AccessChallenge = 11,
}

impl PacketCode {
    const fn as_u8(self) -> u8 {
        match self {
            Self::AccessRequest => 1,
            Self::AccessAccept => 2,
            Self::AccessReject => 3,
            Self::AccessChallenge => 11,
        }
    }

    const fn from_u8(value: u8) -> Result<Self, Error> {
        match value {
            1 => Ok(Self::AccessRequest),
            2 => Ok(Self::AccessAccept),
            3 => Ok(Self::AccessReject),
            11 => Ok(Self::AccessChallenge),
            _ => Err(Error::new(ErrorKind::Unsupported)),
        }
    }
}

/// A single RADIUS attribute TLV (`type`, `length = 2 + value.len()`, `value`).
#[derive(Clone, PartialEq, Eq)]
pub struct RadiusAttribute {
    pub kind: u8,
    pub value: Vec<u8>,
}

impl fmt::Debug for RadiusAttribute {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.kind == ATTR_USER_PASSWORD || self.kind == ATTR_VENDOR_SPECIFIC {
            f.debug_struct("RadiusAttribute")
                .field("kind", &self.kind)
                .field("value", &"(redacted)")
                .finish()
        } else {
            f.debug_struct("RadiusAttribute")
                .field("kind", &self.kind)
                .field("len", &self.value.len())
                .finish()
        }
    }
}

impl Drop for RadiusAttribute {
    fn drop(&mut self) {
        if self.kind == ATTR_USER_PASSWORD || self.kind == ATTR_VENDOR_SPECIFIC {
            self.value.zeroize();
        }
    }
}

/// Decoded RADIUS packet. `Debug` redacts `User-Password` attribute values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RadiusPacket {
    pub code: PacketCode,
    pub identifier: u8,
    pub authenticator: [u8; 16],
    pub attributes: Vec<RadiusAttribute>,
}

impl RadiusPacket {
    pub fn find_attr(&self, kind: u8) -> Option<&[u8]> {
        self.attributes
            .iter()
            .find(|a| a.kind == kind)
            .map(|a| a.value.as_slice())
    }

    pub fn user_name(&self) -> Result<&str, Error> {
        let bytes = self
            .find_attr(ATTR_USER_NAME)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        if bytes.is_empty() || bytes.len() > 253 {
            return Err(Error::new(ErrorKind::Malformed));
        }
        core::str::from_utf8(bytes).map_err(|_| Error::new(ErrorKind::Malformed))
    }

    pub fn encrypted_user_password(&self) -> Option<&[u8]> {
        self.find_attr(ATTR_USER_PASSWORD)
    }

    pub fn message_authenticator(&self) -> Option<[u8; 16]> {
        let raw = self.find_attr(ATTR_MESSAGE_AUTHENTICATOR)?;
        raw.first_chunk::<16>().filter(|_| raw.len() == 16).copied()
    }

    pub fn state(&self) -> Option<&[u8]> {
        self.find_attr(ATTR_STATE)
    }

    pub fn service_type(&self) -> Option<u32> {
        let raw = self.find_attr(ATTR_SERVICE_TYPE)?;
        let arr: [u8; 4] = raw.try_into().ok()?;
        Some(u32::from_be_bytes(arr))
    }

    pub fn calling_station_id(&self) -> Option<&str> {
        let raw = self.find_attr(ATTR_CALLING_STATION_ID)?;
        core::str::from_utf8(raw).ok()
    }

    /// Reassembles all `EAP-Message` (79) attributes in order.
    pub fn eap_message(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut found = false;
        for attr in &self.attributes {
            if attr.kind == ATTR_EAP_MESSAGE {
                found = true;
                out.extend_from_slice(&attr.value);
            }
        }
        found.then_some(out)
    }
}

/// Splits an EAP packet into one or more `EAP-Message` (79) attributes (<=253 bytes each).
pub fn encode_eap_message_attrs(eap: &[u8]) -> Vec<RadiusAttribute> {
    if eap.is_empty() {
        return Vec::new();
    }
    eap.chunks(MAX_EAP_ATTR_LEN)
        .map(|chunk| RadiusAttribute {
            kind: ATTR_EAP_MESSAGE,
            value: chunk.to_vec(),
        })
        .collect()
}

/// Encodes RFC 3580 dynamic VLAN attributes (`Tunnel-Type=13`, `Tunnel-Medium-Type=6`, `Tunnel-Private-Group-Id`).
pub fn encode_vlan_attrs(vlan_id: u16) -> Vec<RadiusAttribute> {
    vec![
        RadiusAttribute {
            kind: ATTR_TUNNEL_TYPE,
            value: TUNNEL_TYPE_VLAN.to_be_bytes().to_vec(),
        },
        RadiusAttribute {
            kind: ATTR_TUNNEL_MEDIUM_TYPE,
            value: TUNNEL_MEDIUM_TYPE_IEEE802.to_be_bytes().to_vec(),
        },
        RadiusAttribute {
            kind: ATTR_TUNNEL_PRIVATE_GROUP_ID,
            value: vlan_id.to_string().into_bytes(),
        },
    ]
}

/// Normalizes a MAC address string to lowercase colon-separated `aa:bb:cc:dd:ee:ff`.
pub fn normalize_mac(raw: &str) -> Option<String> {
    let hex: String = raw
        .bytes()
        .filter(|b| !matches!(b, b':' | b'-' | b'.'))
        .map(|b| char::from(b.to_ascii_lowercase()))
        .collect();
    if hex.len() != 12 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let bytes = hex.as_bytes();
    let mut parts = Vec::with_capacity(6);
    for chunk in bytes.as_chunks::<2>().0 {
        let part = core::str::from_utf8(chunk).ok()?;
        parts.push(part);
    }
    Some(parts.join(":"))
}

/// Returns true when the packet is a MAC Auth Bypass (`Service-Type=Call-Check`) request.
pub fn is_mab_request(packet: &RadiusPacket) -> bool {
    packet.service_type() == Some(SERVICE_TYPE_CALL_CHECK)
}

/// Encrypts a single 32-byte MPPE key into an RFC 2548 vendor-specific attribute.
fn encode_mppe_key_vsa(
    vendor_type: u8,
    shared_secret: &SecretBytes,
    request_authenticator: &[u8; 16],
    mut salt: [u8; 2],
    key: &[u8; 32],
) -> RadiusAttribute {
    // RFC 2548 sections 2.4.2 / 2.4.3: MSB of salt MUST be 1.
    salt[0] |= 0x80;
    let mut plain = Zeroizing::new([0u8; 48]);
    if let Some(slot) = plain.get_mut(0) {
        *slot = 32;
    }
    if let Some(dst) = plain.get_mut(1..33) {
        dst.copy_from_slice(key);
    }
    let mut cipher = [0u8; 48];
    let mut prev_block: Option<[u8; 16]> = None;
    for (idx, chunk) in plain.as_chunks::<16>().0.iter().enumerate() {
        let b = match prev_block {
            None => digest_parts(&[shared_secret.expose(), request_authenticator, &salt]),
            Some(ref c) => digest_parts(&[shared_secret.expose(), c]),
        };
        let mut c = [0u8; 16];
        for ((dst, p), pad) in c.iter_mut().zip(chunk.iter()).zip(b.iter()) {
            *dst = p ^ pad;
        }
        let start = idx.saturating_mul(16);
        let end = start.saturating_add(16);
        if let Some(dst) = cipher.get_mut(start..end) {
            dst.copy_from_slice(&c);
        }
        prev_block = Some(c);
    }

    let mut value = Vec::with_capacity(56);
    value.extend_from_slice(&VENDOR_ID_MICROSOFT.to_be_bytes());
    value.push(vendor_type);
    value.push(52); // 1(type) + 1(len) + 2(salt) + 48(ciphertext)
    value.extend_from_slice(&salt);
    value.extend_from_slice(&cipher);
    RadiusAttribute {
        kind: ATTR_VENDOR_SPECIFIC,
        value,
    }
}

/// Encodes `MS-MPPE-Recv-Key` (`msk[0..32]`, sub-type 17) and `MS-MPPE-Send-Key`
/// (`msk[32..64]`, sub-type 16) per RFC 2548 and RFC 5216/9190.
pub fn encode_ms_mppe_keys(
    shared_secret: &SecretBytes,
    request_authenticator: &[u8; 16],
    salt_recv: [u8; 2],
    salt_send: [u8; 2],
    msk: &[u8; 64],
) -> Result<Vec<RadiusAttribute>, Error> {
    let recv_key: [u8; 32] = msk
        .get(..32)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?
        .try_into()
        .map_err(|_| Error::new(ErrorKind::Malformed))?;
    let send_key: [u8; 32] = msk
        .get(32..64)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?
        .try_into()
        .map_err(|_| Error::new(ErrorKind::Malformed))?;
    let mut salt_send = salt_send;
    if (salt_send[0] | 0x80) == (salt_recv[0] | 0x80) && salt_send[1] == salt_recv[1] {
        salt_send[1] = salt_send[1].wrapping_add(1);
    }
    Ok(vec![
        encode_mppe_key_vsa(
            MS_MPPE_RECV_KEY,
            shared_secret,
            request_authenticator,
            salt_recv,
            &recv_key,
        ),
        encode_mppe_key_vsa(
            MS_MPPE_SEND_KEY,
            shared_secret,
            request_authenticator,
            salt_send,
            &send_key,
        ),
    ])
}

/// Decrypts an RFC 2548 `MS-MPPE-Send-Key` / `MS-MPPE-Recv-Key` VSA value.
pub fn decode_ms_mppe_key_vsa(
    vsa_value: &[u8],
    shared_secret: &SecretBytes,
    request_authenticator: &[u8; 16],
) -> Result<(u8, Zeroizing<Vec<u8>>), Error> {
    if vsa_value.len() < 8 {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let vid_arr: [u8; 4] = vsa_value
        .get(..4)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?
        .try_into()
        .map_err(|_| Error::new(ErrorKind::Malformed))?;
    if u32::from_be_bytes(vid_arr) != VENDOR_ID_MICROSOFT {
        return Err(Error::new(ErrorKind::Unsupported));
    }
    let vendor_type = *vsa_value
        .get(4)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let vendor_len = usize::from(
        *vsa_value
            .get(5)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?,
    );
    if vendor_len != vsa_value.len().saturating_sub(4) || vendor_len < 4 {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let salt: [u8; 2] = vsa_value
        .get(6..8)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?
        .try_into()
        .map_err(|_| Error::new(ErrorKind::Malformed))?;
    let ciphertext = vsa_value
        .get(8..)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let mut plain = Zeroizing::new(Vec::with_capacity(ciphertext.len()));
    let mut prev_block: Option<[u8; 16]> = None;
    for chunk in ciphertext.as_chunks::<16>().0 {
        let b = match prev_block {
            None => digest_parts(&[shared_secret.expose(), request_authenticator, &salt]),
            Some(ref c) => digest_parts(&[shared_secret.expose(), c]),
        };
        for (c, pad) in chunk.iter().zip(b.iter()) {
            plain.push(c ^ pad);
        }
        prev_block = Some(*chunk);
    }
    let key_len = usize::from(
        *plain
            .first()
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?,
    );
    let key = plain
        .get(1..1usize.saturating_add(key_len))
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?
        .to_vec();
    Ok((vendor_type, Zeroizing::new(key)))
}

/// Parses a RADIUS packet from raw UDP bytes, enforcing RFC 2865 bounds.
pub fn decode_packet(raw: &[u8]) -> Result<RadiusPacket, Error> {
    if raw.len() < MIN_RADIUS_PACKET_LEN {
        return Err(Error::new(ErrorKind::Malformed));
    }
    if raw.len() > MAX_RADIUS_PACKET_LEN {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let header = raw
        .first_chunk::<20>()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let [code_byte, identifier, len_hi, len_lo, ..] = *header;
    let code = PacketCode::from_u8(code_byte)?;
    let declared_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if declared_len < MIN_RADIUS_PACKET_LEN {
        return Err(Error::new(ErrorKind::Malformed));
    }
    if declared_len > MAX_RADIUS_PACKET_LEN {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    if raw.len() < declared_len {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let mut authenticator = [0u8; 16];
    if let Some(src) = header.get(4..20) {
        authenticator.copy_from_slice(src);
    }

    // RFC 2865 section 3: octets outside declared Length are padding and ignored.
    let mut rest = raw
        .get(20..declared_len)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let mut attributes = Vec::new();
    let mut seen_msg_auth = false;
    while !rest.is_empty() {
        let attr_hdr = rest
            .first_chunk::<2>()
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let [kind, len_byte] = *attr_hdr;
        let len = usize::from(len_byte);
        if len < 2 {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let (full, next) = rest
            .split_at_checked(len)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let value = full
            .get(2..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        if kind == ATTR_MESSAGE_AUTHENTICATOR {
            if seen_msg_auth || value.len() != 16 {
                return Err(Error::new(ErrorKind::Malformed));
            }
            seen_msg_auth = true;
        }
        attributes.push(RadiusAttribute {
            kind,
            value: value.to_vec(),
        });
        rest = next;
    }

    Ok(RadiusPacket {
        code,
        identifier,
        authenticator,
        attributes,
    })
}

fn encode_attrs(attributes: &[RadiusAttribute]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for attr in attributes {
        let attr_len = attr
            .value
            .len()
            .checked_add(2)
            .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
        let attr_len_u8 = u8::try_from(attr_len).map_err(|_| Error::new(ErrorKind::TooLarge))?;
        out.push(attr.kind);
        out.push(attr_len_u8);
        out.extend_from_slice(&attr.value);
    }
    Ok(out)
}

/// Encodes an `Access-Request`, optionally appending an RFC 2869 `Message-Authenticator`.
pub fn encode_access_request(
    identifier: u8,
    request_authenticator: [u8; 16],
    attributes: &[RadiusAttribute],
    shared_secret: Option<&SecretBytes>,
) -> Result<Vec<u8>, Error> {
    let mut attrs: Vec<RadiusAttribute> = attributes
        .iter()
        .filter(|a| a.kind != ATTR_MESSAGE_AUTHENTICATOR)
        .cloned()
        .collect();
    let msg_auth_pos = if shared_secret.is_some() {
        let pos = attrs.len();
        attrs.push(RadiusAttribute {
            kind: ATTR_MESSAGE_AUTHENTICATOR,
            value: vec![0u8; 16],
        });
        Some(pos)
    } else {
        None
    };

    let mut attr_bytes = encode_attrs(&attrs)?;
    let total_len = MIN_RADIUS_PACKET_LEN
        .checked_add(attr_bytes.len())
        .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
    if total_len > MAX_RADIUS_PACKET_LEN {
        attr_bytes.zeroize();
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let len_u16 = u16::try_from(total_len).map_err(|_| Error::new(ErrorKind::TooLarge))?;

    let mut packet = Vec::with_capacity(total_len);
    packet.push(PacketCode::AccessRequest.as_u8());
    packet.push(identifier);
    packet.extend_from_slice(&len_u16.to_be_bytes());
    packet.extend_from_slice(&request_authenticator);
    packet.extend_from_slice(&attr_bytes);
    attr_bytes.zeroize();

    if let (Some(secret), Some(_)) = (shared_secret, msg_auth_pos) {
        let mac = hmac_md5_parts(secret.expose(), &[&packet]);
        // `Message-Authenticator` is the final 16 bytes when added above.
        let start = packet.len().saturating_sub(16);
        if let Some(dst) = packet.get_mut(start..) {
            dst.copy_from_slice(&*mac);
        }
    }
    Ok(packet)
}

/// Encodes an `Access-Accept` or `Access-Reject` with RFC 2869 `Message-Authenticator`
/// and RFC 2865 Response Authenticator.
pub fn encode_response(
    code: PacketCode,
    identifier: u8,
    request_authenticator: &[u8; 16],
    attributes: &[RadiusAttribute],
    shared_secret: &SecretBytes,
) -> Result<Vec<u8>, Error> {
    if !matches!(
        code,
        PacketCode::AccessAccept | PacketCode::AccessReject | PacketCode::AccessChallenge
    ) {
        return Err(Error::new(ErrorKind::Malformed));
    }

    // Reserve trailing Message-Authenticator (zeroed during HMAC-MD5 calculation).
    let mut attrs: Vec<RadiusAttribute> = attributes
        .iter()
        .filter(|a| a.kind != ATTR_MESSAGE_AUTHENTICATOR)
        .cloned()
        .collect();
    attrs.push(RadiusAttribute {
        kind: ATTR_MESSAGE_AUTHENTICATOR,
        value: vec![0u8; 16],
    });

    let attr_bytes = encode_attrs(&attrs)?;
    let total_len = MIN_RADIUS_PACKET_LEN
        .checked_add(attr_bytes.len())
        .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
    if total_len > MAX_RADIUS_PACKET_LEN {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let len_u16 = u16::try_from(total_len).map_err(|_| Error::new(ErrorKind::TooLarge))?;

    let mut packet = Vec::with_capacity(total_len);
    packet.push(code.as_u8());
    packet.push(identifier);
    packet.extend_from_slice(&len_u16.to_be_bytes());
    packet.extend_from_slice(request_authenticator);
    packet.extend_from_slice(&attr_bytes);

    // RFC 2869 section 5.14: Message-Authenticator uses Request Authenticator in responses.
    let msg_auth = hmac_md5_parts(shared_secret.expose(), &[&packet]);
    let mac_start = packet.len().saturating_sub(16);
    if let Some(dst) = packet.get_mut(mac_start..) {
        dst.copy_from_slice(&*msg_auth);
    }

    // RFC 2865 section 3: ResponseAuth = MD5(Code+ID+Length+RequestAuth+Attributes+Secret)
    let resp_auth = digest_parts(&[&packet, shared_secret.expose()]);
    if let Some(dst) = packet.get_mut(4..20) {
        dst.copy_from_slice(&*resp_auth);
    }
    Ok(packet)
}

/// Verifies an RFC 2869 `Message-Authenticator` on a raw RADIUS packet in constant time.
///
/// Returns `Ok(true)` if present and valid, `Ok(false)` if present and invalid,
/// or `Err(ErrorKind::Malformed)` if the attribute is missing or malformed.
pub fn verify_message_authenticator(
    raw_packet: &[u8],
    request_authenticator: &[u8; 16],
    shared_secret: &SecretBytes,
) -> Result<bool, Error> {
    let header = raw_packet
        .first_chunk::<20>()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let [_, _, len_hi, len_lo, ..] = *header;
    let declared_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if !(MIN_RADIUS_PACKET_LEN..=MAX_RADIUS_PACKET_LEN).contains(&declared_len)
        || raw_packet.len() < declared_len
    {
        return Err(Error::new(ErrorKind::Malformed));
    }

    let mut copy = Zeroizing::new(
        raw_packet
            .get(..declared_len)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?
            .to_vec(),
    );
    if let Some(auth_slot) = copy.get_mut(4..20) {
        auth_slot.copy_from_slice(request_authenticator);
    }

    let mut offset = 20usize;
    let mut found: Option<[u8; 16]> = None;
    while offset < declared_len {
        let slice = copy
            .get(offset..declared_len)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let attr_hdr = slice
            .first_chunk::<2>()
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let [kind, len_byte] = *attr_hdr;
        let len = usize::from(len_byte);
        if len < 2 || len > slice.len() {
            return Err(Error::new(ErrorKind::Malformed));
        }
        if kind == ATTR_MESSAGE_AUTHENTICATOR {
            if len != 18 || found.is_some() {
                return Err(Error::new(ErrorKind::Malformed));
            }
            let val_start = offset.saturating_add(2);
            let val_end = val_start.saturating_add(16);
            if let Some(slot) = copy.get_mut(val_start..val_end) {
                let mut got = [0u8; 16];
                got.copy_from_slice(slot);
                slot.fill(0);
                found = Some(got);
            }
        }
        offset = offset.saturating_add(len);
    }

    let presented = found.ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let expected = hmac_md5_parts(shared_secret.expose(), &[&copy]);
    Ok(bool::from(presented.ct_eq(&*expected)))
}

/// Verifies an RFC 2865 Response Authenticator in constant time.
pub fn verify_response_authenticator(
    raw_response: &[u8],
    request_authenticator: &[u8; 16],
    shared_secret: &SecretBytes,
) -> Result<bool, Error> {
    let header = raw_response
        .first_chunk::<20>()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let [_, _, len_hi, len_lo, ..] = *header;
    let declared_len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if !(MIN_RADIUS_PACKET_LEN..=MAX_RADIUS_PACKET_LEN).contains(&declared_len)
        || raw_response.len() < declared_len
    {
        return Err(Error::new(ErrorKind::Malformed));
    }

    let mut presented = [0u8; 16];
    if let Some(src) = header.get(4..20) {
        presented.copy_from_slice(src);
    }
    let attrs = raw_response
        .get(20..declared_len)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let code_id_len = header
        .get(0..4)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;

    let expected = digest_parts(&[
        code_id_len,
        request_authenticator,
        attrs,
        shared_secret.expose(),
    ]);
    Ok(bool::from(presented.ct_eq(&*expected)))
}

/// Hides a PAP `User-Password` using the shared secret and Request Authenticator (RFC 2865 §5.2).
pub fn hide_password(
    shared_secret: &SecretBytes,
    request_authenticator: &[u8; 16],
    password: &SecretBytes,
) -> Result<Vec<u8>, Error> {
    let pw = password.expose();
    if pw.is_empty() || pw.len() > MAX_USER_PASSWORD_LEN {
        return Err(Error::new(ErrorKind::InvalidCredentials));
    }
    let padded_len = pw.len().div_ceil(16).saturating_mul(16);
    let mut padded = Zeroizing::new(vec![0u8; padded_len]);
    if let Some(dst) = padded.get_mut(..pw.len()) {
        dst.copy_from_slice(pw);
    }

    let mut out = Vec::with_capacity(padded_len);
    let mut prev: [u8; 16] = *request_authenticator;
    for chunk in padded.as_chunks::<16>().0 {
        let b = digest_parts(&[shared_secret.expose(), &prev]);
        let mut c = [0u8; 16];
        for ((dst, p), key) in c.iter_mut().zip(chunk.iter()).zip(b.iter()) {
            *dst = p ^ key;
        }
        out.extend_from_slice(&c);
        prev = c;
    }
    Ok(out)
}

/// Unhides a PAP `User-Password` attribute (RFC 2865 §5.2) into a zeroized [`SecretBytes`].
pub fn unhide_password(
    shared_secret: &SecretBytes,
    request_authenticator: &[u8; 16],
    encrypted: &[u8],
) -> Result<SecretBytes, Error> {
    if encrypted.is_empty()
        || encrypted.len() > MAX_USER_PASSWORD_LEN
        || !encrypted.len().is_multiple_of(16)
    {
        return Err(Error::new(ErrorKind::Malformed));
    }

    let mut plain = Zeroizing::new(Vec::with_capacity(encrypted.len()));
    let mut prev: [u8; 16] = *request_authenticator;
    for chunk in encrypted.as_chunks::<16>().0 {
        let b = digest_parts(&[shared_secret.expose(), &prev]);
        for (c, key) in chunk.iter().zip(b.iter()) {
            plain.push(c ^ key);
        }
        prev = *chunk;
    }

    // Strip trailing NUL padding added per RFC 2865 section 5.2.
    while plain.last() == Some(&0) {
        plain.pop();
    }
    if plain.is_empty() {
        return Err(Error::new(ErrorKind::InvalidCredentials));
    }
    Ok(SecretBytes::new(core::mem::take(&mut *plain)))
}

#[cfg(test)]
mod tests {
    use super::{
        ATTR_MESSAGE_AUTHENTICATOR, ATTR_REPLY_MESSAGE, ATTR_USER_NAME, ATTR_USER_PASSWORD,
        PacketCode, RadiusAttribute, decode_packet, encode_access_request, encode_response,
        hide_password, unhide_password, verify_message_authenticator,
        verify_response_authenticator,
    };
    use crate::ErrorKind;
    use ident_base::SecretBytes;

    // Derived independently per RFC 2865 section 5.2 with secret="testing123",
    // authenticator=00..0f, password="password".
    #[test]
    fn rfc2865_pap_hide_unhide_round_trip_and_tamper_check() -> Result<(), crate::Error> {
        let secret = SecretBytes::new(b"testing123".to_vec());
        let auth: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pw = SecretBytes::new(b"password123456".to_vec());
        let hidden = hide_password(&secret, &auth, &pw)?;
        assert_eq!(hidden.len(), 16);
        assert_ne!(hidden.as_slice(), b"password123456");

        let recovered = unhide_password(&secret, &auth, &hidden)?;
        assert!(recovered.ct_eq(&pw));

        // Multi-block password (>16 bytes) exercises c_{i-1} chaining.
        let long_pw = SecretBytes::new(b"a-longer-secret-password-987654".to_vec());
        let long_hidden = hide_password(&secret, &auth, &long_pw)?;
        assert_eq!(long_hidden.len(), 32);
        let long_recovered = unhide_password(&secret, &auth, &long_hidden)?;
        assert!(long_recovered.ct_eq(&long_pw));

        // Wrong shared secret must not recover original password.
        let wrong_secret = SecretBytes::new(b"wrongsecret".to_vec());
        let wrong_recovered = unhide_password(&wrong_secret, &auth, &hidden)?;
        assert!(!wrong_recovered.ct_eq(&pw));

        // Non-multiple-of-16 ciphertext rejected.
        assert_eq!(
            unhide_password(&secret, &auth, &[1u8; 15])
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Empty ciphertext rejected.
        assert_eq!(
            unhide_password(&secret, &auth, &[]).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        Ok(())
    }

    #[test]
    fn rfc2865_response_and_message_authenticator_verify_and_reject_tamper()
    -> Result<(), crate::Error> {
        let secret = SecretBytes::new(b"testing123".to_vec());
        let req_auth: [u8; 16] = [0x42; 16];
        let pw = SecretBytes::new(b"pw123456".to_vec());
        let hidden = hide_password(&secret, &req_auth, &pw)?;

        let raw_req = encode_access_request(
            7,
            req_auth,
            &[
                RadiusAttribute {
                    kind: ATTR_USER_NAME,
                    value: b"alice".to_vec(),
                },
                RadiusAttribute {
                    kind: ATTR_USER_PASSWORD,
                    value: hidden,
                },
            ],
            Some(&secret),
        )?;
        let decoded_req = decode_packet(&raw_req)?;
        assert_eq!(decoded_req.code, PacketCode::AccessRequest);
        assert_eq!(decoded_req.identifier, 7);
        assert_eq!(decoded_req.user_name(), Ok("alice"));
        assert_eq!(
            verify_message_authenticator(&raw_req, &req_auth, &secret),
            Ok(true)
        );
        // Debug redacts User-Password.
        let dbg = format!("{decoded_req:?}");
        assert!(dbg.contains("(redacted)"), "debug did not redact: {dbg}");

        // Tampering with identifier breaks Message-Authenticator.
        let mut tampered_req = raw_req.clone();
        tampered_req[1] ^= 0x01;
        assert_eq!(
            verify_message_authenticator(&tampered_req, &req_auth, &secret),
            Ok(false)
        );

        let raw_resp = encode_response(
            PacketCode::AccessAccept,
            7,
            &req_auth,
            &[RadiusAttribute {
                kind: ATTR_REPLY_MESSAGE,
                value: b"ok".to_vec(),
            }],
            &secret,
        )?;
        assert_eq!(
            verify_response_authenticator(&raw_resp, &req_auth, &secret),
            Ok(true)
        );
        assert_eq!(
            verify_message_authenticator(&raw_resp, &req_auth, &secret),
            Ok(true)
        );

        // Wrong secret fails Response Authenticator verification.
        let wrong_secret = SecretBytes::new(b"other".to_vec());
        assert_eq!(
            verify_response_authenticator(&raw_resp, &req_auth, &wrong_secret),
            Ok(false)
        );

        // Tampering with a single byte in Reply-Message fails verification.
        let mut tampered_resp = raw_resp;
        tampered_resp[22] ^= 0x01;
        assert_eq!(
            verify_response_authenticator(&tampered_resp, &req_auth, &secret),
            Ok(false)
        );
        assert_eq!(
            verify_message_authenticator(&tampered_resp, &req_auth, &secret),
            Ok(false)
        );
        Ok(())
    }

    #[test]
    fn rejects_rfc2865_out_of_bounds_packets() {
        // Too short
        assert_eq!(
            decode_packet(&[1u8; 19]).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Declared length shorter than header
        let mut short_decl = [0u8; 20];
        short_decl[0] = 1;
        short_decl[3] = 19;
        assert_eq!(
            decode_packet(&short_decl).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Declared length exceeds actual bytes
        let mut trunc = [0u8; 20];
        trunc[0] = 1;
        trunc[3] = 25;
        assert_eq!(
            decode_packet(&trunc).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Packet larger than 4096 bytes
        assert_eq!(
            decode_packet(&vec![1u8; 4097]).err().map(|e| e.kind()),
            Some(ErrorKind::TooLarge)
        );
        // Attribute length < 2
        let mut bad_attr = [0u8; 22];
        bad_attr[0] = 1;
        bad_attr[3] = 22;
        bad_attr[20] = ATTR_USER_NAME;
        bad_attr[21] = 1;
        assert_eq!(
            decode_packet(&bad_attr).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Duplicate Message-Authenticator rejected
        let mut dup = [0u8; 56];
        dup[0] = 1;
        dup[3] = 56;
        dup[20] = ATTR_MESSAGE_AUTHENTICATOR;
        dup[21] = 18;
        dup[38] = ATTR_MESSAGE_AUTHENTICATOR;
        dup[39] = 18;
        assert_eq!(
            decode_packet(&dup).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
    }

    // Standard RFC 2865 section 5.2 User-Password vector (16-byte password block).
    // Reference computed externally via Python hashlib.md5(secret + RA) XOR P.
    #[test]
    fn rfc2865_pap_matches_external_md5_xor_vector() -> Result<(), crate::Error> {
        let secret = SecretBytes::new(b"secret".to_vec());
        let auth: [u8; 16] = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
            0x0f, 0x10,
        ];
        let pw = SecretBytes::new(b"hello123456".to_vec());
        let hidden = hide_password(&secret, &auth, &pw)?;
        let expected: [u8; 16] = [
            0x9f, 0x70, 0x84, 0xf0, 0xfa, 0x07, 0x1a, 0x8a, 0x0a, 0x28, 0xec, 0x82, 0x66, 0xae,
            0xbf, 0xfa,
        ];
        assert_eq!(hidden.as_slice(), &expected);
        Ok(())
    }
}
