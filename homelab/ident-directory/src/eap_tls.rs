//! EAP-TLS state machine (RFC 5216 for TLS 1.2, RFC 9190 for TLS 1.3).
//!
//! Uses `ident-tls` (`rustls::ServerConnection`) with client certificate
//! verification, EAP-Message fragmentation/reassembly (`L`/`M`/`S` flags),
//! bounded opaque `State` session table with TTL, X.509 CN/SAN identity lookup
//! against the cached roster, dynamic VLAN mapping (RFC 3580), and 64-byte MSK
//! export into `MS-MPPE-Send-Key`/`MS-MPPE-Recv-Key` (RFC 2548).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ident_base::{Entropy, SecretBytes};
use ident_tls::rustls::{ProtocolVersion, ServerConfig, ServerConnection};
use zeroize::Zeroizing;

use crate::radius::{
    ATTR_REPLY_MESSAGE, ATTR_STATE, PacketCode, RadiusAttribute, RadiusPacket,
    encode_eap_message_attrs, encode_ms_mppe_keys, encode_response, encode_vlan_attrs,
};
use crate::sync::Roster;
use crate::{Error, ErrorKind};

pub const EAP_CODE_REQUEST: u8 = 1;
pub const EAP_CODE_RESPONSE: u8 = 2;
pub const EAP_CODE_SUCCESS: u8 = 3;
pub const EAP_CODE_FAILURE: u8 = 4;

pub const EAP_TYPE_IDENTITY: u8 = 1;
pub const EAP_TYPE_TLS: u8 = 13;

pub const EAP_TLS_FLAG_LEN: u8 = 0x80;
pub const EAP_TLS_FLAG_MORE: u8 = 0x40;
pub const EAP_TLS_FLAG_START: u8 = 0x20;

const DEFAULT_MAX_SESSIONS: usize = 256;
const DEFAULT_SESSION_TTL: Duration = Duration::from_secs(30);
const DEFAULT_MAX_FRAGMENT_LEN: usize = 1_024;
const DEFAULT_MAX_TLS_BUFFER: usize = 65_536;
const MAX_STATE_BYTES: usize = 16;

/// Extracted identities from an X.509 leaf certificate.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertIdentities {
    pub common_name: Option<String>,
    pub emails: Vec<String>,
    pub dns_names: Vec<String>,
}

/// Configuration for the EAP-TLS RADIUS handler.
pub struct EapTlsConfig {
    pub server_config: Arc<ServerConfig>,
    pub shared_secret: SecretBytes,
    pub require_message_authenticator: bool,
    pub max_sessions: usize,
    pub session_ttl: Duration,
    pub max_fragment_len: usize,
    pub max_tls_buffer: usize,
    /// Ordered `(group_name, vlan_id)` rules; first matching group wins.
    pub group_vlans: Vec<(String, u16)>,
    pub default_vlan: Option<u16>,
    /// When true, deny users that match neither `group_vlans` nor `default_vlan`.
    pub require_group_match: bool,
}

impl EapTlsConfig {
    pub fn new(server_config: Arc<ServerConfig>, shared_secret: SecretBytes) -> Self {
        Self {
            server_config,
            shared_secret,
            require_message_authenticator: true,
            max_sessions: DEFAULT_MAX_SESSIONS,
            session_ttl: DEFAULT_SESSION_TTL,
            max_fragment_len: DEFAULT_MAX_FRAGMENT_LEN,
            max_tls_buffer: DEFAULT_MAX_TLS_BUFFER,
            group_vlans: Vec::new(),
            default_vlan: None,
            require_group_match: true,
        }
    }
}

struct EapSession {
    conn: ServerConnection,
    rx_buf: Vec<u8>,
    rx_expected_len: Option<usize>,
    tx_buf: Vec<u8>,
    tx_offset: usize,
    sent_tls13_commitment: bool,
    expires_at: Instant,
}

/// Stateful EAP-TLS session table keyed by opaque random RADIUS `State` tokens.
pub struct EapTlsHandler {
    config: EapTlsConfig,
    sessions: BTreeMap<Vec<u8>, EapSession>,
}

impl EapTlsHandler {
    pub const fn new(config: EapTlsConfig) -> Self {
        Self {
            config,
            sessions: BTreeMap::new(),
        }
    }

    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    pub fn config(&self) -> &EapTlsConfig {
        &self.config
    }

    fn evict_expired(&mut self, now: Instant) {
        self.sessions.retain(|_, s| s.expires_at > now);
    }

    fn reject(
        &self,
        packet: &RadiusPacket,
        eap_id: u8,
        msg: &str,
    ) -> Option<(PacketCode, Vec<u8>)> {
        let eap = [EAP_CODE_FAILURE, eap_id, 0, 4];
        let mut attrs = encode_eap_message_attrs(&eap);
        attrs.push(RadiusAttribute {
            kind: ATTR_REPLY_MESSAGE,
            value: msg.as_bytes().to_vec(),
        });
        let raw = encode_response(
            PacketCode::AccessReject,
            packet.identifier,
            &packet.authenticator,
            &attrs,
            &self.config.shared_secret,
        )
        .ok()?;
        Some((PacketCode::AccessReject, raw))
    }

    fn challenge(
        &self,
        packet: &RadiusPacket,
        state: &[u8],
        eap_id: u8,
        flags: u8,
        total_len: Option<u32>,
        payload: &[u8],
    ) -> Option<(PacketCode, Vec<u8>)> {
        let eap =
            encode_eap_tls_packet(EAP_CODE_REQUEST, eap_id, flags, total_len, payload).ok()?;
        let mut attrs = encode_eap_message_attrs(&eap);
        attrs.push(RadiusAttribute {
            kind: ATTR_STATE,
            value: state.to_vec(),
        });
        let raw = encode_response(
            PacketCode::AccessChallenge,
            packet.identifier,
            &packet.authenticator,
            &attrs,
            &self.config.shared_secret,
        )
        .ok()?;
        Some((PacketCode::AccessChallenge, raw))
    }

    fn send_next_tx_chunk(
        &self,
        packet: &RadiusPacket,
        state: &[u8],
        eap_id: u8,
        session: &mut EapSession,
    ) -> Option<(PacketCode, Vec<u8>)> {
        let total = session.tx_buf.len();
        let remaining = total.saturating_sub(session.tx_offset);
        let chunk_len = remaining.min(self.config.max_fragment_len);
        let end = session.tx_offset.saturating_add(chunk_len);
        let chunk = session.tx_buf.get(session.tx_offset..end)?.to_vec();
        let more = end < total;
        let is_first = session.tx_offset == 0;
        session.tx_offset = end;

        let (flags, total_opt) = if is_first && more {
            (
                EAP_TLS_FLAG_LEN | EAP_TLS_FLAG_MORE,
                u32::try_from(total).ok(),
            )
        } else if more {
            (EAP_TLS_FLAG_MORE, None)
        } else {
            (0x00, None)
        };
        if !more {
            session.tx_buf.clear();
            session.tx_offset = 0;
        }
        self.challenge(packet, state, eap_id, flags, total_opt, &chunk)
    }

    fn finalize_session(
        &self,
        packet: &RadiusPacket,
        eap_id: u8,
        session: &EapSession,
        roster: &Roster,
        entropy: &mut impl Entropy,
    ) -> Option<(PacketCode, Vec<u8>)> {
        let Some(leaf) = session
            .conn
            .peer_certificates()
            .and_then(|certs| certs.first())
        else {
            return self.reject(packet, eap_id, "missing client certificate");
        };
        let Ok(ids) = extract_cert_identities(leaf.as_ref()) else {
            return self.reject(packet, eap_id, "invalid client certificate");
        };
        let Some(user) = roster.find_active_by_cert(&ids) else {
            return self.reject(packet, eap_id, "unauthorized user");
        };

        let vlan = resolve_vlan(&user.groups, &self.config);
        if self.config.require_group_match && vlan.is_none() {
            return self.reject(packet, eap_id, "unauthorized group");
        }

        let Ok(msk) = ident_tls::export_eap_tls_msk(&session.conn) else {
            return self.reject(packet, eap_id, "key export failed");
        };
        let mut salt_recv = [0u8; 2];
        let mut salt_send = [0u8; 2];
        entropy.fill(&mut salt_recv);
        entropy.fill(&mut salt_send);
        let Ok(mut mppe) = encode_ms_mppe_keys(
            &self.config.shared_secret,
            &packet.authenticator,
            salt_recv,
            salt_send,
            &msk,
        ) else {
            return self.reject(packet, eap_id, "key wrapping failed");
        };

        let eap_success = [EAP_CODE_SUCCESS, eap_id, 0, 4];
        let mut attrs = encode_eap_message_attrs(&eap_success);
        attrs.append(&mut mppe);
        if let Some(vlan_id) = vlan {
            attrs.extend(encode_vlan_attrs(vlan_id));
        }
        let raw = encode_response(
            PacketCode::AccessAccept,
            packet.identifier,
            &packet.authenticator,
            &attrs,
            &self.config.shared_secret,
        )
        .ok()?;
        Some((PacketCode::AccessAccept, raw))
    }

    /// Processes a RADIUS `Access-Request` containing an `EAP-Message` attribute.
    ///
    /// Returns `None` if the packet should be silently dropped (no `EAP-Message`, etc.).
    pub fn handle_packet(
        &mut self,
        packet: &RadiusPacket,
        roster: &Roster,
        now: Instant,
        entropy: &mut impl Entropy,
    ) -> Option<(PacketCode, Vec<u8>)> {
        self.evict_expired(now);
        let eap_bytes = packet.eap_message()?;
        let (code, eap_id, body) = match parse_eap_header(&eap_bytes) {
            Ok(parts) => parts,
            Err(_) => return self.reject(packet, 0, "malformed EAP"),
        };
        if code != EAP_CODE_RESPONSE {
            return self.reject(packet, eap_id, "unexpected EAP code");
        }
        let (&eap_type, type_data) = match body.split_first() {
            Some(parts) => parts,
            None => return self.reject(packet, eap_id, "missing EAP type"),
        };
        let next_eap_id = eap_id.wrapping_add(1);

        match eap_type {
            EAP_TYPE_IDENTITY => {
                if self.sessions.len() >= self.config.max_sessions {
                    return self.reject(packet, next_eap_id, "server busy");
                }
                let conn = match ServerConnection::new(Arc::clone(&self.config.server_config)) {
                    Ok(c) => c,
                    Err(_) => return self.reject(packet, next_eap_id, "TLS init failed"),
                };
                let mut state = vec![0u8; MAX_STATE_BYTES];
                entropy.fill(&mut state);
                let expires_at = now.checked_add(self.config.session_ttl).unwrap_or(now);
                self.sessions.insert(
                    state.clone(),
                    EapSession {
                        conn,
                        rx_buf: Vec::new(),
                        rx_expected_len: None,
                        tx_buf: Vec::new(),
                        tx_offset: 0,
                        sent_tls13_commitment: false,
                        expires_at,
                    },
                );
                self.challenge(packet, &state, next_eap_id, EAP_TLS_FLAG_START, None, &[])
            }
            EAP_TYPE_TLS => {
                let Some(state_ref) = packet.state() else {
                    return self.reject(packet, next_eap_id, "missing state");
                };
                let state = state_ref.to_vec();
                let mut session = match self.sessions.remove(&state) {
                    Some(s) => s,
                    None => return self.reject(packet, next_eap_id, "unknown state"),
                };
                session.expires_at = now.checked_add(self.config.session_ttl).unwrap_or(now);

                let (flags, frag_len, frag_data) = match parse_eap_tls_data(type_data) {
                    Ok(parts) => parts,
                    Err(_) => return self.reject(packet, next_eap_id, "malformed EAP-TLS"),
                };

                if (flags & EAP_TLS_FLAG_START) != 0 {
                    return self.reject(packet, next_eap_id, "unexpected EAP-TLS start flag");
                }

                // Empty ACK from peer: continue sending outbound fragments or finalize TLS 1.3 commitment.
                if frag_data.is_empty() && !session.tx_buf.is_empty() {
                    let resp = self.send_next_tx_chunk(packet, &state, next_eap_id, &mut session);
                    self.sessions.insert(state, session);
                    return resp;
                }
                if frag_data.is_empty()
                    && session.sent_tls13_commitment
                    && !session.conn.is_handshaking()
                {
                    return self.finalize_session(packet, next_eap_id, &session, roster, entropy);
                }

                if let Some(expected) = frag_len {
                    let exp_usize = match usize::try_from(expected) {
                        Ok(n) if n <= self.config.max_tls_buffer => n,
                        _ => return self.reject(packet, next_eap_id, "TLS record too large"),
                    };
                    if session.rx_buf.is_empty() {
                        session.rx_expected_len = Some(exp_usize);
                    }
                }
                if session.rx_buf.len().saturating_add(frag_data.len()) > self.config.max_tls_buffer
                {
                    return self.reject(packet, next_eap_id, "TLS buffer overflow");
                }
                session.rx_buf.extend_from_slice(frag_data);

                // If more client fragments are coming, send empty ACK.
                if (flags & EAP_TLS_FLAG_MORE) != 0 {
                    let resp = self.challenge(packet, &state, next_eap_id, 0x00, None, &[]);
                    self.sessions.insert(state, session);
                    return resp;
                }

                // Feed complete TLS message into rustls.
                let expected_len = session.rx_expected_len.take();
                if let Some(exp) = expected_len
                    && session.rx_buf.len() != exp
                {
                    return self.reject(packet, next_eap_id, "TLS fragment length mismatch");
                }
                let incoming = core::mem::take(&mut session.rx_buf);
                let mut reader = incoming.as_slice();
                while !reader.is_empty() {
                    match session.conn.read_tls(&mut reader) {
                        Ok(0) | Err(_) => {
                            return self.reject(packet, next_eap_id, "TLS read failed");
                        }
                        Ok(_) => {}
                    }
                    match session.conn.process_new_packets() {
                        Ok(io_state) => {
                            if io_state.plaintext_bytes_to_read() > 0 {
                                return self.reject(
                                    packet,
                                    next_eap_id,
                                    "unexpected TLS application data",
                                );
                            }
                        }
                        Err(_) => return self.reject(packet, next_eap_id, "TLS handshake failed"),
                    }
                }

                while session.conn.wants_write() {
                    match session.conn.write_tls(&mut session.tx_buf) {
                        Ok(_) => {}
                        Err(_) => return self.reject(packet, next_eap_id, "TLS write failed"),
                    }
                }

                if !session.conn.is_handshaking() {
                    // RFC 9190 section 2.1.2: TLS 1.3 EAP-TLS sends a 1-byte 0x00 commitment record.
                    if session.conn.protocol_version() == Some(ProtocolVersion::TLSv1_3)
                        && !session.sent_tls13_commitment
                    {
                        use std::io::Write as _;
                        let _ = session.conn.writer().write_all(&[0x00]);
                        while session.conn.wants_write() {
                            match session.conn.write_tls(&mut session.tx_buf) {
                                Ok(_) => {}
                                Err(_) => {
                                    return self.reject(packet, next_eap_id, "TLS write failed");
                                }
                            }
                        }
                        session.sent_tls13_commitment = true;
                        let resp =
                            self.send_next_tx_chunk(packet, &state, next_eap_id, &mut session);
                        self.sessions.insert(state, session);
                        return resp;
                    }
                    if !session.tx_buf.is_empty() {
                        let resp =
                            self.send_next_tx_chunk(packet, &state, next_eap_id, &mut session);
                        self.sessions.insert(state, session);
                        return resp;
                    }
                    return self.finalize_session(packet, next_eap_id, &session, roster, entropy);
                }

                if !session.tx_buf.is_empty() {
                    let resp = self.send_next_tx_chunk(packet, &state, next_eap_id, &mut session);
                    self.sessions.insert(state, session);
                    return resp;
                }

                self.reject(packet, next_eap_id, "incomplete TLS flight")
            }
            _ => self.reject(packet, next_eap_id, "unsupported EAP type"),
        }
    }
}

fn resolve_vlan(groups: &[String], cfg: &EapTlsConfig) -> Option<u16> {
    for (group, vlan) in &cfg.group_vlans {
        if groups.iter().any(|g| g.eq_ignore_ascii_case(group)) {
            return Some(*vlan);
        }
    }
    cfg.default_vlan
}

/// Parses a generic RFC 3748 EAP header `(code, identifier, payload_after_header)`.
pub fn parse_eap_header(bytes: &[u8]) -> Result<(u8, u8, &[u8]), Error> {
    let hdr = bytes
        .first_chunk::<4>()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let [code, id, len_hi, len_lo] = *hdr;
    let total = usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if total < 4 || total > bytes.len() {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let body = bytes
        .get(4..total)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    Ok((code, id, body))
}

/// Parses EAP-TLS type-data `(flags, optional_total_len, fragment_data)`.
pub fn parse_eap_tls_data(data: &[u8]) -> Result<(u8, Option<u32>, &[u8]), Error> {
    let (&flags, rest) = data
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    if (flags & EAP_TLS_FLAG_LEN) != 0 {
        let len_bytes = rest
            .first_chunk::<4>()
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let total = u32::from_be_bytes(*len_bytes);
        let payload = rest
            .get(4..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        Ok((flags, Some(total), payload))
    } else {
        Ok((flags, None, rest))
    }
}

/// Encodes an EAP-TLS Request/Response packet (RFC 5216 / RFC 9190).
pub fn encode_eap_tls_packet(
    code: u8,
    id: u8,
    flags: u8,
    total_len: Option<u32>,
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let len_field = if total_len.is_some() { 4usize } else { 0usize };
    let total = 6usize
        .checked_add(len_field)
        .and_then(|n| n.checked_add(payload.len()))
        .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
    let total_u16 = u16::try_from(total).map_err(|_| Error::new(ErrorKind::TooLarge))?;
    let mut out = Vec::with_capacity(total);
    out.push(code);
    out.push(id);
    out.extend_from_slice(&total_u16.to_be_bytes());
    out.push(EAP_TYPE_TLS);
    out.push(flags);
    if let Some(full) = total_len {
        out.extend_from_slice(&full.to_be_bytes());
    }
    out.extend_from_slice(payload);
    Ok(out)
}

/// Minimal bounded DER parser extracting subject CN and SAN emails/DNS names
/// from an X.509 certificate.
pub fn extract_cert_identities(cert_der: &[u8]) -> Result<CertIdentities, Error> {
    let (_, cert_body, _) = read_tlv(cert_der)?;
    let (tbs_tag, tbs_body, _) = read_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let mut rest = tbs_body;
    // Optional [0] EXPLICIT version
    if let Ok((tag, _, next)) = read_tlv(rest)
        && tag == 0xa0
    {
        rest = next;
    }
    // serialNumber, signature, issuer, validity
    for _ in 0..4 {
        let (_, _, next) = read_tlv(rest)?;
        rest = next;
    }
    // subject Name
    let (_, subject_body, after_subject) = read_tlv(rest)?;
    let mut out = CertIdentities {
        common_name: extract_cn(subject_body),
        emails: Vec::new(),
        dns_names: Vec::new(),
    };
    rest = after_subject;
    // subjectPublicKeyInfo
    let (_, _, after_spki) = read_tlv(rest)?;
    rest = after_spki;
    // Optional issuerUniqueID [1], subjectUniqueID [2], extensions [3]
    while !rest.is_empty() {
        let (tag, body, next) = read_tlv(rest)?;
        if tag == 0xa3
            && let Ok((0x30, exts_body, _)) = read_tlv(body)
        {
            extract_san(exts_body, &mut out);
        }
        rest = next;
    }
    Ok(out)
}

fn read_tlv(data: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    let (&tag, rest) = data
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let (&first_len, mut rest) = rest
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let len = if (first_len & 0x80) == 0 {
        usize::from(first_len)
    } else {
        let num_bytes = usize::from(first_len & 0x7f);
        if num_bytes == 0 || num_bytes > 4 {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let (len_slice, next) = rest
            .split_at_checked(num_bytes)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let mut acc = 0usize;
        for &b in len_slice {
            acc = acc
                .checked_shl(8)
                .and_then(|v| v.checked_add(usize::from(b)))
                .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
        }
        rest = next;
        acc
    };
    let (body, next) = rest
        .split_at_checked(len)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    Ok((tag, body, next))
}

fn extract_cn(mut name_body: &[u8]) -> Option<String> {
    const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
    while !name_body.is_empty() {
        let (0x31, mut rdn_body, next_rdn) = read_tlv(name_body).ok()? else {
            return None;
        };
        while !rdn_body.is_empty() {
            let (0x30, atv_body, next_atv) = read_tlv(rdn_body).ok()? else {
                break;
            };
            if let Ok((0x06, oid, after_oid)) = read_tlv(atv_body)
                && oid == OID_CN
                && let Ok((_, val, _)) = read_tlv(after_oid)
                && let Ok(s) = core::str::from_utf8(val)
            {
                return Some(s.to_owned());
            }
            rdn_body = next_atv;
        }
        name_body = next_rdn;
    }
    None
}

fn extract_san(mut exts_body: &[u8], out: &mut CertIdentities) {
    const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11];
    while !exts_body.is_empty() {
        let Ok((0x30, ext_body, next_ext)) = read_tlv(exts_body) else {
            break;
        };
        exts_body = next_ext;
        let Ok((0x06, oid, mut rest)) = read_tlv(ext_body) else {
            continue;
        };
        if oid != OID_SAN {
            continue;
        }
        // Optional critical BOOLEAN
        if let Ok((0x01, _, next)) = read_tlv(rest) {
            rest = next;
        }
        let Ok((0x04, octets, _)) = read_tlv(rest) else {
            continue;
        };
        let Ok((0x30, mut names, _)) = read_tlv(octets) else {
            continue;
        };
        while !names.is_empty() {
            let Ok((tag, val, next)) = read_tlv(names) else {
                break;
            };
            names = next;
            if let Ok(s) = core::str::from_utf8(val) {
                if tag == 0x81 {
                    out.emails.push(s.to_owned());
                } else if tag == 0x82 {
                    out.dns_names.push(s.to_owned());
                }
            }
        }
    }
}

/// Checks if a `Zeroizing` key/MSK helper is exported cleanly for callers.
pub type Msk = Zeroizing<[u8; ident_tls::EAP_TLS_MSK_LEN]>;
