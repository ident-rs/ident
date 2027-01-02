//! Minimal LDAPv3 protocol codec (RFC 4511).
//!
//! Supports `BindRequest`/`BindResponse`, `SearchRequest`/`SearchResultEntry`/
//! `SearchResultDone`, and `UnbindRequest` with bounded message lengths.

use core::fmt;
use std::io::{Read, Write};

use ident_base::SecretBytes;
use zeroize::Zeroize;

use crate::ber::{MAX_LDAP_FRAME_LEN, Reader, TAG_SEQUENCE, Writer, decode_len};
use crate::{Error, ErrorKind};

const OP_BIND_REQUEST: u8 = 0x60;
const OP_BIND_RESPONSE: u8 = 0x61;
const OP_UNBIND_REQUEST: u8 = 0x42;
const OP_SEARCH_REQUEST: u8 = 0x63;
const OP_SEARCH_RESULT_ENTRY: u8 = 0x64;
const OP_SEARCH_RESULT_DONE: u8 = 0x65;

const AUTH_SIMPLE: u8 = 0x80;

const FILTER_AND: u8 = 0xa0;
const FILTER_OR: u8 = 0xa1;
const FILTER_NOT: u8 = 0xa2;
const FILTER_EQUALITY: u8 = 0xa3;
const FILTER_PRESENT: u8 = 0x87;

const MAX_FILTER_NODES: usize = 64;
const MAX_ATTRIBUTES: usize = 64;

/// LDAPv3 result codes used by this helper (RFC 4511 section 4.1.9).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ResultCode {
    Success = 0,
    OperationsError = 1,
    ProtocolError = 2,
    TimeLimitExceeded = 3,
    SizeLimitExceeded = 4,
    AuthMethodNotSupported = 7,
    InvalidCredentials = 49,
    InsufficientAccessRights = 50,
    UnwillingToPerform = 53,
}

impl ResultCode {
    const fn as_i32(self) -> i32 {
        match self {
            Self::Success => 0,
            Self::OperationsError => 1,
            Self::ProtocolError => 2,
            Self::TimeLimitExceeded => 3,
            Self::SizeLimitExceeded => 4,
            Self::AuthMethodNotSupported => 7,
            Self::InvalidCredentials => 49,
            Self::InsufficientAccessRights => 50,
            Self::UnwillingToPerform => 53,
        }
    }

    const fn from_i32(value: i32) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::Success),
            1 => Ok(Self::OperationsError),
            2 => Ok(Self::ProtocolError),
            3 => Ok(Self::TimeLimitExceeded),
            4 => Ok(Self::SizeLimitExceeded),
            7 => Ok(Self::AuthMethodNotSupported),
            49 => Ok(Self::InvalidCredentials),
            50 => Ok(Self::InsufficientAccessRights),
            53 => Ok(Self::UnwillingToPerform),
            _ => Err(Error::new(ErrorKind::Unsupported)),
        }
    }
}

/// Standard LDAPResult payload (RFC 4511 section 4.1.9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LdapResult {
    pub code: ResultCode,
    pub matched_dn: String,
    pub diagnostic_message: String,
}

impl LdapResult {
    pub fn success() -> Self {
        Self {
            code: ResultCode::Success,
            matched_dn: String::new(),
            diagnostic_message: String::new(),
        }
    }

    pub fn error(code: ResultCode, message: &str) -> Self {
        Self {
            code,
            matched_dn: String::new(),
            diagnostic_message: message.to_owned(),
        }
    }
}

/// Authentication choice in a `BindRequest`.
pub enum BindAuth {
    /// Simple bind credentials (redacted in `Debug`, zeroized on drop).
    Simple(SecretBytes),
    /// Any unsupported auth choice (e.g., SASL). Never treated as anonymous.
    Unsupported(u8),
}

impl fmt::Debug for BindAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Simple(_) => f.write_str("BindAuth::Simple(redacted)"),
            Self::Unsupported(tag) => f.debug_tuple("BindAuth::Unsupported").field(tag).finish(),
        }
    }
}

/// LDAPv3 `BindRequest` (RFC 4511 section 4.2).
#[derive(Debug)]
pub struct BindRequest {
    pub version: i32,
    pub name: String,
    pub auth: BindAuth,
}

/// LDAPv3 search scope (RFC 4511 section 4.5.1.2).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SearchScope {
    BaseObject = 0,
    SingleLevel = 1,
    WholeSubtree = 2,
}

impl SearchScope {
    const fn as_i32(self) -> i32 {
        match self {
            Self::BaseObject => 0,
            Self::SingleLevel => 1,
            Self::WholeSubtree => 2,
        }
    }

    const fn from_i32(value: i32) -> Result<Self, Error> {
        match value {
            0 => Ok(Self::BaseObject),
            1 => Ok(Self::SingleLevel),
            2 => Ok(Self::WholeSubtree),
            _ => Err(Error::new(ErrorKind::Malformed)),
        }
    }
}

/// Subset of LDAPv3 search filters (RFC 4511 section 4.5.1.7).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SearchFilter {
    And(Vec<SearchFilter>),
    Or(Vec<SearchFilter>),
    Not(Box<SearchFilter>),
    Equality { attr: String, value: String },
    Present(String),
}

/// LDAPv3 `SearchRequest` (RFC 4511 section 4.5.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchRequest {
    pub base_object: String,
    pub scope: SearchScope,
    pub deref_aliases: i32,
    pub size_limit: i32,
    pub time_limit: i32,
    pub types_only: bool,
    pub filter: SearchFilter,
    pub attributes: Vec<String>,
}

/// LDAPv3 `SearchResultEntry` (RFC 4511 section 4.5.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SearchResultEntry {
    pub object_name: String,
    pub attributes: Vec<(String, Vec<String>)>,
}

/// Supported LDAPv3 protocol operations.
#[derive(Debug)]
pub enum LdapOp {
    BindRequest(BindRequest),
    BindResponse(LdapResult),
    UnbindRequest,
    SearchRequest(SearchRequest),
    SearchResultEntry(SearchResultEntry),
    SearchResultDone(LdapResult),
}

/// Envelope carrying message ID and LDAPv3 operation (RFC 4511 section 4.1.1).
#[derive(Debug)]
pub struct LdapMessage {
    pub message_id: i32,
    pub op: LdapOp,
}

/// Extracts a username or app identifier from an LDAP DN or plain string.
///
/// Accepts `uid=<id>,...`, `cn=<id>,...`, or a plain identifier. Rejects empty
/// strings and control characters.
pub fn parse_bind_identity(dn: &str) -> Result<String, Error> {
    let trimmed = dn.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(Error::new(ErrorKind::InvalidCredentials));
    }
    let first_rdn = trimmed.split(',').next().unwrap_or(trimmed).trim();
    let candidate = if let Some((key, val)) = first_rdn.split_once('=') {
        let key_lower = key.trim().to_ascii_lowercase();
        if key_lower == "uid" || key_lower == "cn" {
            val.trim()
        } else {
            return Err(Error::new(ErrorKind::InvalidCredentials));
        }
    } else {
        first_rdn
    };
    if candidate.is_empty() || candidate.len() > 256 {
        return Err(Error::new(ErrorKind::InvalidCredentials));
    }
    Ok(candidate.to_owned())
}

/// Encodes an [`LdapMessage`] into definite-length BER bytes.
pub fn encode_message(msg: &LdapMessage) -> Result<Vec<u8>, Error> {
    let mut w = Writer::new();
    w.write_sequence(|s| {
        s.write_i32(msg.message_id)?;
        match &msg.op {
            LdapOp::BindRequest(req) => encode_bind_request(s, req),
            LdapOp::BindResponse(res) => encode_result(s, OP_BIND_RESPONSE, res),
            LdapOp::UnbindRequest => s.write_tlv(OP_UNBIND_REQUEST, &[]),
            LdapOp::SearchRequest(req) => encode_search_request(s, req),
            LdapOp::SearchResultEntry(entry) => encode_search_entry(s, entry),
            LdapOp::SearchResultDone(res) => encode_result(s, OP_SEARCH_RESULT_DONE, res),
        }
    })?;
    let out = w.into_bytes();
    if out.len() > MAX_LDAP_FRAME_LEN {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    Ok(out)
}

fn encode_bind_request(w: &mut Writer, req: &BindRequest) -> Result<(), Error> {
    use ident_expose::Expose as _;
    w.write_constructed(OP_BIND_REQUEST, |b| {
        b.write_i32(req.version)?;
        b.write_octet_string(req.name.as_bytes())?;
        match &req.auth {
            BindAuth::Simple(pw) => b.write_tlv(AUTH_SIMPLE, pw.expose()),
            BindAuth::Unsupported(tag) => b.write_tlv(*tag, &[]),
        }
    })
}

fn encode_result(w: &mut Writer, tag: u8, res: &LdapResult) -> Result<(), Error> {
    w.write_constructed(tag, |b| {
        b.write_enum(res.code.as_i32())?;
        b.write_octet_string(res.matched_dn.as_bytes())?;
        b.write_octet_string(res.diagnostic_message.as_bytes())
    })
}

fn encode_search_request(w: &mut Writer, req: &SearchRequest) -> Result<(), Error> {
    if req.attributes.len() > MAX_ATTRIBUTES {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let mut nodes = 0usize;
    w.write_constructed(OP_SEARCH_REQUEST, |b| {
        b.write_octet_string(req.base_object.as_bytes())?;
        b.write_enum(req.scope.as_i32())?;
        b.write_enum(req.deref_aliases)?;
        b.write_i32(req.size_limit)?;
        b.write_i32(req.time_limit)?;
        b.write_bool(req.types_only)?;
        encode_filter(b, &req.filter, &mut nodes)?;
        b.write_sequence(|attrs| {
            for attr in &req.attributes {
                attrs.write_octet_string(attr.as_bytes())?;
            }
            Ok(())
        })
    })
}

fn encode_filter(w: &mut Writer, filter: &SearchFilter, nodes: &mut usize) -> Result<(), Error> {
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_FILTER_NODES {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    match filter {
        SearchFilter::And(list) => w.write_constructed(FILTER_AND, |b| {
            for item in list {
                encode_filter(b, item, nodes)?;
            }
            Ok(())
        }),
        SearchFilter::Or(list) => w.write_constructed(FILTER_OR, |b| {
            for item in list {
                encode_filter(b, item, nodes)?;
            }
            Ok(())
        }),
        SearchFilter::Not(inner) => {
            w.write_constructed(FILTER_NOT, |b| encode_filter(b, inner, nodes))
        }
        SearchFilter::Equality { attr, value } => w.write_constructed(FILTER_EQUALITY, |b| {
            b.write_octet_string(attr.as_bytes())?;
            b.write_octet_string(value.as_bytes())
        }),
        SearchFilter::Present(attr) => w.write_tlv(FILTER_PRESENT, attr.as_bytes()),
    }
}

fn encode_search_entry(w: &mut Writer, entry: &SearchResultEntry) -> Result<(), Error> {
    w.write_constructed(OP_SEARCH_RESULT_ENTRY, |b| {
        b.write_octet_string(entry.object_name.as_bytes())?;
        b.write_sequence(|attrs| {
            for (name, values) in &entry.attributes {
                attrs.write_sequence(|partial| {
                    partial.write_octet_string(name.as_bytes())?;
                    partial.write_set(|vals| {
                        for v in values {
                            vals.write_octet_string(v.as_bytes())?;
                        }
                        Ok(())
                    })
                })?;
            }
            Ok(())
        })
    })
}

/// Decodes a single bounded LDAPv3 message from `bytes`. Rejects trailing data.
pub fn decode_message(bytes: &[u8]) -> Result<LdapMessage, Error> {
    if bytes.len() > MAX_LDAP_FRAME_LEN {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let mut outer = Reader::new(bytes);
    let mut seq = outer.read_sequence()?;
    outer.finish()?;

    let message_id = seq.read_i32()?;
    if message_id < 0 {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let (op_tag, mut body) = seq.read_tlv()?;
    let op = match op_tag {
        OP_BIND_REQUEST => {
            let req = decode_bind_request(&mut body)?;
            LdapOp::BindRequest(req)
        }
        OP_BIND_RESPONSE => {
            let res = decode_result(&mut body)?;
            LdapOp::BindResponse(res)
        }
        OP_UNBIND_REQUEST => {
            body.finish()?;
            LdapOp::UnbindRequest
        }
        OP_SEARCH_REQUEST => {
            let req = decode_search_request(&mut body)?;
            LdapOp::SearchRequest(req)
        }
        OP_SEARCH_RESULT_ENTRY => {
            let entry = decode_search_entry(&mut body)?;
            LdapOp::SearchResultEntry(entry)
        }
        OP_SEARCH_RESULT_DONE => {
            let res = decode_result(&mut body)?;
            LdapOp::SearchResultDone(res)
        }
        _ => return Err(Error::new(ErrorKind::Unsupported)),
    };
    seq.finish()?;
    Ok(LdapMessage { message_id, op })
}

fn decode_bind_request(r: &mut Reader<'_>) -> Result<BindRequest, Error> {
    let version = r.read_i32()?;
    let name = r.read_utf8_string()?.to_owned();
    let (auth_tag, auth_body) = r.read_tlv()?;
    let auth = if auth_tag == AUTH_SIMPLE {
        BindAuth::Simple(SecretBytes::new(auth_body.remaining().to_vec()))
    } else {
        BindAuth::Unsupported(auth_tag)
    };
    r.finish()?;
    Ok(BindRequest {
        version,
        name,
        auth,
    })
}

fn decode_result(r: &mut Reader<'_>) -> Result<LdapResult, Error> {
    let code = ResultCode::from_i32(r.read_enum()?)?;
    let matched_dn = r.read_utf8_string()?.to_owned();
    let diagnostic_message = r.read_utf8_string()?.to_owned();
    // Ignore optional referral sequence if absent; fail if trailing junk.
    r.finish()?;
    Ok(LdapResult {
        code,
        matched_dn,
        diagnostic_message,
    })
}

fn decode_search_request(r: &mut Reader<'_>) -> Result<SearchRequest, Error> {
    let base_object = r.read_utf8_string()?.to_owned();
    let scope = SearchScope::from_i32(r.read_enum()?)?;
    let deref_aliases = r.read_enum()?;
    let size_limit = r.read_i32()?;
    let time_limit = r.read_i32()?;
    let types_only = r.read_bool()?;
    let mut nodes = 0usize;
    let filter = decode_filter(r, &mut nodes)?;
    let mut attr_seq = r.read_sequence()?;
    let mut attributes = Vec::new();
    while !attr_seq.is_empty() {
        if attributes.len() >= MAX_ATTRIBUTES {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        attributes.push(attr_seq.read_utf8_string()?.to_owned());
    }
    r.finish()?;
    Ok(SearchRequest {
        base_object,
        scope,
        deref_aliases,
        size_limit,
        time_limit,
        types_only,
        filter,
        attributes,
    })
}

fn decode_filter(r: &mut Reader<'_>, nodes: &mut usize) -> Result<SearchFilter, Error> {
    *nodes = nodes.saturating_add(1);
    if *nodes > MAX_FILTER_NODES {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let (tag, mut body) = r.read_tlv()?;
    match tag {
        FILTER_AND => {
            let mut items = Vec::new();
            while !body.is_empty() {
                items.push(decode_filter(&mut body, nodes)?);
            }
            if items.is_empty() {
                return Err(Error::new(ErrorKind::Malformed));
            }
            Ok(SearchFilter::And(items))
        }
        FILTER_OR => {
            let mut items = Vec::new();
            while !body.is_empty() {
                items.push(decode_filter(&mut body, nodes)?);
            }
            if items.is_empty() {
                return Err(Error::new(ErrorKind::Malformed));
            }
            Ok(SearchFilter::Or(items))
        }
        FILTER_NOT => {
            let inner = decode_filter(&mut body, nodes)?;
            body.finish()?;
            Ok(SearchFilter::Not(Box::new(inner)))
        }
        FILTER_EQUALITY => {
            let attr = body.read_utf8_string()?.to_owned();
            let value = body.read_utf8_string()?.to_owned();
            body.finish()?;
            Ok(SearchFilter::Equality { attr, value })
        }
        FILTER_PRESENT => {
            let attr = core::str::from_utf8(body.remaining())
                .map_err(|_| Error::new(ErrorKind::Malformed))?
                .to_owned();
            Ok(SearchFilter::Present(attr))
        }
        _ => Err(Error::new(ErrorKind::Unsupported)),
    }
}

fn decode_search_entry(r: &mut Reader<'_>) -> Result<SearchResultEntry, Error> {
    let object_name = r.read_utf8_string()?.to_owned();
    let mut attr_seq = r.read_sequence()?;
    let mut attributes = Vec::new();
    while !attr_seq.is_empty() {
        if attributes.len() >= MAX_ATTRIBUTES {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut partial = attr_seq.read_sequence()?;
        let name = partial.read_utf8_string()?.to_owned();
        let mut val_set = partial.read_set()?;
        let mut values = Vec::new();
        while !val_set.is_empty() {
            values.push(val_set.read_utf8_string()?.to_owned());
        }
        partial.finish()?;
        attributes.push((name, values));
    }
    r.finish()?;
    Ok(SearchResultEntry {
        object_name,
        attributes,
    })
}

/// Reads one bounded LDAPv3 message from `reader`.
///
/// Returns `Ok(None)` on a clean EOF before any byte of the next message.
/// Zeroizes the temporary wire buffer before returning (since `BindRequest`
/// frames may hold plaintext credentials).
pub fn read_message<R: Read>(reader: &mut R) -> Result<Option<LdapMessage>, Error> {
    let mut tag_buf = [0u8; 1];
    match reader.read(&mut tag_buf) {
        Ok(0) => return Ok(None),
        Ok(1) => {}
        Ok(_) => return Err(Error::new(ErrorKind::Io)),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(_) => return Err(Error::new(ErrorKind::Io)),
    }
    if tag_buf != [TAG_SEQUENCE] {
        return Err(Error::new(ErrorKind::Malformed));
    }

    let mut len_first = [0u8; 1];
    reader
        .read_exact(&mut len_first)
        .map_err(|_| Error::new(ErrorKind::Malformed))?;
    let [len_b] = len_first;
    let mut header = vec![TAG_SEQUENCE, len_b];
    let body_len = if len_b & 0x80 == 0 {
        usize::from(len_b)
    } else {
        let count = usize::from(len_b & 0x7f);
        if count == 0 || count > 4 || len_b == 0xff {
            return Err(Error::new(ErrorKind::Malformed));
        }
        let mut rest = vec![0u8; count];
        reader
            .read_exact(&mut rest)
            .map_err(|_| Error::new(ErrorKind::Malformed))?;
        header.extend_from_slice(&rest);
        let after_tag = header
            .get(1..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        let (decoded_len, _) = decode_len(after_tag)?;
        decoded_len
    };

    let total_len = header
        .len()
        .checked_add(body_len)
        .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
    if total_len > MAX_LDAP_FRAME_LEN {
        return Err(Error::new(ErrorKind::TooLarge));
    }

    let mut frame = vec![0u8; total_len];
    if let Some(dst) = frame.get_mut(..header.len()) {
        dst.copy_from_slice(&header);
    }
    if let Some(body_dst) = frame.get_mut(header.len()..) {
        reader
            .read_exact(body_dst)
            .map_err(|_| Error::new(ErrorKind::Malformed))?;
    }

    let result = decode_message(&frame);
    frame.zeroize();
    result.map(Some)
}

/// Writes one bounded LDAPv3 message to `writer` and flushes it.
pub fn write_message<W: Write>(writer: &mut W, msg: &LdapMessage) -> Result<(), Error> {
    let mut encoded = encode_message(msg)?;
    let res = writer
        .write_all(&encoded)
        .and_then(|()| writer.flush())
        .map_err(|_| Error::new(ErrorKind::Io));
    encoded.zeroize();
    res
}

#[cfg(test)]
mod tests {
    use super::{
        BindAuth, BindRequest, LdapMessage, LdapOp, LdapResult, ResultCode, SearchFilter,
        SearchRequest, SearchResultEntry, SearchScope, decode_message, encode_message,
        parse_bind_identity, read_message,
    };
    use crate::ErrorKind;
    use ident_base::SecretBytes;
    use ident_expose::Expose as _;
    use std::io::Cursor;

    // Real LDAPv3 BindRequest BER bytes:
    // messageID=1, version=3, name="uid=alice,ou=users,dc=example,dc=org", simple="pw123456"
    const BIND_REQUEST_VECTOR: &[u8] = &[
        0x30, 0x38, // SEQUENCE len 56
        0x02, 0x01, 0x01, // messageID = 1
        0x60, 0x33, // BindRequest [APPLICATION 0] len 51
        0x02, 0x01, 0x03, // version = 3
        0x04, 0x24, // name len 36
        b'u', b'i', b'd', b'=', b'a', b'l', b'i', b'c', b'e', b',', b'o', b'u', b'=', b'u', b's',
        b'e', b'r', b's', b',', b'd', b'c', b'=', b'e', b'x', b'a', b'm', b'p', b'l', b'e', b',',
        b'd', b'c', b'=', b'o', b'r', b'g', 0x80, 0x08, // simple [0] len 8
        b'p', b'w', b'1', b'2', b'3', b'4', b'5', b'6',
    ];

    // Real LDAPv3 BindResponse BER bytes: messageID=1, resultCode=0 (success)
    const BIND_RESPONSE_OK_VECTOR: &[u8] = &[
        0x30, 0x0c, 0x02, 0x01, 0x01, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
    ];

    // Real LDAPv3 UnbindRequest BER bytes: messageID=3
    const UNBIND_REQUEST_VECTOR: &[u8] = &[0x30, 0x05, 0x02, 0x01, 0x03, 0x42, 0x00];

    #[test]
    fn decodes_and_encodes_real_bind_and_unbind_vectors() -> Result<(), crate::Error> {
        let msg = decode_message(BIND_REQUEST_VECTOR)?;
        assert_eq!(msg.message_id, 1);
        match &msg.op {
            LdapOp::BindRequest(req) => {
                assert_eq!(req.version, 3);
                assert_eq!(req.name, "uid=alice,ou=users,dc=example,dc=org");
                match &req.auth {
                    BindAuth::Simple(pw) => assert_eq!(pw.expose(), b"pw123456"),
                    BindAuth::Unsupported(t) => {
                        assert_eq!(*t, 0x80, "expected simple bind auth")
                    }
                }
                // Debug must never leak password bytes.
                let dbg = format!("{req:?}");
                assert!(!dbg.contains("pw123456"), "debug leaked password: {dbg}");
            }
            _ => return Err(crate::Error::new(ErrorKind::Malformed)),
        }
        assert_eq!(encode_message(&msg)?, BIND_REQUEST_VECTOR);

        let ok = LdapMessage {
            message_id: 1,
            op: LdapOp::BindResponse(LdapResult::success()),
        };
        assert_eq!(encode_message(&ok)?, BIND_RESPONSE_OK_VECTOR);

        let unbind = decode_message(UNBIND_REQUEST_VECTOR)?;
        assert_eq!(unbind.message_id, 3);
        assert!(matches!(unbind.op, LdapOp::UnbindRequest));
        assert_eq!(encode_message(&unbind)?, UNBIND_REQUEST_VECTOR);
        Ok(())
    }

    #[test]
    fn round_trips_search_request_entry_and_done() -> Result<(), crate::Error> {
        let req = LdapMessage {
            message_id: 2,
            op: LdapOp::SearchRequest(SearchRequest {
                base_object: "dc=example,dc=org".to_owned(),
                scope: SearchScope::WholeSubtree,
                deref_aliases: 0,
                size_limit: 10,
                time_limit: 5,
                types_only: false,
                filter: SearchFilter::And(vec![
                    SearchFilter::Equality {
                        attr: "uid".to_owned(),
                        value: "alice".to_owned(),
                    },
                    SearchFilter::Present("mail".to_owned()),
                ]),
                attributes: vec!["uid".to_owned(), "mail".to_owned()],
            }),
        };
        let encoded = encode_message(&req)?;
        let decoded = decode_message(&encoded)?;
        assert_eq!(decoded.message_id, 2);
        assert!(matches!(decoded.op, LdapOp::SearchRequest(_)));
        assert_eq!(encode_message(&decoded)?, encoded);

        let entry = LdapMessage {
            message_id: 2,
            op: LdapOp::SearchResultEntry(SearchResultEntry {
                object_name: "uid=alice,dc=example,dc=org".to_owned(),
                attributes: vec![
                    ("uid".to_owned(), vec!["alice".to_owned()]),
                    ("mail".to_owned(), vec!["alice@example.org".to_owned()]),
                ],
            }),
        };
        let entry_bytes = encode_message(&entry)?;
        let entry_back = decode_message(&entry_bytes)?;
        assert_eq!(encode_message(&entry_back)?, entry_bytes);

        let done = LdapMessage {
            message_id: 2,
            op: LdapOp::SearchResultDone(LdapResult::error(
                ResultCode::InsufficientAccessRights,
                "authentication required",
            )),
        };
        let done_bytes = encode_message(&done)?;
        let done_back = decode_message(&done_bytes)?;
        assert_eq!(encode_message(&done_back)?, done_bytes);
        Ok(())
    }

    #[test]
    fn rejects_oversized_frame_and_trailing_bytes() {
        // Length header claiming 65_537 bytes (0x0001_0001)
        let oversized = [0x30u8, 0x83, 0x01, 0x00, 0x01];
        let mut cursor = Cursor::new(&oversized);
        assert_eq!(
            read_message(&mut cursor).err().map(|e| e.kind()),
            Some(ErrorKind::TooLarge)
        );

        let mut trailing = BIND_RESPONSE_OK_VECTOR.to_vec();
        trailing.push(0x00);
        assert_eq!(
            decode_message(&trailing).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );

        // Indefinite length rejected by streaming reader
        let indef = [0x30u8, 0x80, 0x00, 0x00];
        let mut cursor = Cursor::new(&indef);
        assert_eq!(
            read_message(&mut cursor).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );

        // Clean EOF returns Ok(None)
        let empty_bytes: &[u8] = &[];
        let mut empty = Cursor::new(empty_bytes);
        assert!(matches!(read_message(&mut empty), Ok(None)));
    }

    #[test]
    fn parses_bind_identity_safely() {
        assert_eq!(
            parse_bind_identity("uid=alice,ou=people,dc=example,dc=org").as_deref(),
            Ok("alice")
        );
        assert_eq!(
            parse_bind_identity("CN=app-sync,dc=example").as_deref(),
            Ok("app-sync")
        );
        assert_eq!(parse_bind_identity("bob").as_deref(), Ok("bob"));
        assert_eq!(
            parse_bind_identity("").err().map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );
        assert_eq!(
            parse_bind_identity("uid=alice\nadmin")
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::InvalidCredentials)
        );
        // Ensure BindRequest::Simple drops without panicking
        let req = BindRequest {
            version: 3,
            name: "uid=alice".to_owned(),
            auth: BindAuth::Simple(SecretBytes::new(b"secret123456".to_vec())),
        };
        assert!(!format!("{req:?}").contains("secret123456"));
    }
}
