//! Bounded ASN.1 BER decoder and encoder for LDAPv3 (RFC 4511 section 5.1).

use crate::{Error, ErrorKind};

/// Maximum LDAPv3 message size accepted by the reader and decoder (64 KiB).
pub const MAX_LDAP_FRAME_LEN: usize = 65_536;

/// Maximum ASN.1 nesting depth accepted by the BER decoder.
pub const MAX_BER_DEPTH: usize = 16;

pub(crate) const TAG_BOOLEAN: u8 = 0x01;
pub(crate) const TAG_INTEGER: u8 = 0x02;
pub(crate) const TAG_OCTET_STRING: u8 = 0x04;
pub(crate) const TAG_ENUMERATED: u8 = 0x0a;
pub(crate) const TAG_SEQUENCE: u8 = 0x30;
pub(crate) const TAG_SET: u8 = 0x31;

/// Reads a single-byte tag and definite BER length from `bytes`.
///
/// Returns `(tag, body, rest)`. Rejects high-tag-number form, indefinite lengths,
/// length encodings longer than 4 bytes, and truncated inputs.
pub(crate) fn decode_tlv(bytes: &[u8]) -> Result<(u8, &[u8], &[u8]), Error> {
    let (&tag, after_tag) = bytes
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;

    // Reject multi-byte tag numbers (LDAPv3 uses only single-byte tags).
    if tag & 0x1f == 0x1f {
        return Err(Error::new(ErrorKind::Unsupported));
    }

    let (len, after_len) = decode_len(after_tag)?;
    let (body, rest) = after_len
        .split_at_checked(len)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    Ok((tag, body, rest))
}

/// Decodes a definite BER length (short form or 1..=4 byte long form).
pub(crate) fn decode_len(bytes: &[u8]) -> Result<(usize, &[u8]), Error> {
    let (&first, rest) = bytes
        .split_first()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    if first & 0x80 == 0 {
        return Ok((usize::from(first), rest));
    }
    let count = usize::from(first & 0x7f);
    // 0x80 is indefinite length (forbidden in LDAPv3); 0xff is reserved; >4 bytes exceeds bound.
    if count == 0 || count > 4 || first == 0xff {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let (len_bytes, tail) = rest
        .split_at_checked(count)
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let mut len = 0usize;
    for &b in len_bytes {
        len = len
            .checked_shl(8)
            .and_then(|v| v.checked_add(usize::from(b)))
            .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
    }
    Ok((len, tail))
}

/// Bounded BER cursor over a borrowed slice.
#[derive(Clone, Copy)]
pub struct Reader<'a> {
    buf: &'a [u8],
    depth: usize,
}

impl<'a> Reader<'a> {
    pub const fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            depth: MAX_BER_DEPTH,
        }
    }

    pub const fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }

    pub const fn remaining(&self) -> &'a [u8] {
        self.buf
    }

    pub fn read_tlv(&mut self) -> Result<(u8, Self), Error> {
        let next_depth = self
            .depth
            .checked_sub(1)
            .ok_or_else(|| Error::new(ErrorKind::DepthExceeded))?;
        let (tag, body, rest) = decode_tlv(self.buf)?;
        self.buf = rest;
        Ok((
            tag,
            Self {
                buf: body,
                depth: next_depth,
            },
        ))
    }

    pub fn expect_tag(&mut self, expected: u8) -> Result<Self, Error> {
        let (tag, inner) = self.read_tlv()?;
        if tag != expected {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(inner)
    }

    pub fn read_sequence(&mut self) -> Result<Self, Error> {
        self.expect_tag(TAG_SEQUENCE)
    }

    pub fn read_set(&mut self) -> Result<Self, Error> {
        self.expect_tag(TAG_SET)
    }

    pub fn read_bool(&mut self) -> Result<bool, Error> {
        let inner = self.expect_tag(TAG_BOOLEAN)?;
        let [b] = inner.buf else {
            return Err(Error::new(ErrorKind::Malformed));
        };
        Ok(*b != 0)
    }

    pub fn read_i32(&mut self) -> Result<i32, Error> {
        self.read_int_with_tag(TAG_INTEGER)
    }

    pub fn read_enum(&mut self) -> Result<i32, Error> {
        self.read_int_with_tag(TAG_ENUMERATED)
    }

    fn read_int_with_tag(&mut self, tag: u8) -> Result<i32, Error> {
        let inner = self.expect_tag(tag)?;
        decode_i32_body(inner.buf)
    }

    pub fn read_octet_string(&mut self) -> Result<&'a [u8], Error> {
        Ok(self.expect_tag(TAG_OCTET_STRING)?.buf)
    }

    pub fn read_utf8_string(&mut self) -> Result<&'a str, Error> {
        let bytes = self.read_octet_string()?;
        core::str::from_utf8(bytes).map_err(|_| Error::new(ErrorKind::Malformed))
    }

    pub fn finish(&self) -> Result<(), Error> {
        if self.buf.is_empty() {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Malformed))
        }
    }
}

fn decode_i32_body(bytes: &[u8]) -> Result<i32, Error> {
    if bytes.is_empty() || bytes.len() > 4 {
        return Err(Error::new(ErrorKind::Malformed));
    }
    // Reject non-minimal BER integer encodings (X.690 section 8.3.2).
    if let (Some(&first), Some(&second)) = (bytes.first(), bytes.get(1))
        && ((first == 0x00 && second & 0x80 == 0) || (first == 0xff && second & 0x80 != 0))
    {
        return Err(Error::new(ErrorKind::Malformed));
    }
    let first = bytes
        .first()
        .copied()
        .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
    let mut acc: u32 = if first & 0x80 != 0 { u32::MAX } else { 0 };
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
    }
    Ok(i32::from_be_bytes(acc.to_be_bytes()))
}

/// Minimal DER/BER writer emitting definite lengths.
#[derive(Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    pub fn write_len(&mut self, len: usize) -> Result<(), Error> {
        let len_u32 = u32::try_from(len).map_err(|_| Error::new(ErrorKind::TooLarge))?;
        if len_u32 < 128 {
            if let Ok(b) = u8::try_from(len_u32) {
                self.buf.push(b);
            }
            return Ok(());
        }
        let be = len_u32.to_be_bytes();
        let skip = be.iter().take_while(|&&b| b == 0).count();
        let significant = be
            .get(skip..)
            .ok_or_else(|| Error::new(ErrorKind::TooLarge))?;
        let header =
            u8::try_from(significant.len()).map_err(|_| Error::new(ErrorKind::TooLarge))? | 0x80;
        self.buf.push(header);
        self.buf.extend_from_slice(significant);
        Ok(())
    }

    pub fn write_tlv(&mut self, tag: u8, body: &[u8]) -> Result<(), Error> {
        self.buf.push(tag);
        self.write_len(body.len())?;
        self.buf.extend_from_slice(body);
        Ok(())
    }

    pub fn write_constructed<F>(&mut self, tag: u8, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Writer) -> Result<(), Error>,
    {
        let mut inner = Writer::new();
        f(&mut inner)?;
        self.write_tlv(tag, &inner.buf)
    }

    pub fn write_sequence<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Writer) -> Result<(), Error>,
    {
        self.write_constructed(TAG_SEQUENCE, f)
    }

    pub fn write_set<F>(&mut self, f: F) -> Result<(), Error>
    where
        F: FnOnce(&mut Writer) -> Result<(), Error>,
    {
        self.write_constructed(TAG_SET, f)
    }

    pub fn write_bool(&mut self, value: bool) -> Result<(), Error> {
        self.write_tlv(TAG_BOOLEAN, &[if value { 0xff } else { 0x00 }])
    }

    pub fn write_i32(&mut self, value: i32) -> Result<(), Error> {
        self.write_int_with_tag(TAG_INTEGER, value)
    }

    pub fn write_enum(&mut self, value: i32) -> Result<(), Error> {
        self.write_int_with_tag(TAG_ENUMERATED, value)
    }

    fn write_int_with_tag(&mut self, tag: u8, value: i32) -> Result<(), Error> {
        let be = value.to_be_bytes();
        let mut start = 0usize;
        while start < 3 {
            if let (Some(&cur), Some(&next)) = (be.get(start), be.get(start + 1))
                && ((cur == 0x00 && next & 0x80 == 0) || (cur == 0xff && next & 0x80 != 0))
            {
                start += 1;
                continue;
            }
            break;
        }
        let body = be
            .get(start..)
            .ok_or_else(|| Error::new(ErrorKind::Malformed))?;
        self.write_tlv(tag, body)
    }

    pub fn write_octet_string(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.write_tlv(TAG_OCTET_STRING, bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_BER_DEPTH, Reader, TAG_OCTET_STRING, TAG_SEQUENCE, Writer, decode_tlv};
    use crate::ErrorKind;

    #[test]
    fn round_trips_primitives_and_sequences() -> Result<(), crate::Error> {
        let mut w = Writer::new();
        w.write_sequence(|s| {
            s.write_i32(0)?;
            s.write_i32(127)?;
            s.write_i32(128)?;
            s.write_i32(-1)?;
            s.write_i32(-129)?;
            s.write_i32(i32::MAX)?;
            s.write_i32(i32::MIN)?;
            s.write_enum(49)?;
            s.write_bool(true)?;
            s.write_bool(false)?;
            s.write_octet_string(b"hello")
        })?;
        let bytes = w.into_bytes();

        let mut r = Reader::new(&bytes);
        let mut seq = r.read_sequence()?;
        r.finish()?;
        assert_eq!(seq.read_i32(), Ok(0));
        assert_eq!(seq.read_i32(), Ok(127));
        assert_eq!(seq.read_i32(), Ok(128));
        assert_eq!(seq.read_i32(), Ok(-1));
        assert_eq!(seq.read_i32(), Ok(-129));
        assert_eq!(seq.read_i32(), Ok(i32::MAX));
        assert_eq!(seq.read_i32(), Ok(i32::MIN));
        assert_eq!(seq.read_enum(), Ok(49));
        assert_eq!(seq.read_bool(), Ok(true));
        assert_eq!(seq.read_bool(), Ok(false));
        assert_eq!(seq.read_utf8_string(), Ok("hello"));
        seq.finish()
    }

    #[test]
    fn rejects_indefinite_length_non_minimal_ints_and_deep_nesting() {
        // Indefinite length (0x80)
        assert_eq!(
            decode_tlv(&[TAG_SEQUENCE, 0x80, 0x00, 0x00])
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Reserved 0xff length byte
        assert_eq!(
            decode_tlv(&[TAG_SEQUENCE, 0xff]).err().map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Truncated length
        assert_eq!(
            decode_tlv(&[TAG_OCTET_STRING, 0x82, 0x01])
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Truncated value
        assert_eq!(
            decode_tlv(&[TAG_OCTET_STRING, 0x04, b'a', b'b'])
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Non-minimal positive integer (leading 0x00 before 0x01)
        assert_eq!(
            Reader::new(&[0x02, 0x02, 0x00, 0x01])
                .read_i32()
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Non-minimal negative integer (leading 0xff before 0xff)
        assert_eq!(
            Reader::new(&[0x02, 0x02, 0xff, 0xff])
                .read_i32()
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Malformed)
        );
        // Multi-byte tag rejected
        assert_eq!(
            decode_tlv(&[0x1f, 0x20, 0x00]).err().map(|e| e.kind()),
            Some(ErrorKind::Unsupported)
        );
        // Excessive nesting depth
        let mut nested = Vec::new();
        for _ in 0..=(MAX_BER_DEPTH + 1) {
            nested.push(TAG_SEQUENCE);
            nested.push(0); // overwritten below
        }
        // Build properly from inside out
        let mut buf = vec![0x04, 0x00];
        for _ in 0..=(MAX_BER_DEPTH + 1) {
            let mut outer = vec![TAG_SEQUENCE];
            outer.push(u8::try_from(buf.len()).unwrap_or(0));
            outer.extend_from_slice(&buf);
            buf = outer;
        }
        let mut cursor = Reader::new(&buf);
        let mut err = None;
        for _ in 0..=(MAX_BER_DEPTH + 2) {
            match cursor.read_sequence() {
                Ok(inner) => cursor = inner,
                Err(e) => {
                    err = Some(e.kind());
                    break;
                }
            }
        }
        assert_eq!(err, Some(ErrorKind::DepthExceeded));
    }

    #[test]
    fn encodes_and_decodes_long_definite_length() {
        let payload = vec![0x41u8; 300];
        let mut w = Writer::new();
        assert_eq!(w.write_octet_string(&payload), Ok(()));
        let encoded = w.into_bytes();
        assert_eq!(&encoded[..4], &[0x04, 0x82, 0x01, 0x2c]);
        let mut r = Reader::new(&encoded);
        assert_eq!(r.read_octet_string(), Ok(payload.as_slice()));
        assert_eq!(r.finish(), Ok(()));
    }
}
