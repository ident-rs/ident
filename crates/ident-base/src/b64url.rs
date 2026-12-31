use alloc::string::String;
use alloc::vec;

use base64ct::{Base64UrlUnpadded, Encoding};
use zeroize::{Zeroize, Zeroizing};

use crate::{Error, ErrorKind};

/// Unpadded base64url (RFC 4648 section 5).
pub fn b64url_encode(bytes: &[u8]) -> String {
    Base64UrlUnpadded::encode_string(bytes)
}

pub const MAX_B64URL_TEXT: usize = 65_536;

pub fn b64url_decode(text: &str) -> Result<vec::Vec<u8>, Error> {
    if text.len() > MAX_B64URL_TEXT {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    // sized by the text, so the buffer is never reallocated and left unwiped
    let mut out = Zeroizing::new(vec![0; text.len()]);
    let n = Base64UrlUnpadded::decode(text, &mut out)
        .map_err(|_| Error::new(ErrorKind::Malformed))?
        .len();
    out.truncate(n);
    Ok(core::mem::take(&mut *out))
}

pub(crate) fn decode_exact<const N: usize>(text: &str) -> Result<[u8; N], Error> {
    let mut out = [0; N];
    let n = Base64UrlUnpadded::decode(text, &mut out).map(<[u8]>::len);
    if n == Ok(N) {
        Ok(out)
    } else {
        out.zeroize();
        Err(Error::new(ErrorKind::Malformed))
    }
}

#[cfg(test)]
mod tests {
    use super::{MAX_B64URL_TEXT, b64url_decode, b64url_encode, decode_exact};
    use crate::ErrorKind;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    const ALPHABET: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

    fn malformed(text: &str) -> bool {
        b64url_decode(text).map_err(|e| e.kind()) == Err(ErrorKind::Malformed)
    }

    #[test]
    fn rfc4648_section10() {
        for (bytes, text) in [
            ("", ""),
            ("f", "Zg"),
            ("fo", "Zm8"),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg"),
            ("fooba", "Zm9vYmE"),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(b64url_encode(bytes.as_bytes()), text);
            assert_eq!(b64url_decode(text).as_deref(), Ok(bytes.as_bytes()));
        }
    }

    #[test]
    fn alphabet_edges() {
        for (value, c) in (0..=u8::MAX).zip(ALPHABET.chars()) {
            let text = format!("AAA{c}");
            assert_eq!(b64url_decode(&text), Ok(vec![0, 0, value]));
            assert_eq!(b64url_encode(&[0, 0, value]), text);
        }
        assert_eq!(b64url_encode(&[0xfb, 0xff]), "-_8");
        assert_eq!(b64url_decode("-_8"), Ok(vec![0xfb, 0xff]));
    }

    #[test]
    fn padding_is_malformed() {
        assert!(malformed("Zg=="));
        assert!(malformed("Zm8="));
        assert!(malformed("===="));
    }

    #[test]
    fn foreign_symbol_is_malformed() {
        for c in ["+", "/", " ", "@", "[", "`", "{", ":", "\u{e9}", "\0", "\n"] {
            assert!(malformed(&format!("AAA{c}")), "{c:?}");
            assert!(malformed(&format!("{c}AAA")), "{c:?}");
        }
    }

    #[test]
    fn lone_symbol_is_malformed() {
        assert!(malformed("Z"));
        assert!(malformed("Zm9vY"));
    }

    #[test]
    fn noncanonical_tail_is_malformed() {
        let accepted = |prefix: &str| -> String {
            ALPHABET
                .chars()
                .filter(|c| b64url_decode(&format!("{prefix}{c}")).map(drop) == Ok(()))
                .collect()
        };
        assert_eq!(accepted("Z"), "AQgw");
        assert_eq!(accepted("Zm"), "AEIMQUYcgkosw048");
        assert_eq!(accepted("Zm9").len(), 64);
    }

    #[test]
    fn exact_length() {
        assert_eq!(decode_exact::<2>("Zm8"), Ok(*b"fo"));
        for wrong in ["Zg", "Zm9v", "Zm8=", "Zm9"] {
            assert_eq!(
                decode_exact::<2>(wrong).map_err(|e| e.kind()),
                Err(ErrorKind::Malformed),
                "{wrong}"
            );
        }
    }

    #[test]
    fn text_past_the_cap_is_too_large() {
        assert_eq!(MAX_B64URL_TEXT, 65_536);
        let at_cap = "A".repeat(65_536);
        assert_eq!(b64url_decode(&at_cap).map(|b| b.len()), Ok(49_152));
        for over in [65_537, 65_540] {
            let kind = b64url_decode(&"A".repeat(over)).map_err(|e| e.kind());
            assert_eq!(kind, Err(ErrorKind::TooLarge), "{over} symbols");
        }
    }
}
