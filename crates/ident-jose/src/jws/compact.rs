use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use ident_base::b64url_decode;

use crate::jws::header::Parsed;
use crate::key::dup;
use crate::{
    Alg, AnyVerifyKey, EdDsa, Error, ErrorKind, Es256, Es384, Kid, MAX_COMPACT_LEN, Ps256, Ps384,
    Ps512, Rs256, Rs384, Rs512, SigningAlg, VerifyKey,
};

pub(crate) struct Signature<'a> {
    pub(crate) protected: &'a str,
    pub(crate) header: Parsed,
    pub(crate) bytes: Vec<u8>,
}

pub struct Jws<'a> {
    pub(crate) payload: &'a str,
    pub(crate) signatures: Vec<Signature<'a>>,
    pub(crate) kids: Vec<Kid>,
}

/// A payload whose signature verified.
pub struct Payload(pub(crate) Vec<u8>);

fn malformed() -> Error {
    ErrorKind::Malformed.into()
}

impl<'a> Jws<'a> {
    pub fn parse(compact: &'a str) -> Result<Self, Error> {
        if compact.len() > MAX_COMPACT_LEN {
            return Err(ErrorKind::TooLarge.into());
        }
        let mut segments = compact.split('.');
        let (Some(protected), Some(payload), Some(signature), None) = (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) else {
            return Err(malformed());
        };
        let header = Parsed::parse(protected, None)?;
        header.supported()?;
        b64url_decode(payload).map_err(|_| malformed())?;
        let bytes = b64url_decode(signature).map_err(|_| malformed())?;
        Ok(Self {
            payload,
            kids: header.kid.iter().cloned().collect(),
            signatures: vec![Signature {
                protected,
                header,
                bytes,
            }],
        })
    }

    /// The headers' `kid`s, hints.
    pub fn kids(&self) -> &[Kid] {
        &self.kids
    }

    pub fn verify<A: Alg>(self, key: &VerifyKey<A>) -> Result<Payload, Error> {
        self.verify_parsed(key).map(|(payload, _)| payload)
    }

    pub(crate) fn verify_parsed<A: Alg>(
        self,
        key: &VerifyKey<A>,
    ) -> Result<(Payload, Parsed), Error> {
        let name = A::ALG.name();
        let mut named = false;
        for signature in &self.signatures {
            if signature.header.alg.as_deref() != Some(name) {
                continue;
            }
            named = true;
            let input = [signature.protected, ".", self.payload].concat();
            if let Ok(()) = key.verify_signature(input.as_bytes(), &signature.bytes) {
                let payload = b64url_decode(self.payload)
                    .map(Payload)
                    .map_err(|_| malformed())?;
                return Ok((payload, signature.header.clone()));
            }
        }
        Err(if named {
            ErrorKind::BadSignature
        } else {
            ErrorKind::AlgMismatch
        }
        .into())
    }
}

impl<'a> Jws<'a> {
    pub fn verify_any(self, key: &AnyVerifyKey) -> Result<Payload, Error> {
        self.verify_any_parsed(key).map(|(payload, _)| payload)
    }

    pub(crate) fn verify_any_parsed(self, key: &AnyVerifyKey) -> Result<(Payload, Parsed), Error> {
        macro_rules! under {
            ($marker:ty) => {
                self.verify_parsed(&VerifyKey::<$marker> {
                    material: dup(&key.material),
                    alg: core::marker::PhantomData,
                })
            };
        }
        match key.alg {
            SigningAlg::Rs256 => under!(Rs256),
            SigningAlg::Rs384 => under!(Rs384),
            SigningAlg::Rs512 => under!(Rs512),
            SigningAlg::Ps256 => under!(Ps256),
            SigningAlg::Ps384 => under!(Ps384),
            SigningAlg::Ps512 => under!(Ps512),
            SigningAlg::Es256 => under!(Es256),
            SigningAlg::Es384 => under!(Es384),
            #[cfg(feature = "es512")]
            SigningAlg::Es512 => under!(crate::Es512),
            SigningAlg::EdDsa => under!(EdDsa),
            #[cfg(feature = "ml-dsa")]
            SigningAlg::MlDsa65 => under!(crate::MlDsa65),
            _ => Err(ErrorKind::UnsupportedAlg.into()),
        }
    }
}

impl Payload {
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for Jws<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Jws").field("kids", &self.kids).finish()
    }
}

impl fmt::Debug for Payload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Payload")
            .field("len", &self.0.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;

    use ident_base::b64url_encode;

    use super::Jws;
    use crate::{ErrorKind, MAX_COMPACT_LEN};

    fn token(header: &str) -> String {
        format!("{}.AA.AA", b64url_encode(header.as_bytes()))
    }

    fn kind(header: &str) -> Option<ErrorKind> {
        Jws::parse(&token(header)).err().map(|e| e.kind())
    }

    #[test]
    fn crit_that_is_no_array_or_names_an_absent_member_is_malformed() {
        assert_eq!(
            kind(r#"{"alg":"HS256","crit":["x","y"],"x":1}"#),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(
            kind(r#"{"alg":"HS256","crit":"x","x":1}"#),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(
            kind(r#"{"alg":"HS256","kid":5}"#),
            Some(ErrorKind::Malformed)
        );
        assert_eq!(kind(r#"{"alg":"HS256"}"#), None);
    }

    #[test]
    fn only_three_canonical_segments_within_the_bound_parse() {
        let long = |payload: usize| format!("eyJhbGciOiJIUzI1NiJ9.{}.AAAA", "A".repeat(payload));
        assert_eq!(long(MAX_COMPACT_LEN - 26).len(), MAX_COMPACT_LEN);
        assert_eq!(
            Jws::parse(&long(MAX_COMPACT_LEN - 26)).map(|j| j.kids().len()),
            Ok(0)
        );
        let over = long(MAX_COMPACT_LEN - 25);
        assert_eq!(
            Jws::parse(&over).err().map(|e| e.kind()),
            Some(ErrorKind::TooLarge)
        );
        let head = b64url_encode(br#"{"alg":"HS256"}"#);
        for text in [
            format!("{head}.AA"),
            format!("{head}.AA.AA.AA"),
            format!("{head}..AA="),
        ] {
            assert_eq!(
                Jws::parse(&text).err().map(|e| e.kind()),
                Some(ErrorKind::Malformed),
                "{text}"
            );
        }
        assert_eq!(
            Jws::parse(&format!("{head}..")).map(|j| j.kids().len()),
            Ok(0)
        );
    }

    #[test]
    fn debug_shows_the_kids_and_neither_token_nor_payload() {
        let text = token(r#"{"alg":"HS256","kid":"first"}"#);
        let jws = Jws::parse(&text).ok();
        assert_eq!(jws.as_ref().map(|j| j.kids().len()), Some(1));
        assert_eq!(
            jws.as_ref()
                .and_then(|j| j.kids().first())
                .map(|k| k.as_str()),
            Some("first")
        );
        let shown = format!("{jws:?}");
        assert!(shown.contains("first") && !shown.contains("AA"), "{shown}");
        assert_eq!(
            format!("{:?}", super::Payload(alloc::vec![1, 2, 3])),
            "Payload { len: 3 }"
        );
        assert_eq!(super::Payload(alloc::vec![7]).bytes(), [7]);
        let hinted = token(r#"{"alg":"HS256","kid":""}"#);
        assert_eq!(Jws::parse(&hinted).ok().map(|j| j.kids().len()), Some(0));
    }
}
