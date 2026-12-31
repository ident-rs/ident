use alloc::boxed::Box;
use alloc::vec::Vec;

use p256::ecdsa::signature::Verifier;
use p256::elliptic_curve::sec1::FromSec1Point;
use rsa::{BoxedUint, Pkcs1v15Sign, PublicKey};
use sha2::{Digest, Sha256};

use crate::cbor::Value;
use crate::error::{Error, ErrorKind};
use crate::{MAX_MLDSA_SIGNATURE, MAX_RSA_BITS, MAX_SIGNATURE, MIN_RSA_BITS};

pub(crate) const LONGEST_SIGNATURE: usize = if cfg!(feature = "ml-dsa") {
    MAX_MLDSA_SIGNATURE
} else {
    MAX_SIGNATURE
};

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CoseAlgorithm {
    Es256,
    Es384,
    /// Of Ed25519 alone.
    EdDsa,
    Rs256,
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CoseKey {
    Es256 { x: [u8; 32], y: [u8; 32] },
    Es384 { x: [u8; 48], y: [u8; 48] },
    EdDsa([u8; 32]),
    Rs256 { n: Vec<u8>, e: Vec<u8> },
    MlDsa44(Box<[u8; 1_312]>),
    MlDsa65(Box<[u8; 1_952]>),
    MlDsa87(Box<[u8; 2_592]>),
}

impl CoseAlgorithm {
    pub(crate) const fn from_number(number: i128) -> Option<Self> {
        match number {
            -7 => Some(Self::Es256),
            -35 => Some(Self::Es384),
            -8 => Some(Self::EdDsa),
            -257 => Some(Self::Rs256),
            -48 if Self::MlDsa44.built() => Some(Self::MlDsa44),
            -49 if Self::MlDsa65.built() => Some(Self::MlDsa65),
            -50 if Self::MlDsa87.built() => Some(Self::MlDsa87),
            _ => None,
        }
    }

    pub(crate) const fn longest_signature(self) -> usize {
        match self {
            Self::Es256 | Self::Es384 | Self::EdDsa | Self::Rs256 => MAX_SIGNATURE,
            Self::MlDsa44 => 2_420,
            Self::MlDsa65 => 3_309,
            Self::MlDsa87 => MAX_MLDSA_SIGNATURE,
        }
    }

    pub(crate) const fn built(self) -> bool {
        match self {
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => cfg!(feature = "ml-dsa"),
            Self::Es256 | Self::Es384 | Self::EdDsa | Self::Rs256 => true,
        }
    }
}

impl CoseKey {
    // RFC 9052 7.1; RFC 9053 2.1, 2.2, 7.1 and 7.2; RFC 8230 4
    pub(crate) fn parse(value: &Value<'_>) -> Result<Self, Error> {
        let Value::Map(entries) = value else {
            return Err(malformed());
        };
        let kty = integer(member(entries, &Value::Unsigned(1)).ok_or_else(malformed)?)?;
        let alg = integer(member(entries, &Value::Unsigned(3)).ok_or_else(malformed)?)?;
        let read: fn(&Entries<'_>) -> Result<Self, Error> =
            match (kty, CoseAlgorithm::from_number(alg)) {
                (2, Some(CoseAlgorithm::Es256)) => es256,
                (2, Some(CoseAlgorithm::Es384)) => es384,
                (1, Some(CoseAlgorithm::EdDsa)) => eddsa,
                (3, Some(CoseAlgorithm::Rs256)) => rs256,
                (7, Some(CoseAlgorithm::MlDsa44)) => |e| akp(e).map(Self::MlDsa44),
                (7, Some(CoseAlgorithm::MlDsa65)) => |e| akp(e).map(Self::MlDsa65),
                (7, Some(CoseAlgorithm::MlDsa87)) => |e| akp(e).map(Self::MlDsa87),
                _ => return Err(Error::new(ErrorKind::Algorithm)),
            };
        if let Some(ops) = member(entries, &Value::Unsigned(4)) {
            let Value::Array(ops) = ops else {
                return Err(malformed());
            };
            if !ops
                .iter()
                .any(|op| matches!(op, Value::Unsigned(2) | Value::Text("verify")))
            {
                return Err(malformed());
            }
        }
        read(entries)
    }

    pub(crate) const fn algorithm(&self) -> CoseAlgorithm {
        match self {
            Self::Es256 { .. } => CoseAlgorithm::Es256,
            Self::Es384 { .. } => CoseAlgorithm::Es384,
            Self::EdDsa(_) => CoseAlgorithm::EdDsa,
            Self::Rs256 { .. } => CoseAlgorithm::Rs256,
            Self::MlDsa44(_) => CoseAlgorithm::MlDsa44,
            Self::MlDsa65(_) => CoseAlgorithm::MlDsa65,
            Self::MlDsa87(_) => CoseAlgorithm::MlDsa87,
        }
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), Error> {
        let good = match self {
            Self::Es256 { x, y } => {
                p256::ecdsa::VerifyingKey::from_sec1_bytes(&[&[4][..], x, y].concat())
                    .and_then(|key| {
                        key.verify(message, &p256::ecdsa::Signature::from_der(signature)?)
                    })
                    .ok()
            }
            Self::Es384 { x, y } => {
                p384::ecdsa::VerifyingKey::from_sec1_bytes(&[&[4][..], x, y].concat())
                    .and_then(|key| {
                        key.verify(message, &p384::ecdsa::Signature::from_der(signature)?)
                    })
                    .ok()
            }
            Self::EdDsa(point) => ed25519_dalek::VerifyingKey::from_bytes(point)
                .and_then(|key| {
                    key.verify_strict(message, &ed25519_dalek::Signature::from_slice(signature)?)
                })
                .ok(),
            Self::Rs256 { n, e } => rsa_key(n, e).and_then(|key| {
                key.verify(
                    Pkcs1v15Sign::new::<Sha256>(),
                    &Sha256::digest(message),
                    signature,
                )
                .ok()
            }),
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa44(key) => {
                verify_mldsa::<ml_dsa::MlDsa44>(key.as_slice(), &[], message, signature)
            }
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa65(key) => {
                verify_mldsa::<ml_dsa::MlDsa65>(key.as_slice(), &[], message, signature)
            }
            #[cfg(feature = "ml-dsa")]
            Self::MlDsa87(key) => {
                verify_mldsa::<ml_dsa::MlDsa87>(key.as_slice(), &[], message, signature)
            }
            #[cfg(not(feature = "ml-dsa"))]
            Self::MlDsa44(_) | Self::MlDsa65(_) | Self::MlDsa87(_) => {
                return Err(Error::new(ErrorKind::Algorithm));
            }
        };
        good.ok_or(Error::new(ErrorKind::Signature))
    }
}

#[cfg(feature = "ml-dsa")]
pub(crate) fn verify_mldsa<P: ml_dsa::MlDsaParams>(
    key: &[u8],
    context: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Option<()> {
    let signature = ml_dsa::Signature::<P>::try_from(signature).ok()?;
    let key = ml_dsa::EncodedVerifyingKey::<P>::try_from(key).ok()?;
    ml_dsa::VerifyingKey::<P>::decode(&key)
        .verify_with_context(message, context, &signature)
        .then_some(())
}

type Entries<'a> = [(Value<'a>, Value<'a>)];

fn ec2<const N: usize>(entries: &Entries<'_>, curve: i128) -> Result<([u8; N], [u8; N]), Error> {
    let crv = member(entries, &Value::Negative(0))
        .map(integer)
        .transpose()?;
    let x = member(entries, &Value::Negative(1))
        .map(bytes)
        .transpose()?;
    let y = member(entries, &Value::Negative(2))
        .map(bytes)
        .transpose()?;
    let (Some(crv), Some(x), Some(y)) = (crv, x, y) else {
        return Err(malformed());
    };
    if crv != curve {
        return Err(malformed());
    }
    Ok((
        x.try_into().map_err(|_| malformed())?,
        y.try_into().map_err(|_| malformed())?,
    ))
}

fn es256(entries: &Entries<'_>) -> Result<CoseKey, Error> {
    let (x, y) = ec2::<32>(entries, 1)?;
    let point = p256::Sec1Point::from_affine_coordinates(&x.into(), &y.into(), false);
    p256::AffinePoint::from_sec1_point(&point)
        .into_option()
        .map(|_| CoseKey::Es256 { x, y })
        .ok_or_else(malformed)
}

fn es384(entries: &Entries<'_>) -> Result<CoseKey, Error> {
    let (x, y) = ec2::<48>(entries, 2)?;
    let point = p384::Sec1Point::from_affine_coordinates(&x.into(), &y.into(), false);
    p384::AffinePoint::from_sec1_point(&point)
        .into_option()
        .map(|_| CoseKey::Es384 { x, y })
        .ok_or_else(malformed)
}

// RFC 8032 5.1.3
fn eddsa(entries: &Entries<'_>) -> Result<CoseKey, Error> {
    let crv = member(entries, &Value::Negative(0))
        .map(integer)
        .transpose()?;
    let x = member(entries, &Value::Negative(1))
        .map(bytes)
        .transpose()?;
    let (Some(crv), Some(x)) = (crv, x) else {
        return Err(malformed());
    };
    match crv {
        6 => {}
        7 => return Err(Error::new(ErrorKind::Algorithm)),
        _ => return Err(malformed()),
    }
    let point: [u8; 32] = x.try_into().map_err(|_| malformed())?;
    ed25519_dalek::VerifyingKey::from_bytes(&point)
        .ok()
        .filter(|key| key.to_edwards().compress().as_bytes() == &point)
        .map(|_| CoseKey::EdDsa(point))
        .ok_or_else(malformed)
}

fn rs256(entries: &Entries<'_>) -> Result<CoseKey, Error> {
    let n = member(entries, &Value::Negative(0))
        .map(bytes)
        .transpose()?;
    let e = member(entries, &Value::Negative(1))
        .map(bytes)
        .transpose()?;
    let (Some(n), Some(e @ [1, 0, 1])) = (n, e) else {
        return Err(malformed());
    };
    if matches!(n, [] | [0, ..]) {
        return Err(malformed());
    }
    if n.len() > MAX_RSA_BITS / 8 {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    if rsa_key(n, e).is_none() {
        return Err(malformed());
    }
    Ok(CoseKey::Rs256 {
        n: n.to_vec(),
        e: e.to_vec(),
    })
}

// RFC 9964 3 and 5
fn akp<const N: usize>(entries: &Entries<'_>) -> Result<Box<[u8; N]>, Error> {
    if member(entries, &Value::Negative(1)).is_some() {
        return Err(malformed());
    }
    let octets = bytes(member(entries, &Value::Negative(0)).ok_or_else(malformed)?)?;
    <&[u8; N]>::try_from(octets)
        .map(|octets| Box::new(*octets))
        .map_err(|_| malformed())
}

fn rsa_key(n: &[u8], e: &[u8]) -> Option<PublicKey> {
    PublicKey::new_with_size_limits(
        BoxedUint::from_be_slice_vartime(n),
        BoxedUint::from_be_slice_vartime(e),
        MIN_RSA_BITS..=MAX_RSA_BITS,
    )
    .ok()
}

const fn malformed() -> Error {
    Error::new(ErrorKind::Malformed)
}

fn member<'e, 'a>(
    entries: &'e [(Value<'a>, Value<'a>)],
    label: &Value<'a>,
) -> Option<&'e Value<'a>> {
    entries.iter().find(|(l, _)| l == label).map(|(_, v)| v)
}

fn integer(value: &Value<'_>) -> Result<i128, Error> {
    match value {
        Value::Unsigned(n) => Ok(i128::from(*n)),
        Value::Negative(n) => Ok(-1 - i128::from(*n)),
        _ => Err(malformed()),
    }
}

fn bytes<'a>(value: &Value<'a>) -> Result<&'a [u8], Error> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => Err(malformed()),
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use p256::elliptic_curve::sec1::ToSec1Point;

    use super::{CoseAlgorithm, CoseKey};
    use crate::cbor::Value;
    use crate::error::{Error, ErrorKind};

    fn bad_key<T>(_: T) -> Error {
        Error::new(ErrorKind::Malformed)
    }

    fn point() -> Result<([u8; 32], [u8; 32]), Error> {
        let bad = Error::new(ErrorKind::Malformed);
        let secret = p256::SecretKey::from_slice(&[1; 32]).map_err(|_| bad)?;
        let sec1 = secret.public_key().to_sec1_point(false);
        let (Some(x), Some(y)) = (sec1.x(), sec1.y()) else {
            return Err(bad);
        };
        Ok((
            x.as_slice().try_into().map_err(|_| bad)?,
            y.as_slice().try_into().map_err(|_| bad)?,
        ))
    }

    fn key<'a>(x: &'a [u8], y: &'a [u8], alg: u64) -> Vec<(Value<'a>, Value<'a>)> {
        vec![
            (Value::Unsigned(1), Value::Unsigned(2)),
            (Value::Unsigned(3), Value::Negative(alg)),
            (Value::Negative(0), Value::Unsigned(1)),
            (Value::Negative(1), Value::Bytes(x)),
            (Value::Negative(2), Value::Bytes(y)),
        ]
    }

    fn kind(entries: Vec<(Value<'_>, Value<'_>)>) -> Option<ErrorKind> {
        CoseKey::parse(&Value::Map(entries)).err().map(|e| e.kind())
    }

    #[test]
    fn es256_reads_and_refuses() -> Result<(), Error> {
        let (x, y) = point()?;
        let mut entries = key(&x, &y, 6);
        entries.push((Value::Unsigned(99), Value::Null));
        assert_eq!(
            CoseKey::parse(&Value::Map(entries)),
            Ok(CoseKey::Es256 { x, y })
        );
        assert_eq!(
            CoseKey::parse(&Value::Null),
            Err(Error::new(ErrorKind::Malformed))
        );
        let malformed = Some(ErrorKind::Malformed);
        let off_curve = y.map(|b| b ^ 1);
        assert_eq!(kind(key(&x, &off_curve, 6)), malformed);
        assert_eq!(kind(key(&x, &y, 34)), malformed, "ES384 on P-256");
        assert_eq!(kind(key(&x, &y, 35)), Some(ErrorKind::Algorithm));
        Ok(())
    }

    fn rsa<'a>(alg: u64, n: &'a [u8], e: &'a [u8]) -> Vec<(Value<'a>, Value<'a>)> {
        vec![
            (Value::Unsigned(1), Value::Unsigned(3)),
            (Value::Unsigned(3), Value::Negative(alg)),
            (Value::Negative(0), Value::Bytes(n)),
            (Value::Negative(1), Value::Bytes(e)),
        ]
    }

    #[test]
    fn labels_are_read_per_kty() -> Result<(), Error> {
        let modulus = [0xab; 256];
        let entries = rsa(256, &modulus, &[1, 0, 1]);
        assert_eq!(
            CoseKey::parse(&Value::Map(entries.clone()))?,
            CoseKey::Rs256 {
                n: modulus.to_vec(),
                e: vec![1, 0, 1]
            }
        );
        assert_eq!(
            kind(rsa(6, &modulus, &[1, 0, 1])),
            Some(ErrorKind::Algorithm),
            "ES256 on RSA"
        );
        for (at, label) in [(2, 0), (3, 1)] {
            let mut wrong = entries.clone();
            wrong.splice(at..=at, [(Value::Negative(label), Value::Null)]);
            assert_eq!(kind(wrong), Some(ErrorKind::Malformed), "member {at}");
        }
        let (x, y) = point()?;
        let mut es384 = key(&x, &y, 34);
        es384.splice(2..=2, [(Value::Negative(0), Value::Unsigned(2))]);
        assert_eq!(
            kind(es384),
            Some(ErrorKind::Malformed),
            "32 octets on P-384"
        );
        Ok(())
    }

    #[test]
    fn an_rsa_modulus_is_minimal_and_odd() {
        let e = [1, 0, 1];
        let mut even = [0xab; 256];
        even[255] = 0xaa;
        let mut padded = [0xab; 257];
        padded[0] = 0;
        for n in [&even[..], &padded, &[]] {
            assert_eq!(kind(rsa(256, n, &e)), Some(ErrorKind::Malformed));
        }
    }

    #[test]
    fn an_ed25519_key_of_small_order_verifies_nothing() {
        let mut identity = [0; 32];
        identity[0] = 1;
        let signature = [identity, [0; 32]].concat();
        assert_eq!(
            CoseKey::EdDsa(identity).verify(b"message", &signature),
            Err(Error::new(ErrorKind::Signature))
        );
    }

    #[test]
    fn es256_signatures_are_strict_der_and_the_algorithm_is_reported() -> Result<(), Error> {
        use p256::ecdsa::signature::Signer;
        use p256::ecdsa::{Signature, SigningKey};
        let secret = SigningKey::from_slice(&[1; 32]).map_err(bad_key)?;
        let (x, y) = point()?;
        let key = CoseKey::Es256 { x, y };
        assert_eq!(key.algorithm(), CoseAlgorithm::Es256);
        let signature: Signature = secret.sign(b"message");
        let der = signature.to_der();
        assert_eq!(key.verify(b"message", der.as_bytes()), Ok(()));
        let refused = |m: &[u8], s: &[u8]| key.verify(m, s).err().map(|e| e.kind());
        assert_eq!(
            refused(b"messagf", der.as_bytes()),
            Some(ErrorKind::Signature)
        );
        assert_eq!(
            refused(b"message", &signature.to_bytes()),
            Some(ErrorKind::Signature),
            "raw, not DER"
        );
        assert_eq!(
            refused(
                b"message",
                der.as_bytes()
                    .get(..der.as_bytes().len() - 1)
                    .unwrap_or(&[])
            ),
            Some(ErrorKind::Signature)
        );
        assert_eq!(refused(b"message", &[]), Some(ErrorKind::Signature));
        let (r, s) = signature.split_scalars();
        let high = Signature::from_scalars(
            r,
            p256::NonZeroScalar::new(-*s)
                .into_option()
                .ok_or_else(|| bad_key(()))?,
        )
        .map_err(bad_key)?;
        assert_eq!(
            key.verify(b"message", high.to_der().as_bytes()),
            Ok(()),
            "high S is accepted"
        );
        let other = CoseKey::Es256 {
            x: [1; 32],
            y: [1; 32],
        };
        assert_eq!(
            other
                .verify(b"message", der.as_bytes())
                .err()
                .map(|e| e.kind()),
            Some(ErrorKind::Signature)
        );
        let algorithms = [
            (
                CoseKey::Es384 {
                    x: [0; 48],
                    y: [0; 48],
                },
                CoseAlgorithm::Es384,
            ),
            (CoseKey::EdDsa([0; 32]), CoseAlgorithm::EdDsa),
            (
                CoseKey::Rs256 {
                    n: vec![],
                    e: vec![],
                },
                CoseAlgorithm::Rs256,
            ),
        ];
        for (key, algorithm) in algorithms {
            assert_eq!(key.algorithm(), algorithm);
            assert_eq!(
                key.verify(b"m", der.as_bytes()).err().map(|e| e.kind()),
                Some(ErrorKind::Signature),
                "{algorithm:?}"
            );
        }
        Ok(())
    }
}
