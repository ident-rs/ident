use alloc::vec::Vec;

use ident_base::{Digest, Scope, StoreKey, UnixTime};

use crate::{Attempts, Error, ErrorKind, RecoveryHash, TotpStep};

const VERSION: u8 = 1;
const MAX_ROW: usize = 64;

/// A verdict's permit, factor row and effect must be of one subject; nothing here can see it.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Key {
    /// The attempts, shared by every factor.
    Attempts,
    TotpStep,
    Recovery(Digest),
}

impl Key {
    /// Whether a backup holds the row.
    pub const fn lasting(&self) -> bool {
        match self {
            Self::Attempts | Self::TotpStep | Self::Recovery(_) => true,
        }
    }
}

impl StoreKey for Key {
    fn scope(&self) -> Scope {
        Scope::Subject
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    Attempts(Attempts),
    TotpStep(TotpStep),
    Recovery(RecoveryHash),
}

impl Record {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(MAX_ROW);
        match self {
            Self::Attempts(a) => {
                let (count, last) = a.parts();
                out.extend([VERSION, 0]);
                out.extend(count.to_be_bytes());
                out.extend(last.secs().to_be_bytes());
            }
            Self::TotpStep(s) => {
                out.extend([VERSION, 1]);
                out.extend(s.parts().to_be_bytes());
            }
            Self::Recovery(r) => {
                out.extend([VERSION, 2]);
                out.extend(r.parts().as_bytes());
            }
        }
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let malformed = Error::new(ErrorKind::Malformed);
        if bytes.len() > MAX_ROW {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let record = bytes
            .split_first_chunk::<2>()
            .filter(|([version, _], _)| *version == VERSION)
            .and_then(|([_, tag], body)| match tag {
                0 => {
                    let (count, last) = body.split_first_chunk::<4>()?;
                    Some(Self::Attempts(Attempts::new(
                        u32::from_be_bytes(*count),
                        UnixTime::new(u64::from_be_bytes(*<&[u8; 8]>::try_from(last).ok()?)),
                    )))
                }
                1 => Some(Self::TotpStep(TotpStep::new(u64::from_be_bytes(
                    *<&[u8; 8]>::try_from(body).ok()?,
                )))),
                2 => Some(Self::Recovery(RecoveryHash::new(Digest::from_bytes(
                    *<&[u8; 32]>::try_from(body).ok()?,
                )))),
                _ => None,
            });
        record.ok_or(malformed)
    }
}

/// Its effect already shows whether the secret matched: read it only to apply it.
pub type Pending<T> = ident_base::Pending<T, Key, Record>;

pub type Effect = ident_base::Effect<Key, Record>;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rejected {
    Wrong,
    /// A code of a step at or before the last accepted one; shown as such, it would tell a guesser that the code was right.
    Replayed,
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use ident_base::{Digest, Scope, StoreKey, UnixTime};

    use super::{Key, Record};
    use crate::{Attempts, RecoveryHash, TotpStep};

    fn records() -> [Record; 6] {
        [
            Record::Attempts(Attempts::new(0, UnixTime::new(0))),
            Record::Attempts(Attempts::new(u32::MAX, UnixTime::new(u64::MAX))),
            Record::TotpStep(TotpStep::new(0)),
            Record::TotpStep(TotpStep::new(u64::MAX)),
            Record::Recovery(RecoveryHash::new(Digest::from_bytes([0; 32]))),
            Record::Recovery(RecoveryHash::new(Digest::from_bytes([255; 32]))),
        ]
    }

    #[test]
    fn round_trip() {
        for r in records() {
            assert_eq!(Record::decode(&r.encode()).ok(), Some(r));
        }
        let a = Record::Attempts(Attempts::new(1, UnixTime::new(2)));
        assert_eq!(a.encode(), [1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 2]);
        let lengths: Vec<usize> = records().iter().map(|r| r.encode().len()).collect();
        assert_eq!(lengths, [14, 14, 10, 10, 34, 34]);
    }

    #[test]
    fn every_key_is_subject() {
        let keys = [
            Key::Attempts,
            Key::TotpStep,
            Key::Recovery(Digest::from_bytes([0; 32])),
        ];
        assert!(keys.iter().all(|k| k.scope() == Scope::Subject));
    }
}
