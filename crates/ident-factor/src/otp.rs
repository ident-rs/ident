use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use hmac::{Hmac, KeyInit, Mac};
use ident_base::{Builder, Entropy, Row, SecretBytes, UnixTime};
use ident_expose::Expose as _;
use sha1::Sha1;
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::{Effect, Error, ErrorKind, Key, Pending, Permit, Record, Rejected};

const MAX_CODE: usize = 16;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OtpAlg {
    Sha1,
    Sha256,
    Sha512,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Digits {
    Six,
    Eight,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Period(u32);

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Skew {
    Exact,
    One,
}

pub struct OtpKey(SecretBytes);

impl OtpKey {
    /// Accepts 16 to 64 bytes (RFC 4226 section 4).
    pub fn import(key: Vec<u8>) -> Result<Self, Error> {
        crate::bounded_key(key, 16).map(Self)
    }
}

fn mac<M: Mac + KeyInit>(key: &[u8], counter: u64) -> Option<Zeroizing<Vec<u8>>> {
    let mut mac = <M as KeyInit>::new_from_slice(key).ok()?;
    mac.update(&counter.to_be_bytes());
    let mut out = mac.finalize().into_bytes();
    let tag = Zeroizing::new(out.to_vec());
    out.as_mut_slice().zeroize();
    Some(tag)
}

// RFC 4226 section 5.3 and RFC 6238 appendix A
fn truncate(tag: &[u8]) -> Option<u32> {
    let offset = usize::from(tag.last()? & 0x0f);
    let bytes = tag.get(offset..)?.first_chunk::<4>()?;
    Some(u32::from_be_bytes(*bytes) & 0x7fff_ffff)
}

pub(crate) fn hotp(key: &OtpKey, alg: OtpAlg, counter: u64, digits: Digits) -> Option<u32> {
    let key = key.0.expose();
    let tag = match alg {
        OtpAlg::Sha1 => mac::<Hmac<Sha1>>(key, counter),
        OtpAlg::Sha256 => mac::<Hmac<Sha256>>(key, counter),
        OtpAlg::Sha512 => mac::<Hmac<Sha512>>(key, counter),
    }?;
    Some(
        truncate(&tag)?
            % match digits {
                Digits::Six => 1_000_000,
                Digits::Eight => 100_000_000,
            },
    )
}

impl OtpKey {
    pub fn generate(alg: OtpAlg, e: &mut impl Entropy) -> Self {
        let mut key = vec![
            0;
            match alg {
                OtpAlg::Sha1 => 20,
                OtpAlg::Sha256 => 32,
                OtpAlg::Sha512 => 64,
            }
        ];
        e.fill(&mut key);
        Self(SecretBytes::new(key))
    }

    /// The key, to store encrypted (RFC 6238 section 5.1).
    pub fn export(&self) -> SecretBytes {
        SecretBytes::new(self.0.expose().to_vec())
    }
}

impl fmt::Debug for OtpKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpKey").finish_non_exhaustive()
    }
}

impl Period {
    pub const fn new(secs: u32) -> Result<Self, Error> {
        match secs {
            15..=300 => Ok(Self(secs)),
            _ => Err(Error::new(ErrorKind::OutOfRange)),
        }
    }
}

/// An RFC 6238 authenticator.
pub struct Totp {
    key: OtpKey,
    alg: OtpAlg,
    digits: Digits,
    period: Period,
    skew: Skew,
}

/// The last step an authenticator accepted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotpStep(u64);

impl TotpStep {
    pub(crate) const fn new(step: u64) -> Self {
        Self(step)
    }

    pub(crate) const fn parts(&self) -> u64 {
        self.0
    }
}

pub struct OtpCode(SecretBytes);

impl OtpCode {
    pub fn parse(text: &str) -> Result<Self, Error> {
        let kind = if text.len() > MAX_CODE {
            ErrorKind::TooLarge
        } else if matches!(text.len(), 6 | 8) && text.bytes().all(|b| b.is_ascii_digit()) {
            return Ok(Self(SecretBytes::new(text.as_bytes().to_vec())));
        } else {
            ErrorKind::Malformed
        };
        Err(Error::new(kind))
    }
}

impl fmt::Debug for OtpCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OtpCode").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct OtpMatch {
    step: TotpStep,
}

impl OtpMatch {
    pub(crate) const fn new(step: u64) -> Self {
        Self {
            step: TotpStep::new(step),
        }
    }

    pub const fn step(&self) -> u64 {
        self.step.parts()
    }
}

pub(crate) fn step_effect(
    counted: Builder<Key, Record>,
    step: Option<u64>,
    last: Option<&Row<&TotpStep>>,
) -> Result<Effect, Error> {
    let put = |step| Record::TotpStep(TotpStep::new(step));
    match (step, last) {
        (Some(step), Some(row)) => counted.update(Key::TotpStep, row, put(step), None),
        (Some(step), None) => counted.create(Key::TotpStep, put(step), None),
        (None, Some(row)) => counted.expect(Key::TotpStep, row),
        (None, None) => counted.expect_absent(Key::TotpStep),
    }
    .build()
    .map_err(|_| Error::new(ErrorKind::Internal))
}

impl fmt::Debug for Totp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Totp").finish_non_exhaustive()
    }
}

impl Totp {
    pub const fn new(key: OtpKey, alg: OtpAlg, digits: Digits, period: Period, skew: Skew) -> Self {
        Self {
            key,
            alg,
            digits,
            period,
            skew,
        }
    }

    fn text(&self, step: u64) -> Option<(Zeroizing<[u8; 8]>, usize)> {
        let width = match self.digits {
            Digits::Six => 6,
            Digits::Eight => 8,
        };
        let mut value = hotp(&self.key, self.alg, step, self.digits)?;
        let mut text = Zeroizing::new([b'0'; 8]);
        for slot in text.iter_mut().take(width).rev() {
            *slot = b'0' + u8::try_from(value % 10).unwrap_or_default();
            value /= 10;
        }
        Some((text, width))
    }

    // every step is compared, so that the time taken does not say which one matched
    fn find(&self, code: &OtpCode, now: UnixTime, last: Option<u64>) -> Result<u64, Rejected> {
        let at = now.secs() / u64::from(self.period.0);
        let span = match self.skew {
            Skew::Exact => 0,
            Skew::One => 1,
        };
        let (mut fresh, mut stale) = (None, false);
        for step in at.saturating_sub(span)..=at.saturating_add(span) {
            let Some((text, width)) = self.text(step) else {
                continue;
            };
            let hit = text
                .get(..width)
                .is_some_and(|t| bool::from(t.ct_eq(code.0.expose())));
            match (hit, last.is_some_and(|l| step <= l)) {
                (true, true) => stale = true,
                (true, false) => fresh = fresh.or(Some(step)),
                (false, _) => {}
            }
        }
        match (fresh, stale) {
            (Some(step), _) => Ok(step),
            (None, true) => Err(Rejected::Replayed),
            (None, false) => Err(Rejected::Wrong),
        }
    }

    pub(crate) fn judge(
        &self,
        permit: &Permit,
        code: &OtpCode,
        last: Option<&Row<&TotpStep>>,
    ) -> Result<u64, Rejected> {
        self.find(code, permit.time(), last.map(|r| r.record().parts()))
    }

    pub fn verify(
        &self,
        permit: Permit,
        code: &OtpCode,
        last: Option<Row<&TotpStep>>,
        e: &mut impl Entropy,
    ) -> Result<Pending<Result<OtpMatch, Rejected>>, Error> {
        let verdict = self.judge(&permit, code, last.as_ref());
        let effect = step_effect(permit.count(e), verdict.ok(), last.as_ref())?;
        Ok(Pending::new(verdict.map(OtpMatch::new), effect))
    }

    /// Matches `code` uncounted, for an authenticator not stored yet; the effect bars the code's reuse.
    pub fn confirm(
        &self,
        code: &OtpCode,
        now: UnixTime,
        last: Option<Row<&TotpStep>>,
        e: &mut impl Entropy,
    ) -> Result<Effect, Rejected> {
        let step = self.find(code, now, last.as_ref().map(|r| r.record().parts()))?;
        let record = Record::TotpStep(TotpStep::new(step));
        Ok(match last {
            Some(row) => Effect::updated(e, Key::TotpStep, &row, record, None),
            None => Effect::created(e, Key::TotpStep, record, None),
        })
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use ident_expose::Expose as _;

    use super::{OtpAlg, OtpKey};
    use crate::ErrorKind;

    #[test]
    fn generate_draws_the_hash_size_and_export_returns_it() {
        let mut e = ident_testkit::seeded(5);
        for (alg, len) in [
            (OtpAlg::Sha1, 20),
            (OtpAlg::Sha256, 32),
            (OtpAlg::Sha512, 64),
        ] {
            let key = OtpKey::generate(alg, &mut e);
            assert_eq!(key.export().expose(), key.0.expose());
            assert_eq!(key.0.expose().len(), len);
            assert!(key.0.expose().iter().any(|b| *b != 0));
        }
    }

    #[test]
    fn key_bounds() {
        let kind = |n: usize| OtpKey::import(vec![7; n]).err().map(|e| e.kind());
        assert_eq!(kind(0), Some(ErrorKind::WeakKey));
        assert_eq!(kind(15), Some(ErrorKind::WeakKey));
        assert_eq!(kind(16), None);
        assert_eq!(kind(64), None);
        assert_eq!(kind(65), Some(ErrorKind::TooLarge));
    }
}

#[cfg(test)]
mod rfc4226 {
    use alloc::string::String;
    use ident_testkit::unhex;
    use ident_testkit::vectors::{Outcome, run};
    use serde::Deserialize;

    use super::{Digits, OtpAlg, OtpKey, hotp, truncate};

    #[derive(Deserialize)]
    struct Appendix {
        secret: String,
        counter: u64,
        digits: u8,
        expect: Out,
    }

    #[derive(Deserialize)]
    struct Out {
        out: String,
    }

    fn digits(n: u8) -> Option<Digits> {
        match n {
            6 => Some(Digits::Six),
            8 => Some(Digits::Eight),
            _ => None,
        }
    }

    fn code(secret: &str, counter: u64, n: u8) -> Option<String> {
        let key = OtpKey::import(unhex(secret)).ok()?;
        let width = usize::from(n);
        Some(alloc::format!(
            "{:0width$}",
            hotp(&key, OtpAlg::Sha1, counter, digits(n)?)?
        ))
    }

    // RFC 4226 section 5.4's worked example
    #[test]
    fn truncation_reads_the_offset_nibble() {
        let tag = [
            0x1f, 0x86, 0x98, 0x69, 0x0e, 0x02, 0xca, 0x16, 0x61, 0x85, 0x50, 0xef, 0x7f, 0x19,
            0xda, 0x8e, 0x94, 0x5b, 0x55, 0x5a,
        ];
        assert_eq!(truncate(&tag), Some(0x50ef_7f19));
        assert_eq!(truncate(&[0xf0; 4]), Some(0x70f0_f0f0));
    }

    #[test]
    fn a_short_tag_makes_no_code() {
        assert_eq!(truncate(&[]), None);
        assert_eq!(truncate(&[0, 0, 0]), None);
        assert_eq!(truncate(&[0x0f; 18]), None);
        assert_eq!(truncate(&[0x0f; 19]), Some(0x0f0f_0f0f));
    }

    #[test]
    fn appendix_d() {
        let tally = run(
            ident_testkit::vector!("rfc4226/hotp.json"),
            10,
            |c: &Appendix| {
                let got = code(&c.secret, c.counter, c.digits);
                assert_eq!(got.as_deref(), Some(c.expect.out.as_str()));
                Outcome::Checked
            },
        );
        assert_eq!(tally.checked(), tally.total());
    }
}
