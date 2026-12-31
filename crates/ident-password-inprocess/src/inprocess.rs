use alloc::vec::Vec;
use core::fmt;

use ident_base::{Entropy, Row, SecretBytes};

use ident_factor::{
    Cost, ErrorKind, Held, LoginMatch, NewHash, OtpCode, Pending, Pepper, PepperId, Permit, Phc,
    Rejected, Totp, TotpStep, login_settle, password_tag,
};

use crate::Error;

const MAX_PASSWORD: usize = 4_096;

pub struct Password(SecretBytes);

impl Password {
    pub fn presented(text: &str) -> Result<Self, Error> {
        match text.len() {
            0 => Err(Error::new(ErrorKind::PasswordLength)),
            1..=MAX_PASSWORD => Ok(Self(SecretBytes::new(text.as_bytes().to_vec()))),
            _ => Err(Error::new(ErrorKind::TooLarge)),
        }
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Password").finish_non_exhaustive()
    }
}

/// The least length of a new password (NIST SP 800-63B-4 section 3.1.1.2).
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Minimum {
    /// 15 characters: the password alone authenticates.
    SingleFactor,
    /// 8 characters: every login also asks for another factor.
    MultiFactor,
}

pub struct NewPassword(Password);

impl NewPassword {
    pub fn new(text: &str, minimum: Minimum) -> Result<Self, Error> {
        if text.len() > MAX_PASSWORD {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let least = match minimum {
            Minimum::SingleFactor => 15,
            Minimum::MultiFactor => 8,
        };
        if text.chars().count() < least {
            return Err(Error::new(ErrorKind::PasswordLength));
        }
        Ok(Self(Password(SecretBytes::new(text.as_bytes().to_vec()))))
    }
}

impl fmt::Debug for NewPassword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NewPassword").finish_non_exhaustive()
    }
}

pub struct Peppers {
    current: Pepper,
    retired: Vec<Pepper>,
}

impl Peppers {
    pub fn new(current: Pepper, retired: Vec<Pepper>) -> Result<Self, Error> {
        let ids: Vec<u8> = retired.iter().map(|p| p.id().byte()).collect();
        let repeated = ids.contains(&current.id().byte())
            || ids
                .iter()
                .enumerate()
                .any(|(i, id)| ids.get(i + 1..).is_some_and(|rest| rest.contains(id)));
        if repeated {
            return Err(Error::new(ErrorKind::OutOfRange));
        }
        Ok(Self { current, retired })
    }

    pub(crate) const fn current(&self) -> &Pepper {
        &self.current
    }

    pub(crate) fn find(&self, id: PepperId) -> Option<&Pepper> {
        core::iter::once(&self.current)
            .chain(&self.retired)
            .find(|p| p.id() == id)
    }
}

impl fmt::Debug for Peppers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Peppers").finish_non_exhaustive()
    }
}

pub fn password_hash(
    password: &NewPassword,
    cost: Cost,
    peppers: &Peppers,
    e: &mut impl Entropy,
) -> Result<Phc, Error> {
    password_rehash(&password.0, cost, peppers, e)
}

/// Hashes a password again that has just matched.
pub fn password_rehash(
    password: &Password,
    cost: Cost,
    peppers: &Peppers,
    e: &mut impl Entropy,
) -> Result<Phc, Error> {
    let pepper = peppers.current();
    let new = NewHash::draw(cost, pepper.id(), e);
    let tag = password_tag(&password.0, new.recipe().salt(), cost, pepper)?;
    new.phc(&tag).map_err(Error::from)
}

pub struct Presented<'a> {
    password: &'a Password,
    code: &'a OtpCode,
}

impl<'a> Presented<'a> {
    pub const fn new(password: &'a Password, code: &'a OtpCode) -> Self {
        Self { password, code }
    }
}

pub struct Kept<'a> {
    pub phc: &'a Phc,
    pub totp: &'a Totp,
    pub last: Option<Row<&'a TotpStep>>,
}

pub fn login_verify(
    permit: Permit,
    presented: &Presented<'_>,
    kept: Kept<'_>,
    peppers: &Peppers,
    cost: Cost,
    e: &mut impl Entropy,
) -> Result<Pending<Result<LoginMatch, Rejected>>, Error> {
    let unsupported = Error::new(ErrorKind::Unsupported);
    let recipe = kept.phc.recipe().ok_or(unsupported)?;
    let pepper = peppers.find(recipe.pepper()).ok_or(unsupported)?;
    let tag = password_tag(&presented.password.0, recipe.salt(), recipe.cost(), pepper)?;
    let held = Held::new(kept.phc, kept.totp, kept.last);
    let current = peppers.current().id();
    login_settle(permit, &tag, presented.code, &held, cost, current, e).map_err(Error::from)
}
