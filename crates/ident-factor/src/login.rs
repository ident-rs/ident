use crate::otp::step_effect;
use crate::password::{Checked, compare};
use crate::verdict::spent;
use crate::{
    Cost, Error, OtpCode, OtpMatch, PasswordMatch, Pending, PepperId, Permit, Phc, Rejected, Totp,
    TotpStep,
};
use ident_base::{Entropy, Row, Secret};

pub struct Held<'a> {
    phc: &'a Phc,
    totp: &'a Totp,
    last: Option<Row<&'a TotpStep>>,
}

impl<'a> Held<'a> {
    pub const fn new(phc: &'a Phc, totp: &'a Totp, last: Option<Row<&'a TotpStep>>) -> Self {
        Self { phc, totp, last }
    }
}

pub struct LoginMatch {
    password: PasswordMatch,
    otp: OtpMatch,
}

impl LoginMatch {
    pub const fn password(&self) -> &PasswordMatch {
        &self.password
    }

    pub const fn otp(&self) -> &OtpMatch {
        &self.otp
    }
}

pub fn login_settle(
    permit: Permit,
    tag: &Secret<32>,
    code: &OtpCode,
    held: &Held<'_>,
    cost: Cost,
    current: PepperId,
    e: &mut impl Entropy,
) -> Result<Pending<Result<LoginMatch, Rejected>>, Error> {
    decide(permit, compare(tag, held.phc, cost, current), code, held, e)
}

fn decide(
    permit: Permit,
    checked: Checked,
    code: &OtpCode,
    held: &Held<'_>,
    e: &mut impl Entropy,
) -> Result<Pending<Result<LoginMatch, Rejected>>, Error> {
    // always checked: the time taken must not say that the password was wrong
    let step = held.totp.judge(&permit, code, held.last.as_ref());
    let accepted = spent(checked.matched(), step.ok());
    let effect = step_effect(permit.count(e), accepted, held.last.as_ref())?;
    let verdict = match (checked.into_match(), accepted) {
        (Some(password), Some(step)) => Ok(LoginMatch {
            password,
            otp: OtpMatch::new(step),
        }),
        _ => Err(Rejected::Wrong),
    };
    Ok(Pending::new(verdict, effect))
}
