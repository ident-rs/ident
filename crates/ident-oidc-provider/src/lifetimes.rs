use crate::credentials::MAX_MACHINE_TOKEN_SECS;
use crate::device::MAX_DEVICE_SECS;
use crate::error::{Error, ErrorKind};

/// RFC 6749 4.1.2.
pub const MAX_CODE_SECS: u64 = 600;
pub const MAX_TOKEN_SECS: u64 = 86_400;
pub const MAX_TICKET_SECS: u64 = 3_600;
pub const MAX_REFRESH_SECS: u64 = 31_536_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifetimes {
    code: u64,
    access_token: u64,
    id_token: u64,
    ticket: u64,
    refresh: u64,
    machine_token: u64,
    device_code: u64,
}

impl Lifetimes {
    pub const fn builder() -> LifetimesBuilder {
        LifetimesBuilder {
            code: None,
            access_token: None,
            id_token: None,
            ticket: None,
            refresh: None,
            machine_token: None,
            device_code: None,
        }
    }

    pub const fn code(&self) -> u64 {
        self.code
    }

    pub const fn access_token(&self) -> u64 {
        self.access_token
    }

    pub const fn id_token(&self) -> u64 {
        self.id_token
    }

    pub const fn ticket(&self) -> u64 {
        self.ticket
    }

    pub const fn refresh(&self) -> u64 {
        self.refresh
    }

    pub const fn machine_token(&self) -> u64 {
        self.machine_token
    }

    pub const fn device_code(&self) -> u64 {
        self.device_code
    }
}

#[derive(Clone, Copy, Debug)]
pub struct LifetimesBuilder {
    code: Option<u64>,
    access_token: Option<u64>,
    id_token: Option<u64>,
    ticket: Option<u64>,
    refresh: Option<u64>,
    machine_token: Option<u64>,
    device_code: Option<u64>,
}

impl LifetimesBuilder {
    #[must_use]
    pub const fn code(mut self, secs: u64) -> Self {
        self.code = Some(secs);
        self
    }

    #[must_use]
    pub const fn access_token(mut self, secs: u64) -> Self {
        self.access_token = Some(secs);
        self
    }

    #[must_use]
    pub const fn id_token(mut self, secs: u64) -> Self {
        self.id_token = Some(secs);
        self
    }

    #[must_use]
    pub const fn ticket(mut self, secs: u64) -> Self {
        self.ticket = Some(secs);
        self
    }

    /// Of a refresh token family, from its first token on.
    #[must_use]
    pub const fn refresh(mut self, secs: u64) -> Self {
        self.refresh = Some(secs);
        self
    }

    #[must_use]
    pub const fn machine_token(mut self, secs: u64) -> Self {
        self.machine_token = Some(secs);
        self
    }

    #[must_use]
    pub const fn device_code(mut self, secs: u64) -> Self {
        self.device_code = Some(secs);
        self
    }

    pub fn build(self) -> Result<Lifetimes, Error> {
        Ok(Lifetimes {
            code: bounded(self.code, MAX_CODE_SECS)?,
            access_token: bounded(self.access_token, MAX_TOKEN_SECS)?,
            id_token: bounded(self.id_token, MAX_TOKEN_SECS)?,
            ticket: bounded(self.ticket, MAX_TICKET_SECS)?,
            refresh: bounded(self.refresh, MAX_REFRESH_SECS)?,
            machine_token: bounded(self.machine_token, MAX_MACHINE_TOKEN_SECS)?,
            device_code: bounded(self.device_code, MAX_DEVICE_SECS)?,
        })
    }
}

fn bounded(secs: Option<u64>, max: u64) -> Result<u64, Error> {
    match secs {
        None => Err(Error::new(ErrorKind::Missing)),
        Some(0) => Err(Error::new(ErrorKind::Malformed)),
        Some(s) if s > max => Err(Error::new(ErrorKind::TooLarge)),
        Some(s) => Ok(s),
    }
}
