use core::future::Future;
use core::net::{IpAddr, Ipv6Addr};

use http::Response;
use ident_accounts::{AccountId, Gate, Signal};

use crate::{Shell, problem};

const HOST_WINDOW: u32 = 60;

/// `ident-worker/workerd/deploy.mjs` repeats the numbers.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LimitName {
    Login,
    Enrol,
    Recover,
    Account,
    Device,
    Authorize,
    DeviceAuthorization,
    Token,
    EndSession,
    Health,
    Logo,
}

impl LimitName {
    pub const fn requests(self) -> u32 {
        match self {
            Self::Login => Gate::Login.coarse().requests(),
            Self::Enrol => Gate::Enrol.coarse().requests(),
            Self::Recover => Gate::Recover.coarse().requests(),
            Self::Account => Gate::Account.coarse().requests(),
            Self::Device => Gate::Device.coarse().requests(),
            Self::Authorize => 60,
            Self::DeviceAuthorization => 10,
            Self::Token => 120,
            Self::EndSession => 60,
            Self::Health => 10,
            Self::Logo => 1200,
        }
    }

    pub const fn window_secs(self) -> u32 {
        match self {
            Self::Login => Gate::Login.coarse().window().secs(),
            Self::Enrol => Gate::Enrol.coarse().window().secs(),
            Self::Recover => Gate::Recover.coarse().window().secs(),
            Self::Account => Gate::Account.coarse().window().secs(),
            Self::Device => Gate::Device.coarse().window().secs(),
            Self::Authorize
            | Self::DeviceAuthorization
            | Self::Token
            | Self::EndSession
            | Self::Health
            | Self::Logo => HOST_WINDOW,
        }
    }

    pub const fn binding(self) -> &'static str {
        match self {
            Self::Login => "LIMIT_LOGIN",
            Self::Enrol => "LIMIT_ENROL",
            Self::Recover => "LIMIT_RECOVER",
            Self::Account => "LIMIT_ACCOUNT",
            Self::Device => "LIMIT_DEVICE",
            Self::Authorize => "LIMIT_AUTHORIZE",
            Self::DeviceAuthorization => "LIMIT_DEVICE_AUTHORIZATION",
            Self::Token => "LIMIT_TOKEN",
            Self::EndSession => "LIMIT_END_SESSION",
            Self::Health => "LIMIT_HEALTH",
            Self::Logo => "LIMIT_LOGO",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LimitKey(String);

impl LimitKey {
    /// An IPv4 address, or the /64 of an IPv6 address.
    pub fn address(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(whole) => Self(whole.to_string()),
            IpAddr::V6(whole) => {
                let prefix = Ipv6Addr::from_bits(whole.to_bits() & (u128::MAX << 64));
                Self(format!("{prefix}/64"))
            }
        }
    }

    pub fn account(account: &AccountId) -> Self {
        Self(account.to_string())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Admit {
    Pass,
    Over,
    Unknown,
}

pub trait RateGate {
    fn admit(&self, limit: LimitName, key: &LimitKey) -> impl Future<Output = Admit>;
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Counter {
    LimitUnknown,
    FollowupExpired,
    FollowupUnopenable,
    FollowupUnqueued,
    FollowupUndecided,
    ClientKeyless(usize),
    ResourceKeyless(usize),
    MailRefused,
    LinkEnded,
    NoticeCapped,
    LogoutRefused,
    LogoutUnreached,
    LogoutUnopenable,
    SustainedGuessing,
    ClockFault,
    MailCapped,
    PepperMissing,
    FirstKeysFailed,
    GroupUnfollowed,
}

impl Counter {
    pub(crate) const fn of(signal: &Signal) -> Option<Self> {
        match signal {
            Signal::Backoff(..) => Some(Self::SustainedGuessing),
            Signal::ClockFault(_) => Some(Self::ClockFault),
            Signal::MailCapped => Some(Self::MailCapped),
            Signal::PepperMissing(..) => Some(Self::PepperMissing),
            _ => None,
        }
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::LimitUnknown => "limit-unknown",
            Self::FollowupExpired => "followup-expired",
            Self::FollowupUnopenable => "followup-unopenable",
            Self::FollowupUnqueued => "followup-unqueued",
            Self::FollowupUndecided => "followup-undecided",
            Self::ClientKeyless(_) => "client-keyless",
            Self::ResourceKeyless(_) => "resource-keyless",
            Self::MailRefused => "mail-refused",
            Self::LinkEnded => "link-ended",
            Self::NoticeCapped => "notice-capped",
            Self::LogoutRefused => "logout-refused",
            Self::LogoutUnreached => "logout-unreached",
            Self::LogoutUnopenable => "logout-unopenable",
            Self::SustainedGuessing => "sustained-guessing",
            Self::ClockFault => "clock-fault",
            Self::MailCapped => "mail-capped",
            Self::PepperMissing => "pepper-missing",
            Self::FirstKeysFailed => "first-keys-failed",
            Self::GroupUnfollowed => "group-unfollowed",
        }
    }
}

pub(crate) async fn over<S: Shell>(
    shell: &S,
    limit: Option<LimitName>,
) -> Option<Response<Vec<u8>>> {
    past(shell, limit?, &LimitKey::address(shell.client())).await
}

pub(crate) async fn past<S: Shell>(
    shell: &S,
    limit: LimitName,
    key: &LimitKey,
) -> Option<Response<Vec<u8>>> {
    match shell.gate().admit(limit, key).await {
        Admit::Pass => None,
        Admit::Over => Some(problem::limited(limit.window_secs())),
        Admit::Unknown => {
            shell.count(Counter::LimitUnknown);
            None
        }
    }
}
