/// The operations that share one limit, which the host enforces before it calls them.
#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Gate {
    /// `passkey_start`, `login_passkey`, `login_pair` and both step-ups.
    Login,
    /// `setup`, `redeem` and every `enrol_` operation.
    Enrol,
    /// `recover_with_code` and `recover_by_email`.
    Recover,
    /// Every operation that takes a session, but the provider's user-code entry.
    Account,
    /// The provider's user-code entry, counted by account; every other class counts by address.
    Device,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coarse {
    requests: u32,
    window: Window,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Window {
    Sixty,
}

impl Gate {
    pub const fn coarse(self) -> Coarse {
        match self {
            // a household joins on one evening from one address
            Self::Login => Coarse::per_minute(30),
            Self::Enrol => Coarse::per_minute(30),
            Self::Recover => Coarse::per_minute(5),
            Self::Device => Coarse::per_minute(5),
            Self::Account => Coarse::per_minute(120),
        }
    }
}

impl Coarse {
    const fn per_minute(requests: u32) -> Self {
        Self {
            requests,
            window: Window::Sixty,
        }
    }

    pub const fn requests(self) -> u32 {
        self.requests
    }

    pub const fn window(self) -> Window {
        self.window
    }
}

impl Window {
    pub const fn secs(self) -> u32 {
        match self {
            Self::Sixty => 60,
        }
    }
}
