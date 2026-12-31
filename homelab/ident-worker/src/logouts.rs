pub const LOGOUT_QUEUE: &str = "logout-notices";

/// As often as the platform allows.
pub const LOGOUT_RETRIES: u32 = 100;

/// How many notices one event delivers: 6 connections of one can wait at once.
pub const LOGOUT_BATCH: u32 = 5;

/// One call takes 100 messages and 256 KB.
pub(crate) const LOGOUT_SENT: usize = 50;

pub(crate) const LOGOUT_MILLIS: u32 = 10_000;

/// The seconds before a notice comes again after its event broke off:
/// with `LOGOUT_RETRIES`, longer than the day that a queue keeps one.
pub const LOGOUT_RETRY_SECS: u32 = 900;
