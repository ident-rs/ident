pub const KEYS_CRON: &str = "17 * * * *";

/// The nightly backup, and two more tries.
/// An event has 15 minutes of CPU time only where an hour or more lies between two.
pub const BACKUP_CRON: &str = "41 7,8,9 * * *";

pub const RESTORE_CRON: &str = "* * * * *";
