mod account;
mod admin;
mod audit;
mod bounds;
mod bridge;
mod browsers;
mod config;
mod due;
mod enrol;
mod error;
mod limits;
mod names;
mod passkey;
mod password;
mod recovery;
mod restore;
#[cfg(test)]
mod rig;
mod seal;
mod session;
mod step;
mod store;
mod token;
mod untold;

pub use account::{AccountView, Claims, EmailProof, PairState, PasskeyInfo, SubjectView};
pub use admin::{
    Administrator, Delivery, Invited, Invitee, Membership, Regroup, Regrouped, Roster, RosterPage,
};
pub use audit::{AdminAction, ApplicationAction, AuditCursor, AuditEntry, AuditEvent, AuditPage};
pub use bounds::{SessionBounds, SessionBoundsBuilder};
pub use config::{Config, Core, KeyVersion, PepperVersion, Secrets, ServiceName};
pub use due::{Due, Looked};
pub use enrol::{Before, Cause, Enrolled, Enrolling, Enrolment, Founder, Older, PasskeyOffer};
pub use error::{Error, ErrorKind, Refusal};
pub use limits::{Coarse, Gate, Window};
pub use names::{
    AccountId, BrowserName, CredentialLabel, Email, FullName, Group, Groups, Identifier, Relying,
    Role, SessionId, Standing, Username,
};
pub use passkey::PasskeyChallenge;
pub use password::{HashReply, HashRequest, PairForm, PasswordChoice, Resealed, TotpOffer};
pub use recovery::Accepted;
pub use restore::{CopiedAdmin, CopyError, Restored, RestoredRow, StoreCopy};
pub use session::{
    Acr, Amr, AuthnContext, Epoch, Freshness, LoggedIn, Method, Opener, Session, SessionInfo, Visit,
};
pub use step::{
    BreachRange, BreachReply, Commit, Fetch, Followup, HashWait, Load, Mail, MailTemplate, Outcome,
    Signal, Step,
};
pub use store::{Domain, Key, Record};
pub use token::{BrowserToken, EnrolToken, LinkToken, SessionToken, SetupToken};
pub use untold::Untold;

pub const SESSION_COOKIE: &str = "__Host-ident";
/// The browser cookie, which a host sets before any ceremony.
pub const BROWSER_COOKIE: &str = "__Host-ident-browser";
pub const ENROL_COOKIE: &str = "__Host-ident-enrol";

/// A session's life from its login (30 days), where the deployment sets none.
pub const SESSION_ABSOLUTE_SECS: u64 = 2_592_000;
/// A session's life from its last use (7 days), where the deployment sets none.
pub const SESSION_IDLE_SECS: u64 = 604_800;
pub const SESSION_MIN_SECS: u64 = 7_200;
pub const SESSION_MAX_SECS: u64 = 31_536_000;
/// The age at which a visit rewrites a session's last-seen time.
pub const SESSION_TOUCH_SECS: u64 = 3_600;
pub const FRESH_SECS: u64 = ident_oidc_provider::MAX_LOGIN_AGE_SECS;
pub const INVITE_SECS: u64 = 604_800;
pub const ADMIN_LINK_SECS: u64 = 86_400;
pub const EMAIL_LINK_SECS: u64 = 900;
pub const DEVICE_LINK_SECS: u64 = 900;
pub const ENROL_SECS: u64 = 900;
pub const AUDIT_SECS: u64 = 31_536_000;

pub const RECOVERY_CODES: u8 = 10;
pub const PASSWORD_MIN: usize = 12;
pub const PASSWORD_MAX: usize = 128;
/// The Argon2id memory in KiB; with the passes and lanes, the second set of RFC 9106 section 4.
pub const ARGON2_MEMORY_KIB: u32 = 65_536;
pub const ARGON2_PASSES: u32 = 3;
pub const ARGON2_LANES: u32 = 4;

pub const THROTTLE_FREE: u32 = 5;
/// The first wait; each further wrong attempt doubles it.
pub const THROTTLE_FIRST_SECS: u64 = 60;
pub const THROTTLE_CAP_SECS: u64 = 3_600;

pub const MAX_SESSIONS: usize = 32;
pub const MAX_BROWSERS: usize = 32;
pub const MAX_PASSKEYS: usize = 16;
pub const MAX_GROUPS: usize = ident_oidc_provider::MAX_GROUPS;
pub const ROSTER_PAGE: usize = 64;
pub const DUE_PAGE: usize = 64;
pub const SWEEP: usize = 64;
pub const LAST_DAY_NOTICE_SECS: u64 = 604_800;
/// How long after the end of an account a sweep hands it on, so that nothing begun before it is
/// still under way.
pub const LAST_DAY_SETTLE_SECS: u64 = 300;
pub const AUDIT_PAGE: usize = 64;
pub const MAX_KEY: usize = 1_100;
pub const MAX_RECORD: usize = 16_384;

pub const RECOVERY_MAIL_PER_DAY: u32 = 3;
pub const NEW_BROWSER_MAIL_PER_DAY: u32 = 5;
/// The mails with a link that the deployment sends in a day.
pub const MAIL_PER_DAY: u32 = 100;
pub const NOTICE_PER_DAY: u32 = 100;
