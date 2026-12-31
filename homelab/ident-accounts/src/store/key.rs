use ident_base::{Codec, Digest, Scope, StoreKey};
use sha2::{Digest as _, Sha256};

use super::bytes::{In, Out, corrupt, credential_id};
use super::{Domain, tag};
use crate::MAX_KEY;
use crate::error::{Error, ErrorKind};
use crate::names::{AccountId, Email, Username};

/// A key that holds an `AccountId` is of that account's partition.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Key {
    Identity(AccountId),
    Session(AccountId, Digest),
    /// The account's live sessions, the authority over their rows.
    Sessions(AccountId),
    Enrolment(AccountId, Digest),
    Link(AccountId, Digest),
    /// The newest link that an admin or the operator made for the account.
    AdminLink(AccountId),
    /// The newest link for another device.
    DeviceLink(AccountId),
    /// The account's passkeys, the authority over their reservations.
    PasskeysOf(AccountId),
    Pair(AccountId),
    Codes(AccountId),
    Factor(AccountId, ident_factor::Key),
    MailGate(AccountId),
    Browsers(AccountId),
    AuditHead(AccountId),
    Audit(AccountId, u64),
    Passkey(ident_webauthn_rp::Key),
    Email(Digest),
    /// The account of a username, or its retirement, by the digest of the name.
    Username(Digest),
    Founded,
    Roster(u32),
    /// The mails with a link of a day.
    MailDay(u32),
    NoticeDay(u32),
    /// The claims that an account has still to make or to free.
    Loose(AccountId),
    /// The active admins on their way out.
    Withdrawn,
    Due(u32),
    /// The end that was last told of.
    Told(AccountId),
    /// What the applications are still to be told of.
    Untold(AccountId),
}

pub(crate) fn username_key(name: &Username) -> Key {
    Key::Username(username_digest(name))
}

pub(crate) fn username_digest(name: &Username) -> Digest {
    Digest::from_bytes(Sha256::digest(name.as_str().as_bytes()).into())
}

pub(crate) fn email_key(email: &Email) -> Key {
    Key::Email(email_digest(email))
}

pub(crate) fn email_digest(email: &Email) -> Digest {
    Digest::from_bytes(Sha256::digest(email.folded().as_bytes()).into())
}

impl StoreKey for Key {
    fn scope(&self) -> Scope {
        match self {
            Self::Passkey(_)
            | Self::Email(_)
            | Self::Username(_)
            | Self::Founded
            | Self::Roster(_)
            | Self::Withdrawn
            | Self::Due(_)
            | Self::MailDay(_)
            | Self::NoticeDay(_) => Scope::Global,
            Self::Identity(_)
            | Self::Session(..)
            | Self::Sessions(_)
            | Self::Enrolment(..)
            | Self::Link(..)
            | Self::AdminLink(_)
            | Self::DeviceLink(_)
            | Self::PasskeysOf(_)
            | Self::Pair(_)
            | Self::Codes(_)
            | Self::Factor(..)
            | Self::MailGate(_)
            | Self::AuditHead(_)
            | Self::Loose(_)
            | Self::Browsers(_)
            | Self::Told(_)
            | Self::Untold(_)
            | Self::Audit(..) => Scope::Subject,
        }
    }
}

impl Key {
    /// Whether a backup holds the row. What has ended must not come back with one.
    pub const fn lasting(&self) -> bool {
        match self {
            Self::Identity(_)
            | Self::PasskeysOf(_)
            | Self::Pair(_)
            | Self::Codes(_)
            | Self::AuditHead(_)
            | Self::Audit(..)
            | Self::Email(_)
            | Self::Username(_)
            | Self::Founded
            | Self::Roster(_)
            | Self::Loose(_)
            | Self::Withdrawn
            | Self::Due(_)
            | Self::Told(_)
            | Self::Untold(_) => true,
            Self::Factor(_, key) => key.lasting(),
            Self::Passkey(key) => key.lasting(),
            Self::Session(..)
            | Self::Sessions(_)
            | Self::Enrolment(..)
            | Self::Link(..)
            | Self::AdminLink(_)
            | Self::DeviceLink(_)
            | Self::Browsers(_)
            | Self::MailGate(_)
            | Self::MailDay(_)
            | Self::NoticeDay(_) => false,
        }
    }

    pub fn domain(&self) -> Domain {
        match self {
            Self::Identity(a)
            | Self::Session(a, _)
            | Self::Sessions(a)
            | Self::Enrolment(a, _)
            | Self::Link(a, _)
            | Self::AdminLink(a)
            | Self::DeviceLink(a)
            | Self::PasskeysOf(a)
            | Self::Pair(a)
            | Self::Codes(a)
            | Self::Factor(a, _)
            | Self::MailGate(a)
            | Self::AuditHead(a)
            | Self::Loose(a)
            | Self::Browsers(a)
            | Self::Told(a)
            | Self::Untold(a)
            | Self::Audit(a, _) => Domain::Account(a.clone()),
            Self::Passkey(_) => Domain::Passkeys,
            Self::Email(_)
            | Self::Username(_)
            | Self::Founded
            | Self::Roster(_)
            | Self::Withdrawn
            | Self::Due(_) => Domain::Directory,
            Self::MailDay(_) | Self::NoticeDay(_) => Domain::Provider,
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new();
        match self {
            Self::Identity(a) => {
                out.u8(tag::IDENTITY);
                out.account(a);
            }
            Self::Session(a, d) => {
                out.u8(tag::SESSION);
                out.account(a);
                out.digest(d);
            }
            Self::Sessions(a) => {
                out.u8(tag::SESSIONS);
                out.account(a);
            }
            Self::Enrolment(a, d) => {
                out.u8(tag::ENROLMENT);
                out.account(a);
                out.digest(d);
            }
            Self::Link(a, d) => {
                out.u8(tag::LINK);
                out.account(a);
                out.digest(d);
            }
            Self::AdminLink(a) => {
                out.u8(tag::ADMIN_LINK);
                out.account(a);
            }
            Self::DeviceLink(a) => {
                out.u8(tag::DEVICE_LINK);
                out.account(a);
            }
            Self::PasskeysOf(a) => {
                out.u8(tag::PASSKEYS_OF);
                out.account(a);
            }
            Self::Pair(a) => {
                out.u8(tag::PAIR);
                out.account(a);
            }
            Self::Codes(a) => {
                out.u8(tag::CODES);
                out.account(a);
            }
            Self::Factor(a, k) => {
                out.u8(tag::FACTOR);
                out.account(a);
                match k {
                    ident_factor::Key::Attempts => out.u8(0),
                    ident_factor::Key::TotpStep => out.u8(1),
                    ident_factor::Key::Recovery(d) => {
                        out.u8(2);
                        out.digest(d);
                    }
                    _ => {}
                }
            }
            Self::MailGate(a) => {
                out.u8(tag::MAIL_GATE);
                out.account(a);
            }
            Self::AuditHead(a) => {
                out.u8(tag::AUDIT_HEAD);
                out.account(a);
            }
            Self::Audit(a, n) => {
                out.u8(tag::AUDIT);
                out.account(a);
                out.u64(*n);
            }
            Self::Passkey(k) => {
                out.u8(tag::PASSKEY);
                match k {
                    ident_webauthn_rp::Key::Ceremony(d) => {
                        out.u8(0);
                        out.digest(d);
                    }
                    ident_webauthn_rp::Key::Credential(id) => {
                        out.u8(1);
                        out.bytes(id.as_bytes());
                    }
                    _ => {}
                }
            }
            Self::Email(d) => {
                out.u8(tag::EMAIL);
                out.digest(d);
            }
            Self::Username(d) => {
                out.u8(tag::USERNAME);
                out.digest(d);
            }
            Self::Founded => out.u8(tag::FOUNDED),
            Self::Roster(n) => {
                out.u8(tag::ROSTER);
                out.u32(*n);
            }
            Self::Loose(a) => {
                out.u8(tag::LOOSE);
                out.account(a);
            }
            Self::Withdrawn => out.u8(tag::WITHDRAWN),
            Self::MailDay(n) => {
                out.u8(tag::MAIL_DAY);
                out.u32(*n);
            }
            Self::NoticeDay(n) => {
                out.u8(tag::NOTICE_DAY);
                out.u32(*n);
            }
            Self::Browsers(a) => {
                out.u8(tag::BROWSERS);
                out.account(a);
            }
            Self::Due(n) => {
                out.u8(tag::DUE);
                out.u32(*n);
            }
            Self::Told(a) => {
                out.u8(tag::TOLD);
                out.account(a);
            }
            Self::Untold(a) => {
                out.u8(tag::UNTOLD);
                out.account(a);
            }
        }
        out.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_KEY {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut i = In(bytes);
        let key = match i.u8()? {
            tag::IDENTITY => Self::Identity(i.account()?),
            tag::SESSION => Self::Session(i.account()?, i.digest()?),
            tag::SESSIONS => Self::Sessions(i.account()?),
            tag::ENROLMENT => Self::Enrolment(i.account()?, i.digest()?),
            tag::LINK => Self::Link(i.account()?, i.digest()?),
            tag::ADMIN_LINK => Self::AdminLink(i.account()?),
            tag::DEVICE_LINK => Self::DeviceLink(i.account()?),
            tag::PASSKEYS_OF => Self::PasskeysOf(i.account()?),
            tag::PAIR => Self::Pair(i.account()?),
            tag::CODES => Self::Codes(i.account()?),
            tag::FACTOR => {
                let account = i.account()?;
                let key = match i.u8()? {
                    0 => ident_factor::Key::Attempts,
                    1 => ident_factor::Key::TotpStep,
                    2 => ident_factor::Key::Recovery(i.digest()?),
                    _ => return Err(corrupt()),
                };
                Self::Factor(account, key)
            }
            tag::MAIL_GATE => Self::MailGate(i.account()?),
            tag::AUDIT_HEAD => Self::AuditHead(i.account()?),
            tag::AUDIT => Self::Audit(i.account()?, i.u64()?),
            tag::PASSKEY => Self::Passkey(match i.u8()? {
                0 => ident_webauthn_rp::Key::Ceremony(i.digest()?),
                1 => ident_webauthn_rp::Key::Credential(credential_id(i.bytes()?)?),
                _ => return Err(corrupt()),
            }),
            tag::EMAIL => Self::Email(i.digest()?),
            tag::USERNAME => Self::Username(i.digest()?),
            tag::FOUNDED => Self::Founded,
            tag::ROSTER => Self::Roster(i.u32()?),
            tag::MAIL_DAY => Self::MailDay(i.u32()?),
            tag::LOOSE => Self::Loose(i.account()?),
            tag::WITHDRAWN => Self::Withdrawn,
            tag::NOTICE_DAY => Self::NoticeDay(i.u32()?),
            tag::BROWSERS => Self::Browsers(i.account()?),
            tag::DUE => Self::Due(i.u32()?),
            tag::TOLD => Self::Told(i.account()?),
            tag::UNTOLD => Self::Untold(i.account()?),
            _ => return Err(corrupt()),
        };
        i.done()?;
        Ok(key)
    }
}

impl Codec for Key {
    fn encode(&self) -> Vec<u8> {
        Self::encode(self)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode(bytes).ok()
    }
}
