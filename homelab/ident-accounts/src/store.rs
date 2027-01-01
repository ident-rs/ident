mod bytes;
mod key;
mod row;

use ident_base::Codec;

use crate::account::EmailProof;
use crate::audit::{AdminAction, ApplicationAction, AuditEvent};
use crate::enrol::Cause;
use crate::error::{Error, ErrorKind};
use crate::names::{
    AccountId, BrowserName, CredentialLabel, Email, FullName, Groups, Relying, Role, Standing,
    Username,
};
use crate::session::{Method, Opener};
use crate::{
    DUE_PAGE, MAX_BROWSERS, MAX_GROUPS, MAX_PASSKEYS, MAX_RECORD, MAX_SESSIONS, RECOVERY_CODES,
    ROSTER_PAGE,
};
use bytes::{In, Out, corrupt, credential_id, field};

pub use key::Key;
pub(crate) use key::{email_digest, email_key, username_digest, username_key};
pub(crate) use row::{
    AuditRow, BrowserEntry, BrowsersRow, Candidate, CodesRow, DeviceLinkRow, EnrolmentRow, Hold,
    Identity, LinkRow, LooseRow, Made, MailGateRow, PairRow, PasskeyEntry, Row, SessionEntry,
    SessionRow, Stand, ToldRow, UntoldRow,
};

const RECORD_VERSION: u8 = 1;
const MAX_SEALED: usize = 128;

mod tag {
    pub(super) const IDENTITY: u8 = 1;
    pub(super) const SESSION: u8 = 2;
    pub(super) const SESSIONS: u8 = 3;
    pub(super) const ENROLMENT: u8 = 4;
    pub(super) const LINK: u8 = 5;
    pub(super) const PASSKEYS_OF: u8 = 6;
    pub(super) const PAIR: u8 = 7;
    pub(super) const CODES: u8 = 8;
    pub(super) const FACTOR: u8 = 9;
    pub(super) const MAIL_GATE: u8 = 10;
    pub(super) const AUDIT_HEAD: u8 = 11;
    pub(super) const AUDIT: u8 = 12;
    pub(super) const PASSKEY: u8 = 13;
    pub(super) const EMAIL: u8 = 14;
    pub(super) const USERNAME: u8 = 15;
    pub(super) const FOUNDED: u8 = 16;
    pub(super) const ROSTER: u8 = 17;
    pub(super) const MAIL_DAY: u8 = 18;
    pub(super) const LOOSE: u8 = 19;
    pub(super) const WITHDRAWN: u8 = 20;
    pub(super) const ADMIN_LINK: u8 = 21;
    pub(super) const NOTICE_DAY: u8 = 22;
    pub(super) const BROWSERS: u8 = 23;
    pub(super) const DUE: u8 = 24;
    pub(super) const TOLD: u8 = 25;
    pub(super) const UNTOLD: u8 = 26;
    pub(super) const DEVICE_LINK: u8 = 27;
}

/// The rows one effect may hold together.
#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Domain {
    Account(AccountId),
    Passkeys,
    Directory,
    /// The provider's rows, and the mails of a day.
    Provider,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record(Row);

const fn hold_tag(hold: Hold) -> u8 {
    match hold {
        Hold::Invited => 0,
        Hold::Moved => 1,
        Hold::Deleted => 2,
        Hold::Moving => 3,
    }
}

const fn hold_of(tag: u8) -> Result<Hold, Error> {
    match tag {
        0 => Ok(Hold::Invited),
        1 => Ok(Hold::Moved),
        2 => Ok(Hold::Deleted),
        3 => Ok(Hold::Moving),
        _ => Err(corrupt()),
    }
}

const MADE: u8 = 0x80;
const MAILED: u8 = 0x80;
const MAILED_INVITE: u8 = cause_tag(Cause::Invite) | MAILED;
const MAX_LOOSE: usize = 2;
pub(crate) const MAX_WITHDRAWN: usize = 64;

const fn cause_tag(cause: Cause) -> u8 {
    match cause {
        Cause::Setup => 0,
        Cause::Invite => 1,
        Cause::RecoveryCode => 2,
        Cause::AdminLink => 3,
        Cause::EmailLink => 4,
        Cause::Session => 5,
        Cause::Device => 6,
    }
}

const fn cause_of(tag: u8) -> Result<Cause, Error> {
    match tag {
        0 => Ok(Cause::Setup),
        1 => Ok(Cause::Invite),
        2 => Ok(Cause::RecoveryCode),
        3 => Ok(Cause::AdminLink),
        4 => Ok(Cause::EmailLink),
        5 => Ok(Cause::Session),
        6 => Ok(Cause::Device),
        _ => Err(corrupt()),
    }
}

const fn method_tag(method: Method) -> u8 {
    match method {
        Method::Passkey => 0,
        Method::PasswordTotp => 1,
    }
}

const fn method_of(tag: u8) -> Result<Method, Error> {
    match tag {
        0 => Ok(Method::Passkey),
        1 => Ok(Method::PasswordTotp),
        _ => Err(corrupt()),
    }
}

const fn role_tag(role: Role) -> u8 {
    match role {
        Role::Member => 0,
        Role::Admin => 1,
    }
}

const fn role_of(tag: u8) -> Result<Role, Error> {
    match tag {
        0 => Ok(Role::Member),
        1 => Ok(Role::Admin),
        _ => Err(corrupt()),
    }
}

const fn standing_tag(standing: Standing) -> u8 {
    match standing {
        Standing::Pending => 0,
        Standing::Active => 1,
        // `Ended` is read off the clock and never kept.
        Standing::Disabled | Standing::Ended => 2,
        Standing::Held => 3,
    }
}

const fn standing_of(tag: u8) -> Result<Standing, Error> {
    match tag {
        0 => Ok(Standing::Pending),
        1 => Ok(Standing::Active),
        2 => Ok(Standing::Disabled),
        3 => Ok(Standing::Held),
        _ => Err(corrupt()),
    }
}

const fn proof_tag(proof: EmailProof) -> u8 {
    match proof {
        EmailProof::Verified => 0,
        EmailProof::Unverified => 1,
        EmailProof::Vouched => 2,
    }
}

const fn proof_of(tag: u8) -> Result<EmailProof, Error> {
    match tag {
        0 => Ok(EmailProof::Verified),
        1 => Ok(EmailProof::Unverified),
        2 => Ok(EmailProof::Vouched),
        _ => Err(corrupt()),
    }
}

const fn action_tag(action: AdminAction) -> u8 {
    match action {
        AdminAction::Invited => 0,
        AdminAction::AdminLinkIssued => 1,
        AdminAction::Disabled => 2,
        AdminAction::Enabled => 3,
        AdminAction::Deleted => 4,
        AdminAction::GroupsChanged => 5,
        AdminAction::EmailChanged => 6,
        AdminAction::SessionsRevoked => 7,
        AdminAction::EndChanged => 8,
        AdminAction::NameChanged => 9,
        AdminAction::EmailVouched => 10,
        AdminAction::Opened => 11,
    }
}

const fn action_of(tag: u8) -> Result<AdminAction, Error> {
    match tag {
        0 => Ok(AdminAction::Invited),
        1 => Ok(AdminAction::AdminLinkIssued),
        2 => Ok(AdminAction::Disabled),
        3 => Ok(AdminAction::Enabled),
        4 => Ok(AdminAction::Deleted),
        5 => Ok(AdminAction::GroupsChanged),
        6 => Ok(AdminAction::EmailChanged),
        7 => Ok(AdminAction::SessionsRevoked),
        8 => Ok(AdminAction::EndChanged),
        9 => Ok(AdminAction::NameChanged),
        10 => Ok(AdminAction::EmailVouched),
        11 => Ok(AdminAction::Opened),
        _ => Err(corrupt()),
    }
}

const ACTED: u8 = 24;

fn put_event(out: &mut Out, event: &AuditEvent) {
    let plain = match event {
        AuditEvent::LoggedIn => 0,
        AuditEvent::LoginRefused => 1,
        AuditEvent::SteppedUp => 2,
        AuditEvent::LoggedOut => 3,
        AuditEvent::SessionRevoked => 4,
        AuditEvent::SessionsRevoked => 5,
        AuditEvent::Invited => 6,
        AuditEvent::Founded => 7,
        AuditEvent::PasskeyAdded => 8,
        AuditEvent::PasskeyRenamed => 9,
        AuditEvent::PasskeyRemoved => 10,
        AuditEvent::PairSet => 11,
        AuditEvent::PairRemoved => 12,
        AuditEvent::CodesRenewed => 13,
        AuditEvent::RecoveryCodeUsed => 14,
        AuditEvent::RecoveryMailed => 15,
        AuditEvent::AdminLinkIssued => 16,
        AuditEvent::Recovered => 17,
        AuditEvent::EmailChanged => 18,
        AuditEvent::GroupsChanged => 19,
        AuditEvent::Disabled => 20,
        AuditEvent::Enabled => 21,
        AuditEvent::Deleted => 22,
        AuditEvent::Witnessed => 23,
        AuditEvent::EndChanged => 25,
        AuditEvent::ServicesChanged => 26,
        AuditEvent::NameChanged => 27,
        AuditEvent::EmailVouched => 28,
        AuditEvent::Opened => 29,
        AuditEvent::AllOpened => 30,
        AuditEvent::Application(ApplicationAction::Added) => 31,
        AuditEvent::Application(ApplicationAction::Changed) => 32,
        AuditEvent::Application(ApplicationAction::SecretRenewed) => 33,
        AuditEvent::Application(ApplicationAction::Removed) => 34,
        AuditEvent::DeviceLinkIssued => 35,
        AuditEvent::Acted { target, action } => {
            out.u8(ACTED);
            out.account(target);
            out.u8(action_tag(*action));
            return;
        }
    };
    out.u8(plain);
}

fn get_event(i: &mut In<'_>) -> Result<AuditEvent, Error> {
    Ok(match i.u8()? {
        0 => AuditEvent::LoggedIn,
        1 => AuditEvent::LoginRefused,
        2 => AuditEvent::SteppedUp,
        3 => AuditEvent::LoggedOut,
        4 => AuditEvent::SessionRevoked,
        5 => AuditEvent::SessionsRevoked,
        6 => AuditEvent::Invited,
        7 => AuditEvent::Founded,
        8 => AuditEvent::PasskeyAdded,
        9 => AuditEvent::PasskeyRenamed,
        10 => AuditEvent::PasskeyRemoved,
        11 => AuditEvent::PairSet,
        12 => AuditEvent::PairRemoved,
        13 => AuditEvent::CodesRenewed,
        14 => AuditEvent::RecoveryCodeUsed,
        15 => AuditEvent::RecoveryMailed,
        16 => AuditEvent::AdminLinkIssued,
        17 => AuditEvent::Recovered,
        18 => AuditEvent::EmailChanged,
        19 => AuditEvent::GroupsChanged,
        20 => AuditEvent::Disabled,
        21 => AuditEvent::Enabled,
        22 => AuditEvent::Deleted,
        23 => AuditEvent::Witnessed,
        ACTED => AuditEvent::Acted {
            target: i.account()?,
            action: action_of(i.u8()?)?,
        },
        25 => AuditEvent::EndChanged,
        26 => AuditEvent::ServicesChanged,
        27 => AuditEvent::NameChanged,
        28 => AuditEvent::EmailVouched,
        29 => AuditEvent::Opened,
        30 => AuditEvent::AllOpened,
        31 => AuditEvent::Application(ApplicationAction::Added),
        32 => AuditEvent::Application(ApplicationAction::Changed),
        33 => AuditEvent::Application(ApplicationAction::SecretRenewed),
        34 => AuditEvent::Application(ApplicationAction::Removed),
        35 => AuditEvent::DeviceLinkIssued,
        _ => return Err(corrupt()),
    })
}

fn made(i: &mut In<'_>) -> Result<Made, Error> {
    Ok(Made {
        opener: i
            .opt(|i| credential_id(i.bytes()?))?
            .map_or(Opener::Pair, Opener::Passkey),
        browser: i.opt(|i| field(BrowserName::parse(i.str()?)))?,
    })
}

fn candidate(i: &mut In<'_>) -> Result<Candidate, Error> {
    let hash = i.str()?;
    field(ident_factor::Phc::parse(hash))?;
    let seal_version = i.u32()?;
    let sealed = i.bytes()?;
    if sealed.len() > MAX_SEALED {
        return Err(corrupt());
    }
    Ok(Candidate {
        hash: hash.to_owned(),
        seal_version,
        sealed: sealed.to_vec(),
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SealedIn {
    Enrolment,
    Pair,
}

impl SealedIn {
    pub(crate) const fn tag(self) -> u8 {
        match self {
            Self::Enrolment => tag::ENROLMENT,
            Self::Pair => tag::PAIR,
        }
    }
}

impl Row {
    pub(crate) const fn tag(&self) -> u8 {
        match self {
            Self::Identity(_) => tag::IDENTITY,
            Self::Session(_) => tag::SESSION,
            Self::Sessions(_) => tag::SESSIONS,
            Self::Enrolment(_) => tag::ENROLMENT,
            Self::Link(_) => tag::LINK,
            Self::AdminLink(_) => tag::ADMIN_LINK,
            Self::DeviceLink(_) => tag::DEVICE_LINK,
            Self::PasskeysOf(_) => tag::PASSKEYS_OF,
            Self::Pair(_) => tag::PAIR,
            Self::Codes(_) => tag::CODES,
            Self::Factor(_) => tag::FACTOR,
            Self::MailGate(_) => tag::MAIL_GATE,
            Self::AuditHead(_) => tag::AUDIT_HEAD,
            Self::Audit(_) => tag::AUDIT,
            Self::Passkey(_) => tag::PASSKEY,
            Self::Email(_) => tag::EMAIL,
            Self::Username(_) => tag::USERNAME,
            Self::Founded(_) => tag::FOUNDED,
            Self::Roster(_) => tag::ROSTER,
            Self::MailDay(_) => tag::MAIL_DAY,
            Self::Loose(_) => tag::LOOSE,
            Self::Withdrawn(_) => tag::WITHDRAWN,
            Self::Browsers(_) => tag::BROWSERS,
            Self::Due(_) => tag::DUE,
            Self::Told(_) => tag::TOLD,
            Self::Untold(_) => tag::UNTOLD,
        }
    }

    fn put(&self, out: &mut Out) {
        match self {
            Self::Identity(r) => {
                out.str(r.username.as_str());
                out.str(r.email.as_str());
                out.str(r.name.as_str());
                let groups: Vec<_> = r.groups.iter().collect();
                out.list(&groups, |o, g| o.str(g.as_str()));
                out.u8(role_tag(r.role));
                out.u8(standing_tag(r.standing.kept));
                out.opt(r.standing.end.as_ref(), |o, end| o.u64(*end));
                out.u64(r.epoch);
                out.u8(proof_tag(r.email_proof));
            }
            Self::Session(r) => {
                out.session(&r.id);
                out.u8(method_tag(r.method) | if r.made.is_some() { MADE } else { 0 });
                out.u64(r.created);
                out.u64(r.auth_time);
                out.u64(r.last_seen);
                out.u64(r.epoch);
                if let Some(made) = &r.made {
                    let passkey = match &made.opener {
                        Opener::Passkey(id) => Some(id),
                        Opener::Pair => None,
                    };
                    out.opt(passkey, |o, id| o.bytes(id.as_bytes()));
                    out.opt(made.browser.as_ref(), |o, name| o.str(name.as_str()));
                }
            }
            Self::Sessions(entries) => out.list(entries, |o, e| {
                o.session(&e.id);
                o.digest(&e.secret);
                o.u64(e.last_seen);
            }),
            Self::Enrolment(r) => {
                out.digest(&r.browser);
                out.u8(cause_tag(r.cause));
                out.u64(r.epoch);
                out.u64(r.opened);
                out.opt(r.opener.as_ref(), Out::digest);
                out.opt(r.candidate.as_ref(), |o, c| {
                    o.str(&c.hash);
                    o.u32(c.seal_version);
                    o.bytes(&c.sealed);
                });
                if r.cause == Cause::RecoveryCode {
                    out.list(&r.rest, Out::digest);
                }
            }
            Self::Link(r) => {
                out.u8(cause_tag(r.cause) | if r.mailed { MAILED } else { 0 });
                out.u64(r.epoch);
                out.u64(r.issued);
            }
            Self::AdminLink(digest) => out.digest(digest),
            Self::DeviceLink(r) => {
                out.digest(&r.link);
                out.session(&r.session);
            }
            Self::PasskeysOf(entries) => out.list(entries, |o, e| {
                o.bytes(e.id.as_bytes());
                o.str(e.label.as_str());
                o.u64(e.added);
            }),
            Self::Pair(r) => {
                out.str(&r.hash);
                out.u32(r.seal_version);
                out.bytes(&r.sealed);
                out.bool(r.active);
                out.u64(r.set);
            }
            Self::Codes(r) => {
                if let Some(made) = r.made {
                    out.u8(MADE);
                    out.u64(made);
                }
                out.list(&r.digests, Out::digest);
            }
            Self::Factor(r) => out.0.extend(r.encode()),
            Self::MailGate(r) => {
                out.u32(r.day);
                out.u32(r.sent);
            }
            Self::AuditHead(next) => out.u64(*next),
            Self::Audit(r) => {
                out.u64(r.at);
                put_event(out, &r.event);
                out.opt(r.actor.as_ref(), Out::account);
                out.opt(r.session.as_ref(), Out::session);
                out.opt(r.client.as_ref(), |o, client| o.str(client.as_str()));
            }
            Self::Passkey(r) => out.0.extend(r.encode().unwrap_or_default()),
            Self::Email(a) | Self::Founded(a) => out.account(a),
            Self::Username(a) => out.opt(a.as_ref(), Out::account),
            Self::Roster(entries) => out.list(entries, |o, (id, name)| {
                o.account(id);
                o.str(name.as_str());
            }),
            Self::MailDay(sent) => out.u32(*sent),
            Self::Loose(r) => {
                out.u8(hold_tag(r.hold));
                out.digest(&r.username);
                out.list(&r.emails, Out::digest);
            }
            Self::Withdrawn(entries) | Self::Due(entries) => out.list(entries, |o, (id, n)| {
                o.account(id);
                o.u64(*n);
            }),
            Self::Told(r) => {
                out.u64(r.end);
                out.opt(r.come.as_ref(), |o, epoch| o.u64(*epoch));
            }
            Self::Untold(r) => {
                out.bool(r.all);
                out.bool(r.groups);
                out.list(&r.sessions, Out::session);
            }
            Self::Browsers(r) => {
                out.u64(r.epoch);
                out.u32(r.day);
                out.u32(r.mailed);
                out.list(&r.known, |o, e| {
                    o.digest(&e.browser);
                    o.list(&e.sessions, Out::session);
                });
            }
        }
    }

    fn get(kind: u8, i: &mut In<'_>) -> Result<Self, Error> {
        Ok(match kind {
            tag::IDENTITY => {
                let username = field(Username::parse(i.str()?))?;
                let email = field(Email::parse(i.str()?))?;
                let name = field(FullName::parse(i.str()?))?;
                let listed = i.list(MAX_GROUPS, |i| field(crate::names::Group::parse(i.str()?)))?;
                let groups = field(Groups::new(listed.clone()))?;
                if groups.iter().ne(listed.iter()) {
                    return Err(corrupt());
                }
                Self::Identity(Identity {
                    username,
                    email,
                    name,
                    groups,
                    role: role_of(i.u8()?)?,
                    standing: Stand {
                        kept: standing_of(i.u8()?)?,
                        end: i.opt(In::u64)?,
                    },
                    epoch: i.u64()?,
                    email_proof: proof_of(i.u8()?)?,
                })
            }
            tag::SESSION => {
                let (id, method) = (i.session()?, i.u8()?);
                Self::Session(SessionRow {
                    id,
                    method: method_of(method & !MADE)?,
                    created: i.u64()?,
                    auth_time: i.u64()?,
                    last_seen: i.u64()?,
                    epoch: i.u64()?,
                    made: (method & MADE != 0).then(|| made(i)).transpose()?,
                })
            }
            tag::SESSIONS => Self::Sessions(i.list(MAX_SESSIONS, |i| {
                Ok(SessionEntry {
                    id: i.session()?,
                    secret: i.digest()?,
                    last_seen: i.u64()?,
                })
            })?),
            tag::ENROLMENT => {
                let mut row = EnrolmentRow {
                    browser: i.digest()?,
                    cause: cause_of(i.u8()?)?,
                    epoch: i.u64()?,
                    opened: i.u64()?,
                    opener: i.opt(In::digest)?,
                    candidate: i.opt(candidate)?,
                    rest: Vec::new(),
                };
                if row.cause == Cause::RecoveryCode {
                    row.rest = i.list(usize::from(RECOVERY_CODES), In::digest)?;
                }
                Self::Enrolment(row)
            }
            tag::LINK => {
                let (cause, mailed) = match i.u8()? {
                    MAILED_INVITE => (Cause::Invite, true),
                    tag => (cause_of(tag)?, false),
                };
                Self::Link(LinkRow {
                    cause,
                    epoch: i.u64()?,
                    issued: i.u64()?,
                    mailed,
                })
            }
            tag::ADMIN_LINK => Self::AdminLink(i.digest()?),
            tag::DEVICE_LINK => Self::DeviceLink(DeviceLinkRow {
                link: i.digest()?,
                session: i.session()?,
            }),
            tag::PASSKEYS_OF => Self::PasskeysOf(i.list(MAX_PASSKEYS, |i| {
                Ok(PasskeyEntry {
                    id: credential_id(i.bytes()?)?,
                    label: field(CredentialLabel::parse(i.str()?))?,
                    added: i.u64()?,
                })
            })?),
            tag::PAIR => {
                let Candidate {
                    hash,
                    seal_version,
                    sealed,
                } = candidate(i)?;
                Self::Pair(PairRow {
                    hash,
                    seal_version,
                    sealed,
                    active: i.bool()?,
                    set: i.u64()?,
                })
            }
            tag::CODES => {
                // a row without `made` begins with the length of its list, which is never `MADE`
                let made = match i.0.split_first() {
                    Some((&MADE, rest)) => {
                        i.0 = rest;
                        Some(i.u64()?)
                    }
                    _ => None,
                };
                let digests = i.list(usize::from(RECOVERY_CODES), In::digest)?;
                Self::Codes(CodesRow { digests, made })
            }
            tag::FACTOR => Self::Factor(field(ident_factor::Record::decode(i.rest()))?),
            tag::MAIL_GATE => Self::MailGate(MailGateRow {
                day: i.u32()?,
                sent: i.u32()?,
            }),
            tag::AUDIT_HEAD => Self::AuditHead(i.u64()?),
            tag::AUDIT => Self::Audit(AuditRow {
                at: i.u64()?,
                event: get_event(i)?,
                actor: i.opt(In::account)?,
                session: i.opt(In::session)?,
                client: i.opt(|i| field(Relying::parse(i.str()?)))?,
            }),
            tag::PASSKEY => Self::Passkey(field(ident_webauthn_rp::Record::decode(i.rest()))?),
            tag::EMAIL => Self::Email(i.account()?),
            tag::USERNAME => Self::Username(i.opt(In::account)?),
            tag::FOUNDED => Self::Founded(i.account()?),
            tag::ROSTER => Self::Roster(i.list(ROSTER_PAGE, |i| {
                Ok((i.account()?, field(Username::parse(i.str()?))?))
            })?),
            tag::MAIL_DAY => Self::MailDay(i.u32()?),
            tag::LOOSE => Self::Loose(LooseRow {
                hold: hold_of(i.u8()?)?,
                username: i.digest()?,
                emails: i.list(MAX_LOOSE, In::digest)?,
            }),
            tag::WITHDRAWN => {
                Self::Withdrawn(i.list(MAX_WITHDRAWN, |i| Ok((i.account()?, i.u64()?)))?)
            }
            tag::DUE => Self::Due(i.list(DUE_PAGE, |i| Ok((i.account()?, i.u64()?)))?),
            tag::TOLD => Self::Told(ToldRow {
                end: i.u64()?,
                come: i.opt(In::u64)?,
            }),
            tag::UNTOLD => Self::Untold(UntoldRow {
                all: i.bool()?,
                groups: i.bool()?,
                sessions: i.list(MAX_SESSIONS, In::session)?,
            }),
            tag::BROWSERS => Self::Browsers(BrowsersRow {
                epoch: i.u64()?,
                day: i.u32()?,
                mailed: i.u32()?,
                known: i.list(MAX_BROWSERS, |i| {
                    Ok(BrowserEntry {
                        browser: i.digest()?,
                        sessions: i.list(MAX_SESSIONS, In::session)?,
                    })
                })?,
            }),
            _ => return Err(corrupt()),
        })
    }
}

impl Record {
    pub(crate) const fn row(&self) -> &Row {
        &self.0
    }

    pub(crate) fn into_row(self) -> Row {
        self.0
    }

    pub(crate) const fn from_row(row: Row) -> Self {
        Self(row)
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Out::new();
        out.u8(RECORD_VERSION);
        out.u8(self.0.tag());
        self.0.put(&mut out);
        out.0
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_RECORD {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        let mut i = In(bytes);
        if i.u8()? != RECORD_VERSION {
            return Err(corrupt());
        }
        let kind = i.u8()?;
        let row = Row::get(kind, &mut i)?;
        i.done()?;
        Ok(Self(row))
    }
}

impl Codec for Record {
    fn encode(&self) -> Vec<u8> {
        Self::encode(self)
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Self::decode(bytes).ok()
    }
}

#[cfg(test)]
mod tests;
