use ident_accounts::{
    AccountView, AdminAction, ApplicationAction, AuditCursor, AuditEntry, AuditEvent, AuditPage,
    BrowserName, Delivery, Email, EmailProof, FullName, Group, Groups, Invitee, Method, Opener,
    PairState, Refusal, Role, Roster, RosterPage, SessionId, SessionInfo, Standing, Username,
};
use ident_base::{UnixTime, b64url_encode};
use serde::{Deserialize, Serialize};

use crate::agent::UNKNOWN;
use crate::client::given;
use crate::rpc::Halt;

pub(super) const fn role(role: Role) -> Option<&'static str> {
    match role {
        Role::Member => Some("member"),
        Role::Admin => Some("admin"),
        _ => None,
    }
}

pub(super) const fn standing(standing: Standing) -> Option<&'static str> {
    match standing {
        Standing::Pending => Some("pending"),
        Standing::Active => Some("active"),
        Standing::Disabled => Some("disabled"),
        Standing::Ended => Some("ended"),
        _ => None,
    }
}

const fn proof(proof: EmailProof) -> Option<&'static str> {
    match proof {
        EmailProof::Verified => Some("mailed"),
        EmailProof::Vouched => Some("vouched"),
        EmailProof::Unverified => Some("none"),
        _ => None,
    }
}

pub(super) const fn method(method: Method) -> Option<&'static str> {
    match method {
        Method::Passkey => Some("passkey"),
        Method::PasswordTotp => Some("pair"),
        _ => None,
    }
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes the member so"
)]
const fn is_false(member: &bool) -> bool {
    !*member
}

#[derive(Serialize)]
pub struct Passkey {
    id: String,
    label: String,
    added: u64,
}

#[derive(Serialize)]
pub struct Account {
    id: String,
    username: String,
    email: String,
    email_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_proof: Option<&'static str>,
    name: String,
    role: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    standing: Option<&'static str>,
    #[serde(skip_serializing_if = "is_false")]
    held: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    end: Option<u64>,
    groups: Vec<String>,
    passkeys: Vec<Passkey>,
    pair: bool,
    codes_left: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    codes_made: Option<u64>,
}

impl Account {
    pub(crate) fn of(view: &AccountView) -> Option<Self> {
        Some(Self {
            id: view.id().to_string(),
            username: view.username().as_str().to_owned(),
            email: view.email().as_str().to_owned(),
            email_verified: view.email_proof().confirmed(),
            email_proof: None,
            name: view.name().as_str().to_owned(),
            role: role(view.role())?,
            standing: None,
            held: false,
            end: view.end().map(UnixTime::secs),
            groups: view
                .groups()
                .iter()
                .map(|group| group.as_str().to_owned())
                .collect(),
            passkeys: view
                .passkeys()
                .iter()
                .map(|passkey| Passkey {
                    id: b64url_encode(passkey.id().as_bytes()),
                    label: passkey.label().as_str().to_owned(),
                    added: passkey.added().secs(),
                })
                .collect(),
            pair: view.pair() == PairState::Set,
            codes_left: view.codes_left(),
            codes_made: view.codes_made().map(UnixTime::secs),
        })
    }

    pub(crate) fn administered(view: &AccountView) -> Option<Self> {
        Some(Self {
            standing: Some(standing(view.opened().unwrap_or(view.standing()))?),
            held: view.opened().is_some(),
            email_proof: Some(proof(view.email_proof())?),
            ..Self::of(view)?
        })
    }
}

#[derive(Serialize)]
pub struct User {
    id: String,
    username: String,
    #[serde(flatten)]
    read: Read,
}

#[derive(Serialize)]
#[serde(untagged)]
enum Read {
    Done(Listed),
    Not { fault: &'static str },
}

#[derive(Serialize)]
struct Listed {
    email: String,
    email_proof: &'static str,
    name: String,
    role: &'static str,
    standing: &'static str,
    #[serde(skip_serializing_if = "is_false")]
    held: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    end: Option<u64>,
    groups: Vec<String>,
    passkey: bool,
    pair: bool,
    codes: bool,
}

impl Listed {
    fn of(view: &AccountView) -> Option<Self> {
        let account = Account::administered(view)?;
        Some(Self {
            email: account.email,
            email_proof: account.email_proof?,
            name: account.name,
            role: account.role,
            standing: account.standing?,
            held: account.held,
            end: account.end,
            groups: account.groups,
            passkey: !account.passkeys.is_empty(),
            pair: account.pair,
            codes: account.codes_left > 0,
        })
    }
}

#[derive(Serialize)]
pub struct Users {
    users: Vec<User>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<u32>,
}

impl Users {
    pub(crate) fn of(
        roster: &Roster,
        views: Vec<Result<Result<AccountView, Refusal>, Halt>>,
    ) -> Self {
        let read = |view: Result<Result<AccountView, Refusal>, Halt>| match view {
            Ok(Ok(view)) => Listed::of(&view).map(Read::Done),
            Ok(Err(Refusal::Missing)) => Some(Read::Not { fault: "missing" }),
            _ => None,
        };
        let entries = roster.entries().zip(views);
        let entries = entries.map(|((id, username), view)| User {
            id: id.to_string(),
            username: username.as_str().to_owned(),
            read: read(view).unwrap_or(Read::Not { fault: "unread" }),
        });
        Self {
            users: entries.collect(),
            next: roster.next().map(RosterPage::number),
        }
    }
}

#[derive(Serialize)]
pub struct OpenedAll {
    pub(crate) opened: usize,
    pub(crate) failed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) next: Option<u32>,
}

#[derive(Serialize)]
pub struct Session {
    id: String,
    created: u64,
    auth_time: u64,
    last_seen: u64,
    browser: String,
    method: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    passkey: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    current: Option<bool>,
}

#[derive(Serialize)]
pub struct Sessions {
    sessions: Vec<Session>,
}

impl Sessions {
    pub(crate) fn of(list: &[SessionInfo], own: Option<&SessionId>) -> Option<Self> {
        let entry = |info: &SessionInfo| {
            Some(Session {
                id: info.id().to_string(),
                created: info.created().secs(),
                auth_time: info.auth_time().secs(),
                last_seen: info.last_seen().secs(),
                browser: info
                    .browser()
                    .map_or(UNKNOWN, BrowserName::as_str)
                    .to_owned(),
                method: method(info.opener().map_or(info.method(), Opener::method))?,
                passkey: match info.opener() {
                    Some(Opener::Passkey(id)) => Some(b64url_encode(id.as_bytes())),
                    _ => None,
                },
                current: own.map(|own| info.id() == own),
            })
        };
        Some(Self {
            sessions: list.iter().map(entry).collect::<Option<_>>()?,
        })
    }
}

const fn event(event: &AuditEvent) -> &'static str {
    match event {
        AuditEvent::LoggedIn => "logged-in",
        AuditEvent::LoginRefused => "login-refused",
        AuditEvent::SteppedUp => "stepped-up",
        AuditEvent::LoggedOut => "logged-out",
        AuditEvent::SessionRevoked => "session-revoked",
        AuditEvent::SessionsRevoked => "sessions-revoked",
        AuditEvent::Invited => "invited",
        AuditEvent::Founded => "founded",
        AuditEvent::PasskeyAdded => "passkey-added",
        AuditEvent::PasskeyRenamed => "passkey-renamed",
        AuditEvent::PasskeyRemoved => "passkey-removed",
        AuditEvent::PairSet => "pair-set",
        AuditEvent::PairRemoved => "pair-removed",
        AuditEvent::CodesRenewed => "codes-renewed",
        AuditEvent::RecoveryCodeUsed => "recovery-code-used",
        AuditEvent::RecoveryMailed => "recovery-mailed",
        AuditEvent::AdminLinkIssued => "admin-link-issued",
        AuditEvent::DeviceLinkIssued => "device-link-issued",
        AuditEvent::Recovered => "recovered",
        AuditEvent::EmailChanged => "email-changed",
        AuditEvent::EmailVouched => "email-vouched",
        AuditEvent::NameChanged => "name-changed",
        AuditEvent::GroupsChanged => "groups-changed",
        AuditEvent::EndChanged => "end-changed",
        AuditEvent::Disabled => "disabled",
        AuditEvent::Enabled => "enabled",
        AuditEvent::Opened => "opened",
        AuditEvent::AllOpened => "all-opened",
        AuditEvent::Deleted => "deleted",
        AuditEvent::Witnessed => "witnessed",
        AuditEvent::ServicesChanged => "services-changed",
        AuditEvent::Application(ApplicationAction::Added) => "application-added",
        AuditEvent::Application(ApplicationAction::Changed) => "application-changed",
        AuditEvent::Application(ApplicationAction::SecretRenewed) => "application-secret-renewed",
        AuditEvent::Application(ApplicationAction::Removed) => "application-removed",
        AuditEvent::Acted { .. } => "acted",
        _ => "other",
    }
}

const fn action(action: AdminAction) -> &'static str {
    match action {
        AdminAction::Invited => "invited",
        AdminAction::AdminLinkIssued => "admin-link-issued",
        AdminAction::Disabled => "disabled",
        AdminAction::Enabled => "enabled",
        AdminAction::Deleted => "deleted",
        AdminAction::NameChanged => "name-changed",
        AdminAction::GroupsChanged => "groups-changed",
        AdminAction::EndChanged => "end-changed",
        AdminAction::EmailChanged => "email-changed",
        AdminAction::EmailVouched => "email-vouched",
        AdminAction::SessionsRevoked => "sessions-revoked",
        AdminAction::Opened => "opened",
        _ => "other",
    }
}

#[derive(Serialize)]
pub struct Happened {
    at: u64,
    event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    actor: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    application: Option<String>,
}

impl Happened {
    fn of(entry: &AuditEntry) -> Self {
        let (action, target) = match entry.event() {
            AuditEvent::Acted {
                target,
                action: done,
            } => (Some(action(*done)), Some(target.to_string())),
            _ => (None, None),
        };
        // any other event with an application would tell where a person signs in
        let application = match entry.event() {
            AuditEvent::Application(_) | AuditEvent::Witnessed => {
                entry.client().map(|client| client.as_str().to_owned())
            }
            _ => None,
        };
        Self {
            at: entry.at().secs(),
            event: event(entry.event()),
            actor: entry.actor().map(ToString::to_string),
            action,
            target,
            application,
        }
    }
}

#[derive(Serialize)]
pub struct Audit {
    entries: Vec<Happened>,
    #[serde(skip_serializing_if = "Option::is_none")]
    next: Option<u32>,
}

impl Audit {
    pub(crate) fn of(page: &AuditPage) -> Option<Self> {
        let next = page.older().and_then(AuditCursor::number);
        Some(Self {
            entries: page.entries().iter().map(Happened::of).collect(),
            next: next.map(u32::try_from).transpose().ok()?,
        })
    }
}

pub(super) fn grouped(texts: &[String]) -> Option<Groups> {
    let read = texts.iter().map(|text| Group::parse(text).ok());
    Groups::new(read.collect::<Option<_>>()?).ok()
}

/// Below every present time in milliseconds, so that one of those is refused.
const MAX_END: u64 = 100_000_000_000;

fn ending(secs: u64) -> Option<UnixTime> {
    (secs <= MAX_END).then(|| UnixTime::new(secs))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invite {
    username: String,
    email: String,
    name: String,
    role: String,
    groups: Vec<String>,
    delivery: String,
    #[serde(default)]
    vouched: bool,
    #[serde(default, deserialize_with = "given")]
    end: Option<u64>,
}

impl Invite {
    pub(crate) fn read(&self, mails: bool) -> Option<(Invitee, Delivery)> {
        let role = match self.role.as_str() {
            "member" => Role::Member,
            "admin" => Role::Admin,
            _ => return None,
        };
        let delivery = match self.delivery.as_str() {
            "mail" if mails => Delivery::Mail,
            "copy" => Delivery::Copy,
            _ => return None,
        };
        let invitee = Invitee::new(
            Username::parse(&self.username).ok()?,
            Email::parse(&self.email).ok()?,
            FullName::parse(&self.name).ok()?,
            role,
            grouped(&self.groups)?,
        );
        let invitee = match self.end {
            Some(end) => invitee.until(ending(end)?)?,
            None => invitee,
        };
        let invitee = if self.vouched {
            invitee.vouched()
        } else {
            invitee
        };
        Some((invitee, delivery))
    }
}

#[derive(Serialize)]
pub struct Invited {
    pub(crate) id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) link: Option<String>,
}

#[derive(Serialize)]
pub struct Link {
    pub(crate) link: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetGroups {
    from: Vec<String>,
    groups: Vec<String>,
}

impl SetGroups {
    pub(crate) fn read(&self) -> Option<(Groups, Groups)> {
        Some((grouped(&self.from)?, grouped(&self.groups)?))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetEnd {
    #[serde(deserialize_with = "Option::deserialize")]
    end: Option<u64>,
}

impl SetEnd {
    pub(crate) fn read(&self) -> Option<Option<UnixTime>> {
        match self.end {
            Some(end) => ending(end).map(Some),
            None => Some(None),
        }
    }
}

#[derive(Serialize)]
pub struct Changed {
    pub(crate) unmailed: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeEmail {
    email: String,
    #[serde(default)]
    vouched: bool,
}

impl ChangeEmail {
    pub(crate) fn read(&self) -> Option<(Email, bool)> {
        Some((Email::parse(&self.email).ok()?, self.vouched))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vouch {
    email: String,
}

impl Vouch {
    pub(crate) fn read(&self) -> Option<Email> {
        Email::parse(&self.email).ok()
    }
}
