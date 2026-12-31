use ident_base::{Digest, UnixTime};

use crate::account::EmailProof;
use crate::audit::AuditEvent;
use crate::enrol::Cause;
use crate::names::{
    AccountId, BrowserName, CredentialLabel, Email, FullName, Groups, Relying, Role, SessionId,
    Standing, Username,
};
use crate::session::{Method, Opener};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Row {
    Identity(Identity),
    Session(SessionRow),
    Sessions(Vec<SessionEntry>),
    Enrolment(EnrolmentRow),
    Link(LinkRow),
    AdminLink(Digest),
    DeviceLink(DeviceLinkRow),
    PasskeysOf(Vec<PasskeyEntry>),
    Pair(PairRow),
    Codes(CodesRow),
    Factor(ident_factor::Record),
    MailGate(MailGateRow),
    AuditHead(u64),
    Audit(AuditRow),
    Passkey(ident_webauthn_rp::Record),
    Email(AccountId),
    Username(Option<AccountId>),
    Founded(AccountId),
    Roster(Vec<(AccountId, Username)>),
    MailDay(u32),
    Loose(LooseRow),
    Withdrawn(Vec<(AccountId, u64)>),
    Browsers(BrowsersRow),
    Due(Vec<(AccountId, u64)>),
    Told(ToldRow),
    Untold(UntoldRow),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Identity {
    pub(crate) username: Username,
    pub(crate) email: Email,
    pub(crate) name: FullName,
    pub(crate) groups: Groups,
    pub(crate) role: Role,
    pub(crate) standing: Stand,
    pub(crate) epoch: u64,
    pub(crate) email_proof: EmailProof,
}

impl Identity {
    pub(crate) fn renamed(&self, name: &FullName) -> Option<Self> {
        (self.name != *name).then(|| Self {
            name: name.clone(),
            ..self.clone()
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stand {
    pub(super) kept: Standing,
    pub(super) end: Option<u64>,
}

impl Stand {
    pub(crate) const fn new(kept: Standing) -> Self {
        Self { kept, end: None }
    }

    pub(crate) const fn turned(self, kept: Standing) -> Self {
        Self { kept, ..self }
    }

    pub(crate) const fn ending(self, end: Option<u64>) -> Self {
        Self { end, ..self }
    }

    pub(crate) const fn kept(self) -> Standing {
        self.kept
    }

    pub(crate) const fn end(self) -> Option<u64> {
        self.end
    }

    pub(crate) const fn at(self, now: UnixTime) -> Standing {
        match (self.kept, self.end) {
            (kept @ (Standing::Disabled | Standing::Held), _) => kept,
            (_, Some(end)) if now.secs() >= end => Standing::Ended,
            (kept, _) => kept,
        }
    }

    pub(crate) const fn active(self, now: UnixTime) -> bool {
        matches!(self.at(now), Standing::Active)
    }

    pub(crate) const fn stopped(self, now: UnixTime) -> bool {
        matches!(
            self.at(now),
            Standing::Disabled | Standing::Held | Standing::Ended
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionRow {
    pub(crate) id: SessionId,
    pub(crate) method: Method,
    pub(crate) created: u64,
    pub(crate) auth_time: u64,
    pub(crate) last_seen: u64,
    pub(crate) epoch: u64,
    pub(crate) made: Option<Made>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Made {
    pub(crate) opener: Opener,
    pub(crate) browser: Option<BrowserName>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SessionEntry {
    pub(crate) id: SessionId,
    pub(crate) secret: Digest,
    pub(crate) last_seen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EnrolmentRow {
    pub(crate) browser: Digest,
    pub(crate) cause: Cause,
    pub(crate) epoch: u64,
    pub(crate) opened: u64,
    pub(crate) opener: Option<Digest>,
    pub(crate) rest: Vec<Digest>,
    pub(crate) candidate: Option<Candidate>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    pub(crate) hash: String,
    pub(crate) seal_version: u32,
    pub(crate) sealed: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LinkRow {
    pub(crate) cause: Cause,
    pub(crate) epoch: u64,
    pub(crate) issued: u64,
    pub(crate) mailed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DeviceLinkRow {
    pub(crate) link: Digest,
    pub(crate) session: SessionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hold {
    Invited,
    Moved,
    Deleted,
    Moving,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct LooseRow {
    pub(crate) hold: Hold,
    pub(crate) username: Digest,
    pub(crate) emails: Vec<Digest>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PasskeyEntry {
    pub(crate) id: ident_webauthn_rp::CredentialId,
    pub(crate) label: CredentialLabel,
    pub(crate) added: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PairRow {
    pub(crate) hash: String,
    pub(crate) seal_version: u32,
    pub(crate) sealed: Vec<u8>,
    pub(crate) active: bool,
    pub(crate) set: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MailGateRow {
    pub(crate) day: u32,
    pub(crate) sent: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CodesRow {
    pub(crate) digests: Vec<Digest>,
    pub(crate) made: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrowsersRow {
    pub(crate) epoch: u64,
    pub(crate) day: u32,
    pub(crate) mailed: u32,
    pub(crate) known: Vec<BrowserEntry>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ToldRow {
    pub(crate) end: u64,
    pub(crate) come: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct UntoldRow {
    pub(crate) all: bool,
    pub(crate) groups: bool,
    pub(crate) sessions: Vec<SessionId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BrowserEntry {
    pub(crate) browser: Digest,
    pub(crate) sessions: Vec<SessionId>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AuditRow {
    pub(crate) at: u64,
    pub(crate) event: AuditEvent,
    pub(crate) actor: Option<AccountId>,
    pub(crate) session: Option<SessionId>,
    pub(crate) client: Option<Relying>,
}
