use http::header::ALLOW;
use http::{HeaderValue, Method, Response, StatusCode};
use ident_accounts::{AccountId, BreachRange};
use ident_base::{Effect, Entropy, Receipt, SecretBytes, StoreKey, UnixTime};
use ident_oidc_provider::LogoutRequest;

use crate::table::{self, Allowed, Found, Verb};
use crate::{
    Answer, Counter, Event, KeyCustody, LastBackup, Later, LimitName, Mailer, Outbox, ProblemType,
    RateGate, RequestId, SecretSource, authorize, problem,
};

pub const API_PREFIX: &str = "/api/v1";

pub const MAX_API_BODY: usize = 65_536;

pub const MAX_PICTURE_BODY: usize = 229_376;

/// How much of a body a shell reads, and one byte more.
pub fn body_bound(method: &str, path: &str) -> usize {
    match Method::from_bytes(method.as_bytes()).map(|method| Target::resolve(&method, path)) {
        Ok(Target::Api(Route::PictureAdd)) => MAX_PICTURE_BODY,
        _ => MAX_API_BODY,
    }
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    Setup,
    Redeem,
    EnrolOpen,
    EnrolPasskeyStart,
    EnrolPasskeyFinish,
    EnrolPairStart,
    EnrolPairFinish,
    PasskeyStart,
    LoginPasskey,
    LoginPair,
    LoginApplication,
    StepUpPasskey,
    StepUpPair,
    Logout,
    RecoverCode,
    RecoverEmail,
    Account,
    Sessions,
    SessionRevoke,
    SessionsEnd,
    Rename,
    PasskeyRename,
    PasskeyRemove,
    PairRemove,
    CodesRenew,
    DeviceLink,
    Consents,
    ConsentRevoke,
    Consent,
    ConsentQuestion,
    SignOut,
    SignOutQuestion,
    Users,
    Invite,
    User,
    Delete,
    Disable,
    Enable,
    Open,
    SetGroups,
    Groups,
    GroupMake,
    GroupRename,
    GroupRemove,
    ChangeName,
    ChangeEmail,
    Vouch,
    SetEnd,
    SetRole,
    AdminLink,
    UserSessions,
    UserSessionsEnd,
    UserSessionEnd,
    Audit,
    Services,
    Service,
    ServiceLogo,
    ServicePicture,
    LastBackup,
    Applications,
    ReadyApplications,
    ApplicationAdd,
    ApplicationReplace,
    ApplicationRemove,
    ApplicationSecret,
    AdminServices,
    AdminService,
    ServiceAdd,
    ServicesOrder,
    ServiceReplace,
    ServiceRemove,
    LogoReplace,
    PictureAdd,
    ServiceHide,
    Untold,
    ReminderDismiss,
    Messages,
    History,
    Export,
    MessageSend,
    MessageRemove,
    DeviceVerify,
    DeviceApprove,
    DirectoryRoster,
    DirectoryGroupMake,
    DirectoryGroupRename,
    DirectoryGroupRemove,
    DirectorySetMemberships,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Page {
    Home,
    Setup,
    Link,
    Login,
    Consent,
    SignOut,
    Recover,
    Device,
    Account,
    Admin,
    Groups,
    Services,
    Applications,
    History,
    Health,
    Backup,
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Api(Route),
    Page(Page),
    Resume,
    Method,
    Missing,
    Outside,
}

fn found(method: &Method, path: &str) -> Found {
    let verb = match method.as_str() {
        "GET" => Verb::Get,
        "POST" => Verb::Post,
        "PUT" => Verb::Put,
        "PATCH" => Verb::Patch,
        "DELETE" => Verb::Delete,
        _ => Verb::Other,
    };
    let segments: Vec<&[u8]> = path.as_bytes().split(|byte| *byte == b'/').collect();
    table::find(verb, &segments)
}

impl Target {
    pub fn resolve(method: &Method, path: &str) -> Self {
        match found(method, path) {
            Found::Api(route) => Self::Api(route),
            Found::Page(page) => Self::Page(page),
            Found::Resume => Self::Resume,
            Found::Method(_) => Self::Method,
            Found::Missing => Self::Missing,
            Found::Outside => Self::Outside,
        }
    }
}

impl Route {
    pub const fn method(self) -> &'static str {
        self.row().0
    }

    pub const fn path(self) -> &'static str {
        self.row().1
    }

    const fn row(self) -> (&'static str, &'static str) {
        match self {
            Self::Setup => ("POST", "/setup"),
            Self::Redeem => ("POST", "/links/redeem"),
            Self::EnrolOpen => ("POST", "/enrol"),
            Self::EnrolPasskeyStart => ("POST", "/enrol/passkey/start"),
            Self::EnrolPasskeyFinish => ("POST", "/enrol/passkey/finish"),
            Self::EnrolPairStart => ("POST", "/enrol/pair/start"),
            Self::EnrolPairFinish => ("POST", "/enrol/pair/finish"),
            Self::PasskeyStart => ("POST", "/login/passkey/start"),
            Self::LoginPasskey => ("POST", "/login/passkey"),
            Self::LoginPair => ("POST", "/login/pair"),
            Self::LoginApplication => ("POST", "/login/application"),
            Self::StepUpPasskey => ("POST", "/step-up/passkey"),
            Self::StepUpPair => ("POST", "/step-up/pair"),
            Self::Logout => ("POST", "/logout"),
            Self::RecoverCode => ("POST", "/recover/code"),
            Self::RecoverEmail => ("POST", "/recover/email"),
            Self::Account => ("GET", "/account"),
            Self::Sessions => ("GET", "/account/sessions"),
            Self::SessionRevoke => ("DELETE", "/account/sessions/{id}"),
            Self::SessionsEnd => ("DELETE", "/account/sessions"),
            Self::Rename => ("PUT", "/account/name"),
            Self::PasskeyRename => ("PATCH", "/account/passkeys/{id}"),
            Self::PasskeyRemove => ("DELETE", "/account/passkeys/{id}"),
            Self::PairRemove => ("DELETE", "/account/pair"),
            Self::CodesRenew => ("POST", "/account/codes"),
            Self::DeviceLink => ("POST", "/account/link"),
            Self::Consents => ("GET", "/account/consents"),
            Self::ConsentRevoke => ("DELETE", "/account/consents/{id}"),
            Self::Consent => ("POST", "/consent"),
            Self::ConsentQuestion => ("POST", "/consent/question"),
            Self::SignOut => ("POST", "/sign-out"),
            Self::SignOutQuestion => ("POST", "/sign-out/question"),
            Self::Users => ("GET", "/admin/users"),
            Self::Invite => ("POST", "/admin/users"),
            Self::User => ("GET", "/admin/users/{id}"),
            Self::Delete => ("DELETE", "/admin/users/{id}"),
            Self::Disable => ("POST", "/admin/users/{id}/disable"),
            Self::Enable => ("POST", "/admin/users/{id}/enable"),
            Self::Open => ("POST", "/admin/users/{id}/open"),
            Self::SetGroups => ("PUT", "/admin/users/{id}/groups"),
            Self::ChangeName => ("PUT", "/admin/users/{id}/name"),
            Self::ChangeEmail => ("PUT", "/admin/users/{id}/email"),
            Self::Vouch => ("POST", "/admin/users/{id}/vouch"),
            Self::SetEnd => ("PUT", "/admin/users/{id}/end"),
            Self::SetRole => ("PUT", "/admin/users/{id}/role"),
            Self::AdminLink => ("POST", "/admin/users/{id}/link"),
            Self::UserSessions => ("GET", "/admin/users/{id}/sessions"),
            Self::UserSessionsEnd => ("DELETE", "/admin/users/{id}/sessions"),
            Self::UserSessionEnd => ("DELETE", "/admin/users/{id}/sessions/{session}"),
            Self::Audit => ("GET", "/admin/users/{id}/audit"),
            Self::Services => ("GET", "/services"),
            Self::Service => ("GET", "/services/{id}"),
            Self::ServiceLogo => ("GET", "/services/{id}/logo"),
            Self::ServicePicture => ("GET", "/services/{id}/picture"),
            Self::LastBackup => ("GET", "/admin/backup"),
            Self::Applications => ("GET", "/admin/applications"),
            Self::ReadyApplications => ("GET", "/admin/ready-applications"),
            Self::ApplicationAdd => ("POST", "/admin/applications"),
            Self::ApplicationReplace => ("PUT", "/admin/applications/{id}"),
            Self::ApplicationRemove => ("DELETE", "/admin/applications/{id}"),
            Self::ApplicationSecret => ("POST", "/admin/applications/{id}/secret"),
            Self::Groups => ("GET", "/admin/groups"),
            Self::GroupMake => ("POST", "/admin/groups"),
            Self::GroupRename => ("PUT", "/admin/groups/{id}"),
            Self::GroupRemove => ("DELETE", "/admin/groups/{id}"),
            Self::AdminServices => ("GET", "/admin/services"),
            Self::AdminService => ("GET", "/admin/services/{id}"),
            Self::ServiceAdd => ("POST", "/admin/services"),
            Self::ServicesOrder => ("PUT", "/admin/services"),
            Self::ServiceReplace => ("PUT", "/admin/services/{id}"),
            Self::ServiceRemove => ("DELETE", "/admin/services/{id}"),
            Self::LogoReplace => ("PUT", "/admin/services/{id}/logo"),
            Self::PictureAdd => ("PUT", "/admin/services/{id}/picture"),
            Self::ServiceHide => ("POST", "/admin/services/{id}/nobody"),
            Self::Untold => ("GET", "/admin/untold"),
            Self::ReminderDismiss => ("DELETE", "/reminders/{id}"),
            Self::Messages => ("GET", "/admin/messages"),
            Self::History => ("GET", "/admin/history"),
            Self::Export => ("POST", "/admin/export"),
            Self::MessageSend => ("POST", "/admin/messages"),
            Self::MessageRemove => ("DELETE", "/admin/messages/{id}"),
            Self::DeviceVerify => ("POST", "/device/verify"),
            Self::DeviceApprove => ("POST", "/device/approve"),
            Self::DirectoryRoster => ("GET", "/directory/roster"),
            Self::DirectoryGroupMake => ("POST", "/directory/groups"),
            Self::DirectoryGroupRename => ("PATCH", "/directory/groups/{id}"),
            Self::DirectoryGroupRemove => ("DELETE", "/directory/groups/{id}"),
            Self::DirectorySetMemberships => ("PUT", "/directory/memberships/{id}"),
        }
    }
}

impl Route {
    pub const fn answer(self) -> Answer {
        match self {
            Self::RecoverEmail => Answer::BeforeSteps,
            _ => Answer::AfterSteps,
        }
    }

    pub const fn limit(self) -> LimitName {
        match self {
            Self::Setup
            | Self::Redeem
            | Self::EnrolPasskeyStart
            | Self::EnrolPasskeyFinish
            | Self::EnrolPairStart
            | Self::EnrolPairFinish => LimitName::Enrol,
            Self::PasskeyStart
            | Self::LoginPasskey
            | Self::LoginPair
            | Self::StepUpPasskey
            | Self::StepUpPair => LimitName::Login,
            Self::RecoverCode | Self::RecoverEmail => LimitName::Recover,
            Self::DeviceVerify => LimitName::Device,
            Self::ServiceLogo | Self::ServicePicture => LimitName::Logo,
            Self::EnrolOpen
            | Self::LoginApplication
            | Self::DeviceApprove
            | Self::Logout
            | Self::Account
            | Self::Sessions
            | Self::SessionRevoke
            | Self::SessionsEnd
            | Self::Rename
            | Self::PasskeyRename
            | Self::PasskeyRemove
            | Self::PairRemove
            | Self::CodesRenew
            | Self::DeviceLink
            | Self::Users
            | Self::Invite
            | Self::User
            | Self::Delete
            | Self::Disable
            | Self::Enable
            | Self::Open
            | Self::SetGroups
            | Self::Groups
            | Self::GroupMake
            | Self::GroupRename
            | Self::GroupRemove
            | Self::ChangeName
            | Self::ChangeEmail
            | Self::Vouch
            | Self::SetEnd
            | Self::SetRole
            | Self::AdminLink
            | Self::UserSessions
            | Self::UserSessionsEnd
            | Self::UserSessionEnd
            | Self::Audit
            | Self::Services
            | Self::Service
            | Self::LastBackup
            | Self::Applications
            | Self::ReadyApplications
            | Self::ApplicationAdd
            | Self::ApplicationReplace
            | Self::ApplicationRemove
            | Self::ApplicationSecret
            | Self::AdminServices
            | Self::AdminService
            | Self::ServiceAdd
            | Self::ServicesOrder
            | Self::ServiceReplace
            | Self::ServiceRemove
            | Self::LogoReplace
            | Self::PictureAdd
            | Self::ServiceHide
            | Self::Untold
            | Self::ReminderDismiss
            | Self::Messages
            | Self::History
            | Self::Export
            | Self::MessageSend
            | Self::MessageRemove
            | Self::Consents
            | Self::ConsentRevoke
            | Self::Consent
            | Self::ConsentQuestion
            | Self::SignOut
            | Self::SignOutQuestion
            | Self::DirectoryRoster
            | Self::DirectoryGroupMake
            | Self::DirectoryGroupRename
            | Self::DirectoryGroupRemove
            | Self::DirectorySetMemberships => LimitName::Account,
        }
    }
}

impl Page {
    pub const fn path(self) -> &'static str {
        match self {
            Self::Home => "/",
            Self::Setup => "/setup",
            Self::Link => "/link",
            Self::Login => "/login",
            Self::Consent => "/consent",
            Self::SignOut => "/sign-out",
            Self::Recover => "/recover",
            Self::Device => "/device",
            Self::Account => "/account",
            Self::Admin => "/admin",
            Self::Groups => "/groups",
            Self::Services => "/services",
            Self::Applications => "/applications",
            Self::History => "/history",
            Self::Health => "/health",
            Self::Backup => "/health/backup",
        }
    }
}

pub fn unrouted(method: &Method, path: &str) -> Option<Response<Vec<u8>>> {
    match found(method, path) {
        Found::Method(allowed) => Some(barred(allowed)),
        Found::Missing => Some(problem::refused(ProblemType::Missing)),
        Found::Api(_) | Found::Page(_) | Found::Resume | Found::Outside => None,
    }
}

fn listed(allowed: Allowed) -> String {
    let names = [
        (allowed.get, "GET"),
        (allowed.post, "POST"),
        (allowed.put, "PUT"),
        (allowed.patch, "PATCH"),
        (allowed.delete, "DELETE"),
    ];
    names
        .into_iter()
        .filter_map(|(on, name)| on.then_some(name))
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn only_get() -> Response<Vec<u8>> {
    barred(Allowed {
        get: true,
        post: false,
        put: false,
        patch: false,
        delete: false,
    })
}

fn barred(allowed: Allowed) -> Response<Vec<u8>> {
    let mut response = problem::refused(ProblemType::Method);
    match HeaderValue::try_from(listed(allowed)) {
        Ok(list) => {
            response.headers_mut().insert(ALLOW, list);
            response
        }
        Err(_) => authorize::unavailable(),
    }
}

/// A shell logs no more of a request than `event` and `count` give it.
pub trait Shell {
    type Rpc: ObjectRpc;
    type Custody: KeyCustody;
    type Gate: RateGate;
    type Outbox: Outbox;
    type Mailer: Mailer;
    type Mint: Mint;
    type Outbound: Outbound;
    type Hasher: Hasher;
    type Secrets: SecretSource;
    type Entropy: Entropy;
    fn rpc(&self) -> &Self::Rpc;
    fn custody(&self) -> &Self::Custody;
    fn gate(&self) -> &Self::Gate;
    fn outbox(&self) -> &Self::Outbox;
    fn mailer(&self) -> &Self::Mailer;
    fn mint(&self) -> &Self::Mint;
    fn outbound(&self) -> &Self::Outbound;
    fn hasher(&self) -> &Self::Hasher;
    fn secrets(&self) -> &Self::Secrets;
    /// A fresh entropy source.
    fn entropy(&self) -> Self::Entropy;
    /// The time of this request.
    fn now(&self) -> UnixTime;
    /// The address that the platform asserts, never one that a header names.
    fn client(&self) -> core::net::IpAddr;
    fn count(&self, _: Counter) {}
    fn event(&self, _: Event) {}
    /// What the answer and the line of this request are named by.
    fn request(&self) -> Option<RequestId> {
        None
    }
    fn last_backup(&self) -> impl Future<Output = LastBackup> {
        core::future::ready(LastBackup::Off)
    }
    /// Runs `work` to its end after the answer, and none of it before.
    fn after(&self, work: Later);
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Object {
    Account(AccountId),
    Passkeys,
    Directory,
    Provider,
}

pub trait ObjectRpc {
    fn load(
        &self,
        object: &Object,
        frame: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, RpcError>>;
    fn apply(
        &self,
        object: &Object,
        frame: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, RpcError>>;
    fn purge(
        &self,
        object: &Object,
        frame: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, RpcError>>;
}

/// Reads every row of an object, so no bound of [`Shell`]: nothing that serves a request may.
pub trait RowRpc {
    fn list(
        &self,
        object: &Object,
        frame: Vec<u8>,
    ) -> impl Future<Output = Result<Vec<u8>, RpcError>>;
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RpcError {
    Frame,
    Store,
    Transport,
}

pub trait Mint {
    /// For an effect that the object said it applied.
    fn receipt<K: StoreKey, R>(&self, effect: &Effect<K, R>) -> Receipt;
}

/// What a shell fetches, over `https` alone.
pub trait Outbound {
    /// The body, read no further than `MAX_RANGE_BYTES`.
    fn range(&self, range: &BreachRange) -> impl Future<Output = Result<Vec<u8>, OutboundError>>;
    /// The status of one `POST` that follows no redirect, has a time limit and is not logged.
    fn tell(&self, request: &LogoutRequest) -> impl Future<Output = Option<StatusCode>>;
}

pub trait Hasher {
    /// The frames hold a password: they go to the hasher alone, and to no log.
    fn hash(&self, frame: SecretBytes) -> impl Future<Output = Option<SecretBytes>>;
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundError {
    Unavailable,
}

#[cfg(test)]
mod tests {
    use super::*;

    const NO: Allowed = Allowed {
        get: false,
        post: false,
        put: false,
        patch: false,
        delete: false,
    };

    #[test]
    fn the_allow_line_lists_the_methods_in_order() {
        assert_eq!(listed(NO), "");
        assert_eq!(listed(Allowed { get: true, ..NO }), "GET");
        assert_eq!(listed(Allowed { post: true, ..NO }), "POST");
        assert_eq!(listed(Allowed { put: true, ..NO }), "PUT");
        assert_eq!(listed(Allowed { patch: true, ..NO }), "PATCH");
        assert_eq!(listed(Allowed { delete: true, ..NO }), "DELETE");
        assert_eq!(
            listed(Allowed {
                get: true,
                delete: true,
                ..NO
            }),
            "GET, DELETE"
        );
        let all = Allowed {
            get: true,
            post: true,
            put: true,
            patch: true,
            delete: true,
        };
        assert_eq!(listed(all), "GET, POST, PUT, PATCH, DELETE");
        let response = barred(Allowed { post: true, ..NO });
        assert_eq!(response.status().as_u16(), 405);
        assert_eq!(response.headers().len(), 3);
        assert_eq!(
            response
                .headers()
                .get("content-type")
                .map(HeaderValue::as_bytes),
            Some(&b"application/problem+json"[..])
        );
        assert_eq!(
            response
                .headers()
                .get("cache-control")
                .map(HeaderValue::as_bytes),
            Some(&b"no-store"[..])
        );
        assert_eq!(
            response.headers().get(ALLOW).map(HeaderValue::as_bytes),
            Some(&b"POST"[..])
        );
        assert_eq!(
            response.body().as_slice(),
            &br#"{"type":"https://ident.rs/problem/method","title":"The method is not allowed","status":405}"#[..]
        );
    }
}
