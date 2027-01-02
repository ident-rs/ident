mod accounts;
mod applications;
mod groups;
mod messages;
mod reminders;
mod services;

use ident_accounts::{
    CredentialLabel, Email, Founder, FullName, Identifier, LinkToken, Older, PasswordChoice,
    SetupToken, Username,
};
use ident_factor::{OtpCode, RecoveryCode};
use ident_oidc_provider::{Scopes, Ticket};
use ident_webauthn_rp::RegistrationResponse;
use serde::{Deserialize, Serialize};

use crate::client::given;

pub(crate) use accounts::role;
pub use accounts::{
    Account, Audit, ChangeEmail, ChangeName, Changed, Happened, Invite, Invited, Link, Passkey,
    Relink, Session, Sessions, SetEnd, SetGroups, SetRole, User, Users, Vouch,
};
pub use applications::{
    ApplicationForm, ApplicationRenewed, ApplicationSaved, ApplicationVersion, Why,
};
pub(crate) use applications::{ApplicationList, Applied};
pub(crate) use groups::Gathered;
pub use groups::{GroupForm, GroupWhy};
pub use messages::{Message, MessageForm, MessageSent, Messages, Several, To};
pub use reminders::{Named, Reminder};
pub(crate) use services::groups_of;
pub use services::{
    App, Device, Guide, LastBackup, LogoForm, Picture, PictureForm, Section, SectionText, Service,
    ServiceAdded, ServiceForm, ServiceWhole, Services, ServicesOrder, Texts, Tile, Untold,
    UntoldList,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Setup {
    token: String,
    username: String,
    email: String,
    name: String,
}

impl Setup {
    pub(crate) fn read(&self) -> Option<(SetupToken, Founder)> {
        let founder = Founder::new(
            Username::parse(&self.username).ok()?,
            Email::parse(&self.email).ok()?,
            FullName::parse(&self.name).ok()?,
        );
        Some((SetupToken::parse(&self.token).ok()?, founder))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolPasskeyFinish {
    label: String,
    response: RegistrationResponse,
    #[serde(default)]
    keep: bool,
}

const fn older(keep: bool) -> Older {
    if keep { Older::Kept } else { Older::Removed }
}

impl EnrolPasskeyFinish {
    pub(crate) fn read(self) -> Option<(CredentialLabel, RegistrationResponse, Older)> {
        let label = CredentialLabel::parse(&self.label).ok()?;
        Some((label, self.response, older(self.keep)))
    }
}

#[derive(Serialize)]
pub struct EnrolOpened {
    pub(crate) username: String,
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub(crate) recovery: bool,
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub(crate) device: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) until: Option<u64>,
}

#[derive(Serialize)]
pub struct Before {
    kept: bool,
    passkeys: usize,
    pair: bool,
}

impl Before {
    pub(crate) fn of(before: &ident_accounts::Before) -> Self {
        Self {
            kept: before.older() == Older::Kept,
            passkeys: before.passkeys(),
            pair: before.pair(),
        }
    }
}

#[derive(Serialize)]
pub struct EnrolPasskeyFinished {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) codes: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) older: Option<Before>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PairForm {
    identifier: String,
    password: String,
    code: String,
}

impl PairForm {
    pub(crate) fn read(&self) -> Option<ident_accounts::PairForm> {
        ident_accounts::PairForm::new(&self.identifier, &self.password, &self.code).ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolPairStart {
    password: String,
}

impl EnrolPairStart {
    pub(crate) fn read(&self) -> Option<PasswordChoice> {
        PasswordChoice::new(&self.password).ok()
    }
}

#[derive(Serialize)]
pub struct EnrolPairStarted {
    pub(crate) uri: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolPairFinish {
    code: String,
    #[serde(default)]
    keep: bool,
}

impl EnrolPairFinish {
    pub(crate) fn read(&self) -> Option<(OtpCode, Older)> {
        Some((OtpCode::parse(&self.code).ok()?, older(self.keep)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Redeem {
    token: String,
}

impl Redeem {
    pub(crate) fn read(&self) -> Option<LinkToken> {
        LinkToken::parse(&self.token).ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverCode {
    identifier: String,
    code: String,
}

impl RecoverCode {
    pub(crate) fn read(&self) -> Option<(Identifier, RecoveryCode)> {
        let who = Identifier::parse(&self.identifier).ok()?;
        Some((who, RecoveryCode::parse(&self.code).ok()?))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoverEmail {
    email: String,
}

impl RecoverEmail {
    pub(crate) fn read(&self) -> Option<Email> {
        Email::parse(&self.email).ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Name {
    name: String,
}

impl Name {
    pub(crate) fn read(&self) -> Option<FullName> {
        FullName::parse(&self.name).ok()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRename {
    label: String,
}

impl PasskeyRename {
    pub(crate) fn read(&self) -> Option<CredentialLabel> {
        CredentialLabel::parse(&self.label).ok()
    }
}

#[derive(Serialize)]
pub struct Codes {
    pub(crate) codes: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Resume {
    ticket: String,
}

impl Resume {
    pub(crate) fn read(&self) -> Option<Ticket> {
        Ticket::parse(&self.ticket).ok()
    }
}

#[derive(Serialize)]
pub struct Resumed {
    pub(crate) location: String,
}

#[derive(Serialize)]
pub struct Asking {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_name: Option<String>,
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub(crate) passkey_only: bool,
}

#[derive(Serialize)]
pub struct ConsentQuestion {
    pub(crate) client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_name: Option<String>,
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub(crate) alike: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<String>,
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    pub(crate) remember: bool,
}

/// Without `scope` it is a refusal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consent {
    ticket: String,
    #[serde(default, deserialize_with = "given")]
    scope: Option<String>,
    #[serde(default)]
    remember: bool,
}

impl Consent {
    pub(crate) fn read(&self) -> Option<(Ticket, Option<Scopes>, bool)> {
        let scopes = match &self.scope {
            Some(text) => Some(Scopes::parse(text).ok()?),
            None => None,
        };
        Some((Ticket::parse(&self.ticket).ok()?, scopes, self.remember))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceCode {
    pub(crate) user_code: String,
}

#[derive(Serialize)]
pub struct DeviceQuestion<'a> {
    pub(crate) ticket: &'a str,
    pub(crate) client_id: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_name: Option<&'a str>,
    pub(crate) scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<&'a str>,
    pub(crate) started: u64,
    pub(crate) expires: u64,
}

/// Without `client_id` and `scope` it is a refusal.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceDecision {
    pub(crate) ticket: String,
    #[serde(default, deserialize_with = "given")]
    pub(crate) client_id: Option<String>,
    #[serde(default, deserialize_with = "given")]
    pub(crate) scope: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignOut {
    request: String,
    confirm: bool,
}

impl SignOut {
    pub(crate) fn read(self) -> (String, bool) {
        (self.request, self.confirm)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignOutQuestionRequest {
    request: String,
}

impl SignOutQuestionRequest {
    pub(crate) fn read(self) -> String {
        self.request
    }
}

#[derive(Serialize)]
pub struct SignOutQuestion {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_name: Option<String>,
}

#[derive(Serialize)]
pub struct SignedOut {
    signed_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    location: Option<String>,
}

impl SignedOut {
    pub(crate) const fn ended(location: Option<String>) -> Self {
        Self {
            signed_out: true,
            location,
        }
    }

    pub(crate) const fn kept() -> Self {
        Self {
            signed_out: false,
            location: None,
        }
    }
}

#[derive(Serialize)]
pub struct KeptConsent {
    pub(crate) id: String,
    pub(crate) client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) client_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) resource: Option<String>,
    pub(crate) expires: u64,
}

#[derive(Serialize)]
pub struct Consents {
    pub(crate) consents: Vec<KeptConsent>,
}

#[cfg(test)]
mod tests {
    use ident_accounts::{Method, Role, Standing};

    use super::accounts::{method, role, standing};
    use super::services::address;
    use crate::{QueuedFollowup, QueuedMail};

    trait Unprinted {
        const PRINTS: bool = false;
    }
    struct Of<T>(core::marker::PhantomData<T>);
    impl<T> Unprinted for Of<T> {}
    impl<T: core::fmt::Debug> Of<T> {
        const PRINTS: bool = true;
    }

    #[test]
    fn nothing_that_carries_a_token_a_password_a_code_or_a_key_can_be_printed() {
        macro_rules! prints {
            ($($name:ty),* $(,)?) => { [$((stringify!($name), Of::<$name>::PRINTS)),*] };
        }
        assert_eq!(prints![super::Service], [("super::Service", true)]);
        for (name, printed) in prints![
            QueuedFollowup,
            QueuedMail,
            super::Setup,
            super::EnrolPasskeyFinished,
            super::PairForm,
            super::EnrolPairStart,
            super::EnrolPairStarted,
            super::EnrolPairFinish,
            super::Redeem,
            super::RecoverCode,
            super::Codes,
            super::Resume,
            super::Resumed,
            super::Consent,
            super::DeviceCode,
            super::DeviceQuestion<'_>,
            super::DeviceDecision,
            super::SignOut,
            super::SignOutQuestionRequest,
            super::SignedOut,
            super::Invited,
            super::Link,
            super::ApplicationSaved,
            super::ApplicationRenewed,
        ] {
            assert!(!printed, "{name}");
        }
    }

    #[test]
    fn a_role_a_standing_and_a_method_have_one_text_each() {
        assert_eq!(role(Role::Member), Some("member"));
        assert_eq!(role(Role::Admin), Some("admin"));
        assert_eq!(standing(Standing::Pending), Some("pending"));
        assert_eq!(standing(Standing::Active), Some("active"));
        assert_eq!(standing(Standing::Disabled), Some("disabled"));
        assert_eq!(standing(Standing::Ended), Some("ended"));
        assert_eq!(method(Method::Passkey), Some("passkey"));
        assert_eq!(method(Method::PasswordTotp), Some("pair"));
    }

    #[test]
    fn an_address_is_whole_https_with_a_host_alone() {
        for text in [
            "https://notes.example.org",
            "https://notes.example.org:8443/a%20b?c=d#/room/e",
            "https://[::1]/",
        ] {
            assert!(address(text), "{text}");
        }
        let long = format!("https://a.example/{}", "x".repeat(1_007));
        assert_eq!(long.len(), 1_025);
        assert!(address(&long[..1_024]));
        for text in [
            "",
            "https://",
            "https:///a",
            "http://a.example",
            "HTTPS://a.example",
            "javascript:alert(1)",
            "//a.example",
            "https:a.example",
            "https://good.example@evil.example/",
            "https://a.example/ b",
            "https://a.example\\@b.example",
            "https://a.example/\"",
            "https://a.example/\n",
            " https://a.example",
            "https://\u{e4}.example",
            &long,
        ] {
            assert!(!address(text), "{text:?}");
        }
    }
}
