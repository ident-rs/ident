use http::{Method, Request, Response};
use ident_accounts::Core;
use ident_oidc_provider::{Lifetimes, Provider, Refused, Route as ProviderRoute};

use crate::account::{
    codes_renew, device_link, enrol_open, pair_remove, passkey_remove, passkey_rename, redeem,
    rename,
};
use crate::admin;
use crate::authorize::{authorize, unavailable, unsupported};
use crate::bundle::stale;
use crate::client::{Clients, hold};
use crate::consents::{consents, revoke};
use crate::count;
use crate::device;
use crate::directory;
use crate::enrol::{enrol_finish, enrol_start};
use crate::fetched;
use crate::groups;
use crate::hand::{Door, Hand, Post, door, hand};
use crate::headers::{Class, dress};
use crate::health::{backup, health};
use crate::history::{exported, history};
use crate::limits::over;
use crate::listed::reads;
use crate::login::login;
use crate::manage;
use crate::messages;
use crate::pair;
use crate::posted::Posted;
use crate::problem::refused;
use crate::ready::ready;
use crate::recover::{by_code, by_email};
use crate::resume::{asking, consent_question, decided, resumed};
use crate::route::only_get;
use crate::services;
use crate::sessions::{account, logout, session_revoke, sessions, sessions_end, step_up};
use crate::setup::setup;
use crate::signout::{end_session, sign_out, sign_out_question};
use crate::start::start;
use crate::token::{token, userinfo};
use crate::untold::untold;
use crate::{
    Address, Bundle, Cause, ClientsError, Event, LimitName, Page, ProblemType, Reached, Ring,
    RingError, Route, Shell, Target, public_metadata, unrouted,
};

#[derive(Clone, Debug)]
pub struct Deployment {
    address: Address,
    lifetimes: Lifetimes,
    pages: Bundle,
    pub(crate) clients: Clients,
    pub(crate) mails: bool,
    pub(crate) passwords: bool,
}

impl Deployment {
    pub const fn new(address: Address, lifetimes: Lifetimes, pages: Bundle) -> Self {
        Self {
            address,
            lifetimes,
            pages,
            clients: Clients::NONE,
            mails: true,
            passwords: false,
        }
    }

    pub(crate) fn issuer(&self) -> &str {
        self.address.issuer().as_str()
    }

    pub(crate) fn has_device_page(&self) -> bool {
        self.pages.file(Page::Device.path()).is_some()
    }

    pub fn with_clients(self, list: &str) -> Result<Self, ClientsError> {
        Ok(Self {
            clients: Clients::read(list, self.address.issuer())?,
            ..self
        })
    }

    #[must_use]
    pub fn without_mail(self) -> Self {
        Self {
            mails: false,
            ..self
        }
    }

    #[must_use]
    pub fn with_passwords(self) -> Self {
        Self {
            passwords: true,
            ..self
        }
    }
}

pub(crate) async fn provider<S: Shell>(
    shell: &S,
    deployment: &Deployment,
) -> Option<(Ring, Provider)> {
    let now = shell.now();
    let ring = match Ring::read(shell, now).await {
        Err(RingError::Moved) => Ring::read(shell, now).await,
        read => read,
    };
    let ring = ring.ok()??;
    let keys = ring.signing_keys().ok()?;
    let provider = Provider::new(
        deployment.address.issuer().clone(),
        deployment.lifetimes,
        keys,
    )
    .and_then(Provider::with_end_session)
    .and_then(Provider::with_backchannel_logout)
    .ok()?
    .with_verification_uri(format!(
        "{}{}",
        deployment.address.own().as_str(),
        Page::Device.path()
    ));
    let provider = if deployment.has_device_page() {
        provider.with_device_authorization().ok()?
    } else {
        provider
    };
    Some((ring, provider))
}

async fn first_party<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    post: Post,
    posted: &Posted,
) -> Response<Vec<u8>> {
    match post {
        Post::Route(Route::LoginPasskey) => login(shell, core, posted).await,
        Post::Route(Route::PasskeyStart) => start(shell, core, posted).await,
        Post::Route(Route::Setup) => setup(shell, core, posted).await,
        Post::Route(Route::EnrolPasskeyStart) => enrol_start(shell, core, posted).await,
        Post::Route(Route::EnrolPasskeyFinish) => enrol_finish(shell, core, posted).await,
        Post::Route(Route::ConsentRevoke) => revoke(shell, core, &deployment.clients, posted).await,
        Post::Route(Route::Logout) => logout(shell, core, posted).await,
        Post::Route(Route::SessionRevoke) => session_revoke(shell, core, posted).await,
        Post::Route(Route::SessionsEnd) => sessions_end(shell, core, posted).await,
        Post::Route(Route::StepUpPasskey) => step_up(shell, core, posted).await,
        Post::Route(Route::Redeem) => redeem(shell, core, posted).await,
        Post::Route(Route::EnrolOpen) => enrol_open(shell, core, posted).await,
        Post::Route(Route::Rename) => rename(shell, core, posted).await,
        Post::Route(Route::PasskeyRename) => passkey_rename(shell, core, posted).await,
        Post::Route(Route::PasskeyRemove) => passkey_remove(shell, core, posted).await,
        Post::Route(Route::PairRemove) => pair_remove(shell, core, posted).await,
        Post::Route(Route::CodesRenew) => codes_renew(shell, core, posted).await,
        Post::Route(Route::DeviceLink) => device_link(shell, core, posted).await,
        Post::Route(Route::LoginPair) => pair::login(shell, core, posted).await,
        Post::Route(Route::StepUpPair) => pair::step_up(shell, core, posted).await,
        Post::Route(Route::EnrolPairStart) => pair::enrol_start(shell, core, posted).await,
        Post::Route(Route::EnrolPairFinish) => pair::enrol_finish(shell, core, posted).await,
        Post::Route(Route::RecoverCode) => by_code(shell, core, posted).await,
        Post::Route(Route::RecoverEmail) if !deployment.mails => refused(ProblemType::Missing),
        Post::Route(Route::RecoverEmail) => by_email(shell, core, posted),
        Post::Route(Route::Invite) => admin::invite(shell, core, deployment, posted).await,
        Post::Route(Route::Delete) => admin::delete(shell, core, posted).await,
        Post::Route(Route::Disable) => admin::disable(shell, core, posted).await,
        Post::Route(Route::Enable) => admin::enable(shell, core, posted).await,
        Post::Route(Route::Open) => admin::open(shell, core, posted).await,
        Post::Route(Route::SetGroups) => admin::set_groups(shell, core, deployment, posted).await,
        Post::Route(Route::GroupMake) => groups::make(shell, core, deployment, posted).await,
        Post::Route(Route::GroupRename) => groups::rename(shell, core, deployment, posted).await,
        Post::Route(Route::GroupRemove) => groups::remove(shell, core, deployment, posted).await,
        Post::Route(Route::ChangeName) => admin::change_name(shell, core, posted).await,
        Post::Route(Route::ChangeEmail) => admin::change_email(shell, core, posted).await,
        Post::Route(Route::Vouch) => admin::vouch(shell, core, posted).await,
        Post::Route(Route::SetEnd) => admin::set_end(shell, core, posted).await,
        Post::Route(Route::SetRole) => admin::set_role(shell, core, posted).await,
        Post::Route(Route::AdminLink) => admin::link(shell, core, deployment.mails, posted).await,
        Post::Route(Route::UserSessionEnd) => admin::user_session_end(shell, core, posted).await,
        Post::Route(Route::UserSessionsEnd) => admin::user_sessions_end(shell, core, posted).await,
        Post::Route(Route::ApplicationAdd) => manage::add(shell, core, deployment, posted).await,
        Post::Route(Route::ApplicationReplace) => {
            manage::replace(shell, core, deployment, posted).await
        }
        Post::Route(Route::ApplicationRemove) => {
            manage::remove(shell, core, deployment, posted).await
        }
        Post::Route(Route::ApplicationSecret) => {
            manage::renew(shell, core, deployment, posted).await
        }
        Post::Route(Route::ServiceAdd) => services::add(shell, core, posted).await,
        Post::Route(Route::ServicesOrder) => services::order(shell, core, posted).await,
        Post::Route(Route::ServiceReplace) => services::replace(shell, core, posted).await,
        Post::Route(Route::ServiceRemove) => services::remove(shell, core, posted).await,
        Post::Route(Route::LogoReplace) => services::logo_replace(shell, core, posted).await,
        Post::Route(Route::PictureAdd) => services::picture_add(shell, core, posted).await,
        Post::Route(Route::ServiceHide) => services::hide(shell, core, posted).await,
        Post::Route(Route::ReminderDismiss) => messages::dismiss(shell, core, posted).await,
        Post::Route(Route::Export) => exported(shell, core, posted).await,
        Post::Route(Route::MessageSend) => messages::send(shell, core, deployment, posted).await,
        Post::Route(Route::MessageRemove) => messages::remove(shell, core, posted).await,
        Post::Resume
        | Post::Route(
            Route::LoginApplication
            | Route::Consent
            | Route::ConsentQuestion
            | Route::SignOut
            | Route::SignOutQuestion
            | Route::DeviceVerify
            | Route::DeviceApprove,
        ) => {
            let Some((ring, provider)) = provider(shell, deployment).await else {
                return unavailable();
            };
            if hold(shell, &ring, &provider, &deployment.clients)
                .await
                .is_none()
            {
                return unavailable();
            }
            match post {
                Post::Route(Route::LoginApplication) => {
                    asking(shell, core, &provider, posted).await
                }
                Post::Route(Route::Consent) => decided(shell, core, &provider, posted).await,
                Post::Route(Route::ConsentQuestion) => {
                    consent_question(shell, core, &deployment.clients, &provider, posted).await
                }
                Post::Route(Route::SignOut) => sign_out(shell, core, &provider, posted).await,
                Post::Route(Route::SignOutQuestion) => {
                    sign_out_question(shell, &provider, posted).await
                }
                Post::Route(Route::DeviceVerify) => {
                    device::verify(shell, core, &provider, posted).await
                }
                Post::Route(Route::DeviceApprove) => {
                    device::approve(shell, core, &provider, posted).await
                }
                _ => resumed(shell, core, &provider, posted).await,
            }
        }
        Post::Route(
            Route::Account
            | Route::Sessions
            | Route::Consents
            | Route::Users
            | Route::Groups
            | Route::User
            | Route::UserSessions
            | Route::Audit
            | Route::Services
            | Route::Service
            | Route::ServiceLogo
            | Route::ServicePicture
            | Route::LastBackup
            | Route::Applications
            | Route::ReadyApplications
            | Route::AdminServices
            | Route::AdminService
            | Route::Untold
            | Route::Messages
            | Route::History
            | Route::DirectoryRoster
            | Route::DirectoryGroupMake
            | Route::DirectoryGroupRename
            | Route::DirectoryGroupRemove
            | Route::DirectorySetMemberships,
        ) => unsupported(),
    }
}

/// A shell hands every one here, a page's too.
pub async fn serve<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    request: Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let target = Target::resolve(request.method(), request.uri().path());
    let mut reached = Reached::of(&target);
    let (class, mut response) =
        answer(shell, core, deployment, request, &target, &mut reached).await;
    let problem = response.extensions_mut().remove::<ProblemType>();
    let status = response.status().as_u16();
    // A 500 that this crate did not make is the provider's.
    let cause = response.extensions_mut().remove::<Cause>();
    let cause = cause.or_else(|| (status == 500).then_some(Cause::Provider));
    shell.event(Event::new(reached, status, problem).because(cause));
    dress(class, response)
}

async fn answer<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    request: Request<Vec<u8>>,
    target: &Target,
    reached: &mut Reached,
) -> (Class, Response<Vec<u8>>) {
    let response = match hand(target) {
        Hand::Unrouted => {
            unrouted(request.method(), request.uri().path()).unwrap_or_else(unsupported)
        }
        Hand::Page => match deployment.pages.file(request.uri().path()) {
            Some(file) => {
                let class = match target {
                    Target::Page(Page::Services) => Class::DrawingPage,
                    _ => Class::Page,
                };
                return (class, file.answer());
            }
            None => unsupported(),
        },
        Hand::Health => match over(shell, Some(LimitName::Health)).await {
            Some(refusal) => refusal,
            None => health(shell, deployment).await,
        },
        Hand::Backup => match over(shell, Some(LimitName::Health)).await {
            Some(refusal) => refusal,
            None => backup(shell).await,
        },
        Hand::Read(_) if fetched::read_elsewhere(&request) => refused(ProblemType::Origin),
        Hand::Read(route) => match (over(shell, Some(route.limit())).await, route) {
            (Some(refusal), _) => refusal,
            (None, Route::Account) => account(shell, core, &request).await,
            (None, Route::Sessions) => sessions(shell, core, &request).await,
            (None, Route::Users) => admin::users(shell, core, &request).await,
            (None, Route::User) => admin::user(shell, core, &request).await,
            (None, Route::UserSessions) => admin::user_sessions(shell, core, &request).await,
            (None, Route::Audit) => admin::audit(shell, core, &request).await,
            (None, Route::Services) => services::own(shell, core, deployment, &request).await,
            (None, Route::Service) => services::guide(shell, core, &request).await,
            (None, Route::ServiceLogo) => match services::logo(shell, core, &request).await {
                Ok(logo) => return (Class::Logo, logo),
                Err(answer) => answer,
            },
            (None, Route::ServicePicture) => match services::picture(shell, core, &request).await {
                Ok(picture) => return (Class::Logo, picture),
                Err(answer) => answer,
            },
            (None, Route::LastBackup) => services::last_backup(shell, core, &request).await,
            (None, Route::Applications) => manage::all(shell, core, deployment, &request).await,
            (None, Route::ReadyApplications) => ready(shell, core, &request).await,
            (None, Route::Groups) => groups::all(shell, core, deployment, &request).await,
            (None, Route::AdminServices) => services::all(shell, core, &request).await,
            (None, Route::Untold) => untold(shell, core, &request).await,
            (None, Route::Messages) => messages::all(shell, core, &request).await,
            (None, Route::History) => history(shell, core, &request).await,
            (None, Route::AdminService) => services::whole(shell, core, &request).await,
            (None, Route::Consents) => consents(shell, core, &deployment.clients, &request).await,
            (None, Route::DirectoryRoster) => {
                directory::roster(shell, core, deployment, &request).await
            }
            (None, _) => unsupported(),
        },
        Hand::Machine(route) => match (over(shell, Some(route.limit())).await, route) {
            (Some(refusal), _) => refusal,
            (None, Route::DirectoryGroupMake) => {
                directory::group_make(shell, deployment, &request).await
            }
            (None, Route::DirectoryGroupRename) => {
                directory::group_rename(shell, deployment, &request).await
            }
            (None, Route::DirectoryGroupRemove) => {
                directory::group_remove(shell, deployment, &request).await
            }
            (None, Route::DirectorySetMemberships) => {
                directory::set_memberships(shell, deployment, &request).await
            }
            (None, _) => unsupported(),
        },
        Hand::Posted(post) => match Posted::read(deployment.address.own(), request) {
            Err(kind) => refused(kind),
            Ok(posted) => match over(shell, count::posted(post)).await {
                Some(refusal) => refusal,
                None => first_party(shell, core, deployment, post, &posted).await,
            },
        },
        Hand::Outside => {
            if let Some(file) = deployment.pages.file(request.uri().path()) {
                *reached = Reached::Asset;
                return if request.method() == Method::GET {
                    (Class::Asset, file.answer())
                } else {
                    (Class::FirstParty, only_get())
                };
            }
            if let Some(again) = stale(request.method(), request.uri().path()) {
                *reached = Reached::Asset;
                return (Class::FirstParty, again);
            }
            let route = ProviderRoute::of(deployment.address.issuer(), &request);
            *reached = Reached::Provider(route);
            if route == ProviderRoute::NotFound
                && let Some(page) = deployment.pages.nowhere(&request)
            {
                return (Class::Page, page);
            }
            let Some(door) = door(route) else {
                let refusal = route.refusal().unwrap_or_else(unsupported);
                return (Class::Provider, refusal);
            };
            if door == Door::Authorize && fetched::by_script(&request) {
                return (Class::Provider, refused(ProblemType::Origin));
            }
            if let Some(refusal) = over(shell, count::behind(door)).await {
                return (Class::Provider, refusal);
            }
            let Some((ring, provider)) = provider(shell, deployment).await else {
                return (Class::Provider, unavailable());
            };
            if reads(door)
                && hold(shell, &ring, &provider, &deployment.clients)
                    .await
                    .is_none()
            {
                return (Class::Provider, unavailable());
            }
            let mut response = match door {
                Door::Public => public_metadata(&provider, &request),
                Door::Authorize => authorize(shell, core, deployment, &provider, request).await,
                Door::DeviceAuthorization => {
                    device::authorization(shell, core, &provider, &ring, &request).await
                }
                Door::Token => token(shell, core, &provider, &ring, &request).await,
                Door::Userinfo => userinfo(shell, core, &provider, &ring, &request).await,
                Door::EndSession => end_session(shell, core, &provider, &request).await,
            };
            if let Some(why) = response.extensions_mut().remove::<Refused>() {
                let words = [why.reason(), why.advice()];
                *response.body_mut() = deployment.pages.saying(why.title(), &words);
                return (Class::Page, response);
            }
            return (Class::Provider, response);
        }
    };
    (Class::FirstParty, response)
}
