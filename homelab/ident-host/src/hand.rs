use ident_oidc_provider::Route as ProviderRoute;

use crate::{Page, Route, Target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Hand {
    Unrouted,
    Page,
    Health,
    Backup,
    Read(Route),
    Machine(Route),
    Posted(Post),
    Outside,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Post {
    Route(Route),
    Resume,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Door {
    Public,
    Authorize,
    DeviceAuthorization,
    Token,
    Userinfo,
    EndSession,
}

pub(crate) const fn hand(target: &Target) -> Hand {
    match target {
        Target::Method | Target::Missing => Hand::Unrouted,
        Target::Page(Page::Health) => Hand::Health,
        Target::Page(Page::Backup) => Hand::Backup,
        Target::Page(_) => Hand::Page,
        Target::Api(
            route @ (Route::Account
            | Route::Sessions
            | Route::Consents
            | Route::Users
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
            | Route::Groups
            | Route::AdminServices
            | Route::AdminService
            | Route::Untold
            | Route::Messages
            | Route::History
            | Route::DirectoryRoster),
        ) => Hand::Read(*route),
        Target::Api(
            route @ (Route::DirectoryGroupMake
            | Route::DirectoryGroupRename
            | Route::DirectoryGroupRemove
            | Route::DirectorySetMemberships),
        ) => Hand::Machine(*route),
        Target::Api(route) => Hand::Posted(Post::Route(*route)),
        Target::Resume => Hand::Posted(Post::Resume),
        Target::Outside => Hand::Outside,
    }
}

pub(crate) const fn door(route: ProviderRoute) -> Option<Door> {
    match route {
        ProviderRoute::Metadata | ProviderRoute::AuthorizationServer | ProviderRoute::Jwks => {
            Some(Door::Public)
        }
        ProviderRoute::Authorize => Some(Door::Authorize),
        ProviderRoute::DeviceAuthorization => Some(Door::DeviceAuthorization),
        ProviderRoute::Token => Some(Door::Token),
        ProviderRoute::Userinfo => Some(Door::Userinfo),
        ProviderRoute::EndSession => Some(Door::EndSession),
        _ => None,
    }
}
