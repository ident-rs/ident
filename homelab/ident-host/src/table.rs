use crate::{Page, Route};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verb {
    Get,
    Post,
    Put,
    Patch,
    Delete,
    Other,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Allowed {
    pub(crate) get: bool,
    pub(crate) post: bool,
    pub(crate) put: bool,
    pub(crate) patch: bool,
    pub(crate) delete: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Found {
    Api(Route),
    Page(Page),
    Resume,
    Method(Allowed),
    Missing,
    Outside,
}

#[derive(Clone, Copy)]
struct Entries {
    get: Option<Found>,
    post: Option<Found>,
    put: Option<Found>,
    patch: Option<Found>,
    delete: Option<Found>,
}

const NONE: Entries = Entries {
    get: None,
    post: None,
    put: None,
    patch: None,
    delete: None,
};

const fn api(route: Route) -> Option<Found> {
    Some(Found::Api(route))
}

const fn page(page: Page) -> Option<Found> {
    Some(Found::Page(page))
}

const fn first_party(rest: &[&[u8]]) -> Entries {
    match rest {
        [b"setup"] => Entries {
            post: api(Route::Setup),
            ..NONE
        },
        [b"links", b"redeem"] => Entries {
            post: api(Route::Redeem),
            ..NONE
        },
        [b"enrol"] => Entries {
            post: api(Route::EnrolOpen),
            ..NONE
        },
        [b"enrol", b"passkey", b"start"] => Entries {
            post: api(Route::EnrolPasskeyStart),
            ..NONE
        },
        [b"enrol", b"passkey", b"finish"] => Entries {
            post: api(Route::EnrolPasskeyFinish),
            ..NONE
        },
        [b"enrol", b"pair", b"start"] => Entries {
            post: api(Route::EnrolPairStart),
            ..NONE
        },
        [b"enrol", b"pair", b"finish"] => Entries {
            post: api(Route::EnrolPairFinish),
            ..NONE
        },
        [b"login", b"passkey", b"start"] => Entries {
            post: api(Route::PasskeyStart),
            ..NONE
        },
        [b"login", b"passkey"] => Entries {
            post: api(Route::LoginPasskey),
            ..NONE
        },
        [b"login", b"pair"] => Entries {
            post: api(Route::LoginPair),
            ..NONE
        },
        [b"login", b"application"] => Entries {
            post: api(Route::LoginApplication),
            ..NONE
        },
        [b"step-up", b"passkey"] => Entries {
            post: api(Route::StepUpPasskey),
            ..NONE
        },
        [b"step-up", b"pair"] => Entries {
            post: api(Route::StepUpPair),
            ..NONE
        },
        [b"logout"] => Entries {
            post: api(Route::Logout),
            ..NONE
        },
        [b"recover", b"code"] => Entries {
            post: api(Route::RecoverCode),
            ..NONE
        },
        [b"recover", b"email"] => Entries {
            post: api(Route::RecoverEmail),
            ..NONE
        },
        [b"account"] => Entries {
            get: api(Route::Account),
            ..NONE
        },
        [b"account", b"sessions"] => Entries {
            get: api(Route::Sessions),
            delete: api(Route::SessionsEnd),
            ..NONE
        },
        [b"account", b"sessions", [_, ..]] => Entries {
            delete: api(Route::SessionRevoke),
            ..NONE
        },
        [b"account", b"name"] => Entries {
            put: api(Route::Rename),
            ..NONE
        },
        [b"account", b"passkeys", [_, ..]] => Entries {
            patch: api(Route::PasskeyRename),
            delete: api(Route::PasskeyRemove),
            ..NONE
        },
        [b"account", b"pair"] => Entries {
            delete: api(Route::PairRemove),
            ..NONE
        },
        [b"account", b"codes"] => Entries {
            post: api(Route::CodesRenew),
            ..NONE
        },
        [b"account", b"link"] => Entries {
            post: api(Route::DeviceLink),
            ..NONE
        },
        [b"account", b"consents"] => Entries {
            get: api(Route::Consents),
            ..NONE
        },
        [b"account", b"consents", [_, ..]] => Entries {
            delete: api(Route::ConsentRevoke),
            ..NONE
        },
        [b"consent"] => Entries {
            post: api(Route::Consent),
            ..NONE
        },
        [b"consent", b"question"] => Entries {
            post: api(Route::ConsentQuestion),
            ..NONE
        },
        [b"sign-out"] => Entries {
            post: api(Route::SignOut),
            ..NONE
        },
        [b"sign-out", b"question"] => Entries {
            post: api(Route::SignOutQuestion),
            ..NONE
        },
        [b"admin", b"users"] => Entries {
            get: api(Route::Users),
            post: api(Route::Invite),
            ..NONE
        },
        [b"admin", b"users", [_, ..]] => Entries {
            get: api(Route::User),
            delete: api(Route::Delete),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"disable"] => Entries {
            post: api(Route::Disable),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"enable"] => Entries {
            post: api(Route::Enable),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"open"] => Entries {
            post: api(Route::Open),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"groups"] => Entries {
            put: api(Route::SetGroups),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"name"] => Entries {
            put: api(Route::ChangeName),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"email"] => Entries {
            put: api(Route::ChangeEmail),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"vouch"] => Entries {
            post: api(Route::Vouch),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"end"] => Entries {
            put: api(Route::SetEnd),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"role"] => Entries {
            put: api(Route::SetRole),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"link"] => Entries {
            post: api(Route::AdminLink),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"sessions"] => Entries {
            get: api(Route::UserSessions),
            delete: api(Route::UserSessionsEnd),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"sessions", [_, ..]] => Entries {
            delete: api(Route::UserSessionEnd),
            ..NONE
        },
        [b"admin", b"users", [_, ..], b"audit"] => Entries {
            get: api(Route::Audit),
            ..NONE
        },
        [b"services"] => Entries {
            get: api(Route::Services),
            ..NONE
        },
        [b"services", [_, ..]] => Entries {
            get: api(Route::Service),
            ..NONE
        },
        [b"services", [_, ..], b"logo"] => Entries {
            get: api(Route::ServiceLogo),
            ..NONE
        },
        [b"services", [_, ..], b"picture"] => Entries {
            get: api(Route::ServicePicture),
            ..NONE
        },
        [b"admin", b"untold"] => Entries {
            get: api(Route::Untold),
            ..NONE
        },
        [b"reminders", [_, ..]] => Entries {
            delete: api(Route::ReminderDismiss),
            ..NONE
        },
        [b"admin", b"history"] => Entries {
            get: api(Route::History),
            ..NONE
        },
        [b"admin", b"export"] => Entries {
            post: api(Route::Export),
            ..NONE
        },
        [b"admin", b"messages"] => Entries {
            get: api(Route::Messages),
            post: api(Route::MessageSend),
            ..NONE
        },
        [b"admin", b"messages", [_, ..]] => Entries {
            delete: api(Route::MessageRemove),
            ..NONE
        },
        [b"admin", b"backup"] => Entries {
            get: api(Route::LastBackup),
            ..NONE
        },
        [b"admin", b"applications"] => Entries {
            get: api(Route::Applications),
            post: api(Route::ApplicationAdd),
            ..NONE
        },
        [b"admin", b"ready-applications"] => Entries {
            get: api(Route::ReadyApplications),
            ..NONE
        },
        [b"admin", b"applications", [_, ..]] => Entries {
            put: api(Route::ApplicationReplace),
            delete: api(Route::ApplicationRemove),
            ..NONE
        },
        [b"admin", b"applications", [_, ..], b"secret"] => Entries {
            post: api(Route::ApplicationSecret),
            ..NONE
        },
        [b"admin", b"groups"] => Entries {
            get: api(Route::Groups),
            post: api(Route::GroupMake),
            ..NONE
        },
        [b"admin", b"groups", [_, ..]] => Entries {
            put: api(Route::GroupRename),
            delete: api(Route::GroupRemove),
            ..NONE
        },
        [b"admin", b"services"] => Entries {
            get: api(Route::AdminServices),
            post: api(Route::ServiceAdd),
            put: api(Route::ServicesOrder),
            ..NONE
        },
        [b"admin", b"services", [_, ..]] => Entries {
            get: api(Route::AdminService),
            put: api(Route::ServiceReplace),
            delete: api(Route::ServiceRemove),
            ..NONE
        },
        [b"admin", b"services", [_, ..], b"logo"] => Entries {
            put: api(Route::LogoReplace),
            ..NONE
        },
        [b"admin", b"services", [_, ..], b"picture"] => Entries {
            put: api(Route::PictureAdd),
            ..NONE
        },
        [b"admin", b"services", [_, ..], b"nobody"] => Entries {
            post: api(Route::ServiceHide),
            ..NONE
        },
        [b"device", b"verify"] => Entries {
            post: api(Route::DeviceVerify),
            ..NONE
        },
        [b"device", b"approve"] => Entries {
            post: api(Route::DeviceApprove),
            ..NONE
        },
        [b"directory", b"roster"] => Entries {
            get: api(Route::DirectoryRoster),
            ..NONE
        },
        [b"directory", b"groups"] => Entries {
            post: api(Route::DirectoryGroupMake),
            ..NONE
        },
        [b"directory", b"groups", [_, ..]] => Entries {
            patch: api(Route::DirectoryGroupRename),
            delete: api(Route::DirectoryGroupRemove),
            ..NONE
        },
        [b"directory", b"memberships", [_, ..]] => Entries {
            put: api(Route::DirectorySetMemberships),
            ..NONE
        },
        _ => NONE,
    }
}

const fn elsewhere(segments: &[&[u8]]) -> Entries {
    match segments {
        [b"", b""] => Entries {
            get: page(Page::Home),
            ..NONE
        },
        [b"", b"setup"] => Entries {
            get: page(Page::Setup),
            ..NONE
        },
        [b"", b"link"] => Entries {
            get: page(Page::Link),
            ..NONE
        },
        [b"", b"login"] => Entries {
            get: page(Page::Login),
            ..NONE
        },
        [b"", b"consent"] => Entries {
            get: page(Page::Consent),
            ..NONE
        },
        [b"", b"sign-out"] => Entries {
            get: page(Page::SignOut),
            ..NONE
        },
        [b"", b"recover"] => Entries {
            get: page(Page::Recover),
            ..NONE
        },
        [b"", b"device"] => Entries {
            get: page(Page::Device),
            ..NONE
        },
        [b"", b"account"] => Entries {
            get: page(Page::Account),
            ..NONE
        },
        [b"", b"admin"] => Entries {
            get: page(Page::Admin),
            ..NONE
        },
        [b"", b"groups"] => Entries {
            get: page(Page::Groups),
            ..NONE
        },
        [b"", b"services"] => Entries {
            get: page(Page::Services),
            ..NONE
        },
        [b"", b"applications"] => Entries {
            get: page(Page::Applications),
            ..NONE
        },
        [b"", b"history"] => Entries {
            get: page(Page::History),
            ..NONE
        },
        [b"", b"health"] => Entries {
            get: page(Page::Health),
            ..NONE
        },
        [b"", b"health", b"backup"] => Entries {
            get: page(Page::Backup),
            ..NONE
        },
        [b"", b"login", b"resume"] => Entries {
            post: Some(Found::Resume),
            ..NONE
        },
        _ => NONE,
    }
}

pub(crate) const fn find(verb: Verb, segments: &[&[u8]]) -> Found {
    let (entries, none) = match segments {
        [b"", b"api", b"v1", rest @ ..] => (first_party(rest), Found::Missing),
        _ => (elsewhere(segments), Found::Outside),
    };
    let reached = match verb {
        Verb::Get => entries.get,
        Verb::Post => entries.post,
        Verb::Put => entries.put,
        Verb::Patch => entries.patch,
        Verb::Delete => entries.delete,
        Verb::Other => None,
    };
    match reached {
        Some(found) => found,
        None => {
            let allowed = Allowed {
                get: entries.get.is_some(),
                post: entries.post.is_some(),
                put: entries.put.is_some(),
                patch: entries.patch.is_some(),
                delete: entries.delete.is_some(),
            };
            match (
                allowed.get,
                allowed.post,
                allowed.put,
                allowed.patch,
                allowed.delete,
            ) {
                (false, false, false, false, false) => none,
                _ => Found::Method(allowed),
            }
        }
    }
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
    fn a_path_is_found_by_its_segments_alone() {
        let login: [&[u8]; 5] = [b"", b"api", b"v1", b"login", b"passkey"];
        assert_eq!(find(Verb::Post, &login), Found::Api(Route::LoginPasskey));
        let only_post = Found::Method(Allowed { post: true, ..NO });
        assert_eq!(find(Verb::Get, &login), only_post);
        assert_eq!(find(Verb::Other, &login), only_post);
        let sessions: [&[u8]; 5] = [b"", b"api", b"v1", b"account", b"sessions"];
        assert_eq!(
            find(Verb::Put, &sessions),
            Found::Method(Allowed {
                get: true,
                delete: true,
                ..NO
            })
        );
        assert_eq!(find(Verb::Get, &[]), Found::Outside);
        let bare: [&[u8]; 3] = [b"api", b"v1", b"setup"];
        assert_eq!(find(Verb::Post, &bare), Found::Outside);
        let trailing: [&[u8]; 3] = [b"", b"setup", b""];
        assert_eq!(find(Verb::Get, &trailing), Found::Outside);
        let prefix: [&[u8]; 3] = [b"", b"api", b"v1"];
        assert_eq!(find(Verb::Get, &prefix), Found::Missing);
        let slash: [&[u8]; 4] = [b"", b"api", b"v1", b""];
        assert_eq!(find(Verb::Get, &slash), Found::Missing);
        let slashed: [&[u8]; 6] = [b"", b"api", b"v1", b"admin", b"users", b"a/b"];
        assert_eq!(find(Verb::Get, &slashed), Found::Api(Route::User));
        let empty: [&[u8]; 6] = [b"", b"api", b"v1", b"admin", b"users", b""];
        assert_eq!(find(Verb::Get, &empty), Found::Missing);
    }
}
