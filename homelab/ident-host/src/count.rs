use crate::hand::{Door, Post};
use crate::{LimitName, Route};

pub(crate) const fn posted(post: Post) -> Option<LimitName> {
    match post {
        Post::Route(Route::DeviceVerify) => Some(LimitName::Account),
        Post::Route(route) => Some(route.limit()),
        Post::Resume => None,
    }
}

pub(crate) const fn behind(door: Door) -> Option<LimitName> {
    match door {
        Door::Authorize => Some(LimitName::Authorize),
        Door::DeviceAuthorization => Some(LimitName::DeviceAuthorization),
        Door::Token => Some(LimitName::Token),
        Door::EndSession => Some(LimitName::EndSession),
        Door::Public | Door::Userinfo => None,
    }
}

#[cfg(test)]
mod tests {
    use super::{behind, posted};
    use crate::hand::{Door, Hand, Post, hand};
    use crate::{LimitName, Route, Target};

    #[test]
    fn a_built_route_is_counted_against_its_own_limit() {
        for route in [
            Route::Setup,
            Route::EnrolPasskeyStart,
            Route::EnrolPasskeyFinish,
            Route::PasskeyStart,
            Route::LoginPasskey,
            Route::Consent,
            Route::ConsentQuestion,
            Route::SignOut,
            Route::SignOutQuestion,
            Route::ConsentRevoke,
            Route::Logout,
            Route::SessionRevoke,
            Route::SessionsEnd,
            Route::StepUpPasskey,
            Route::Redeem,
            Route::EnrolOpen,
            Route::Rename,
            Route::PasskeyRename,
            Route::PasskeyRemove,
            Route::PairRemove,
            Route::CodesRenew,
            Route::DeviceLink,
            Route::LoginPair,
            Route::LoginApplication,
            Route::StepUpPair,
            Route::EnrolPairStart,
            Route::EnrolPairFinish,
            Route::RecoverCode,
            Route::RecoverEmail,
            Route::Invite,
            Route::Delete,
            Route::Disable,
            Route::Enable,
            Route::Open,
            Route::SetGroups,
            Route::GroupMake,
            Route::GroupRename,
            Route::GroupRemove,
            Route::ChangeName,
            Route::ChangeEmail,
            Route::Vouch,
            Route::SetEnd,
            Route::SetRole,
            Route::AdminLink,
            Route::UserSessionsEnd,
            Route::UserSessionEnd,
            Route::DeviceApprove,
            Route::ReminderDismiss,
            Route::Export,
            Route::MessageSend,
            Route::MessageRemove,
        ] {
            let post = Post::Route(route);
            assert_eq!(hand(&Target::Api(route)), Hand::Posted(post));
            assert_eq!(posted(post), Some(route.limit()), "{route:?}");
        }
    }

    #[test]
    fn the_resume_is_behind_no_limit_and_a_typed_code_behind_the_accounts_under_its_address() {
        assert_eq!(posted(Post::Resume), None);
        assert_eq!(
            posted(Post::Route(Route::DeviceVerify)),
            Some(LimitName::Account)
        );
        assert_eq!(Route::DeviceVerify.limit(), LimitName::Device);
    }

    #[test]
    fn four_entries_of_the_provider_are_behind_a_limit() {
        for (door, limit) in [
            (Door::Authorize, Some(LimitName::Authorize)),
            (
                Door::DeviceAuthorization,
                Some(LimitName::DeviceAuthorization),
            ),
            (Door::Token, Some(LimitName::Token)),
            (Door::EndSession, Some(LimitName::EndSession)),
            (Door::Userinfo, None),
            (Door::Public, None),
        ] {
            assert_eq!(behind(door), limit, "{door:?}");
        }
    }
}
