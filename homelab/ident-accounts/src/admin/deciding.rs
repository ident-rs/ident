use crate::error::Refusal;
use crate::names::{Role, Standing};
use crate::session::{Freshness, Method};

pub(super) const fn barred(role: Role, login: Freshness, _: Method) -> Option<Refusal> {
    match (role, login) {
        (Role::Member, _) => Some(Refusal::Forbidden),
        (Role::Admin, Freshness::Stale) => Some(Refusal::StepUp),
        (Role::Admin, Freshness::Fresh) => None,
    }
}

pub(super) const fn barred_without_passkey(
    role: Role,
    login: Freshness,
    method: Method,
) -> Option<Refusal> {
    match (barred(role, login, method), method) {
        (None, Method::Passkey) => None,
        (None | Some(Refusal::StepUp), _) => Some(Refusal::NoPasskey),
        (other, _) => other,
    }
}

pub(super) const fn reigns(role: Role, standing: Standing) -> bool {
    matches!((role, standing), (Role::Admin, Standing::Active))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Exit {
    Open,
    Withdraw,
    Changed,
}

pub(super) const fn exit(reigns: bool, epoch: u64, withdrawn: Option<u64>) -> Exit {
    match withdrawn {
        _ if !reigns => Exit::Open,
        None => Exit::Withdraw,
        Some(at) if at == epoch => Exit::Open,
        Some(_) => Exit::Changed,
    }
}

#[cfg(test)]
mod tests {
    use super::{Exit, barred, barred_without_passkey, exit, reigns};
    use crate::error::Refusal;
    use crate::names::{Role, Standing};
    use crate::session::{Freshness, Method};

    #[test]
    fn the_role_is_refused_before_the_age_of_the_login() {
        let on = |role, login| barred(role, login, Method::PasswordTotp);
        assert_eq!(on(Role::Member, Freshness::Stale), Some(Refusal::Forbidden));
        assert_eq!(on(Role::Member, Freshness::Fresh), Some(Refusal::Forbidden));
        assert_eq!(on(Role::Admin, Freshness::Stale), Some(Refusal::StepUp));
        assert_eq!(on(Role::Admin, Freshness::Fresh), None);
    }

    #[test]
    fn a_role_is_changed_with_a_fresh_passkey_only() {
        for login in [Freshness::Fresh, Freshness::Stale] {
            for method in [Method::Passkey, Method::PasswordTotp] {
                let on = |role| barred_without_passkey(role, login, method);
                let allowed = login == Freshness::Fresh && method == Method::Passkey;
                let refusal = (!allowed).then_some(Refusal::NoPasskey);
                assert_eq!(on(Role::Admin), refusal, "{login:?} {method:?}");
                assert_eq!(on(Role::Member), Some(Refusal::Forbidden));
            }
        }
    }

    #[test]
    fn an_active_admin_leaves_only_at_the_epoch_it_was_withdrawn_for() {
        assert!(reigns(Role::Admin, Standing::Active));
        assert!(!reigns(Role::Admin, Standing::Pending));
        assert!(!reigns(Role::Admin, Standing::Disabled));
        assert!(!reigns(Role::Member, Standing::Active));
        assert_eq!(exit(false, 5, None), Exit::Open);
        assert_eq!(exit(true, 5, None), Exit::Withdraw);
        assert_eq!(exit(true, 5, Some(5)), Exit::Open);
        assert_eq!(exit(true, 6, Some(5)), Exit::Changed);
    }
}
