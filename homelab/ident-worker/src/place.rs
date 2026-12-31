use ident_accounts::Domain;
use ident_host::{Object, RpcError};

use crate::rpc::{Call, Class};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Account,
    Passkeys,
    Directory,
    Provider,
}

impl Kind {
    pub(crate) const ALL: [Self; 4] = [
        Self::Account,
        Self::Passkeys,
        Self::Directory,
        Self::Provider,
    ];

    pub(crate) const fn class(self) -> &'static str {
        match self {
            Self::Account => "IdentAccount",
            Self::Passkeys => "IdentPasskeys",
            Self::Directory => "IdentDirectory",
            Self::Provider => "IdentProvider",
        }
    }

    pub(crate) const fn binding(self) -> &'static str {
        match self {
            Self::Account => "ACCOUNTS",
            Self::Passkeys => "PASSKEYS",
            Self::Directory => "DIRECTORY",
            Self::Provider => "PROVIDER",
        }
    }

    pub(crate) const fn calls(self) -> Class {
        match self {
            Self::Account => Class::Account,
            Self::Passkeys | Self::Directory | Self::Provider => Class::Provider,
        }
    }

    pub(crate) const fn holds(self, domain: &Domain) -> bool {
        matches!(
            (self, domain),
            (Self::Account, Domain::Account(_))
                | (Self::Passkeys, Domain::Passkeys)
                | (Self::Directory, Domain::Directory)
                | (Self::Provider, Domain::Provider)
        )
    }
}

pub(crate) fn place(object: &Object, call: Call) -> Option<(Kind, String)> {
    let (kind, name) = match object {
        Object::Account(id) => (Kind::Account, id.to_string()),
        Object::Passkeys => (Kind::Passkeys, "passkeys".to_owned()),
        Object::Directory => (Kind::Directory, "directory".to_owned()),
        Object::Provider => (Kind::Provider, "provider".to_owned()),
        _ => return None,
    };
    match (call, kind.calls()) {
        (Call::Purge, Class::Provider) => None,
        _ => Some((kind, name)),
    }
}

pub(crate) const fn failure(status: u16) -> Option<RpcError> {
    match status {
        200 => None,
        400 => Some(RpcError::Frame),
        500 => Some(RpcError::Store),
        _ => Some(RpcError::Transport),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use ident_accounts::{AccountId, Domain};
    use ident_host::{Object, RpcError};

    use super::{Kind, failure, place};
    use crate::rpc::Call;

    type Result<T = ()> = core::result::Result<T, String>;

    fn account(text: &str) -> Result<AccountId> {
        AccountId::parse(text).map_err(|e| format!("{e:?}"))
    }

    fn placed(object: &Object, call: Call) -> Option<(&'static str, String)> {
        place(object, call).map(|(kind, name)| (kind.binding(), name))
    }

    #[test]
    fn each_object_is_one_name_in_its_own_namespace() -> Result {
        let (one, two) = ("AAAAAAAAAAAAAAAAAAAAAA", "AAAAAAAAAAAAAAAAAAAAAQ");
        let want = [
            (Object::Account(account(one)?), "ACCOUNTS", one),
            (Object::Account(account(two)?), "ACCOUNTS", two),
            (Object::Passkeys, "PASSKEYS", "passkeys"),
            (Object::Directory, "DIRECTORY", "directory"),
            (Object::Provider, "PROVIDER", "provider"),
        ];
        let mut seen = BTreeSet::new();
        for (object, binding, name) in want {
            for call in [Call::Load, Call::Apply, Call::List] {
                assert_eq!(placed(&object, call), Some((binding, name.to_owned())));
            }
            assert!(seen.insert((binding, name)));
        }
        Ok(())
    }

    #[test]
    fn a_purge_is_sent_to_an_account_alone() -> Result {
        let id = "AAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            placed(&Object::Account(account(id)?), Call::Purge),
            Some(("ACCOUNTS", id.to_owned()))
        );
        for object in [Object::Passkeys, Object::Directory, Object::Provider] {
            assert_eq!(placed(&object, Call::Purge), None);
        }
        Ok(())
    }

    #[test]
    fn each_class_holds_one_domain() -> Result {
        let domains = [
            Domain::Account(account("AAAAAAAAAAAAAAAAAAAAAA")?),
            Domain::Passkeys,
            Domain::Directory,
            Domain::Provider,
        ];
        for (i, kind) in Kind::ALL.into_iter().enumerate() {
            for (j, domain) in domains.iter().enumerate() {
                assert_eq!(kind.holds(domain), i == j, "{kind:?} {domain:?}");
            }
        }
        Ok(())
    }

    #[test]
    fn a_status_is_read_as_the_failure_it_says() {
        assert_eq!(failure(200), None);
        assert_eq!(failure(400), Some(RpcError::Frame));
        assert_eq!(failure(500), Some(RpcError::Store));
        for status in [0, 201, 204, 302, 404, 429, 499, 501, 502, 503] {
            assert_eq!(failure(status), Some(RpcError::Transport), "{status}");
        }
    }
}
