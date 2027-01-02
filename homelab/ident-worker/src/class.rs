use ident_accounts::Key;
use ident_base::{Codec, Scope, StoreKey};
use ident_host::ProviderKey;
use js_sys::Promise;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::future_to_promise;
use web_sys::Request;

use crate::js::{self, DurableObjectState};
use crate::place::Kind;
use crate::{rpc, store};

trait Held: Ord + Clone {
    type Key: StoreKey + Codec;
    fn own(key: &Self::Key) -> bool;
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Account;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Passkeys;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Directory;

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Provider;

impl Held for Account {
    type Key = Key;

    fn own(key: &Key) -> bool {
        Kind::Account.holds(&key.domain())
    }
}

impl Held for Passkeys {
    type Key = Key;

    fn own(key: &Key) -> bool {
        Kind::Passkeys.holds(&key.domain())
    }
}

impl Held for Directory {
    type Key = Key;

    fn own(key: &Key) -> bool {
        Kind::Directory.holds(&key.domain())
    }
}

impl Held for Provider {
    type Key = ProviderKey;

    fn own(key: &ProviderKey) -> bool {
        match key {
            ProviderKey::Core(key) => Kind::Provider.holds(&key.domain()),
            ProviderKey::Provider(_)
            | ProviderKey::Ring(_)
            | ProviderKey::Listed
            | ProviderKey::Services
            | ProviderKey::Service(_)
            | ProviderKey::Logo(_)
            | ProviderKey::Picture(..)
            | ProviderKey::Applications
            | ProviderKey::Application(_)
            | ProviderKey::Untold
            | ProviderKey::Restore
            | ProviderKey::Command(_)
            | ProviderKey::Message(_)
            | ProviderKey::Groups
            | ProviderKey::Regroup
            | ProviderKey::Hidden
            | ProviderKey::Purges
            | ProviderKey::Turned
            | ProviderKey::Log(_)
            | ProviderKey::LogHead => true,
            _ => false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Own<C: Held>(C::Key);

impl<C: Held> StoreKey for Own<C> {
    fn scope(&self) -> Scope {
        self.0.scope()
    }
}

impl<C: Held> Codec for Own<C> {
    fn encode(&self) -> Vec<u8> {
        self.0.encode()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        C::Key::decode(bytes).filter(C::own).map(Self)
    }
}

#[cfg_attr(not(feature = "hasher"), wasm_bindgen::prelude::wasm_bindgen)]
pub fn object(class: &str, state: DurableObjectState, req: Request) -> Promise {
    let kind = Kind::ALL.into_iter().find(|kind| kind.class() == class);
    js::promise(async move {
        let Some(kind) = kind else {
            return js::text(404, "not found");
        };
        let calls = kind.calls();
        match kind {
            Kind::Account => rpc::answer::<Own<Account>>(&state, &req, calls).await,
            Kind::Passkeys => rpc::answer::<Own<Passkeys>>(&state, &req, calls).await,
            Kind::Directory => rpc::answer::<Own<Directory>>(&state, &req, calls).await,
            Kind::Provider => rpc::answer::<Own<Provider>>(&state, &req, calls).await,
        }
    })
}

#[cfg_attr(not(feature = "hasher"), wasm_bindgen::prelude::wasm_bindgen)]
pub fn alarm(state: DurableObjectState) -> Promise {
    future_to_promise(async move {
        store::upkeep(&state).map_err(|fault| {
            JsValue::from(js_sys::Error::new(&format!("the alarm failed: {fault:?}")))
        })?;
        Ok(JsValue::UNDEFINED)
    })
}

#[cfg(test)]
mod tests {
    use ident_accounts::{AccountId, Key};
    use ident_base::{Codec, Digest};
    use ident_host::{ProviderKey, RingKey};
    use ident_jose::Kid;

    use super::{Account, Directory, Held, Own, Passkeys, Provider};

    type Result<T = ()> = core::result::Result<T, Box<dyn core::error::Error>>;

    fn core_keys() -> Result<[Key; 4]> {
        let mut ceremony = vec![13, 0];
        ceremony.extend_from_slice(&[5; 32]);
        Ok([
            Key::Identity(
                AccountId::parse("AAAAAAAAAAAAAAAAAAAAAA").map_err(|e| format!("{e:?}"))?,
            ),
            Key::decode(&ceremony).map_err(|e| format!("{e:?}"))?,
            Key::Founded,
            Key::MailDay(7),
        ])
    }

    fn reads<C: Held<Key = Key>>(keys: &[Key]) -> Vec<bool> {
        keys.iter()
            .map(|key| {
                let read = Own::<C>::decode(&Codec::encode(key));
                assert!(read.as_ref().is_none_or(|own| own.0 == *key));
                read.is_some()
            })
            .collect()
    }

    #[test]
    fn a_class_reads_the_keys_of_its_own_domain_alone() -> Result {
        let keys = core_keys()?;
        assert_eq!(reads::<Account>(&keys), [true, false, false, false]);
        assert_eq!(reads::<Passkeys>(&keys), [false, true, false, false]);
        assert_eq!(reads::<Directory>(&keys), [false, false, true, false]);
        let tagged = keys.map(|key| Own::<Provider>::decode(&ProviderKey::Core(key).encode()));
        assert_eq!(
            tagged.map(|own| own.map(|own| own.0)),
            [None, None, None, Some(ProviderKey::Core(Key::MailDay(7)))]
        );
        Ok(())
    }

    #[test]
    fn the_provider_reads_each_namespace_under_its_own_tag() -> Result {
        let text = "a-kid-of-exactly-thirty-two-byte";
        let digest = Digest::from_bytes(text.as_bytes().try_into()?);
        let client = ProviderKey::Provider(ident_oidc_provider::Key::Client(digest));
        let entry = ProviderKey::Ring(RingKey::Entry(
            Kid::new(text).map_err(|e| format!("{e:?}"))?,
        ));
        let (one, two) = (client.encode(), entry.encode());
        assert_eq!(one.get(1..), two.get(1..));
        assert_eq!((one.first(), two.first()), (Some(&2), Some(&3)));
        let (services, service) = (ProviderKey::Services, ProviderKey::Service([7; 16]));
        let logo = ProviderKey::Logo([7; 16]);
        let part = ProviderKey::Picture([7; 16], [8; 16], 4);
        let (added, app) = (ProviderKey::Applications, ProviderKey::Application(digest));
        let own = [
            services,
            service,
            logo,
            part,
            added,
            app,
            ProviderKey::Untold,
            ProviderKey::Restore,
            ProviderKey::Command([7; 16]),
            ProviderKey::Message(3),
            ProviderKey::Groups,
            ProviderKey::Regroup,
            ProviderKey::Hidden,
            ProviderKey::Purges,
            ProviderKey::Turned,
            ProviderKey::Log(7),
            ProviderKey::LogHead,
        ];
        for key in [client, entry, ProviderKey::Listed].into_iter().chain(own) {
            let own = Own::<Provider>::decode(&key.encode());
            assert_eq!(own.as_ref().map(|own| &own.0), Some(&key));
            assert_eq!(own.map(|own| own.encode()), Some(key.encode()));
        }
        for tag in [0, 1, 4] {
            let mut bytes = one.clone();
            bytes.splice(..1, [tag]);
            assert_eq!(Own::<Provider>::decode(&bytes), None);
        }
        Ok(())
    }
}
