use crate::common;

use common::Result;
use common::rig::{CB, NOW, Rig, registration};
use ident_base::{Effect, SecretBytes, Slot, Store};
use ident_oidc_provider::{
    Client, Key, Record, Refresh, Resource, ResourceId, Scopes, TokenAlg, register,
};
use ident_testkit::{Decide, MemStore, Seeded, race};

const TEXT: &str = "https://api.example/v1";

fn free(store: &mut MemStore<Key, Record>) -> bool {
    let digest = SecretBytes::new(TEXT.as_bytes().to_vec()).digest();
    let keys = [Key::Client(digest), Key::Resource(digest)];
    store
        .load(&keys, NOW)
        .is_ok_and(|rows| keys.iter().all(|key| rows.get(key) == Some(Slot::Absent)))
}

#[test]
fn a_text_registered_as_a_client_and_as_a_resource_at_once_is_one_of_them() -> Result {
    let rig = Rig::new()?;
    let client = Client::public(registration(TEXT, &[CB], Refresh::Denied)?);
    let resource = Resource::new(
        ResourceId::parse(TEXT)?,
        Scopes::parse("read")?,
        TokenAlg::Rs256,
    );
    let as_client = |store: &mut MemStore<Key, Record>, e: &mut Seeded| {
        free(store).then(|| register(client.clone(), e))
    };
    let as_resource = |store: &mut MemStore<Key, Record>, e: &mut Seeded| {
        let effect = rig.provider.register_resource(resource.clone(), e).ok();
        effect.filter(|_| free(store))
    };
    let both: [Decide<'_, Key, Record, Effect<Key, Record>>; 2] = [&as_client, &as_resource];
    assert_eq!(
        race(&rig.store, &both, NOW),
        2,
        "in each of the two orders the second registration fails"
    );
    for one in both {
        assert_eq!(race(&rig.store, &[one], NOW), 0);
    }
    Ok(())
}
