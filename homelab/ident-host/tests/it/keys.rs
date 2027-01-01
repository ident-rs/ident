use crate::common;

use std::cell::RefCell;

use common::{Check, block_on, ok};
use ident_base::{
    Codec, Digest, Effect, Load, Secret, ServeError, Slot, Store, StoreKey, UnixTime, serve_load,
};
use ident_host::{ProviderKey, RingKey, SecretKind, SecretSource, SecretsError, core_secrets};
use ident_jose::Kid;
use ident_testkit::{MemStore, seeded};

fn core_key() -> ProviderKey {
    ProviderKey::Core(ident_accounts::Key::MailDay(7))
}

fn provider_key() -> ProviderKey {
    ProviderKey::Provider(ident_oidc_provider::Key::Client(
        ident_base::Digest::from_bytes([9; 32]),
    ))
}

fn kid(text: &str) -> Result<Kid, String> {
    ok(Kid::new(text))
}

fn tagged(tag: u8, inner: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    bytes.extend_from_slice(inner);
    bytes
}

#[test]
fn the_provider_objects_key_spaces_are_disjoint() -> Check {
    let core = core_key();
    let provider = provider_key();
    let ring = ProviderKey::Ring(RingKey::Head);
    let inner_core = Codec::encode(&ident_accounts::Key::MailDay(7));
    let inner_provider = Codec::encode(&ident_oidc_provider::Key::Client(
        ident_base::Digest::from_bytes([9; 32]),
    ));
    assert_eq!(Codec::encode(&core), tagged(0x01, &inner_core));
    assert_eq!(Codec::encode(&provider), tagged(0x02, &inner_provider));
    assert_eq!(Codec::encode(&ring), tagged(0x03, &[0x00]));
    let listed = ProviderKey::Listed;
    assert_eq!(Codec::encode(&listed), [0x04]);
    assert_eq!(<ProviderKey as Codec>::decode(&[0x04, 0x00]), None);
    let (services, service) = (ProviderKey::Services, ProviderKey::Service([7; 16]));
    assert_eq!(Codec::encode(&services), [0x05]);
    assert_eq!(Codec::encode(&service), tagged(0x06, &[7; 16]));
    let logo = ProviderKey::Logo([7; 16]);
    assert_eq!(Codec::encode(&logo), tagged(0x07, &[7; 16]));
    let part = ProviderKey::Picture([7; 16], [8; 16], 4);
    let named = [[7; 16], [8; 16]].concat();
    let whole = [&named[..], &[4]].concat();
    assert_eq!(Codec::encode(&part), tagged(0x08, &whole));
    assert_eq!(<ProviderKey as Codec>::decode(&tagged(0x08, &named)), None);
    let (command, turned) = (ProviderKey::Command([7; 16]), ProviderKey::Turned);
    assert_eq!(Codec::encode(&command), tagged(0x0d, &[7; 16]));
    assert_eq!(Codec::encode(&turned), [0x0e]);
    assert_eq!(<ProviderKey as Codec>::decode(&[0x0d, 0x07]), None);
    let digest = Digest::from_bytes([9; 32]);
    let (added, one) = (ProviderKey::Applications, ProviderKey::Application(digest));
    assert_eq!(Codec::encode(&added), [0x09]);
    assert_eq!(Codec::encode(&one), tagged(0x0a, &[9; 32]));
    assert_eq!(
        <ProviderKey as Codec>::decode(&tagged(0x0a, &[9; 16])),
        None
    );
    for key in [
        &core, &provider, &ring, &listed, &services, &service, &logo, &part, &added, &one,
        &command, &turned,
    ] {
        assert_eq!(
            <ProviderKey as Codec>::decode(&Codec::encode(key)).as_ref(),
            Some(key)
        );
    }
    let mut store = MemStore::<ProviderKey, Vec<u8>>::new();
    let now = UnixTime::new(10);
    let mut e = seeded(3);
    for (key, byte) in [(&core, 1_u8), (&provider, 2), (&ring, 3), (&listed, 4)] {
        let effect = Effect::<ProviderKey, Vec<u8>>::created(&mut e, key.clone(), vec![byte], None);
        ok(ok(store.apply(&effect, now))?)?;
    }
    let rows = ok(store.load(
        &[core.clone(), provider.clone(), ring.clone(), listed.clone()],
        now,
    ))?;
    for (key, byte) in [(&core, 1_u8), (&provider, 2), (&ring, 3), (&listed, 4)] {
        match rows.get(key) {
            Some(Slot::Row(row)) => assert_eq!(row.record(), &vec![byte]),
            _ => return Err(format!("no row under {key:?}")),
        }
    }
    assert_eq!(store.contents(now).len(), 4);
    let crossed = tagged(0x01, &inner_provider);
    assert_ne!(<ProviderKey as Codec>::decode(&crossed), Some(provider));
    assert_eq!(<ProviderKey as Codec>::decode(&crossed), None);
    Ok(())
}

#[test]
fn a_row_that_is_alone_of_its_kind_keeps_its_tag() {
    for (key, tag) in [
        (ProviderKey::Listed, 0x04),
        (ProviderKey::Services, 0x05),
        (ProviderKey::Applications, 0x09),
        (ProviderKey::Untold, 0x0b),
        (ProviderKey::Restore, 0x0c),
        (ProviderKey::Turned, 0x0e),
    ] {
        assert_eq!(Codec::encode(&key), [tag]);
        assert_eq!(<ProviderKey as Codec>::decode(&[tag]), Some(key));
    }
}

#[test]
fn a_messages_key_is_one_of_eight_ids_that_an_older_version_reads_as_a_commands() {
    let id = *b"ident/messages/\x03";
    let bytes = tagged(0x0d, &id);
    let message = ProviderKey::Message(3);
    assert_eq!(Codec::encode(&message), bytes);
    assert_eq!(<ProviderKey as Codec>::decode(&bytes), Some(message));
    // what 0.1.1 writes and lists for these bytes
    let older = ProviderKey::Command(id);
    assert_eq!(Codec::encode(&older), bytes);
    assert!(!older.lasting() && !ProviderKey::Message(3).lasting());
    assert_eq!(older.scope(), ProviderKey::Message(3).scope());
    for slot in 0..8 {
        let key = ProviderKey::Message(slot);
        assert_eq!(<ProviderKey as Codec>::decode(&key.encode()), Some(key));
    }
    for other in [
        *b"ident/messages/\x08",
        *b"ident/messages/\xff",
        *b"ident/message//\x03",
        [0; 16],
    ] {
        let command = ProviderKey::Command(other);
        assert_eq!(
            <ProviderKey as Codec>::decode(&command.encode()),
            Some(command)
        );
    }
    assert_eq!(
        <ProviderKey as Codec>::decode(&tagged(0x0d, &id[..15])),
        None
    );
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Raw(Vec<u8>);

impl Codec for Raw {
    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self(bytes.to_vec()))
    }
}

impl StoreKey for Raw {
    fn scope(&self) -> ident_base::Scope {
        ident_base::Scope::Global
    }
}

struct Counting {
    inner: MemStore<ProviderKey, Vec<u8>>,
    calls: usize,
}

impl Store<ProviderKey, Vec<u8>> for Counting {
    type Error = <MemStore<ProviderKey, Vec<u8>> as Store<ProviderKey, Vec<u8>>>::Error;

    fn load(
        &mut self,
        keys: &[ProviderKey],
        now: UnixTime,
    ) -> Result<ident_base::Rows<ProviderKey, Vec<u8>>, Self::Error> {
        self.calls += 1;
        self.inner.load(keys, now)
    }

    fn apply(
        &mut self,
        effect: &Effect<ProviderKey, Vec<u8>>,
        now: UnixTime,
    ) -> Result<Result<ident_base::Receipt, ident_base::Conflict<ProviderKey>>, Self::Error> {
        self.calls += 1;
        self.inner.apply(effect, now)
    }
}

#[test]
fn an_unknown_namespace_tag_is_a_refused_frame() -> Check {
    let mut store = Counting {
        inner: MemStore::new(),
        calls: 0,
    };
    let now = UnixTime::new(10);
    let frame = |bytes: Vec<u8>| -> Result<Vec<u8>, String> {
        ok(ok(Load::new(&[Raw(bytes)], now))?.to_frame())
    };
    let known = frame(Codec::encode(&provider_key()))?;
    let reply = ok(serve_load::<ProviderKey, _>(&mut store, &known))?;
    let rows = ok(ident_base::Rows::<ProviderKey, Vec<u8>>::from_frame(&reply))?;
    assert_eq!(rows.keys().collect::<Vec<_>>(), vec![&provider_key()]);
    assert!(matches!(rows.get(&provider_key()), Some(Slot::Absent)));
    assert_eq!(store.calls, 1);
    let ring_head = Codec::encode(&RingKey::Head);
    let unknown = [
        tagged(0x04, &[1, 2, 3]),
        tagged(0x04, &ring_head),
        tagged(0x05, &[0]),
        tagged(0x06, &[7; 15]),
        tagged(0x06, &[7; 17]),
        tagged(0x00, &[1]),
        Vec::new(),
    ];
    for bytes in unknown {
        let before = store.calls;
        match serve_load::<ProviderKey, _>(&mut store, &frame(bytes.clone())?) {
            Err(ServeError::Frame(_)) => {}
            other => return Err(format!("{bytes:?} gave {other:?}")),
        }
        assert_eq!(store.calls, before, "{bytes:?}");
    }
    Ok(())
}

#[test]
fn a_ring_key_is_its_tag_and_its_kid() -> Check {
    assert_eq!(Codec::encode(&RingKey::Head), vec![0x00]);
    let entry = RingKey::Entry(kid("kid-1")?);
    assert_eq!(Codec::encode(&entry), tagged(0x01, b"kid-1"));
    assert_eq!(<RingKey as Codec>::decode(&[0x00]), Some(RingKey::Head));
    assert_eq!(
        <RingKey as Codec>::decode(&tagged(0x01, b"kid-1")),
        Some(entry.clone())
    );
    for bytes in [
        vec![0x00, 0x00],
        vec![0x02],
        vec![0x01],
        tagged(0x01, &[0xff, 0xfe]),
        Vec::new(),
    ] {
        assert_eq!(<RingKey as Codec>::decode(&bytes), None, "{bytes:?}");
    }
    assert_eq!(RingKey::Head.scope(), ident_base::Scope::Global);
    assert_eq!(entry.scope(), ident_base::Scope::Global);
    let inner = ident_oidc_provider::Key::Client(ident_base::Digest::from_bytes([9; 32]));
    assert_eq!(ProviderKey::Provider(inner).scope(), inner.scope());
    assert_eq!(ProviderKey::Ring(entry).scope(), ident_base::Scope::Global);
    Ok(())
}

#[derive(Default)]
struct Source {
    keks: Vec<u32>,
    peppers: Vec<u32>,
    lost: Vec<String>,
    asked: RefCell<Vec<String>>,
}

impl Source {
    fn new(keks: &[u32], peppers: &[u32]) -> Self {
        Self {
            keks: keks.to_vec(),
            peppers: peppers.to_vec(),
            ..Self::default()
        }
    }

    fn answer(&self, asked: String) -> Option<Secret<32>> {
        let held = !self.lost.contains(&asked);
        self.asked.borrow_mut().push(asked);
        held.then(|| Secret::new([7; 32]))
    }

    fn secrets(&self) -> Result<Result<String, SecretsError>, String> {
        let made = block_on(core_secrets(self))?;
        Ok(made.map(|secrets| format!("{secrets:?}")))
    }
}

impl SecretSource for Source {
    fn versions(&self, kind: SecretKind) -> Result<Vec<u32>, SecretsError> {
        Ok(match kind {
            SecretKind::Kek => self.keks.clone(),
            _ => self.peppers.clone(),
        })
    }

    async fn seal(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(self.answer(format!("seal {version}")))
    }

    async fn queue(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(self.answer(format!("queue {version}")))
    }

    async fn backup(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(self.answer(format!("backup {version}")))
    }

    async fn operator(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        Ok(self.answer(format!("operator {version}")))
    }

    fn setup_digest(&self) -> Result<Option<Digest>, SecretsError> {
        Err(SecretsError::Missing)
    }
}

fn printed(seal: u32, retiring: Option<u32>, pepper: u32, older: &[u32]) -> String {
    let secret = "Secret<32>(redacted)";
    let retiring = retiring.map_or("None".to_owned(), |v| {
        format!("Some((KeyVersion({v}), {secret}))")
    });
    let older = older
        .iter()
        .map(|v| format!("PepperVersion({v})"))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Secrets {{ seal: (KeyVersion({seal}), {secret}), retiring: {retiring}, pepper: PepperVersion({pepper}), older: [{older}] }}"
    )
}

#[test]
fn the_sealing_keys_are_all_that_core_is_given() -> Check {
    let one = Source::new(&[4], &[9]);
    assert_eq!(one.secrets()?, Ok(printed(4, None, 9, &[])));
    assert_eq!(*one.asked.borrow(), ["seal 4"]);
    let two = Source::new(&[4, 7], &[9]);
    assert_eq!(two.secrets()?, Ok(printed(7, Some(4), 9, &[])));
    assert_eq!(*two.asked.borrow(), ["seal 7", "seal 4"]);
    Ok(())
}

#[test]
fn every_version_of_a_pepper_is_passed_and_no_pepper_asked_for() -> Check {
    let source = Source::new(&[1], &[2, 3, 5, 8]);
    assert_eq!(source.secrets()?, Ok(printed(1, None, 8, &[2, 3, 5])));
    assert_eq!(*source.asked.borrow(), ["seal 1"]);
    Ok(())
}

#[test]
fn no_secrets_are_made_of_a_refused_set() -> Check {
    for (keks, peppers, want) in [
        (&[][..], &[1][..], SecretsError::Missing),
        (&[1], &[], SecretsError::Missing),
        (&[1, 2, 3], &[1], SecretsError::TooMany),
        (&[0], &[1], SecretsError::Malformed),
        (&[1], &[4, 4], SecretsError::Malformed),
    ] {
        let source = Source::new(keks, peppers);
        assert_eq!(source.secrets()?, Err(want), "{keks:?} {peppers:?}");
        assert!(source.asked.borrow().is_empty(), "{keks:?} {peppers:?}");
    }
    for lost in ["seal 2", "seal 1"] {
        let mut source = Source::new(&[1, 2], &[3, 4]);
        source.lost.push(lost.to_owned());
        assert_eq!(source.secrets()?, Err(SecretsError::Missing), "{lost}");
    }
    Ok(())
}
