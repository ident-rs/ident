use std::collections::BTreeSet;
use std::fmt;

use http::Response;
use ident_accounts::Regroup;
use ident_base::{Builder, Codec, Digest, Effect, MAX_RECORD_BYTES, Row, Rows, Slot};
use ident_oidc_provider::{
    Client, ClientId, ClientSecret, Incarnation, Key, KeyPurpose, Provider, ResourceId, TokenAlg,
    register,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::api::Applied;
use crate::client::{
    ALGS, CLIENT_ID, Clients, Entry, Members, Picked, SECRET, at, client_row, hold, id_digest,
    layout,
};
use crate::groups::Use;
use crate::problem::{explained, refused};
use crate::serve::provider;
use crate::{
    Asked, Deployment, EntryError, EntryRefusal, Object, ProblemType, ProviderKey, Ring, Shell,
    api, audit, manage, rpc,
};

pub const MAX_APPLICATIONS: usize = 64;

const ATTEMPTS: u8 = 3;

const BATCH: usize = 32;

/// A release that writes these rows in another way raises it, so that an older one leaves them
/// alone.
pub(crate) const ROW_FORMAT: u8 = 0x01;

pub(crate) const NONE_WRITTEN: Digest = Digest::from_bytes([0; 32]);

type Write = Builder<ProviderKey, Vec<u8>>;
type Held = Rows<ProviderKey, Vec<u8>>;
type Answer<T> = Result<T, ApplicationError>;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ApplicationError {
    Entry(EntryRefusal),
    Declared,
    Taken,
    Full,
    TooLarge,
    Keyless,
    /// No key signs in any algorithm yet.
    Preparing,
    Missing,
    Changed,
    /// A round trip failed, and a change may have been made.
    Unavailable,
    Server,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ApplicationEntry(Members<Entry>);

impl ApplicationEntry {
    pub fn client_id(&self) -> &str {
        &self.entry().client_id
    }

    pub fn id(&self) -> Digest {
        id_digest(self.client_id())
    }

    pub(crate) fn enters(&self) -> &'static str {
        self.entry().groups.enters()
    }

    pub(crate) const fn is_open(&self) -> bool {
        self.entry().groups.is_open()
    }

    pub(crate) fn shut(mut self) -> Self {
        if self.is_open() {
            self.0.0.groups = Picked::default();
        }
        self
    }

    pub(crate) fn insecure(&self) -> Option<&'static str> {
        self.entry().insecure()
    }

    pub(crate) const fn signs_in_devices(&self) -> bool {
        self.entry().device_grant
    }

    const fn entry(&self) -> &Entry {
        &self.0.0
    }
}

impl fmt::Debug for ApplicationEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ApplicationEntry")
            .field(&self.client_id())
            .finish()
    }
}

impl<'de> Deserialize<'de> for ApplicationEntry {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        Members::deserialize(from).map(Self)
    }
}

impl Serialize for ApplicationEntry {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(to)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Application {
    pub id: Digest,
    /// Nothing when its row does not read.
    pub entry: Option<ApplicationEntry>,
    pub fault: Option<ApplicationError>,
}

pub(crate) struct Index {
    row: Option<Row<()>>,
    layout: Digest,
    ids: Vec<Digest>,
}

impl Index {
    pub(crate) fn of(rows: &Held) -> Option<Self> {
        match rows.get(&ProviderKey::Applications)? {
            Slot::Absent => Some(Self {
                row: None,
                layout: NONE_WRITTEN,
                ids: Vec::new(),
            }),
            Slot::Row(row) => {
                let (layout, ids) = listed(row.record())?;
                Some(Self {
                    row: Some(Row::new((), row.version())),
                    layout,
                    ids,
                })
            }
            _ => None,
        }
    }

    pub(crate) fn ids(&self) -> &[Digest] {
        &self.ids
    }

    fn version(&self) -> Option<u64> {
        self.row.as_ref().map(|row| row.version().get())
    }

    fn unchanged(&self, builder: Write) -> Write {
        match &self.row {
            Some(seen) => builder.expect(ProviderKey::Applications, seen),
            None => builder.expect_absent(ProviderKey::Applications),
        }
    }

    fn rewritten(&self, ids: &[Digest], layout: &Digest, builder: Write) -> Write {
        let said = if self.ids.is_empty() {
            layout
        } else {
            &self.layout
        };
        self.written(ids, said, builder)
    }

    fn written(&self, ids: &[Digest], layout: &Digest, builder: Write) -> Write {
        let (key, record) = (ProviderKey::Applications, index_row(layout, ids));
        match &self.row {
            Some(seen) => builder.update(key, seen, record, None),
            None => builder.create(key, record, None),
        }
    }
}

pub(crate) fn index_row(layout: &Digest, ids: &[Digest]) -> Vec<u8> {
    let count = u8::try_from(ids.len()).unwrap_or(u8::MAX);
    let mut out = vec![ROW_FORMAT, count];
    out.extend_from_slice(layout.as_bytes());
    out.extend(ids.iter().flat_map(Digest::as_bytes));
    out
}

fn listed(bytes: &[u8]) -> Option<(Digest, Vec<Digest>)> {
    let (layout, rest) = bytes.get(2..)?.split_first_chunk::<32>()?;
    let layout = Digest::from_bytes(*layout);
    let ids: Vec<Digest> = rest
        .chunks(32)
        .map(|id| <[u8; 32]>::try_from(id).ok().map(Digest::from_bytes))
        .collect::<Option<_>>()?;
    let once = ids.iter().collect::<BTreeSet<_>>().len() == ids.len();
    let whole = once && ids.len() <= MAX_APPLICATIONS && index_row(&layout, &ids) == bytes;
    whole.then_some((layout, ids))
}

struct Kept {
    entry: ApplicationEntry,
    incarnation: Incarnation,
    secret: Option<Digest>,
}

impl Kept {
    fn row(&self) -> Option<Vec<u8>> {
        let mut out = vec![ROW_FORMAT];
        out.extend_from_slice(self.incarnation.as_bytes());
        out.push(u8::from(self.secret.is_some()));
        out.extend(self.secret.iter().flat_map(Digest::as_bytes));
        out.extend(serde_json::to_vec(&self.entry).ok()?);
        (out.len() <= MAX_RECORD_BYTES).then_some(out)
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let (&format, rest) = bytes.split_first()?;
        let (incarnation, rest) = rest.split_first_chunk::<16>()?;
        let (secret, json) = match rest.split_first()? {
            (0, json) => (None, json),
            (1, rest) => {
                let (digest, json) = rest.split_first_chunk::<32>()?;
                (Some(Digest::from_bytes(*digest)), json)
            }
            _ => return None,
        };
        let entry: ApplicationEntry = serde_json::from_slice(json).ok()?;
        let whole = format == ROW_FORMAT && entry.entry().is_confidential() == secret.is_some();
        whole.then_some(Self {
            entry,
            incarnation: Incarnation::from_bytes(*incarnation),
            secret,
        })
    }

    fn client(&self, clients: &Clients) -> Answer<(Client, TokenAlg)> {
        let mut entry = self.entry.entry().clone();
        entry.client_secret_sha256 = self.secret.as_ref().map(Digest::to_b64url);
        entry
            .read(&clients.resources, Some(self.incarnation))
            .map_err(ApplicationError::Entry)
    }

    fn record(&self, clients: &Clients) -> Option<Vec<u8>> {
        let (client, _) = self.client(clients).ok()?;
        client_row(client)
    }
}

pub(crate) fn is_index(bytes: &[u8]) -> bool {
    listed(bytes).is_some()
}

pub(crate) fn listed_clients(bytes: &[u8]) -> Vec<Key> {
    let ids = listed(bytes).map(|(_, ids)| ids).unwrap_or_default();
    ids.into_iter().map(Key::Client).collect()
}

pub(crate) fn is_application(bytes: &[u8]) -> bool {
    Kept::read(bytes).and_then(|kept| kept.row()).as_deref() == Some(bytes)
}

async fn load<S: Shell>(shell: &S, keys: &[ProviderKey]) -> Answer<Held> {
    rpc::load(shell, &Object::Provider, keys, shell.now())
        .await
        .map_err(|_| ApplicationError::Unavailable)
}

fn kept(rows: &Held, id: &Digest) -> Answer<Kept> {
    match rows.get(&ProviderKey::Application(*id)) {
        Some(Slot::Row(row)) => Kept::read(row.record())
            .filter(|kept| kept.entry.id() == *id)
            .ok_or(ApplicationError::Server),
        _ => Err(ApplicationError::Server),
    }
}

async fn every<S: Shell>(shell: &S) -> Answer<(Option<u64>, Vec<(Digest, Answer<Kept>)>)> {
    for _ in 0..ATTEMPTS {
        let rows = load(shell, &[ProviderKey::Applications]).await?;
        let index = Index::of(&rows).ok_or(ApplicationError::Server)?;
        if index.ids.is_empty() {
            return Ok((index.version(), Vec::new()));
        }
        let mut keys = vec![ProviderKey::Applications];
        keys.extend(index.ids.iter().copied().map(ProviderKey::Application));
        let rows = load(shell, &keys).await?;
        let again = Index::of(&rows).ok_or(ApplicationError::Server)?;
        if again.version() == index.version() {
            let every = index.ids.iter().map(|id| (*id, kept(&rows, id)));
            return Ok((index.version(), every.collect()));
        }
    }
    Err(ApplicationError::Changed)
}

pub(crate) struct Asks {
    pub(crate) client: ClientId,
    pub(crate) name: Option<String>,
    pub(crate) resource: Option<ResourceId>,
    pub(crate) incarnation: Option<Incarnation>,
}

pub(crate) async fn asks<S: Shell>(shell: &S, clients: &Clients) -> Answer<Vec<Asks>> {
    let mut all: Vec<Asks> = clients
        .asks()
        .map(|(client, resource)| Asks {
            client: client.clone(),
            name: clients.name_of(client).map(str::to_owned),
            resource: resource.cloned(),
            incarnation: None,
        })
        .collect();
    let declared: BTreeSet<&str> = clients.ids().collect();
    for (_, kept) in every(shell).await?.1 {
        let Ok(kept) = kept else { continue };
        if declared.contains(kept.entry.client_id()) {
            continue;
        }
        let Ok(asks) = kept.entry.entry().asks() else {
            continue;
        };
        all.extend(asks.into_iter().map(|(client, resource)| Asks {
            client,
            name: kept.entry.entry().client_name().map(str::to_owned),
            resource,
            incarnation: Some(kept.incarnation),
        }));
    }
    Ok(all)
}

/// One that does not read is left out.
pub(crate) async fn uses<S: Shell>(shell: &S) -> Answer<Vec<Use>> {
    let all = every(shell).await?.1.into_iter();
    let read = all.filter_map(|(_, kept)| kept.ok());
    Ok(read.map(|kept| kept.entry.entry().used()).collect())
}

pub(crate) async fn pairs<S: Shell>(shell: &S) -> Asked {
    let Ok((_, every)) = every(shell).await else {
        return Asked::UNKNOWN;
    };
    let algs = every
        .iter()
        .map(|(_, kept)| kept.as_ref().ok()?.entry.entry().alg().ok());
    let read: Vec<TokenAlg> = algs.flatten().collect();
    let whole = read.len() == every.len();
    let pairs = read.into_iter().map(|alg| (KeyPurpose::IdToken, alg));
    Asked::some(pairs.collect(), whole)
}

pub(crate) async fn give_way<S: Shell>(
    shell: &S,
    index: &Index,
    ids: &BTreeSet<Digest>,
) -> Option<()> {
    let (gone, left): (Vec<Digest>, Vec<Digest>) =
        index.ids.iter().copied().partition(|id| ids.contains(id));
    let keys: Vec<ProviderKey> = gone.iter().flat_map(rows_of).collect();
    let rows = load(shell, &keys).await.ok()?;
    let mut e = shell.entropy();
    let builder = index.rewritten(&left, &index.layout, Effect::builder(&mut e));
    let effect = without(builder, &rows, &keys).build().ok()?;
    let applied = rpc::apply(shell, &Object::Provider, &effect, shell.now()).await;
    applied.ok().map(|_| ())
}

pub(crate) async fn renew_rows<S: Shell>(
    shell: &S,
    clients: &Clients,
    index: Option<Index>,
    declared: &BTreeSet<Digest>,
    e: &mut S::Entropy,
) {
    let Some(index) = index.filter(|index| !index.ids.is_empty()) else {
        return;
    };
    let layout = layout(clients);
    if index.layout == layout {
        return;
    }
    let mut left = index.ids.chunks(BATCH).peekable();
    while let Some(batch) = left.next() {
        let last = left.peek().is_none();
        let written = renewed(
            shell,
            clients,
            &index,
            batch,
            declared,
            last.then_some(&layout),
            e,
        );
        if written.await.is_none() {
            return;
        }
    }
}

async fn renewed<S: Shell>(
    shell: &S,
    clients: &Clients,
    index: &Index,
    batch: &[Digest],
    declared: &BTreeSet<Digest>,
    layout: Option<&Digest>,
    e: &mut S::Entropy,
) -> Option<()> {
    let mut keys = vec![ProviderKey::Applications];
    for id in batch {
        keys.extend(rows_of(id));
    }
    let rows = load(shell, &keys).await.ok()?;
    if Index::of(&rows)?.version() != index.version() {
        return None;
    }
    let builder = Effect::builder(e);
    let mut builder = match layout {
        Some(layout) => index.written(&index.ids, layout, builder),
        None => index.unchanged(builder),
    };
    let mut any = layout.is_some();
    for id in batch.iter().filter(|id| !declared.contains(id)) {
        let Some(record) = kept(&rows, id).ok().and_then(|kept| kept.record(clients)) else {
            continue;
        };
        let key = ProviderKey::Provider(Key::Client(*id));
        let Some(Slot::Row(seen)) = rows.get(&key) else {
            continue;
        };
        if *seen.record() == record {
            continue;
        }
        builder = builder.update(key, seen, record, None);
        any = true;
    }
    if !any {
        return Some(());
    }
    let effect = builder.build().ok()?;
    match rpc::apply(shell, &Object::Provider, &effect, shell.now()).await {
        Ok(Ok(_)) => Some(()),
        _ => None,
    }
}

pub(crate) fn rows_of(id: &Digest) -> [ProviderKey; 2] {
    [
        ProviderKey::Application(*id),
        ProviderKey::Provider(Key::Client(*id)),
    ]
}

fn without(builder: Write, rows: &Held, keys: &[ProviderKey]) -> Write {
    keys.iter()
        .fold(builder, |builder, key| match rows.get(key) {
            Some(Slot::Row(seen)) => builder.delete(key.clone(), seen),
            Some(Slot::Absent) => builder.expect_absent(key.clone()),
            _ => builder.consume(key.clone()),
        })
}

fn guarded(builder: Write, rows: &Held) -> Write {
    match rows.get(&ProviderKey::Listed) {
        Some(Slot::Row(seen)) => builder.expect(ProviderKey::Listed, seen),
        _ => builder.expect_absent(ProviderKey::Listed),
    }
}

struct Begun {
    index: Index,
    rows: Held,
}

impl Begun {
    fn kept(&self, id: &Digest) -> Answer<Option<Kept>> {
        if self.index.ids.contains(id) {
            Ok(kept(&self.rows, id).ok())
        } else {
            Err(ApplicationError::Missing)
        }
    }
}

pub struct Applications<'a, S: Shell> {
    shell: &'a S,
    clients: &'a Clients,
    issuer: &'a str,
    ring: Ring,
    provider: Provider,
}

impl<'a, S: Shell> Applications<'a, S> {
    /// Stores the declared list first.
    pub async fn open(shell: &'a S, deployment: &'a Deployment) -> Answer<Self> {
        let read = provider(shell, deployment).await;
        let Some((ring, provider)) = read else {
            let ring = Ring::read(shell, shell.now()).await;
            return Err(match ring {
                Ok(None) => ApplicationError::Preparing,
                _ => ApplicationError::Unavailable,
            });
        };
        hold(shell, &ring, &provider, &deployment.clients)
            .await
            .ok_or(ApplicationError::Unavailable)?;
        Ok(Self {
            shell,
            clients: &deployment.clients,
            issuer: deployment.issuer(),
            ring,
            provider,
        })
    }

    pub(crate) fn declared(&self) -> impl Iterator<Item = Applied<'a>> {
        self.clients.entries().map(|(entry, alg)| {
            let id = id_digest(&entry.client_id);
            Applied::declared(&id, entry, self.signs(alg).err())
        })
    }

    pub(crate) fn declares(&self, id: &Digest) -> bool {
        self.clients
            .ids()
            .any(|declared| id_digest(declared) == *id)
    }

    pub(crate) fn algorithms(&self) -> Vec<&'static str> {
        let signed = ALGS.into_iter().filter(|alg| self.has_key(*alg));
        signed.map(TokenAlg::name).collect()
    }

    /// From when the first key signs, as long as none does.
    pub(crate) fn signs_from(&self) -> Option<u64> {
        let keys = self.ring.entries().iter();
        let ids = keys.filter(|key| key.purpose() == KeyPurpose::IdToken);
        let first = ids.map(|key| key.public().signs_from().secs()).min();
        first.filter(|from| *from > self.shell.now().secs())
    }

    /// The last is the number of the next entry in the history, as of the same reading.
    pub async fn all(&self) -> Answer<(Option<u64>, Vec<Application>, Option<u64>)> {
        let (version, every) = every(self.shell).await?;
        let mut keys = vec![ProviderKey::Applications, ProviderKey::LogHead];
        let ids = every.iter().map(|(id, _)| Key::Client(*id));
        keys.extend(ids.map(ProviderKey::Provider));
        let rows = load(self.shell, &keys).await?;
        let again = Index::of(&rows).ok_or(ApplicationError::Server)?;
        if again.version() != version {
            return Err(ApplicationError::Changed);
        }
        let shown = every.into_iter().map(|(id, kept)| {
            let (entry, fault) = match kept {
                Ok(kept) => {
                    let row = rows.get(&ProviderKey::Provider(Key::Client(id)));
                    let fault = self.fault(&kept, row).err();
                    (Some(kept.entry), fault)
                }
                Err(error) => (None, Some(error)),
            };
            Application { id, entry, fault }
        });
        Ok((version, shown.collect(), audit::since(&rows)))
    }

    pub async fn add(
        &self,
        version: Option<u64>,
        entry: ApplicationEntry,
    ) -> Answer<Option<ClientSecret>> {
        let mut e = self.shell.entropy();
        let secret = entry
            .entry()
            .is_confidential()
            .then(|| ClientSecret::generate(&mut e));
        let kept = Kept {
            entry,
            incarnation: Incarnation::generate(&mut e),
            secret: secret.as_ref().map(ClientSecret::digest),
        };
        let (client, alg) = self.judged(&kept)?;
        self.signs(alg)?;
        let id = kept.entry.id();
        let begun = self.begun(version, &id).await?;
        let free = |key: &ProviderKey| matches!(begun.rows.get(key), Some(Slot::Absent));
        let resource = ProviderKey::Provider(Key::Resource(id));
        if !rows_of(&id).iter().chain([&resource]).all(free) {
            return Err(ApplicationError::Taken);
        }
        let mut ids = begun.index.ids.clone();
        if ids.len() >= MAX_APPLICATIONS {
            return Err(ApplicationError::Full);
        }
        ids.push(id);
        self.write(&begun, &ids, &kept, client).await?;
        Ok(secret)
    }

    pub async fn replace(
        &self,
        version: u64,
        entry: ApplicationEntry,
    ) -> Answer<Option<ClientSecret>> {
        let id = entry.id();
        let begun = self.begun(Some(version), &id).await?;
        let had = begun.kept(&id)?;
        let only = |entry: &ApplicationEntry| entry.entry().passkey_only();
        // a page of 0.1.1 leaves the member out, and would take the setting away unseen
        if only(&entry).is_none() && had.as_ref().and_then(|had| only(&had.entry)) == Some(true) {
            return Err(ApplicationError::Changed);
        }
        let confidential = entry.entry().is_confidential();
        let same = had
            .as_ref()
            .filter(|had| had.entry.entry().is_confidential() == confidential);
        let mut e = self.shell.entropy();
        let held = had.as_ref().and_then(|had| had.secret);
        let made = (confidential && held.is_none()).then(|| ClientSecret::generate(&mut e));
        let kept = Kept {
            entry,
            incarnation: match same {
                Some(had) => had.incarnation,
                None => Incarnation::generate(&mut e),
            },
            secret: made
                .as_ref()
                .map(ClientSecret::digest)
                .or(held.filter(|_| confidential)),
        };
        let (client, alg) = self.judged(&kept)?;
        if had.is_none_or(|had| had.entry.entry().alg() != Ok(alg)) {
            self.signs(alg)?;
        }
        self.write(&begun, &begun.index.ids, &kept, client).await?;
        Ok(made)
    }

    pub async fn renew(&self, version: u64, id: &Digest) -> Answer<ClientSecret> {
        let begun = self.begun(Some(version), id).await?;
        let had = begun.kept(id)?.ok_or(ApplicationError::Server)?;
        if had.secret.is_none() {
            return Err(ApplicationError::Entry(at(SECRET)(EntryError::Secret)));
        }
        let secret = ClientSecret::generate(&mut self.shell.entropy());
        let kept = Kept {
            secret: Some(secret.digest()),
            ..had
        };
        let (client, _) = self.judged(&kept)?;
        self.write(&begun, &begun.index.ids, &kept, client).await?;
        Ok(secret)
    }

    pub async fn remove(&self, version: u64, id: &Digest) -> Answer<Option<ApplicationEntry>> {
        let begun = self.begun(Some(version), id).await?;
        let had = begun.kept(id)?;
        let mut left = begun.index.ids.clone();
        left.retain(|one| one != id);
        let mut e = self.shell.entropy();
        let builder = begun
            .index
            .rewritten(&left, &layout(self.clients), Effect::builder(&mut e));
        self.made(without(builder, &begun.rows, &rows_of(id)))
            .await?;
        Ok(had.map(|had| had.entry))
    }

    fn fault(&self, kept: &Kept, row: Option<Slot<'_, Vec<u8>>>) -> Answer<()> {
        let (client, alg) = self.judged(kept)?;
        self.signs(alg)?;
        match row {
            Some(Slot::Row(row)) if Some(row.record()) == client_row(client).as_ref() => Ok(()),
            _ => Err(ApplicationError::Server),
        }
    }

    fn judged(&self, kept: &Kept) -> Answer<(Client, TokenAlg)> {
        if kept.entry.entry().client_secret_sha256.is_some() {
            return Err(ApplicationError::Entry(at(SECRET)(EntryError::Secret)));
        }
        let id = kept.entry.client_id();
        if self.clients.ids().any(|declared| declared == id) {
            return Err(ApplicationError::Declared);
        }
        if id == self.issuer {
            return Err(ApplicationError::Entry(at(CLIENT_ID)(
                EntryError::Duplicate,
            )));
        }
        kept.client(self.clients)
    }

    fn has_key(&self, alg: TokenAlg) -> bool {
        self.ring.signs(KeyPurpose::IdToken, alg, self.shell.now())
    }

    fn signs(&self, alg: TokenAlg) -> Answer<()> {
        if self.has_key(alg) {
            return Ok(());
        }
        Err(if self.algorithms().is_empty() {
            ApplicationError::Preparing
        } else {
            ApplicationError::Keyless
        })
    }

    async fn begun(&self, version: Option<u64>, id: &Digest) -> Answer<Begun> {
        let mut keys = vec![
            ProviderKey::Listed,
            ProviderKey::Applications,
            ProviderKey::Provider(Key::Resource(*id)),
        ];
        keys.extend(rows_of(id));
        let rows = load(self.shell, &keys).await?;
        let index = Index::of(&rows).ok_or(ApplicationError::Server)?;
        if !self.ours(&rows) || index.version() != version {
            return Err(ApplicationError::Changed);
        }
        Ok(Begun { index, rows })
    }

    fn ours(&self, rows: &Held) -> bool {
        let (now, mut e) = (self.shell.now(), self.shell.entropy());
        self.clients
            .named(&self.ring, &self.provider, now, &mut e)
            .zip(rows.get(&ProviderKey::Listed))
            .is_some_and(|(named, stored)| named.is_in(&stored))
    }

    /// The list is always written, so that an application saved at the same time is refused.
    pub(crate) async fn regrouped(
        &self,
        builder: Write,
        regroup: &Regroup,
    ) -> Result<(Write, bool), Response<Vec<u8>>> {
        let unread = |id: &Digest| {
            let why = api::GroupWhy::unread(id.to_b64url());
            explained(ProblemType::Group, &why)
        };
        let first = [ProviderKey::Listed, ProviderKey::Applications];
        let rows = load(self.shell, &first).await.map_err(manage::unread)?;
        let server = || refused(ProblemType::Server);
        let index = Index::of(&rows).ok_or_else(server)?;
        if !self.ours(&rows) {
            return Err(refused(ProblemType::Changed));
        }
        let mut builder = guarded(builder, &rows);
        if index.ids.is_empty() {
            return Ok((index.unchanged(builder), false));
        }
        let keys: Vec<ProviderKey> = index.ids.iter().flat_map(rows_of).collect();
        let rows = load(self.shell, &keys).await.map_err(manage::unread)?;
        let mut named = false;
        for id in &index.ids {
            let mut kept = kept(&rows, id).map_err(|_| unread(id))?;
            if !kept.entry.0.0.regroup(regroup)? {
                continue;
            }
            let record = kept.record(self.clients).ok_or_else(|| unread(id))?;
            let row = kept.row().ok_or_else(server)?;
            for (key, record) in rows_of(id).into_iter().zip([row, record]) {
                builder = match rows.get(&key) {
                    Some(Slot::Row(seen)) => builder.update(key, seen, record, None),
                    Some(Slot::Absent) => builder.create(key, record, None),
                    _ => return Err(unread(id)),
                };
            }
            named = true;
        }
        Ok((index.written(&index.ids, &index.layout, builder), named))
    }

    async fn write(
        &self,
        begun: &Begun,
        ids: &[Digest],
        kept: &Kept,
        client: Client,
    ) -> Answer<()> {
        let row = kept.row().ok_or(ApplicationError::TooLarge)?;
        let mut e = self.shell.entropy();
        let registered = register(client, &mut e);
        let mut builder =
            begun
                .index
                .rewritten(ids, &layout(self.clients), Effect::builder(&mut e));
        builder = guarded(builder, &begun.rows);
        let mut puts = vec![(ProviderKey::Application(kept.entry.id()), row)];
        for (key, record, _) in registered.puts() {
            puts.push((ProviderKey::Provider(*key), Codec::encode(record)));
        }
        for guard in registered.guards() {
            let key = ProviderKey::Provider(**guard.key());
            if !puts.iter().any(|(put, _)| *put == key) {
                builder = builder.expect_absent(key);
            }
        }
        for (key, record) in puts {
            builder = match begun.rows.get(&key) {
                Some(Slot::Row(seen)) => builder.update(key, seen, record, None),
                _ => builder.create(key, record, None),
            };
        }
        self.made(builder).await
    }

    async fn made(&self, builder: Write) -> Answer<()> {
        let effect = builder.build().map_err(|_| ApplicationError::Server)?;
        match rpc::apply(self.shell, &Object::Provider, &effect, self.shell.now()).await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(_)) => Err(ApplicationError::Changed),
            Err(_) => Err(ApplicationError::Unavailable),
        }
    }
}
