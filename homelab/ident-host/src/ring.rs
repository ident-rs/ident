use ident_accounts::KeyVersion;
use ident_base::{
    Codec, Digest, Effect, Entropy, MAX_RECORD_BYTES, Row, Scope, Slot as Found, StoreKey,
    UnixTime, Version,
};
use ident_jose::{Jwk, Kid};
use ident_oidc_provider::{
    EMERGENCY_LEAD_SECS, KeyLead, KeyPurpose, MAX_KEYS, MAX_TOKEN_SECS, PublishedKey, SigningKeys,
    TokenAlg,
};

use crate::custody::{Generated, WrappedKey};
use crate::roll::{self, Roll, Seat};
use crate::schedule::{self, Slot};
use crate::turn::{self, Turn};
use crate::{Asked, Object, Shell, rpc};

pub const ROTATE_SECS: u64 = 7_776_000;

pub const RETIRE_AFTER_SECS: u64 = MAX_TOKEN_SECS + EMERGENCY_LEAD_SECS;

pub const MAX_RING: usize = MAX_KEYS;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RingError {
    TooLarge,
    Duplicate,
    Key,
    Row,
    Moved,
    Store,
    Unknown,
}

const ROW_FORMAT: u8 = 0x01;

const fn purpose_tag(purpose: KeyPurpose) -> Option<u8> {
    match purpose {
        KeyPurpose::IdToken => Some(1),
        KeyPurpose::AccessToken => Some(2),
        _ => None,
    }
}

const fn purpose_from(tag: u8) -> Option<KeyPurpose> {
    match tag {
        1 => Some(KeyPurpose::IdToken),
        2 => Some(KeyPurpose::AccessToken),
        _ => None,
    }
}

const fn lead_tag(lead: KeyLead) -> Option<u8> {
    match lead {
        KeyLead::Standard => Some(1),
        KeyLead::Emergency => Some(2),
        _ => None,
    }
}

const fn lead_from(tag: u8) -> Option<KeyLead> {
    match tag {
        1 => Some(KeyLead::Standard),
        2 => Some(KeyLead::Emergency),
        _ => None,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RingEntry {
    public: PublishedKey,
    wrapped: WrappedKey,
    jwk: Vec<u8>,
    lead: KeyLead,
    published: UnixTime,
}

impl RingEntry {
    pub fn new(
        generated: Generated,
        purpose: KeyPurpose,
        alg: TokenAlg,
        lead: KeyLead,
        published: UnixTime,
    ) -> Result<Self, RingError> {
        let (jwk, wrapped) = generated.into_parts();
        let text = serde_json::to_vec(&jwk).map_err(|_| RingError::Key)?;
        let public =
            PublishedKey::new(jwk, purpose, lead, published).map_err(|_| RingError::Key)?;
        if public.alg() != alg {
            return Err(RingError::Key);
        }
        Ok(Self {
            public,
            wrapped,
            jwk: text,
            lead,
            published,
        })
    }

    pub fn encode(&self) -> Result<Vec<u8>, RingError> {
        let purpose = purpose_tag(self.public.purpose()).ok_or(RingError::Row)?;
        let lead = lead_tag(self.lead).ok_or(RingError::Row)?;
        let sealed = self.wrapped.sealed();
        let length = u16::try_from(sealed.len()).map_err(|_| RingError::Row)?;
        let mut out = vec![ROW_FORMAT, purpose, lead];
        out.extend_from_slice(&self.published.secs().to_be_bytes());
        out.extend_from_slice(&self.wrapped.kek().get().to_be_bytes());
        out.extend_from_slice(self.wrapped.nonce());
        out.extend_from_slice(&length.to_be_bytes());
        out.extend_from_slice(sealed);
        out.extend_from_slice(&self.jwk);
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, RingError> {
        let (&format, rest) = bytes.split_first().ok_or(RingError::Row)?;
        let (&purpose, rest) = rest.split_first().ok_or(RingError::Row)?;
        let (&lead, rest) = rest.split_first().ok_or(RingError::Row)?;
        let (published, rest) = rest.split_first_chunk::<8>().ok_or(RingError::Row)?;
        let (kek, rest) = rest.split_first_chunk::<4>().ok_or(RingError::Row)?;
        let (nonce, rest) = rest.split_first_chunk::<12>().ok_or(RingError::Row)?;
        let (length, rest) = rest.split_first_chunk::<2>().ok_or(RingError::Row)?;
        let (sealed, text) = rest
            .split_at_checked(usize::from(u16::from_be_bytes(*length)))
            .ok_or(RingError::Row)?;
        if format != ROW_FORMAT {
            return Err(RingError::Row);
        }
        let purpose = purpose_from(purpose).ok_or(RingError::Row)?;
        let lead = lead_from(lead).ok_or(RingError::Row)?;
        let published = UnixTime::new(u64::from_be_bytes(*published));
        let jwk = Jwk::decode(text).map_err(|_| RingError::Row)?;
        let written = serde_json::to_vec(&jwk).map_err(|_| RingError::Row)?;
        if written.as_slice() != text {
            return Err(RingError::Row);
        }
        let public =
            PublishedKey::new(jwk, purpose, lead, published).map_err(|_| RingError::Row)?;
        let wrapped = WrappedKey::new(
            KeyVersion::new(u32::from_be_bytes(*kek)),
            *nonce,
            sealed.to_vec(),
        );
        Ok(Self {
            public,
            wrapped,
            jwk: written,
            lead,
            published,
        })
    }

    pub const fn kid(&self) -> &Kid {
        self.public.kid()
    }

    pub const fn purpose(&self) -> KeyPurpose {
        self.public.purpose()
    }

    pub const fn alg(&self) -> TokenAlg {
        self.public.alg()
    }

    pub const fn public(&self) -> &PublishedKey {
        &self.public
    }

    pub(crate) fn jwk(&self) -> Result<Jwk, RingError> {
        Jwk::decode(&self.jwk).map_err(|_| RingError::Key)
    }

    pub const fn kek(&self) -> KeyVersion {
        self.wrapped.kek()
    }

    pub const fn wrapped(&self) -> &WrappedKey {
        &self.wrapped
    }

    pub(crate) fn wrapped_as(&self, wrapped: WrappedKey) -> Self {
        Self {
            wrapped,
            ..self.clone()
        }
    }

    pub(crate) fn aged(&self, now: UnixTime) -> Result<Self, RingError> {
        let lead = self.public.signs_from().secs();
        let lead = lead.saturating_sub(self.published.secs());
        let over = now.saturating_sub(ROTATE_SECS.saturating_add(lead));
        let published = self.published.min(over);
        let jwk = Jwk::decode(&self.jwk).map_err(|_| RingError::Key)?;
        let public = PublishedKey::new(jwk, self.purpose(), self.lead, published);
        Ok(Self {
            public: public.map_err(|_| RingError::Key)?,
            published,
            ..self.clone()
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ring {
    head: u64,
    entries: Vec<RingEntry>,
}

impl Ring {
    pub fn new(head: u64, entries: Vec<RingEntry>) -> Result<Self, RingError> {
        if entries.len() > MAX_RING {
            return Err(RingError::TooLarge);
        }
        let mut seen: Vec<&Kid> = Vec::new();
        for entry in &entries {
            if seen.contains(&entry.kid()) {
                return Err(RingError::Duplicate);
            }
            seen.push(entry.kid());
        }
        Ok(Self { head, entries })
    }

    pub const fn head(&self) -> u64 {
        self.head
    }

    pub fn entries(&self) -> &[RingEntry] {
        &self.entries
    }

    pub(crate) fn signs(&self, purpose: KeyPurpose, alg: TokenAlg, now: UnixTime) -> bool {
        self.entries.iter().any(|key| {
            key.purpose() == purpose && key.alg() == alg && key.public().signs_from() <= now
        })
    }

    pub fn head_row(&self) -> Vec<u8> {
        let count = u8::try_from(self.entries.len()).unwrap_or(u8::MAX);
        let mut out = vec![ROW_FORMAT, count];
        for entry in &self.entries {
            let text = entry.kid().as_str().as_bytes();
            let length = u16::try_from(text.len()).unwrap_or(u16::MAX);
            out.extend_from_slice(&length.to_be_bytes());
            out.extend_from_slice(text);
        }
        out
    }

    pub fn signing_keys(&self) -> Result<SigningKeys, ident_oidc_provider::Error> {
        SigningKeys::new(
            self.entries
                .iter()
                .map(|entry| entry.public().clone())
                .collect(),
        )
    }

    pub async fn read<S: Shell>(shell: &S, now: UnixTime) -> Result<Option<Self>, RingError> {
        let read = Self::versioned(shell, now).await?;
        Ok(read.map(|(ring, _)| ring))
    }

    pub(crate) async fn versioned<S: Shell>(
        shell: &S,
        now: UnixTime,
    ) -> Result<Option<(Self, Vec<Version>)>, RingError> {
        let head = ProviderKey::Ring(RingKey::Head);
        let rows = rpc::load::<S, ProviderKey, Vec<u8>>(
            shell,
            &Object::Provider,
            core::slice::from_ref(&head),
            now,
        )
        .await
        .map_err(|_| RingError::Store)?;
        let (first, kids) = match rows.get(&head) {
            Some(Found::Absent) => return Ok(None),
            Some(Found::Row(row)) => (row.version().get(), listed(row.record())?),
            _ => return Err(RingError::Row),
        };
        let mut keys = vec![head.clone()];
        keys.extend(
            kids.iter()
                .map(|kid| ProviderKey::Ring(RingKey::Entry(kid.clone()))),
        );
        let rows = rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, now)
            .await
            .map_err(|_| RingError::Store)?;
        let again = match rows.get(&head) {
            Some(Found::Row(row)) => Some(row.version().get()),
            _ => None,
        };
        let mut seats = Vec::new();
        let mut entries = Vec::new();
        let mut versions = Vec::new();
        for kid in &kids {
            let key = ProviderKey::Ring(RingKey::Entry(kid.clone()));
            let held = match rows.get(&key) {
                Some(Found::Row(row)) => RingEntry::decode(row.record())
                    .ok()
                    .filter(|entry| entry.kid() == kid)
                    .map(|entry| (entry, row.version())),
                _ => None,
            };
            match held {
                Some((entry, version)) => {
                    seats.push(Seat::Held);
                    entries.push(entry);
                    versions.push(version);
                }
                None => seats.push(Seat::Vacant),
            }
        }
        match roll::call(first, again, &seats) {
            Roll::Whole => Self::new(first, entries).map(|ring| Some((ring, versions))),
            Roll::Moved => Err(RingError::Moved),
            Roll::Broken => Err(RingError::Row),
        }
    }

    pub fn change(
        &self,
        add: Vec<RingEntry>,
        remove: &[Kid],
        e: &mut impl Entropy,
    ) -> Result<Effect<ProviderKey, Vec<u8>>, RingError> {
        let mut positions = Vec::new();
        for kid in remove {
            positions.push(self.entries.iter().position(|entry| entry.kid() == kid));
        }
        let keep = match turn::call(self.entries.len(), &positions) {
            Turn::Unknown => return Err(RingError::Unknown),
            Turn::Twice => return Err(RingError::Duplicate),
            Turn::Keep(keep) => keep,
        };
        let mut next: Vec<RingEntry> = self
            .entries
            .iter()
            .zip(keep)
            .filter(|(_, kept)| *kept)
            .map(|(entry, _)| entry.clone())
            .collect();
        next.extend(add.iter().cloned());
        let next = Self::new(self.head, next)?;
        effect(Some(self.head), &next, remove, &add, &[], e)
    }

    pub(crate) fn rewrite(
        &self,
        anew: &[(Version, RingEntry)],
        add: Vec<RingEntry>,
        e: &mut impl Entropy,
    ) -> Result<(Self, Effect<ProviderKey, Vec<u8>>), RingError> {
        let mut next = self.entries.clone();
        for (_, entry) in anew {
            let mut held = next.iter_mut();
            let held = held.find(|held| held.kid() == entry.kid());
            *held.ok_or(RingError::Unknown)? = entry.clone();
        }
        next.extend(add.iter().cloned());
        let next = Self::new(self.head, next)?;
        let effect = effect(Some(self.head), &next, &[], &add, anew, e)?;
        Ok((next, effect))
    }

    pub fn start(
        add: Vec<RingEntry>,
        e: &mut impl Entropy,
    ) -> Result<Effect<ProviderKey, Vec<u8>>, RingError> {
        let next = Self::new(0, add)?;
        effect(None, &next, &[], next.entries(), &[], e)
    }

    fn slots(&self) -> Vec<Slot> {
        self.entries
            .iter()
            .enumerate()
            .map(|(index, entry)| Slot {
                pair: self
                    .entries
                    .iter()
                    .position(|first| {
                        first.purpose() == entry.purpose() && first.alg() == entry.alg()
                    })
                    .unwrap_or(index),
                signs_from: entry.public().signs_from().secs(),
            })
            .collect()
    }

    pub(crate) fn leaving(&self, asked: &Asked) -> Vec<Option<UnixTime>> {
        let slots = self.slots();
        let each = self.entries.iter().zip(&slots);
        each.map(|(entry, slot)| {
            let kept = asked.keeps((entry.purpose(), entry.alg()));
            schedule::leaving(&slots, slot.pair, slot.signs_from, kept).map(UnixTime::new)
        })
        .collect()
    }

    pub fn plan(&self, now: UnixTime, asked: &Asked) -> Plan {
        let slots = self.slots();
        let mut publish = Vec::new();
        let mut remove = Vec::new();
        for (index, (entry, slot)) in self.entries.iter().zip(&slots).enumerate() {
            let pair = (entry.purpose(), entry.alg());
            let kept = asked.keeps(pair);
            if kept && slot.pair == index && schedule::publishes(&slots, slot.pair, now.secs()) {
                publish.push(pair);
            }
            let leaving = schedule::leaving(&slots, slot.pair, slot.signs_from, kept);
            if leaving.is_some_and(|at| now.secs() >= at) {
                remove.push(entry.kid().clone());
            }
        }
        Plan { publish, remove }
    }
}

fn effect(
    head: Option<u64>,
    next: &Ring,
    gone: &[Kid],
    added: &[RingEntry],
    anew: &[(Version, RingEntry)],
    e: &mut impl Entropy,
) -> Result<Effect<ProviderKey, Vec<u8>>, RingError> {
    let key = ProviderKey::Ring(RingKey::Head);
    let builder = Effect::builder(e);
    let mut builder = match head {
        Some(v) => builder.update(key, &Row::new((), Version::new(v)), next.head_row(), None),
        None => builder.create(key, next.head_row(), None),
    };
    for kid in gone {
        builder = builder.consume(ProviderKey::Ring(RingKey::Entry(kid.clone())));
    }
    let over = anew.iter().map(|(version, entry)| (Some(*version), entry));
    for (version, entry) in added.iter().map(|entry| (None, entry)).chain(over) {
        let bytes = entry.encode()?;
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(RingError::Row);
        }
        let key = ProviderKey::Ring(RingKey::Entry(entry.kid().clone()));
        builder = match version {
            Some(version) => builder.update(key, &Row::new((), version), bytes, None),
            None => builder.create(key, bytes, None),
        };
    }
    builder.build().map_err(|_| RingError::Duplicate)
}

pub(crate) fn is_head(bytes: &[u8]) -> bool {
    listed(bytes).ok().is_some()
}

fn listed(bytes: &[u8]) -> Result<Vec<Kid>, RingError> {
    let (&format, rest) = bytes.split_first().ok_or(RingError::Row)?;
    let (&number, mut rest) = rest.split_first().ok_or(RingError::Row)?;
    let count = usize::from(number);
    if format != ROW_FORMAT || count > MAX_RING {
        return Err(RingError::Row);
    }
    let mut kids: Vec<Kid> = Vec::new();
    for _ in 0..count {
        let (length, tail) = rest.split_first_chunk::<2>().ok_or(RingError::Row)?;
        let (text, tail) = tail
            .split_at_checked(usize::from(u16::from_be_bytes(*length)))
            .ok_or(RingError::Row)?;
        let text = core::str::from_utf8(text).map_err(|_| RingError::Row)?;
        let kid = Kid::new(text).map_err(|_| RingError::Row)?;
        if kids.contains(&kid) {
            return Err(RingError::Row);
        }
        kids.push(kid);
        rest = tail;
    }
    if rest.is_empty() {
        Ok(kids)
    } else {
        Err(RingError::Row)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    publish: Vec<(KeyPurpose, TokenAlg)>,
    remove: Vec<Kid>,
}

impl Plan {
    pub fn publish(&self) -> &[(KeyPurpose, TokenAlg)] {
        &self.publish
    }

    pub fn remove(&self) -> &[Kid] {
        &self.remove
    }

    pub fn is_empty(&self) -> bool {
        self.publish.is_empty() && self.remove.is_empty()
    }
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RingKey {
    Head,
    Entry(Kid),
}

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProviderKey {
    Core(ident_accounts::Key),
    Provider(ident_oidc_provider::Key),
    Ring(RingKey),
    Listed,
    Services,
    Service([u8; 16]),
    Logo([u8; 16]),
    Picture([u8; 16], [u8; 16], u8),
    Applications,
    Application(Digest),
    Untold,
    Restore,
    Command([u8; 16]),
    Message(u8),
    Groups,
    Regroup,
    Hidden,
    Purges,
    Turned,
    /// The number is below `LOG_END`.
    Log(u64),
    LogHead,
}

const TAG_HEAD: u8 = 0x00;
const TAG_ENTRY: u8 = 0x01;
const TAG_CORE: u8 = 0x01;
const TAG_PROVIDER: u8 = 0x02;
const TAG_RING: u8 = 0x03;
const TAG_LISTED: u8 = 0x04;
const TAG_SERVICES: u8 = 0x05;
const TAG_SERVICE: u8 = 0x06;
const TAG_LOGO: u8 = 0x07;
const TAG_PICTURE: u8 = 0x08;
const TAG_APPLICATIONS: u8 = 0x09;
const TAG_APPLICATION: u8 = 0x0a;
const TAG_UNTOLD: u8 = 0x0b;
const TAG_RESTORE: u8 = 0x0c;
const TAG_COMMAND: u8 = 0x0d;
const TAG_TURNED: u8 = 0x0e;

pub(crate) const MESSAGES: u8 = 8;

/// The slot follows. An older version takes this key, and those below, for a command's: it lists
/// the row and leaves it out of its backup, where a tag that it does not know would stop the backup.
const MESSAGE: &[u8; 15] = b"ident/messages/";

const GROUPS: &[u8; 16] = b"ident/groups/all";
const REGROUP: &[u8; 16] = b"ident/groups/now";
const HIDDEN: &[u8; 16] = b"ident/hidden/all";
const PURGES: &[u8; 16] = b"ident/purges/all";

/// Six bytes of a number follow. Those of the head are the highest, so that a backup, which goes
/// by the keys, reads it after every entry that it counts.
const LOG: &[u8; 10] = b"ident/log/";

fn under(id: [u8; 16]) -> ProviderKey {
    match id.strip_prefix(MESSAGE) {
        _ if id == *GROUPS => ProviderKey::Groups,
        _ if id == *REGROUP => ProviderKey::Regroup,
        _ if id == *HIDDEN => ProviderKey::Hidden,
        _ if id == *PURGES => ProviderKey::Purges,
        Some(&[slot]) if slot < MESSAGES => ProviderKey::Message(slot),
        _ => logged(id).unwrap_or(ProviderKey::Command(id)),
    }
}

fn logged(id: [u8; 16]) -> Option<ProviderKey> {
    let [a, b, c, d, e, f] = *id.strip_prefix(LOG)? else {
        return None;
    };
    let number = u64::from_be_bytes([0, 0, a, b, c, d, e, f]);
    Some(if number == ProviderKey::LOG_END {
        ProviderKey::LogHead
    } else {
        ProviderKey::Log(number)
    })
}

fn log_key(number: u64) -> Vec<u8> {
    let [_, _, low @ ..] = number.to_be_bytes();
    [&LOG[..], &low].concat()
}

impl Codec for RingKey {
    fn encode(&self) -> Vec<u8> {
        match self {
            Self::Head => vec![TAG_HEAD],
            Self::Entry(kid) => {
                let mut out = vec![TAG_ENTRY];
                out.extend_from_slice(kid.as_str().as_bytes());
                out
            }
        }
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first()? {
            (&TAG_HEAD, []) => Some(Self::Head),
            (&TAG_ENTRY, text) => Kid::new(core::str::from_utf8(text).ok()?)
                .ok()
                .map(Self::Entry),
            _ => None,
        }
    }
}

impl StoreKey for RingKey {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl ProviderKey {
    pub(crate) const LOG_END: u64 = 0xffff_ffff_ffff;

    /// Whether a backup holds the row.
    pub const fn lasting(&self) -> bool {
        match self {
            Self::Core(key) => key.lasting(),
            Self::Provider(key) => key.lasting(),
            Self::Ring(RingKey::Head | RingKey::Entry(_))
            | Self::Listed
            | Self::Services
            | Self::Service(_)
            | Self::Logo(_)
            | Self::Picture(..)
            | Self::Applications
            | Self::Application(_)
            | Self::Untold
            | Self::Groups
            | Self::Regroup
            | Self::Hidden
            | Self::Purges
            | Self::Log(_)
            | Self::LogHead => true,
            Self::Restore | Self::Command(_) | Self::Message(_) | Self::Turned => false,
        }
    }
}

impl Codec for ProviderKey {
    fn encode(&self) -> Vec<u8> {
        let (tag, inner) = match self {
            Self::Core(key) => (TAG_CORE, Codec::encode(key)),
            Self::Provider(key) => (TAG_PROVIDER, Codec::encode(key)),
            Self::Ring(key) => (TAG_RING, Codec::encode(key)),
            Self::Listed => (TAG_LISTED, Vec::new()),
            Self::Services => (TAG_SERVICES, Vec::new()),
            Self::Service(id) => (TAG_SERVICE, id.to_vec()),
            Self::Logo(id) => (TAG_LOGO, id.to_vec()),
            Self::Applications => (TAG_APPLICATIONS, Vec::new()),
            Self::Application(id) => (TAG_APPLICATION, id.as_bytes().to_vec()),
            Self::Picture(id, mark, part) => (TAG_PICTURE, [&id[..], &mark[..], &[*part]].concat()),
            Self::Untold => (TAG_UNTOLD, Vec::new()),
            Self::Restore => (TAG_RESTORE, Vec::new()),
            Self::Command(id) => (TAG_COMMAND, id.to_vec()),
            Self::Message(slot) => (TAG_COMMAND, [&MESSAGE[..], &[*slot]].concat()),
            Self::Groups => (TAG_COMMAND, GROUPS.to_vec()),
            Self::Regroup => (TAG_COMMAND, REGROUP.to_vec()),
            Self::Hidden => (TAG_COMMAND, HIDDEN.to_vec()),
            Self::Purges => (TAG_COMMAND, PURGES.to_vec()),
            Self::Turned => (TAG_TURNED, Vec::new()),
            Self::Log(number) => (TAG_COMMAND, log_key(*number)),
            Self::LogHead => (TAG_COMMAND, log_key(Self::LOG_END)),
        };
        let mut out = vec![tag];
        out.extend_from_slice(&inner);
        out
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes.split_first()? {
            (&TAG_CORE, inner) => <ident_accounts::Key as Codec>::decode(inner).map(Self::Core),
            (&TAG_PROVIDER, inner) => {
                <ident_oidc_provider::Key as Codec>::decode(inner).map(Self::Provider)
            }
            (&TAG_RING, inner) => <RingKey as Codec>::decode(inner).map(Self::Ring),
            (&TAG_LISTED, []) => Some(Self::Listed),
            (&TAG_UNTOLD, []) => Some(Self::Untold),
            (&TAG_RESTORE, []) => Some(Self::Restore),
            (&TAG_COMMAND, id) => id.try_into().ok().map(under),
            (&TAG_TURNED, []) => Some(Self::Turned),
            (&TAG_SERVICES, []) => Some(Self::Services),
            (&TAG_SERVICE, id) => id.try_into().ok().map(Self::Service),
            (&TAG_LOGO, id) => id.try_into().ok().map(Self::Logo),
            (&TAG_APPLICATIONS, []) => Some(Self::Applications),
            (&TAG_APPLICATION, id) => {
                let id = <[u8; 32]>::try_from(id).ok()?;
                Some(Self::Application(Digest::from_bytes(id)))
            }
            (&TAG_PICTURE, rest) => {
                let (id, rest) = rest.split_first_chunk()?;
                let (mark, rest) = rest.split_first_chunk()?;
                match rest {
                    [part] => Some(Self::Picture(*id, *mark, *part)),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

impl StoreKey for ProviderKey {
    fn scope(&self) -> Scope {
        match self {
            Self::Core(key) => key.scope(),
            Self::Provider(key) => key.scope(),
            Self::Ring(key) => key.scope(),
            Self::Listed
            | Self::Services
            | Self::Service(_)
            | Self::Logo(_)
            | Self::Picture(..)
            | Self::Applications
            | Self::Application(_)
            | Self::Untold
            | Self::Restore
            | Self::Command(_)
            | Self::Message(_)
            | Self::Groups
            | Self::Regroup
            | Self::Hidden
            | Self::Purges
            | Self::Turned
            | Self::Log(_)
            | Self::LogHead => Scope::Global,
        }
    }
}
