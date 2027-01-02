use core::future::Future;
use std::collections::{BTreeMap, BTreeSet};

use http::{Request, Response};
use ident_accounts::{
    AUDIT_SECS, AccountId, AccountView, Administrator, BrowserName, Core, Groups, Role,
    SessionToken, Username,
};
use ident_base::{Effect, Row, Slot, UnixTime};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;

use crate::api::{To, Why};
use crate::client::MEMBERS;
use crate::problem::{explained, refused};
use crate::services::{Answer, Held, load};
use crate::sessions::asked;
use crate::{Object, ProblemType, ProviderKey, Shell, rpc};

const ROW_FORMAT: u8 = 0x01;
const TRIES: u8 = 5;
const DAY_SECS: u64 = 86_400;
const MAX_ENTRY: usize = 16_384;
const MAX_A_DAY: u16 = 1_000;
const MAX_ACTORS: usize = 1_500;
const COUNT: usize = 18;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Act {
    SetUp,
    Recovered,
    Restored,
    KeyReplaced,
    LinkMade,
    LinkMailed,
    Invited,
    Deleted,
    Disabled,
    Enabled,
    Opened,
    GroupsChanged,
    NameChanged,
    EmailChanged,
    EmailVouched,
    EndChanged,
    RoleChanged,
    SessionsEnded,
    SessionEnded,
    GroupMade,
    GroupRenamed,
    GroupRemoved,
    ApplicationAdded,
    ApplicationChanged,
    ApplicationRemoved,
    SecretRenewed,
    ServiceAdded,
    ServiceChanged,
    ServiceRemoved,
    ServiceHidden,
    ServicesOrdered,
    LogoChanged,
    PictureAdded,
    MessageSent,
    MessageRemoved,
    Exported,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Actor {
    Administrator,
    Person,
    Operator,
    Machine,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Who {
    kind: Actor,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    browser: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<String>,
}

fn named(browser: Option<&BrowserName>) -> Option<String> {
    browser.map(|name| name.as_str().to_owned())
}

impl Who {
    pub(crate) const OPERATOR: Self = Self {
        kind: Actor::Operator,
        id: None,
        username: None,
        session: None,
        browser: None,
        client_id: None,
    };

    pub(crate) fn machine(client_id: &str) -> Self {
        Self {
            kind: Actor::Machine,
            id: None,
            username: None,
            session: None,
            browser: None,
            client_id: Some(client_id.to_owned()),
        }
    }

    pub(crate) fn person(
        id: &AccountId,
        username: &Username,
        browser: Option<&BrowserName>,
    ) -> Self {
        Self {
            kind: Actor::Person,
            id: Some(id.to_string()),
            username: Some(username.as_str().to_owned()),
            session: None,
            browser: named(browser),
            client_id: None,
        }
    }

    fn administrator(who: &Administrator) -> Self {
        Self {
            kind: Actor::Administrator,
            id: Some(who.account().to_string()),
            username: Some(who.username().as_str().to_owned()),
            session: Some(who.session().to_string()),
            browser: named(who.browser()),
            client_id: None,
        }
    }

    /// Whose entry it is and how many they may have: a stolen session that used up its own must
    /// not keep its person from the recovery that ends it.
    fn counted(&self) -> Option<(AccountId, u16)> {
        let id = AccountId::parse(self.id.as_deref()?).ok()?;
        let most = match self.kind {
            Actor::Administrator => MAX_A_DAY,
            Actor::Person | Actor::Operator | Actor::Machine => MAX_A_DAY * 2,
        };
        Some((id, most))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Kind {
    Deployment,
    Person,
    Group,
    Application,
    Service,
    Services,
    Message,
    Keys,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct On {
    kind: Kind,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
}

impl On {
    pub(crate) const fn all(kind: Kind) -> Self {
        Self {
            kind,
            id: None,
            name: None,
        }
    }

    pub(crate) fn one(kind: Kind, id: impl Into<String>, name: Option<&str>) -> Self {
        Self {
            kind,
            id: Some(id.into()),
            name: name.map(str::to_owned),
        }
    }

    pub(crate) fn person(id: &AccountId, username: Option<&Username>) -> Self {
        Self::one(Kind::Person, id.to_string(), username.map(Username::as_str))
    }

    pub(crate) fn group(name: &ident_accounts::Group) -> Self {
        Self {
            kind: Kind::Group,
            id: None,
            name: Some(name.as_str().to_owned()),
        }
    }
}

/// The name alone of what was changed: no value of it has a place in an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub(crate) struct Setting(&'static str);

const SETTINGS: [&str; 13] = [
    "address",
    "apps",
    "banner",
    "description",
    "email",
    "heading",
    "logo",
    "other",
    "picture",
    "sections",
    "until",
    "vouched",
    "write_up",
];

impl Setting {
    pub(crate) fn of(name: &str) -> Self {
        Self::known(name).unwrap_or(Self("other"))
    }

    fn known(name: &str) -> Option<Self> {
        let mut all = SETTINGS.into_iter().chain(MEMBERS);
        all.find(|one| *one == name).map(Self)
    }
}

impl<'de> Deserialize<'de> for Setting {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Self::known(&name).ok_or_else(|| D::Error::custom("no such setting"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "what", rename_all = "kebab-case")]
pub(crate) enum Change {
    Groups {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<Vec<String>>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<Vec<String>>,
    },
    Name {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<String>,
    },
    Role {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<String>,
    },
    LastDay {
        #[serde(skip_serializing_if = "Option::is_none")]
        old: Option<u64>,
        #[serde(skip_serializing_if = "Option::is_none")]
        new: Option<u64>,
    },
    To {
        to: To,
    },
    Session {
        id: String,
    },
    Keys {
        kids: Vec<String>,
        leaked: bool,
    },
    Backup {
        at: u64,
    },
    Setting {
        name: Setting,
    },
}

fn group_names(groups: &Groups) -> Vec<String> {
    let names = groups.iter().map(|group| group.as_str().to_owned());
    names.collect()
}

impl Change {
    pub(crate) fn setting(name: &str) -> Self {
        Self::Setting {
            name: Setting::of(name),
        }
    }

    pub(crate) fn groups(old: Option<&Groups>, new: Option<&Groups>) -> Self {
        Self::Groups {
            old: old.map(group_names),
            new: new.map(group_names),
        }
    }

    pub(crate) fn name(old: Option<&str>, new: Option<&str>) -> Self {
        Self::Name {
            old: old.map(str::to_owned),
            new: new.map(str::to_owned),
        }
    }

    pub(crate) fn role(old: Option<Role>, new: Role) -> Self {
        let text = |role| crate::api::role(role).map(str::to_owned);
        Self::Role {
            old: old.and_then(text),
            new: text(new),
        }
    }

    pub(crate) fn last_day(old: Option<UnixTime>, new: Option<UnixTime>) -> Self {
        Self::LastDay {
            old: old.map(UnixTime::secs),
            new: new.map(UnixTime::secs),
        }
    }

    /// What differs between two states of a thing, in the order of its members' names.
    pub(crate) fn between<T: Serialize>(old: Option<&T>, new: Option<&T>) -> Vec<Self> {
        let (old, new) = (members(old), members(new));
        let all: BTreeSet<&String> = old.keys().chain(new.keys()).collect();
        let change = |name: &String| {
            let (old, new) = (raw(&old, name), raw(&new, name));
            if old.map(RawValue::get) == new.map(RawValue::get) {
                return None;
            }
            Some(match name.as_str() {
                "name" | "client_name" => Self::Name {
                    old: read(old),
                    new: read(new),
                },
                "groups" => Self::Groups {
                    old: read(old),
                    new: read(new),
                },
                name => Self::setting(name),
            })
        };
        all.into_iter().filter_map(change).collect()
    }
}

type Members = BTreeMap<String, Box<RawValue>>;

fn members<T: Serialize>(one: Option<&T>) -> Members {
    let json = one.and_then(|one| serde_json::to_string(one).ok());
    json.and_then(|json| serde_json::from_str(&json).ok())
        .unwrap_or_default()
}

fn raw<'a>(members: &'a Members, name: &str) -> Option<&'a RawValue> {
    members.get(name).map(AsRef::as_ref)
}

fn read<T: DeserializeOwned>(value: Option<&RawValue>) -> Option<T> {
    serde_json::from_str(value?.get()).ok()
}

pub(crate) struct Deed {
    act: Act,
    on: On,
    changes: Vec<Change>,
}

impl Deed {
    pub(crate) const fn new(act: Act, on: On, changes: Vec<Change>) -> Self {
        Self { act, on, changes }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum How {
    Done,
    Refused,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct End {
    at: u64,
    how: How,
    #[serde(skip_serializing_if = "Option::is_none")]
    why: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Entry {
    act: Act,
    at: u64,
    who: Who,
    on: On,
    #[serde(skip_serializing_if = "Option::is_none")]
    request: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    changes: Vec<Change>,
    #[serde(skip_serializing_if = "Option::is_none")]
    end: Option<End>,
}

impl Entry {
    fn new<S: Shell>(shell: &S, who: Who, deed: Deed) -> Self {
        Self {
            act: deed.act,
            at: shell.now().secs(),
            who,
            on: deed.on,
            request: shell.request().map(|id| id.to_string()),
            changes: deed.changes,
            end: None,
        }
    }

    fn row(&self) -> Option<Vec<u8>> {
        let json = serde_json::to_vec(self).ok()?;
        Some([&[ROW_FORMAT], json.as_slice()].concat())
    }

    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let json = bytes.strip_prefix(&[ROW_FORMAT])?;
        let entry: Self = serde_json::from_slice(json).ok()?;
        (entry.row()? == bytes).then_some(entry)
    }

    fn until(&self) -> UnixTime {
        UnixTime::new(self.at).saturating_add(AUDIT_SECS)
    }

    pub(crate) const fn at(&self) -> u64 {
        self.at
    }

    pub(crate) fn is_restore(&self, id: &str) -> bool {
        self.act == Act::Restored && self.on.id.as_deref() == Some(id)
    }

    pub(crate) fn is_of(&self, act: Act) -> bool {
        self.act == act
    }

    pub(crate) fn is_on(&self, kind: Kind) -> bool {
        self.on.kind == kind
    }

    /// Whether the person did it, or it was done to them.
    pub(crate) fn names(&self, person: &str) -> bool {
        let to = |change: &Change| matches!(change, Change::To { to } if to.people().iter().any(|id| id == person));
        self.who.id.as_deref() == Some(person)
            || (self.on.kind == Kind::Person && self.on.id.as_deref() == Some(person))
            || self.changes.iter().any(to)
    }

    /// A group has no id, and is found by the name it had too.
    pub(crate) fn is_about(&self, thing: &str) -> bool {
        let is = |name: &Option<String>| name.as_deref() == Some(thing);
        let renamed =
            |change: &Change| matches!(change, Change::Name { old, new } if is(old) || is(new));
        is(&self.on.id)
            || (self.on.kind == Kind::Group
                && (is(&self.on.name) || self.changes.iter().any(renamed)))
    }
}

pub(crate) fn is_entry(bytes: &[u8]) -> bool {
    Entry::read(bytes).is_some()
}

/// The number of the next entry, and how many each account has made on one day.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Head {
    next: u64,
    day: u64,
    counts: Vec<([u8; 16], u16)>,
}

/// The number that the next entry will have.
pub(crate) fn since(rows: &Held) -> Option<u64> {
    Head::of(rows).map(|(head, _)| head.next)
}

enum Full {
    Actor,
    All,
}

impl Head {
    fn row(&self) -> Vec<u8> {
        let mut out = vec![ROW_FORMAT];
        out.extend(self.next.to_be_bytes());
        out.extend(self.day.to_be_bytes());
        for (id, count) in &self.counts {
            out.extend_from_slice(id);
            out.extend(count.to_be_bytes());
        }
        out
    }

    pub(crate) fn read(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(&[ROW_FORMAT])?;
        let (next, rest) = rest.split_first_chunk()?;
        let (day, rest) = rest.split_first_chunk()?;
        let counts = rest.chunks(COUNT).map(|one| {
            let (id, count) = one.split_first_chunk::<16>()?;
            Some((*id, u16::from_be_bytes(count.try_into().ok()?)))
        });
        let head = Self {
            next: u64::from_be_bytes(*next),
            day: u64::from_be_bytes(*day),
            counts: counts.collect::<Option<_>>()?,
        };
        (head.next <= ProviderKey::LOG_END && head.counts.len() <= MAX_ACTORS).then_some(head)
    }

    pub(crate) const fn next(&self) -> u64 {
        self.next
    }

    fn of(rows: &Held) -> Option<(Self, Option<&Row<Vec<u8>>>)> {
        match rows.get(&ProviderKey::LogHead)? {
            Slot::Absent => Some((Self::default(), None)),
            Slot::Row(row) => Some((Self::read(row.record())?, Some(row))),
            _ => None,
        }
    }

    fn counting(mut self, actor: Option<&(AccountId, u16)>, now: UnixTime) -> Result<Self, Full> {
        let today = now.secs() / DAY_SECS;
        if self.day < today {
            (self.day, self.counts) = (today, Vec::new());
        }
        if let Some((actor, most)) = actor {
            let crowded = self.counts.len() >= MAX_ACTORS;
            let mut counts = self.counts.iter_mut();
            match counts.find(|(id, _)| id == actor.as_bytes()) {
                Some((_, count)) if *count >= *most => return Err(Full::Actor),
                Some((_, count)) => *count += 1,
                None if crowded => return Err(Full::All),
                None => self.counts.push((*actor.as_bytes(), 1)),
            }
        }
        if self.next >= ProviderKey::LOG_END {
            return Err(Full::All);
        }
        self.next += 1;
        Ok(self)
    }
}

const ENOUGH: Why = Why {
    member: None,
    reason: "log",
    detail: "You have made 1,000 changes today, and the history takes no more of one person in a day. This change was not made. Go on after midnight UTC, or ask another administrator.",
};
const CROWDED: Why = Why {
    member: None,
    reason: "log",
    detail: "The history takes no more today. This change was not made.",
};

fn full(full: &Full) -> Response<Vec<u8>> {
    let why = match full {
        Full::Actor => &ENOUGH,
        Full::All => &CROWDED,
    };
    explained(ProblemType::Full, why)
}

/// An entry and the head that counts it, in one effect, or nothing.
fn written(
    rows: &Held,
    entry: &Entry,
    record: Vec<u8>,
    now: UnixTime,
    e: &mut impl ident_base::Entropy,
) -> Answer<(u64, Effect<ProviderKey, Vec<u8>>)> {
    let server = || refused(ProblemType::Server);
    let (head, seen) = Head::of(rows).ok_or_else(server)?;
    let number = head.next;
    let head = head.counting(entry.who.counted().as_ref(), now);
    let head = head.map_err(|why| full(&why))?.row();
    let builder = Effect::builder(e);
    let builder = builder.create(ProviderKey::Log(number), record, Some(entry.until()));
    let builder = match seen {
        Some(seen) => builder.update(ProviderKey::LogHead, seen, head, None),
        None => builder.create(ProviderKey::LogHead, head, None),
    };
    Ok((number, builder.build().map_err(|_| server())?))
}

/// Whoever gets a number here has an entry; after an error there may be one, and the act is not
/// to be begun.
async fn write<S: Shell>(shell: &S, entry: &Entry) -> Answer<u64> {
    let record = entry.row().ok_or_else(|| refused(ProblemType::Server))?;
    if record.len() > MAX_ENTRY {
        return Err(refused(ProblemType::TooLarge));
    }
    for _ in 0..TRIES {
        let rows = load(shell, &[ProviderKey::LogHead]).await?;
        let (record, now) = (record.clone(), shell.now());
        let (number, effect) = written(&rows, entry, record, now, &mut shell.entropy())?;
        match rpc::apply(shell, &Object::Provider, &effect, now).await {
            Ok(Ok(_)) => return Ok(number),
            Ok(Err(_)) => {}
            Err(failed) => return Err(rpc::lost_to(&failed)),
        }
    }
    Err(refused(ProblemType::Busy))
}

/// What an act came to, or nothing where nobody knows.
pub(crate) enum Told {
    Done,
    Refused(&'static str),
}

fn told<T>(answer: &Answer<T>) -> Option<Told> {
    let Err(answer) = answer else {
        return Some(Told::Done);
    };
    match answer.extensions().get::<ProblemType>()? {
        // An act of more than one step can be busy with a part of it done.
        ProblemType::Unavailable | ProblemType::Busy => None,
        kind => Some(Told::Refused(kind.slug())),
    }
}

async fn ended<S: Shell>(shell: &S, number: u64, mut entry: Entry, told: Told) -> Option<()> {
    let (how, why) = match told {
        Told::Done => (How::Done, None),
        Told::Refused(why) => (How::Refused, Some(why.to_owned())),
    };
    let now = shell.now();
    let key = ProviderKey::Log(number);
    let rows = load(shell, core::slice::from_ref(&key)).await.ok()?;
    let Some(Slot::Row(row)) = rows.get(&key) else {
        return None;
    };
    (Entry::read(row.record())? == entry).then_some(())?;
    let at = now.secs();
    entry.end = Some(End { at, how, why });
    let (record, until) = (entry.row()?, entry.until());
    let effect = Effect::updated(&mut shell.entropy(), key, row, record, Some(until));
    drop(rpc::apply(shell, &Object::Provider, &effect, now).await);
    Some(())
}

/// The act is begun only once its entry is stored, and its answer stands whatever comes after.
pub(crate) async fn kept<S: Shell, T>(
    shell: &S,
    (who, deed): (Who, Deed),
    act: impl Future<Output = T>,
    told: impl FnOnce(&T) -> Option<Told>,
) -> Answer<T> {
    let entry = Entry::new(shell, who, deed);
    let number = write(shell, &entry).await?;
    let done = act.await;
    if let Some(told) = told(&done) {
        ended(shell, number, entry, told).await;
    }
    Ok(done)
}

/// For those who have no administrator's session: a person at their own sign-in methods.
pub(crate) async fn recorded_as<S: Shell, T>(
    shell: &S,
    who: Who,
    deed: Deed,
    act: impl Future<Output = Answer<T>>,
) -> Answer<T> {
    kept(shell, (who, deed), act, told).await?
}

/// An administrator whose session may act now, who leaves an entry for each act.
pub(crate) struct Acting<'a, S> {
    shell: &'a S,
    who: Who,
    account: AccountId,
}

impl<'a, S: Shell> Acting<'a, S> {
    /// Whoever is refused here leaves no entry: otherwise every member could fill the log.
    pub(crate) async fn admin(
        shell: &'a S,
        core: &Core,
        request: &Request<Vec<u8>>,
    ) -> Answer<Self> {
        let step = |token: &SessionToken, now| core.administers(token, now);
        let who = asked(shell, request, step).await?;
        Ok(Self {
            shell,
            who: Who::administrator(&who),
            account: who.account().clone(),
        })
    }

    pub(crate) const fn account(&self) -> &AccountId {
        &self.account
    }

    /// With the account as it is before the act, or nothing where it does not read.
    pub(crate) async fn on_person(
        shell: &'a S,
        core: &Core,
        request: &Request<Vec<u8>>,
        person: &AccountId,
    ) -> Answer<(Self, Option<AccountView>)> {
        let acting = Self::admin(shell, core, request).await?;
        let step = |token: &SessionToken, now| core.user(token, person, now);
        let seen = settled(asked(shell, request, step).await)?;
        Ok((acting, seen.ok()))
    }

    pub(crate) async fn recorded<T>(
        self,
        deed: Deed,
        act: impl Future<Output = Answer<T>>,
    ) -> Answer<T> {
        recorded_as(self.shell, self.who, deed, act).await
    }
}

/// Sorts what was looked at before the act: a refusal is the act's to give, and after a failure
/// it is not begun.
pub(crate) fn settled<T>(seen: Answer<T>) -> Answer<Answer<T>> {
    match seen {
        Err(answer) if answer.status().as_u16() == 503 && !is_busy(&answer) => Err(answer),
        seen => Ok(seen),
    }
}

fn is_busy(answer: &Response<Vec<u8>>) -> bool {
    answer.extensions().get() == Some(&ProblemType::Busy)
}

/// The entry of a restore, once: nobody else writes before the restore is over.
pub(crate) async fn restored<S: Shell>(
    shell: &S,
    id: &str,
    made: UnixTime,
) -> Result<(), rpc::Failed> {
    let failed = |_| rpc::unread();
    let rows = load(shell, &[ProviderKey::LogHead]).await.map_err(failed)?;
    let (head, _) = Head::of(&rows).ok_or_else(rpc::unread)?;
    if let Some(last) = head.next.checked_sub(1) {
        let key = ProviderKey::Log(last);
        let rows = load(shell, core::slice::from_ref(&key)).await;
        if let Some(Slot::Row(row)) = rows.map_err(failed)?.get(&key)
            && Entry::read(row.record()).is_some_and(|entry| entry.is_restore(id))
        {
            return Ok(());
        }
    }
    let on = On::one(Kind::Deployment, id, None);
    let changes = vec![Change::Backup { at: made.secs() }];
    let deed = Deed::new(Act::Restored, on, changes);
    let mut entry = Entry::new(shell, Who::OPERATOR, deed);
    entry.end = Some(End {
        at: entry.at,
        how: How::Done,
        why: None,
    });
    write(shell, &entry).await.map(|_| ()).map_err(failed)
}
