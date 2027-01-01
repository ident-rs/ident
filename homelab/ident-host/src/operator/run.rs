use ident_accounts::{
    AccountId, Core, KeyVersion, Refusal, Resealed, Roster, RosterPage, Username,
};
use ident_base::{Codec as _, Effect, Slot, UnixTime};
use ident_jose::Kid;
use ident_oidc_provider::{KeyLead, KeyPurpose};

use super::{
    COMMAND_SECS, DEPLOY_KEY, KeyInfo, Left, MAX_NAMED, Order, Received, Reply, Rewrapped,
};
use crate::applications::pairs;
use crate::audit::{Act, Change, Deed, Kind, On, Told, Who, kept};
use crate::followup::{FOLLOWUP_MAX_AGE_SECS, mailed};
use crate::rpc::{self, operate};
use crate::{
    Asked, BackupPlace, BackupStore, CustodyError, KeyCustody as _, Object, ProblemType,
    ProviderKey, Ring, RingEntry, RingError, RowRpc, SecretKind, SecretSource as _, Shell, backup,
    boot, sealed,
};

/// How long something under an older secret may be on its way.
pub const SETTLED_SECS: u64 = FOLLOWUP_MAX_AGE_SECS + 3_600;

const AHEAD: u64 = 300;
/// Below the 1,000 calls that Cloudflare lets one invocation make.
const CALLS: usize = 800;
const TRIES: usize = 3;
const FORMAT: u8 = 1;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommandError {
    /// Nothing was done.
    Refused,
    Done,
    /// Its key is not here yet, so a later run may have it.
    Newer,
    /// The secrets or the store failed, and nothing was done.
    Unavailable,
    /// It ran, and its answer could not be sealed.
    Unanswered,
}

pub async fn run_command<S: Shell<Rpc: RowRpc>, B: BackupStore>(
    shell: &S,
    core: &Core,
    asked: &Asked,
    place: Option<BackupPlace<'_, B>>,
    sealed: &[u8],
) -> Result<Vec<u8>, CommandError> {
    let secrets = shell.secrets();
    let version = secrets
        .versions(SecretKind::Kek)
        .and_then(|held| SecretKind::Kek.current(&held))
        .map_err(|_| CommandError::Unavailable)?;
    let parts = sealed::parts(sealed).ok_or(CommandError::Refused)?;
    let (version, unkeyed) = match parts.version() {
        DEPLOY_KEY => (DEPLOY_KEY, CommandError::Refused),
        newer if newer > version => return Err(CommandError::Newer),
        older if older < version => return Err(CommandError::Refused),
        _ => (version, CommandError::Unavailable),
    };
    let key = secrets.operator(version).await;
    let key = key.ok().flatten().ok_or(unkeyed)?;
    let command = Received::open(sealed, &key).ok_or(CommandError::Refused)?;

    let mut e = shell.entropy();
    let now = shell.now();
    let made = command.made;
    let timely =
        made <= now.secs().saturating_add(AHEAD) && now.secs() <= made.saturating_add(COMMAND_SECS);
    let reply = match command.order.clone() {
        _ if !timely => Reply::Untimely(now.secs()),
        None => Reply::Unknown,
        Some(order) if version == DEPLOY_KEY && order != Order::Administrator => Reply::Forbidden,
        Some(order) => {
            once(shell, command.id, made, now, &mut e).await?;
            let run = Run {
                shell,
                core,
                asked,
                now,
            };
            let done = run.carry_out(order, place, &mut e).await;
            done.unwrap_or(Reply::Failed)
        }
    };
    let answer = command.answered(&reply, version, &key, now, &mut e);
    answer.ok_or(CommandError::Unanswered)
}

async fn once<S: Shell>(
    shell: &S,
    id: [u8; 16],
    made: u64,
    now: UnixTime,
    e: &mut S::Entropy,
) -> Result<(), CommandError> {
    let until = UnixTime::new(made).saturating_add(COMMAND_SECS + 1);
    let key = ProviderKey::Command(id);
    // some ids are the keys of other rows
    if ProviderKey::decode(&key.encode()).as_ref() != Some(&key) {
        return Err(CommandError::Refused);
    }
    let effect = Effect::created(e, key, vec![FORMAT], Some(until));
    match rpc::apply(shell, &Object::Provider, &effect, now).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(_)) => Err(CommandError::Done),
        Err(_) => Err(CommandError::Unavailable),
    }
}

struct Failed;

type Go<T> = Result<T, Failed>;

struct Run<'a, S> {
    shell: &'a S,
    core: &'a Core,
    asked: &'a Asked,
    now: UnixTime,
}

impl<S: Shell<Rpc: RowRpc>> Run<'_, S> {
    async fn carry_out<B: BackupStore>(
        &self,
        order: Order,
        place: Option<BackupPlace<'_, B>>,
        e: &mut S::Entropy,
    ) -> Go<Reply> {
        match order {
            Order::Keys => self.keys().await,
            Order::Link { username } => self.link(&username, e).await,
            Order::Replace { kids, leaked } => {
                let changes = vec![Change::Keys {
                    kids: kids.clone(),
                    leaked,
                }];
                let deed = Deed::new(Act::KeyReplaced, On::all(Kind::Keys), changes);
                let told = |reply: &Go<Reply>| match reply {
                    Ok(Reply::Keys(_)) => Some(Told::Done),
                    Ok(_) => Some(Told::Refused(ProblemType::Missing.slug())),
                    Err(Failed) => None,
                };
                let act = self.replace(&kids, leaked, e);
                let replaced = kept(self.shell, (Who::OPERATOR, deed), act, told).await;
                replaced.map_err(|_| Failed)?
            }
            Order::Rewrap { page } => self.rewrap(page, e).await.map(Reply::Rewrapped),
            Order::Backup => Ok(self.backup(place).await),
            Order::Administrator => {
                let found = self.administrators(1, e).await?;
                Ok(Reply::Administrator(!found.is_empty()))
            }
            Order::Administrators => {
                let found = self.administrators(usize::MAX, e).await?;
                Ok(Reply::Administrators(found))
            }
        }
    }

    async fn backup<B: BackupStore>(&self, place: Option<BackupPlace<'_, B>>) -> Reply {
        let Some(place) = place else {
            return Reply::NoBackup("it has no bucket for one, or no recipient".to_owned());
        };
        match backup::make(self.shell, place, true, self.now).await {
            Ok((_, latest)) => Reply::Backup(latest),
            Err(error) => Reply::NoBackup(format!("{error:?}")),
        }
    }

    async fn link(&self, username: &str, e: &mut S::Entropy) -> Go<Reply> {
        let Ok(username) = Username::parse(username) else {
            return Ok(Reply::Missing);
        };
        let named = Core::named(&username, self.now);
        let named = operate(self.shell, named, self.now, e).await;
        let link = match named.map_err(|_| Failed)? {
            Ok(account) => {
                let act = async {
                    let link = self.core.operator_link(&account, self.now);
                    operate(self.shell, link, self.now, e).await
                };
                let on = On::person(&account, Some(&username));
                let deed = Deed::new(Act::LinkMade, on, Vec::new());
                let told = |link: &Result<Result<_, Refusal>, _>| match link {
                    Ok(Ok(_)) => Some(Told::Done),
                    Ok(Err(refusal)) => Some(Told::Refused(ProblemType::of(*refusal).slug())),
                    Err(_) => None,
                };
                let link = kept(self.shell, (Who::OPERATOR, deed), act, told).await;
                link.map_err(|_| Failed)?.map_err(|_| Failed)?
            }
            Err(refusal) => Err(refusal),
        };
        match link {
            Ok(link) => Ok(Reply::Link(mailed(&link).to_string().into())),
            Err(Refusal::Missing) => Ok(Reply::Missing),
            Err(Refusal::Forbidden) => Ok(Reply::Forbidden),
            Err(_) => Err(Failed),
        }
    }

    /// So many of those who are active, or all where there are fewer.
    async fn administrators(&self, enough: usize, e: &mut S::Entropy) -> Go<Vec<String>> {
        let mut found = Vec::new();
        let mut page = RosterPage::new(0);
        let mut calls = 16;
        loop {
            let roster = operate(self.shell, Core::roster(page, self.now), self.now, e).await;
            let roster: Roster = roster.map_err(|_| Failed)?.map_err(|_| Failed)?;
            calls += 1 + roster.entries().count();
            if calls > CALLS {
                return Err(Failed);
            }
            for ((_, username), reigns) in roster.entries().zip(Core::reigning(&roster)) {
                let reigns = operate(self.shell, reigns, self.now, e).await;
                match reigns.map_err(|_| Failed)? {
                    Ok(true) => {
                        found.push(username.as_str().to_owned());
                        if found.len() == enough {
                            return Ok(found);
                        }
                    }
                    Ok(false) | Err(Refusal::Missing) => {}
                    Err(_) => return Err(Failed),
                }
            }
            let Some(next) = roster.next() else {
                return Ok(found);
            };
            page = next;
        }
    }

    async fn wanted(&self) -> Asked {
        self.asked.and(pairs(self.shell).await)
    }

    async fn keys(&self) -> Go<Reply> {
        let ring = Ring::read(self.shell, self.now).await.map_err(|_| Failed)?;
        Ok(match ring {
            Some(ring) => listed(&ring, &self.wanted().await),
            None => Reply::Keys(Vec::new()),
        })
    }

    async fn replace(&self, kids: &[String], leaked: bool, e: &mut S::Entropy) -> Go<Reply> {
        let Some(kids) = kids
            .iter()
            .map(|kid| Kid::new(kid).ok())
            .collect::<Option<Vec<_>>>()
        else {
            return Ok(Reply::Missing);
        };
        let wanted = self.wanted().await;
        for _ in 0..TRIES {
            let read = Ring::versioned(self.shell, self.now).await;
            let Some((ring, versions)) = read.map_err(|_| Failed)? else {
                return Ok(Reply::Missing);
            };
            let held = |kid| ring.entries().iter().any(|entry| entry.kid() == kid);
            if !kids.iter().all(held) {
                return Ok(Reply::Missing);
            }
            let (next, effect) = if leaked {
                let left = ring.entries().iter();
                let left = left.filter(|entry| !kids.contains(entry.kid()));
                let left: Vec<_> = left.cloned().collect();
                let still = Ring::new(ring.head(), left.clone()).map_err(|_| Failed)?;
                let bare = pairs_of(&ring, &kids)
                    .into_iter()
                    .filter(|&(purpose, alg)| {
                        wanted.keeps((purpose, alg)) && !still.signs(purpose, alg, self.now)
                    });
                let added = self.made(&bare.collect::<Vec<_>>(), e).await;
                let next = [left, added.clone()].concat();
                let next = Ring::new(ring.head(), next).map_err(|_| Failed)?;
                (next, ring.change(added, &kids, e).map_err(|_| Failed)?)
            } else {
                let last: Vec<Kid> = kids
                    .iter()
                    .filter(|kid| is_last(&ring, kid))
                    .cloned()
                    .collect();
                let bare = pairs_of(&ring, &last);
                let bare: Vec<_> = bare
                    .into_iter()
                    .filter(|pair| wanted.keeps(*pair))
                    .collect();
                let added = self.made(&bare, e).await;
                if added.len() < bare.len() {
                    return Err(Failed);
                }
                let mut aged = Vec::new();
                for (entry, version) in ring.entries().iter().zip(&versions) {
                    let kept = wanted.keeps((entry.purpose(), entry.alg()));
                    if last.contains(entry.kid()) && !kept {
                        aged.push((*version, entry.aged(self.now).map_err(|_| Failed)?));
                    }
                }
                if added.is_empty() && aged.is_empty() {
                    return Ok(listed(&ring, &wanted));
                }
                ring.rewrite(&aged, added, e).map_err(|_| Failed)?
            };
            next.signing_keys().map_err(|_| Failed)?;
            match rpc::apply(self.shell, &Object::Provider, &effect, self.now).await {
                Ok(Ok(_)) => return Ok(listed(&next, &wanted)),
                Ok(Err(_)) => {}
                Err(_) => return Err(Failed),
            }
        }
        Err(Failed)
    }

    async fn made(
        &self,
        pairs: &[(KeyPurpose, ident_oidc_provider::TokenAlg)],
        e: &mut S::Entropy,
    ) -> Vec<RingEntry> {
        let lead = KeyLead::Emergency;
        let (_, added) = boot::keys(self.shell, pairs, lead, self.now, e, &mut Vec::new()).await;
        added
    }

    async fn rewrap(&self, page: u32, e: &mut S::Entropy) -> Go<Rewrapped> {
        let versions = |kind: SecretKind| {
            let held = self.shell.secrets().versions(kind).map_err(|_| Failed)?;
            let current = kind.current(&held).map_err(|_| Failed)?;
            Ok((current, held))
        };
        let (kek, held) = versions(SecretKind::Kek)?;
        let (pepper, _) = versions(SecretKind::Pepper)?;
        let older = held.into_iter().find(|version| *version != kek);
        let (kek_since, pepper_since) = self.since(kek, pepper, e).await?;
        let mut out = Rewrapped {
            kek,
            older_kek: older,
            pepper,
            kek_clear_at: kek_since.saturating_add(SETTLED_SECS),
            pepper_clear_at: pepper_since.saturating_add(SETTLED_SECS),
            ..Rewrapped::default()
        };
        self.rewrap_keys(&mut out, e).await?;
        let mut page = RosterPage::new(page);
        // what the ring, the row of `since` and the command's own took at the most
        let mut calls = 16;
        loop {
            let roster = operate(self.shell, Core::roster(page, self.now), self.now, e).await;
            let roster: Roster = roster.map_err(|_| Failed)?.map_err(|_| Failed)?;
            for (account, username) in roster.entries() {
                self.reseal(account, username, &mut out, e).await;
            }
            calls += 1 + 2 * roster.entries().count();
            let Some(next) = roster.next() else {
                return Ok(out);
            };
            page = next;
            if calls + 1 + 2 * ident_accounts::ROSTER_PAGE > CALLS {
                out.next = Some(page.number());
                return Ok(out);
            }
        }
    }

    async fn reseal(
        &self,
        account: &AccountId,
        username: &Username,
        out: &mut Rewrapped,
        e: &mut S::Entropy,
    ) {
        let step = self.core.reseal(account, self.now);
        let found = operate(self.shell, step, self.now, e).await;
        let (pepper, left) = match found {
            Ok(Ok(Resealed::Nothing)) => return,
            Ok(Ok(Resealed::Current { moved, pepper })) => {
                out.accounts.moved += u32::from(moved);
                (pepper, None)
            }
            Ok(Ok(Resealed::Shut { made, pepper })) if Some(made.get()) == out.older_kek => {
                out.accounts.shut += 1;
                (pepper, Some(Left::Shut))
            }
            Ok(Ok(Resealed::Shut { pepper, .. })) => {
                out.accounts.lost += 1;
                (pepper, Some(Left::Shut))
            }
            _ => {
                out.accounts.unread += 1;
                (None, Some(Left::Unread))
            }
        };
        let older = pepper.filter(|pepper| pepper.get() != out.pepper);
        if let Some(older) = older {
            *out.peppers.entry(older.get()).or_default() += 1;
        }
        let password = older.map(|_| Left::Password);
        for left in left.into_iter().chain(password) {
            if out.people.len() < MAX_NAMED {
                out.people.push((username.as_str().to_owned(), left));
            }
        }
    }

    async fn rewrap_keys(&self, out: &mut Rewrapped, e: &mut S::Entropy) -> Go<()> {
        for _ in 0..TRIES {
            let read = Ring::versioned(self.shell, self.now).await;
            let Some((ring, versions)) = read.map_err(|_| Failed)? else {
                return Ok(());
            };
            let mut anew = Vec::new();
            let mut keys = super::Tally::default();
            for (entry, version) in ring.entries().iter().zip(versions) {
                if entry.kek() == KeyVersion::new(out.kek) {
                    continue;
                }
                match self.shell.custody().rewrap(entry, e).await {
                    Ok(wrapped) => anew.push((version, entry.wrapped_as(wrapped))),
                    Err(CustodyError::KekMissing) => keys.lost += 1,
                    Err(CustodyError::Unwrap) => keys.shut += 1,
                    Err(_) => keys.unread += 1,
                }
            }
            keys.moved = u32::try_from(anew.len()).map_err(|_| Failed)?;
            out.keys = keys;
            if anew.is_empty() {
                return Ok(());
            }
            let written = ring.rewrite(&anew, Vec::new(), e);
            let (_, effect) = written.map_err(|_: RingError| Failed)?;
            match rpc::apply(self.shell, &Object::Provider, &effect, self.now).await {
                Ok(Ok(_)) => return Ok(()),
                Ok(Err(_)) => {}
                Err(_) => return Err(Failed),
            }
        }
        Err(Failed)
    }

    async fn since(&self, kek: u32, pepper: u32, e: &mut S::Entropy) -> Go<(u64, u64)> {
        let key = ProviderKey::Turned;
        let keys = core::slice::from_ref(&key);
        let rows =
            rpc::load::<S, ProviderKey, Vec<u8>>(self.shell, &Object::Provider, keys, self.now);
        let rows = rows.await.map_err(|_| Failed)?;
        let now = self.now.secs();
        let (found, builder) = match rows.get(&key) {
            Some(Slot::Absent) => (None, None),
            Some(Slot::Row(row)) => (Some(turned(row.record()).ok_or(Failed)?), Some(row)),
            _ => return Err(Failed),
        };
        let at = |old: Option<(u32, u64)>, version| match old {
            Some((held, at)) if held == version => at,
            _ => now,
        };
        let next = (
            (kek, at(found.map(|(kek, _)| kek), kek)),
            (pepper, at(found.map(|(_, pepper)| pepper), pepper)),
        );
        if found != Some(next) {
            let mut record = vec![FORMAT];
            for (version, at) in [next.0, next.1] {
                record.extend_from_slice(&version.to_be_bytes());
                record.extend_from_slice(&at.to_be_bytes());
            }
            let effect = match builder {
                Some(row) => Effect::updated(e, key, row, record, None),
                None => Effect::created(e, key, record, None),
            };
            let applied = rpc::apply(self.shell, &Object::Provider, &effect, self.now).await;
            applied.map_err(|_| Failed)?.map_err(|_| Failed)?;
        }
        Ok((next.0.1, next.1.1))
    }
}

/// What has an older one beside it that the next run of its rotation can take away.
pub(crate) async fn waiting<S: Shell>(shell: &S) -> Vec<SecretKind> {
    let (secrets, now) = (shell.secrets(), shell.now());
    let current = |kind: SecretKind| {
        let held = secrets.versions(kind).ok()?;
        let current = kind.current(&held).ok()?;
        (held.len() > 1).then_some((kind, current))
    };
    let turning = [SecretKind::Kek, SecretKind::Pepper].into_iter();
    let mut turning: Vec<_> = turning.filter_map(current).collect();
    if turning.is_empty() {
        return Vec::new();
    }
    let keys = [ProviderKey::Turned];
    let rows = rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, now).await;
    let since = match rows.as_ref().ok().and_then(|rows| rows.get(&keys[0])) {
        // its first run stopped before it looked at anything
        Some(Slot::Absent) => None,
        Some(Slot::Row(row)) => match turned(row.record()) {
            Some(since) => Some(since),
            None => return Vec::new(),
        },
        _ => return Vec::new(),
    };
    turning.retain(|(kind, current)| {
        let since = since.map(|(kek, pepper)| match kind {
            SecretKind::Kek => kek,
            SecretKind::Pepper => pepper,
        });
        since.is_none_or(|(version, at)| {
            version != *current || now.secs() >= at.saturating_add(SETTLED_SECS)
        })
    });
    turning.into_iter().map(|(kind, _)| kind).collect()
}

type Since = (u32, u64);

fn turned(bytes: &[u8]) -> Option<(Since, Since)> {
    let (&format, rest) = bytes.split_first()?;
    let (kek, pepper) = rest.split_first_chunk::<12>()?;
    let pepper = <&[u8; 12]>::try_from(pepper).ok()?;
    let one = |bytes: &[u8; 12]| {
        let (version, at) = bytes.split_first_chunk::<4>()?;
        let at = u64::from_be_bytes(at.try_into().ok()?);
        Some((u32::from_be_bytes(*version), at))
    };
    (format == FORMAT).then_some((one(kek)?, one(pepper)?))
}

fn pairs_of(ring: &Ring, kids: &[Kid]) -> Vec<(KeyPurpose, ident_oidc_provider::TokenAlg)> {
    let mut pairs = Vec::new();
    for entry in ring.entries() {
        let pair = (entry.purpose(), entry.alg());
        if kids.contains(entry.kid()) && !pairs.contains(&pair) {
            pairs.push(pair);
        }
    }
    pairs
}

fn is_last(ring: &Ring, kid: &Kid) -> bool {
    let mut entries = ring.entries().iter();
    let Some(this) = entries.find(|entry| entry.kid() == kid) else {
        return false;
    };
    !ring.entries().iter().any(|entry| {
        entry.purpose() == this.purpose()
            && entry.alg() == this.alg()
            && entry.public().signs_from() > this.public().signs_from()
    })
}

fn listed(ring: &Ring, wanted: &Asked) -> Reply {
    let leaving = ring.leaving(wanted);
    let each = ring.entries().iter().zip(leaving);
    Reply::Keys(
        each.map(|(entry, leaves)| KeyInfo {
            kid: entry.kid().as_str().to_owned(),
            alg: entry.alg().signing_alg().name().to_owned(),
            id_token: entry.purpose() == KeyPurpose::IdToken,
            signs_from: entry.public().signs_from().secs(),
            leaves: leaves.map(UnixTime::secs),
        })
        .collect(),
    )
}
