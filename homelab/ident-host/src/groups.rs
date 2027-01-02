use std::collections::BTreeSet;

use http::{Request, Response};
use ident_accounts::{
    AccountId, AccountView, Core, Group, Groups, Membership, Refusal, Regroup, Regrouped,
    RosterPage, SessionToken,
};
use ident_base::{Builder, Effect, Row, Slot, UnixTime, b64url_encode};

use crate::admin::{paged, together, viewed};
use crate::audit::{Act, Acting, Change, Deed, On};
use crate::client::Clients;
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::{explained, refused};
use crate::services::{ATTEMPTS, Answer, Held, changed, load, shown};
use crate::sessions::asked;
use crate::{
    Applications, Counter, Deployment, Halt, Later, Object, ProblemType, ProviderKey, Shell, api,
    applications, manage, messages, rpc, services,
};

const ROW_FORMAT: u8 = 0x01;

const MAX_STORED: usize = 512;

/// What names groups: a service, or an application.
pub(crate) struct Use {
    pub(crate) id: String,
    pub(crate) name: String,
    pub(crate) groups: Vec<String>,
    pub(crate) roles: Vec<String>,
}

impl Use {
    pub(crate) fn names(&self) -> BTreeSet<&String> {
        self.groups.iter().chain(&self.roles).collect()
    }
}

fn put(out: &mut Vec<u8>, name: &str) {
    out.extend(u8::try_from(name.len()));
    out.extend_from_slice(name.as_bytes());
}

fn text<'a>(rest: &mut &'a [u8]) -> Option<&'a str> {
    let (length, after) = rest.split_first()?;
    let (name, after) = after.split_at_checked(usize::from(*length))?;
    *rest = after;
    core::str::from_utf8(name).ok()
}

fn names_row(names: &[Group]) -> Vec<u8> {
    let mut out = vec![ROW_FORMAT];
    names.iter().for_each(|name| put(&mut out, name.as_str()));
    out
}

fn names(bytes: &[u8]) -> Option<Vec<Group>> {
    let mut rest = bytes.strip_prefix(&[ROW_FORMAT])?;
    let mut names: Vec<Group> = Vec::new();
    while !rest.is_empty() {
        let name = Group::parse(text(&mut rest)?).ok()?;
        if names.last().is_some_and(|last| *last >= name) {
            return None;
        }
        names.push(name);
    }
    (names.len() <= MAX_STORED).then_some(names)
}

pub(crate) fn is_names(bytes: &[u8]) -> bool {
    names(bytes).is_some()
}

/// A group was renamed or removed, and these accounts have yet to follow: those from `page` on.
/// As long as the row stands, whoever reads an account's groups reads them through it.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Moving {
    actor: AccountId,
    page: RosterPage,
    regroup: Regroup,
}

impl Moving {
    fn row(&self) -> Vec<u8> {
        let mut out = vec![ROW_FORMAT];
        out.extend_from_slice(self.actor.as_bytes());
        out.extend(self.page.number().to_be_bytes());
        put(&mut out, self.regroup.from().as_str());
        put(&mut out, self.regroup.to().map_or("", Group::as_str));
        out
    }

    fn read(bytes: &[u8]) -> Option<Self> {
        let rest = bytes.strip_prefix(&[ROW_FORMAT])?;
        let (actor, rest) = rest.split_first_chunk::<16>()?;
        let (page, mut rest) = rest.split_first_chunk()?;
        let from = Group::parse(text(&mut rest)?).ok()?;
        let to = match text(&mut rest)? {
            "" => None,
            to => Some(Group::parse(to).ok()?),
        };
        rest.is_empty().then_some(Self {
            actor: AccountId::parse(&b64url_encode(actor)).ok()?,
            page: RosterPage::new(u32::from_be_bytes(*page)),
            regroup: Regroup::new(from, to),
        })
    }
}

pub(crate) fn is_moving(bytes: &[u8]) -> bool {
    Moving::read(bytes).is_some()
}

type Under<'a> = Option<(Moving, &'a Row<Vec<u8>>)>;

fn moving(rows: &Held) -> Answer<Under<'_>> {
    let server = || refused(ProblemType::Server);
    match rows.get(&ProviderKey::Regroup) {
        Some(Slot::Absent) => Ok(None),
        Some(Slot::Row(row)) => {
            let moving = Moving::read(row.record()).ok_or_else(server)?;
            Ok(Some((moving, row)))
        }
        _ => Err(server()),
    }
}

pub(crate) async fn regroup<S: Shell>(shell: &S) -> Answer<Option<Regroup>> {
    let rows = load(shell, &[ProviderKey::Regroup]).await?;
    Ok(moving(&rows)?.map(|(moving, _)| moving.regroup))
}

pub(crate) fn as_of(view: AccountView, regroup: Option<&Regroup>) -> AccountView {
    match regroup {
        Some(regroup) => view.regrouped(regroup),
        None => view,
    }
}

pub(crate) fn through(rows: &Held, view: AccountView) -> Answer<AccountView> {
    Ok(match moving(rows)? {
        Some((moving, _)) => view.regrouped(&moving.regroup),
        None => view,
    })
}

/// The names with the change made, or nothing where they are not touched.
pub(crate) fn turned(names: &[String], regroup: &Regroup) -> Answer<Option<Vec<String>>> {
    let (from, to) = (regroup.from().as_str(), regroup.to().map(Group::as_str));
    if names.iter().any(|name| Some(name.as_str()) == to) {
        return Err(refused(ProblemType::Taken));
    }
    if !names.iter().any(|name| name == from) {
        return Ok(None);
    }
    let next = names.iter().filter_map(|name| {
        if name == from {
            to.map(str::to_owned)
        } else {
            Some(name.clone())
        }
    });
    Ok(Some(next.collect()))
}

struct Stored<'a> {
    names: Vec<Group>,
    row: Option<&'a Row<Vec<u8>>>,
}

impl<'a> Stored<'a> {
    fn of(rows: &'a Held) -> Answer<Self> {
        let server = || refused(ProblemType::Server);
        match rows.get(&ProviderKey::Groups) {
            Some(Slot::Absent) => Ok(Self {
                names: Vec::new(),
                row: None,
            }),
            Some(Slot::Row(row)) => Ok(Self {
                names: names(row.record()).ok_or_else(server)?,
                row: Some(row),
            }),
            _ => Err(server()),
        }
    }

    fn holds(&self, name: &Group) -> bool {
        self.names.contains(name)
    }

    fn written(
        &self,
        builder: Builder<ProviderKey, Vec<u8>>,
        without: Option<&Group>,
        with: Option<&Group>,
    ) -> Answer<Builder<ProviderKey, Vec<u8>>> {
        let mut names = self.names.clone();
        names.retain(|name| Some(name) != without);
        names.extend(with.cloned());
        names.sort();
        if names.len() > MAX_STORED {
            return Err(refused(ProblemType::Full));
        }
        let (key, record) = (ProviderKey::Groups, names_row(&names));
        Ok(match self.row {
            Some(row) => builder.update(key, row, record, None),
            None => builder.create(key, record, None),
        })
    }
}

fn declared(clients: &Clients, group: &Group) -> bool {
    let named = |used: Use| used.names().contains(&group.as_str().to_owned());
    clients.entries().any(|(entry, _)| named(entry.used()))
}

/// Refuses a name that no service, no application and no stored group has.
pub(crate) async fn defined<'a, S: Shell>(
    shell: &S,
    deployment: &Deployment,
    names: impl Iterator<Item = &'a Group>,
) -> Answer<()> {
    let mut left: Vec<&Group> = names.collect();
    if left.is_empty() {
        return Ok(());
    }
    let rows = load(shell, &[ProviderKey::Groups]).await?;
    let stored = Stored::of(&rows)?;
    left.retain(|name| !stored.holds(name) && !declared(&deployment.clients, name));
    if left.is_empty() {
        return Ok(());
    }
    let mut uses = services::uses(shell).await?;
    uses.extend(applications::uses(shell).await.map_err(manage::unread)?);
    left.retain(|name| {
        let name = name.as_str().to_owned();
        !uses.iter().any(|used| used.names().contains(&name))
    });
    if left.is_empty() {
        return Ok(());
    }
    let names = left.into_iter().map(|name| name.as_str().to_owned());
    let why = api::GroupWhy::unknown(names.collect());
    Err(explained(ProblemType::Group, &why))
}

/// The old name can be a group again, but nobody can be put in it until the walk is over.
async fn free<S: Shell>(shell: &S, groups: &Groups) -> Answer<Option<Moving>> {
    let rows = load(shell, &[ProviderKey::Regroup]).await?;
    let moving = moving(&rows)?.map(|(moving, _)| moving);
    let from = moving.as_ref().map(|moving| moving.regroup.from());
    if groups.iter().any(|group| Some(group) == from) {
        return Err(refused(ProblemType::Busy));
    }
    Ok(moving)
}

/// Refuses what somebody who is invited cannot be put in.
pub(crate) async fn open<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    groups: &Groups,
) -> Answer<()> {
    defined(shell, deployment, groups.iter()).await?;
    free(shell, groups).await.map(|_| ())
}

/// Has one account follow a change that is under way, before its own groups are set.
pub(crate) async fn follows<S: Shell>(
    shell: &S,
    account: &AccountId,
    groups: &Groups,
) -> Answer<()> {
    let Some(moving) = free(shell, groups).await? else {
        return Ok(());
    };
    followed(shell, &moving, account)
        .await
        .map(|_| ())
        .map_err(Halt::answer)
}

async fn membership<S: Shell>(
    shell: &S,
    account: &AccountId,
    group: &Group,
) -> Result<Membership, Halt> {
    let (now, mut e) = (shell.now(), shell.entropy());
    let step = Core::membership(account, group.clone(), now);
    match rpc::operate(shell, step, now, &mut e).await? {
        Ok(membership) => Ok(membership),
        Err(Refusal::Missing) => Ok(Membership::Absent),
        Err(_) => Err(Halt::Undecided),
    }
}

/// Whether the account is changed. An account that does not read is passed over, and the operator
/// is told. Nothing if the change is over: who holds the old name by now was put in a later group.
async fn followed<S: Shell>(
    shell: &S,
    moving: &Moving,
    account: &AccountId,
) -> Result<Option<bool>, Halt> {
    let regroup = &moving.regroup;
    for _ in 0..ATTEMPTS {
        let seen = match membership(shell, account, regroup.from()).await? {
            Membership::Held(seen) => seen,
            Membership::Absent => return Ok(Some(false)),
            Membership::Unread => return Ok(Some(passed(shell))),
        };
        let left = self::regroup(shell).await.map_err(|_| Halt::Undecided)?;
        if left.as_ref() != Some(regroup) {
            return Ok(None);
        }
        let (now, mut e) = (shell.now(), shell.entropy());
        let actor = (moving.actor.as_bytes() != &[0; 16]).then_some(&moving.actor);
        let step = Core::regroup(account, seen, regroup.clone(), actor, now);
        match rpc::operate(shell, step, now, &mut e).await? {
            Ok(Regrouped::Followed) => return Ok(Some(true)),
            Ok(Regrouped::Unread) => return Ok(Some(passed(shell))),
            Err(Refusal::Missing) => return Ok(Some(false)),
            Err(Refusal::Changed) => {}
            Err(_) => return Err(Halt::Undecided),
        }
    }
    Err(Halt::Undecided)
}

fn passed<S: Shell>(shell: &S) -> bool {
    shell.count(Counter::GroupUnfollowed);
    false
}

/// Refuses a name that an account holds, though nothing else names it.
async fn unheld<S: Shell>(shell: &S, name: &Group) -> Answer<()> {
    let mut next = Some(RosterPage::first());
    while let Some(page) = next {
        let (now, mut e) = (shell.now(), shell.entropy());
        let roster = rpc::operate(shell, Core::roster(page, now), now, &mut e).await;
        let roster = roster.map_err(Halt::answer)?;
        let roster = roster.map_err(|refusal| refused(ProblemType::of(refusal)))?;
        let accounts = roster.entries();
        for one in together(accounts.map(|(account, _)| membership(shell, account, name))).await {
            if let Membership::Held(_) = one.map_err(Halt::answer)? {
                return Err(explained(ProblemType::Group, &api::GroupWhy::held()));
            }
        }
        next = roster.next();
    }
    Ok(())
}

/// How much one call does, for a Worker may only call so often.
#[derive(Clone, Copy)]
pub(crate) struct Most {
    pages: u8,
    changes: u8,
}

impl Most {
    pub(crate) const ALONE: Self = Self {
        pages: 6,
        changes: 40,
    };
    pub(crate) const BESIDE: Self = Self {
        pages: 2,
        changes: 16,
    };
}

/// Whether every account has followed the group that was renamed or removed last.
pub(crate) async fn follow<S: Shell>(shell: &S, most: Most) -> Result<bool, Halt> {
    let mut changes = 0;
    'pages: for _ in 0..most.pages {
        let halted = |_| Halt::Undecided;
        let rows = load(shell, &[ProviderKey::Regroup]).await.map_err(halted)?;
        let Some((mut at, row)) = moving(&rows).map_err(halted)? else {
            return Ok(true);
        };
        let (now, mut e) = (shell.now(), shell.entropy());
        let roster = rpc::operate(shell, Core::roster(at.page, now), now, &mut e).await?;
        let roster = roster.map_err(|_| Halt::Undecided)?;
        for (account, _) in roster.entries() {
            if changes >= most.changes {
                return Ok(false);
            }
            let Some(changed) = followed(shell, &at, account).await? else {
                continue 'pages;
            };
            changes += u8::from(changed);
        }
        let key = ProviderKey::Regroup;
        let effect = match roster.next() {
            Some(next) => {
                at.page = next;
                Effect::updated(&mut e, key, row, at.row(), None)
            }
            None => Effect::deleted(&mut e, key, row),
        };
        // Where it conflicts another call goes the same way, and the row says how far.
        drop(rpc::apply(shell, &Object::Provider, &effect, now).await?);
    }
    regroup(shell)
        .await
        .map(|left| left.is_none())
        .map_err(|_| Halt::Undecided)
}

pub(crate) async fn settled<S: Shell>(shell: &S) -> Answer<()> {
    match follow(shell, Most::BESIDE).await {
        Ok(true) => Ok(()),
        Ok(false) => Err(refused(ProblemType::Busy)),
        Err(halt) => Err(halt.answer()),
    }
}

/// All but who is in the groups.
async fn gathered<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    rows: &Held,
) -> Answer<api::Gathered> {
    let mut all = api::Gathered::default();
    all.stored(&Stored::of(rows)?.names);
    for (entry, _) in deployment.clients.entries() {
        all.application(&entry.used(), true);
    }
    for used in applications::uses(shell).await.map_err(manage::unread)? {
        all.application(&used, false);
    }
    for used in services::uses(shell).await? {
        all.service(&used);
    }
    for group in messages::to_groups(shell).await? {
        all.message(&group);
    }
    Ok(all)
}

fn version(all: &api::Gathered) -> Answer<String> {
    all.version().ok_or_else(|| refused(ProblemType::Server))
}

/// Refuses a change that was made on another list. It is asked once the effect is built: what
/// changes before, it sees, and what changes after, the effect does.
async fn on<S: Shell>(shell: &S, deployment: &Deployment, rows: &Held, seen: &str) -> Answer<()> {
    if version(&gathered(shell, deployment, rows).await?)? == seen {
        Ok(())
    } else {
        Err(refused(ProblemType::Changed))
    }
}

async fn flipped<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    open: &Applications<'_, S>,
    actor: &AccountId,
    (seen, regroup): (&str, &Regroup),
) -> Answer<Effect<ProviderKey, Vec<u8>>> {
    let rows = load(shell, &[ProviderKey::Groups, ProviderKey::Regroup]).await?;
    if moving(&rows)?.is_some() {
        return Err(refused(ProblemType::Busy));
    }
    let stored = Stored::of(&rows)?;
    if regroup.to().is_some_and(|to| stored.holds(to)) {
        return Err(refused(ProblemType::Taken));
    }
    let builder = Effect::builder(&mut shell.entropy());
    let (builder, shown) = services::regrouped(shell, builder, regroup).await?;
    let (builder, entered) = open.regrouped(builder, regroup).await?;
    if !(shown || entered || stored.holds(regroup.from())) {
        return Err(refused(ProblemType::Missing));
    }
    let builder = messages::regrouped(shell, builder, regroup).await?;
    let builder = stored.written(builder, Some(regroup.from()), regroup.to())?;
    let moving = Moving {
        actor: actor.clone(),
        page: RosterPage::first(),
        regroup: regroup.clone(),
    };
    let builder = builder.create(ProviderKey::Regroup, moving.row(), None);
    on(shell, deployment, &rows, seen).await?;
    builder.build().map_err(|_| refused(ProblemType::Server))
}

/// One effect renames the group wherever it is named and leaves the row of `Moving`. Before it
/// nothing is changed, after it everybody reads as renamed, and what is left is only to follow.
pub(crate) async fn regrouped<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    actor: &AccountId,
    (seen, regroup): (&str, &Regroup),
) -> Answer<()> {
    if declared(&deployment.clients, regroup.from()) {
        return Err(explained(ProblemType::Group, &api::GroupWhy::declared()));
    }
    if regroup
        .to()
        .is_some_and(|to| declared(&deployment.clients, to))
    {
        return Err(refused(ProblemType::Taken));
    }
    settled(shell).await?;
    let open = Applications::open(shell, deployment).await;
    let open = open.map_err(manage::unread)?;
    for _ in 0..ATTEMPTS {
        let effect = flipped(shell, deployment, &open, actor, (seen, regroup)).await?;
        if let Some(to) = regroup.to() {
            unheld(shell, to).await?;
        }
        match rpc::apply(shell, &Object::Provider, &effect, shell.now()).await {
            Ok(Ok(_)) => {
                shell.after(Later::regroup());
                return Ok(());
            }
            Ok(Err(_)) => {}
            Err(failed) => {
                shell.after(Later::regroup());
                return Err(rpc::lost_to(&failed));
            }
        }
    }
    Err(refused(ProblemType::Busy))
}

fn target(request: &Request<Vec<u8>>) -> Answer<Group> {
    let name = request.uri().path().rsplit('/').next();
    name.and_then(|name| Group::parse(name).ok())
        .ok_or_else(|| refused(ProblemType::Malformed))
}

fn named(posted: &Posted) -> Answer<(String, Group)> {
    body::<api::GroupForm>(posted)
        .and_then(api::GroupForm::read)
        .ok_or_else(|| refused(ProblemType::Malformed))
}

pub(crate) async fn rename<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let renamed = async {
        let (from, (seen, to)) = (target(posted.request())?, named(posted)?);
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let changes = vec![Change::name(Some(from.as_str()), Some(to.as_str()))];
        let deed = Deed::new(Act::GroupRenamed, On::group(&from), changes);
        let (actor, regroup) = (acting.account().clone(), Regroup::new(from, Some(to)));
        let act = regrouped(shell, deployment, &actor, (&seen, &regroup));
        acting.recorded(deed, act).await
    };
    changed(renamed.await)
}

pub(crate) async fn remove<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let removed = async {
        let from = target(posted.request())?;
        let query = posted.request().uri().query();
        let seen = query.and_then(|query| query.strip_prefix("version="));
        let seen = seen.ok_or_else(|| refused(ProblemType::Malformed))?;
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let deed = Deed::new(Act::GroupRemoved, On::group(&from), Vec::new());
        let (actor, regroup) = (acting.account().clone(), Regroup::new(from, None));
        let act = regrouped(shell, deployment, &actor, (seen, &regroup));
        acting.recorded(deed, act).await
    };
    changed(removed.await)
}

/// A name that is in use, or that accounts hold, is a group from then on, with those in it.
pub(crate) async fn make<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let made = async {
        let (seen, name) = named(posted)?;
        let acting = Acting::admin(shell, core, posted.request()).await?;
        let deed = Deed::new(Act::GroupMade, On::group(&name), Vec::new());
        let act = added(shell, deployment, &seen, &name);
        acting.recorded(deed, act).await
    };
    changed(made.await)
}

pub(crate) async fn make_machine<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    name: &Group,
) -> Answer<()> {
    settled(shell).await?;
    let keys = [ProviderKey::Groups, ProviderKey::Regroup];
    for _ in 0..ATTEMPTS {
        let rows = load(shell, &keys).await?;
        let stored = Stored::of(&rows)?;
        if stored.holds(name) {
            return Err(refused(ProblemType::Taken));
        }
        let seen = version(&gathered(shell, deployment, &rows).await?)?;
        let builder = Effect::builder(&mut shell.entropy());
        let builder = stored.written(builder, None, Some(name))?;
        let builder = builder.expect_absent(ProviderKey::Regroup);
        let effect = builder.build();
        let effect = effect.map_err(|_| refused(ProblemType::Server))?;
        on(shell, deployment, &rows, &seen).await?;
        match rpc::apply(shell, &Object::Provider, &effect, shell.now()).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) => {}
            Err(failed) => return Err(rpc::lost_to(&failed)),
        }
    }
    Err(refused(ProblemType::Busy))
}

pub(crate) async fn regroup_machine<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    regroup: &Regroup,
) -> Answer<()> {
    let actor =
        AccountId::parse(&b64url_encode(&[0; 16])).map_err(|_| refused(ProblemType::Server))?;
    let rows = load(shell, &[ProviderKey::Groups, ProviderKey::Regroup]).await?;
    let seen = version(&gathered(shell, deployment, &rows).await?)?;
    regrouped(shell, deployment, &actor, (&seen, regroup)).await
}

async fn added<S: Shell>(
    shell: &S,
    deployment: &Deployment,
    seen: &str,
    name: &Group,
) -> Answer<()> {
    settled(shell).await?;
    let keys = [ProviderKey::Groups, ProviderKey::Regroup];
    for _ in 0..ATTEMPTS {
        let rows = load(shell, &keys).await?;
        let stored = Stored::of(&rows)?;
        if stored.holds(name) {
            return Err(refused(ProblemType::Taken));
        }
        let builder = Effect::builder(&mut shell.entropy());
        let builder = stored.written(builder, None, Some(name))?;
        let builder = builder.expect_absent(ProviderKey::Regroup);
        let effect = builder.build();
        let effect = effect.map_err(|_| refused(ProblemType::Server))?;
        on(shell, deployment, &rows, seen).await?;
        match rpc::apply(shell, &Object::Provider, &effect, shell.now()).await {
            Ok(Ok(_)) => return Ok(()),
            Ok(Err(_)) => {}
            Err(failed) => return Err(rpc::lost_to(&failed)),
        }
    }
    Err(refused(ProblemType::Busy))
}

/// Each answer has every group with its uses, and as members those among its own accounts.
pub(crate) async fn all<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let seen = async {
        let page = paged(request, "page=", RosterPage::first(), RosterPage::new);
        let page = page.ok_or_else(|| refused(ProblemType::Malformed))?;
        let step = |token: &SessionToken, now: UnixTime| core.users(token, page, now);
        let roster = asked(shell, request, step).await?;
        let keys = [ProviderKey::Groups, ProviderKey::Regroup];
        let rows = load(shell, &keys).await?;
        let following = moving(&rows)?.is_some();
        if following {
            shell.after(Later::regroup());
        }
        let mut all = gathered(shell, deployment, &rows).await?;
        let version = version(&all)?;
        let views = viewed(shell, core, &roster).await?;
        for view in views.iter().flatten().flatten() {
            let groups = view.groups().iter().map(|group| group.as_str().to_owned());
            all.member(&view.id().to_string(), groups);
        }
        Ok(all.listed(version, following, api::Users::of(&roster, views)))
    };
    shown(seen.await)
}

#[cfg(test)]
mod tests {
    use ident_accounts::{AccountId, Group, Regroup, RosterPage};
    use ident_base::{Codec as _, MAX_RECORD_BYTES, b64url_encode};

    use super::{MAX_STORED, Moving, names, names_row};
    use crate::ProviderKey;

    fn group(name: &str) -> Result<Group, String> {
        Group::parse(name).map_err(|e| format!("{e:?}"))
    }

    #[test]
    fn the_rows_are_read_from_the_bytes_they_are_written_as_alone() -> Result<(), String> {
        let all = [group("family")?, group("guests")?];
        let row = names_row(&all);
        assert_eq!(row, b"\x01\x06family\x06guests");
        assert_eq!(names(&row), Some(all.to_vec()));
        assert_eq!(names(&[1]), Some(Vec::new()));
        for other in [
            &b""[..],
            b"\x02\x06family",
            b"\x01\x06guests\x06family",
            b"\x01\x06family\x06family",
            b"\x01\x06famil",
            b"\x01\x00",
            b"\x01\x06Family",
        ] {
            assert_eq!(names(other), None, "{other:?}");
        }
        let actor = AccountId::parse(&b64url_encode(&[7; 16])).map_err(|e| format!("{e:?}"))?;
        for (to, end) in [(Some(group("kin")?), &b"\x03kin"[..]), (None, b"\x00")] {
            let moving = Moving {
                actor: actor.clone(),
                page: RosterPage::new(3),
                regroup: Regroup::new(group("family")?, to),
            };
            let row = moving.row();
            let start = [&[1][..], &[7; 16], &[0, 0, 0, 3], b"\x06family"].concat();
            assert_eq!(row, [&start[..], end].concat());
            assert_eq!(Moving::read(&row), Some(moving));
            assert_eq!(Moving::read(&start), None);
            assert_eq!(Moving::read(&[&row[..], &[0]].concat()), None);
        }
        Ok(())
    }

    #[test]
    fn as_many_groups_as_can_be_stored_fit_in_a_record() -> Result<(), String> {
        let long = |n: usize| group(&format!("g{n:0>31}"));
        let all: Vec<Group> = (0..=MAX_STORED).map(long).collect::<Result<_, _>>()?;
        let most = names_row(all.get(..MAX_STORED).unwrap_or_default());
        assert!(most.len() <= MAX_RECORD_BYTES && names(&most).is_some());
        assert_eq!(names(&names_row(&all)), None);
        Ok(())
    }

    #[test]
    fn an_older_release_takes_the_keys_for_those_of_a_command() {
        for (key, id) in [
            (ProviderKey::Groups, b"ident/groups/all"),
            (ProviderKey::Regroup, b"ident/groups/now"),
            (ProviderKey::Hidden, b"ident/hidden/all"),
        ] {
            assert_eq!(key.encode(), [&[0x0d][..], id].concat());
            assert_eq!(ProviderKey::decode(&key.encode()), Some(key));
        }
    }
}
