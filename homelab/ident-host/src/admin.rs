use std::future::poll_fn;
use std::task::Poll;

use http::{Request, Response};
use ident_accounts::{
    AccountId, AccountView, AuditCursor, Core, Delivery, FullName, Refusal, Role, Roster,
    RosterPage, SessionId, SessionToken, Step,
};
use ident_base::UnixTime;

use crate::account::changed;
use crate::audit::{Act, Acting, Change, Deed, On};
use crate::followup::mailed;
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::services::{Answer, beside};
use crate::sessions::{asked, held};
use crate::start::offered;
use crate::{Deployment, Halt, Notices, ProblemType, Shell, api, groups, layer, numeral, rpc};

fn target(request: &Request<Vec<u8>>) -> Option<AccountId> {
    AccountId::parse(request.uri().path().split('/').nth(5)?).ok()
}

fn plain(posted: &Posted) -> Option<AccountId> {
    layer::empty(posted.body()).then(|| target(posted.request()))?
}

pub(crate) fn paged<T>(
    request: &Request<Vec<u8>>,
    name: &str,
    first: T,
    at: impl FnOnce(u32) -> T,
) -> Option<T> {
    let Some(query) = request.uri().query() else {
        return Some(first);
    };
    numeral::version(query.strip_prefix(name)?.as_bytes()).map(at)
}

fn shown<T: serde::Serialize>(outcome: Result<Option<T>, Response<Vec<u8>>>) -> Response<Vec<u8>> {
    match outcome {
        Ok(body) => offered(body.and_then(|body| serde_json::to_vec(&body).ok()), None),
        Err(answer) => answer,
    }
}

pub(crate) async fn invite<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let read = body::<api::Invite>(posted).and_then(|body| body.read(deployment.mails));
    let Some((who, how)) = read else {
        return refused(ProblemType::Malformed);
    };
    let request = posted.request();
    let account = AccountId::generate(&mut shell.entropy());
    let invited = async {
        let acting = Acting::admin(shell, core, request).await?;
        let mut changes = vec![
            Change::role(None, who.role()),
            Change::groups(None, Some(who.groups())),
        ];
        if let Some(end) = who.end() {
            changes.push(Change::last_day(None, Some(end)));
        }
        if who.is_vouched() {
            changes.push(Change::setting("vouched"));
        }
        let on = On::person(&account, Some(who.username()));
        let act = async {
            if who.groups().iter().next().is_some() {
                groups::open(shell, deployment, who.groups()).await?;
            }
            let step = |token: &SessionToken, now| core.invite(token, &account, who, how, now);
            asked(shell, request, step).await
        };
        (acting.recorded(Deed::new(Act::Invited, on, changes), act)).await
    };
    shown(invited.await.map(|invited| {
        let link = invited.link().map(|link| mailed(link).to_string());
        let id = invited.account().to_string();
        Some(api::Invited { id, link })
    }))
}

pub(crate) async fn link<S: Shell>(
    shell: &S,
    core: &Core,
    mails: bool,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let delivery = if layer::empty(posted.body()) {
        Some(Delivery::Copy)
    } else {
        body::<api::Relink>(posted).and_then(|body| body.read(mails))
    };
    let (Some(target), Some(delivery)) = (target(posted.request()), delivery) else {
        return refused(ProblemType::Malformed);
    };
    if delivery == Delivery::Mail {
        let step = |token: &SessionToken, now| core.mail_link(token, &target, now);
        let mailed = on_person(
            shell,
            core,
            posted,
            &target,
            Act::LinkMailed,
            |_| vec![],
            step,
        );
        return changed(mailed.await);
    }
    let step = |token: &SessionToken, now| core.admin_link(token, &target, now);
    let made = on_person(
        shell,
        core,
        posted,
        &target,
        Act::LinkMade,
        |_| vec![],
        step,
    );
    shown(made.await.map(|link| {
        let link = mailed(&link).to_string();
        Some(api::Link { link })
    }))
}

/// One step of the core on a person, in the log with what the account was before.
async fn on_person<S: Shell, T: 'static>(
    shell: &S,
    core: &Core,
    posted: &Posted,
    target: &AccountId,
    act: Act,
    changes: impl FnOnce(Option<&AccountView>) -> Vec<Change>,
    step: impl FnOnce(&SessionToken, UnixTime) -> Step<Result<T, Refusal>>,
) -> Answer<T> {
    let request = posted.request();
    let (acting, seen) = Acting::on_person(shell, core, request, target).await?;
    let on = On::person(target, seen.as_ref().map(AccountView::username));
    let deed = Deed::new(act, on, changes(seen.as_ref()));
    acting.recorded(deed, asked(shell, request, step)).await
}

pub(crate) async fn together<F: Future>(works: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut works: Vec<_> = works.map(|work| (Box::pin(work), None)).collect();
    poll_fn(|cx| {
        for (work, end) in &mut works {
            if end.is_none()
                && let Poll::Ready(ready) = work.as_mut().poll(cx)
            {
                *end = Some(ready);
            }
        }
        if works.iter().any(|(_, end)| end.is_none()) {
            return Poll::Pending;
        }
        Poll::Ready(works.iter_mut().filter_map(|(_, end)| end.take()).collect())
    })
    .await
}

pub(crate) async fn users<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let Some(page) = paged(request, "page=", RosterPage::first(), RosterPage::new) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.users(token, page, now);
    let roster = match asked(shell, request, step).await {
        Ok(roster) => roster,
        Err(answer) => return answer,
    };
    let views = match viewed(shell, core, &roster).await {
        Ok(views) => views,
        Err(answer) => return answer,
    };
    shown(Ok(Some(api::Users::of(&roster, views))))
}

pub(crate) async fn viewed<S: Shell>(
    shell: &S,
    core: &Core,
    roster: &Roster,
) -> Answer<Vec<Result<Result<AccountView, Refusal>, Halt>>> {
    let now = shell.now();
    let regroup = groups::regroup(shell).await?;
    let views = together(core.views(roster).map(async |view| {
        let mut e = shell.entropy();
        let view = rpc::operate(shell, view, now, &mut e).await;
        view.map(|view| view.map(|view| groups::as_of(view, regroup.as_ref())))
    }));
    Ok(views.await)
}

pub(crate) async fn user<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let Some(target) = target(request) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.user(token, &target, now);
    let view = beside(asked(shell, request, step), groups::regroup(shell)).await;
    shown(
        view.map(|(view, regroup)| {
            api::Account::administered(&groups::as_of(view, regroup.as_ref()))
        }),
    )
}

pub(crate) async fn user_sessions<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let Some(target) = target(request) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.user_sessions(token, &target, now);
    let list = asked(shell, request, step).await;
    shown(list.map(|list| api::Sessions::of(&list, None)))
}

pub(crate) async fn audit<S: Shell>(
    shell: &S,
    core: &Core,
    request: &Request<Vec<u8>>,
) -> Response<Vec<u8>> {
    let from = paged(request, "before=", AuditCursor::newest(), |row| {
        AuditCursor::before(row.into())
    });
    let (Some(target), Some(from)) = (target(request), from) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.audit(token, &target, from, now);
    let page = asked(shell, request, step).await;
    shown(page.map(|page| api::Audit::of(&page)))
}

pub(crate) async fn delete<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(target) = target(posted.request()) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.delete(token, &target, now);
    let done = on_person(shell, core, posted, &target, Act::Deleted, |_| vec![], step);
    changed(done.await)
}

pub(crate) async fn disable<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(target) = plain(posted) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.disable(token, &target, now);
    let done = on_person(
        shell,
        core,
        posted,
        &target,
        Act::Disabled,
        |_| vec![],
        step,
    );
    changed(done.await)
}

pub(crate) async fn enable<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(target) = plain(posted) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.enable(token, &target, now);
    let done = on_person(shell, core, posted, &target, Act::Enabled, |_| vec![], step);
    changed(done.await)
}

pub(crate) async fn open<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(target) = plain(posted) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.open(token, &target, now);
    let done = on_person(shell, core, posted, &target, Act::Opened, |_| vec![], step);
    changed(done.await.map(|_| ()))
}

pub(crate) async fn set_groups<S: Shell>(
    shell: &S,
    core: &Core,
    deployment: &Deployment,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let read = body::<api::SetGroups>(posted).and_then(|body| body.read());
    let (Some(target), Some((from, groups))) = (target(posted.request()), read) else {
        return refused(ProblemType::Malformed);
    };
    let set = async {
        let request = posted.request();
        let (acting, seen) = Acting::on_person(shell, core, request, &target).await?;
        let regroup = groups::regroup(shell).await?;
        let seen = seen.map(|view| groups::as_of(view, regroup.as_ref()));
        let old = seen.as_ref().map(AccountView::groups);
        let changes = vec![Change::groups(old, Some(&groups))];
        let on = On::person(&target, seen.as_ref().map(AccountView::username));
        let act = async {
            let new = groups
                .iter()
                .filter(|new| !from.iter().any(|had| had == *new));
            groups::defined(shell, deployment, new).await?;
            groups::follows(shell, &target, &groups).await?;
            let (from, groups) = (from.clone(), groups.clone());
            let step =
                |token: &SessionToken, now| core.set_groups(token, &target, from, groups, now);
            asked(shell, request, step).await
        };
        (acting.recorded(Deed::new(Act::GroupsChanged, on, changes), act)).await
    };
    changed(set.await)
}

pub(crate) async fn change_name<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let read = body::<api::ChangeName>(posted).and_then(|body| body.read());
    let (Some(target), Some((from, name))) = (target(posted.request()), read) else {
        return refused(ProblemType::Malformed);
    };
    let new = name.as_str().to_owned();
    let changes = |seen: Option<&AccountView>| {
        let old = seen.map(AccountView::name).map(FullName::as_str);
        vec![Change::name(old, Some(&new))]
    };
    let step = |token: &SessionToken, now| core.change_name(token, &target, from, name, now);
    let done = on_person(
        shell,
        core,
        posted,
        &target,
        Act::NameChanged,
        changes,
        step,
    );
    changed(done.await)
}

pub(crate) async fn change_email<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let read = body::<api::ChangeEmail>(posted).and_then(|body| body.read());
    let (Some(target), Some((from, email, vouched))) = (target(posted.request()), read) else {
        return refused(ProblemType::Malformed);
    };
    let done = async {
        let request = posted.request();
        let (acting, seen) = Acting::on_person(shell, core, request, &target).await?;
        let on = On::person(&target, seen.as_ref().map(AccountView::username));
        let mut changes = vec![Change::setting("email")];
        if vouched {
            changes.push(Change::setting("vouched"));
        }
        let act = async {
            let token = held(request).ok_or_else(|| refused(ProblemType::Anonymous))?;
            let now = shell.now();
            let step = core.change_email(&token, &target, from, email, vouched, now);
            let told = rpc::noticed(shell, step, now, &mut shell.entropy()).await;
            let (outcome, notices) = told.map_err(Halt::answer)?;
            outcome.map_err(|refusal| refused(ProblemType::of(refusal)))?;
            Ok(notices)
        };
        (acting.recorded(Deed::new(Act::EmailChanged, on, changes), act)).await
    };
    match done.await {
        Ok(Notices::Lost) => shown(Ok(Some(api::Changed { unmailed: true }))),
        outcome => changed(outcome.map(|_| ())),
    }
}

pub(crate) async fn vouch<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let email = body::<api::Vouch>(posted).and_then(|body| body.read());
    let (Some(target), Some(email)) = (target(posted.request()), email) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.vouch(token, &target, email, now);
    let changes = |_: Option<&AccountView>| vec![Change::setting("vouched")];
    let done = on_person(
        shell,
        core,
        posted,
        &target,
        Act::EmailVouched,
        changes,
        step,
    );
    changed(done.await)
}

pub(crate) async fn set_end<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let read = body::<api::SetEnd>(posted).and_then(|body| body.read());
    let (Some(target), Some((from, end))) = (target(posted.request()), read) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.set_end(token, &target, from, end, now);
    let changes =
        |seen: Option<&AccountView>| vec![Change::last_day(seen.and_then(AccountView::end), end)];
    let done = on_person(shell, core, posted, &target, Act::EndChanged, changes, step);
    changed(done.await)
}

/// Whoever has to confirm with a passkey first leaves no entry.
pub(crate) async fn set_role<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let read = body::<api::SetRole>(posted).and_then(|body| body.read());
    let (Some(target), Some((from, role))) = (target(posted.request()), read) else {
        return refused(ProblemType::Malformed);
    };
    let confirmed = |token: &SessionToken, now| core.administers_by_passkey(token, now);
    if let Err(answer) = asked(shell, posted.request(), confirmed).await {
        return answer;
    }
    let changes = |seen: Option<&AccountView>| {
        let end = seen.and_then(AccountView::end);
        let end = end.filter(|_| role == Role::Admin);
        let taken = end.map(|end| Change::last_day(Some(end), None));
        let role = Change::role(seen.map(AccountView::role), role);
        [role].into_iter().chain(taken).collect()
    };
    let step = |token: &SessionToken, now| core.set_role(token, &target, from, role, now);
    let act = Act::RoleChanged;
    let done = on_person(shell, core, posted, &target, act, changes, step);
    changed(done.await)
}

pub(crate) async fn user_sessions_end<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some(target) = target(posted.request()) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.user_sessions_end(token, &target, now);
    let done = on_person(
        shell,
        core,
        posted,
        &target,
        Act::SessionsEnded,
        |_| vec![],
        step,
    );
    changed(done.await)
}

pub(crate) async fn user_session_end<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let named = posted.request().uri().path().split('/').nth(7);
    let session = named.and_then(|text| SessionId::parse(text).ok());
    let (Some(target), Some(session)) = (target(posted.request()), session) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.user_session_end(token, &target, &session, now);
    let id = session.to_string();
    let changes = |_: Option<&AccountView>| vec![Change::Session { id }];
    let done = on_person(
        shell,
        core,
        posted,
        &target,
        Act::SessionEnded,
        changes,
        step,
    );
    changed(done.await)
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::future::poll_fn;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::together;

    #[test]
    fn all_are_under_way_at_once_and_their_ends_are_in_order() {
        let told = RefCell::new(Vec::new());
        let works = [2, 0, 1].map(|turns| {
            let (told, mut left) = (&told, turns);
            poll_fn(move |_| {
                told.borrow_mut().push(turns);
                if left == 0 {
                    return Poll::Ready(turns);
                }
                left -= 1;
                Poll::Pending
            })
        });
        let mut all = pin!(together(works.into_iter()));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(all.as_mut().poll(&mut cx).is_pending());
        assert!(all.as_mut().poll(&mut cx).is_pending());
        assert_eq!(all.as_mut().poll(&mut cx), Poll::Ready(vec![2, 0, 1]));
        assert_eq!(*told.borrow(), [2, 0, 1, 2, 1, 2]);
    }
}
