use std::future::poll_fn;
use std::task::Poll;

use http::{Request, Response};
use ident_accounts::{AccountId, AuditCursor, Core, RosterPage, SessionToken};

use crate::account::changed;
use crate::followup::mailed;
use crate::pair::body;
use crate::posted::Posted;
use crate::problem::refused;
use crate::sessions::{asked, held};
use crate::start::offered;
use crate::{Notices, ProblemType, Shell, api, layer, numeral, rpc};

fn target(request: &Request<Vec<u8>>) -> Option<AccountId> {
    AccountId::parse(request.uri().path().split('/').nth(5)?).ok()
}

fn plain(posted: &Posted) -> Option<AccountId> {
    layer::empty(posted.body()).then(|| target(posted.request()))?
}

fn paged<T>(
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
    mails: bool,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let Some((who, how)) = body::<api::Invite>(posted).and_then(|body| body.read(mails)) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.invite(token, who, how, now);
    let invited = asked(shell, posted.request(), step).await;
    shown(invited.map(|invited| {
        let link = invited.link().map(|link| mailed(link).to_string());
        let id = invited.account().to_string();
        Some(api::Invited { id, link })
    }))
}

pub(crate) async fn link<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(target) = plain(posted) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.admin_link(token, &target, now);
    let made = asked(shell, posted.request(), step).await;
    shown(made.map(|link| {
        let link = mailed(&link).to_string();
        Some(api::Link { link })
    }))
}

async fn together<F: Future>(works: impl Iterator<Item = F>) -> Vec<F::Output> {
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
    let now = shell.now();
    let views = together(roster.views().map(async |view| {
        let mut e = shell.entropy();
        rpc::operate(shell, view, now, &mut e).await
    }));
    let views = views.await;
    shown(Ok(Some(api::Users::of(&roster, views))))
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
    let view = asked(shell, request, step).await;
    shown(view.map(|view| api::Account::administered(&view)))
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
    changed(asked(shell, posted.request(), step).await)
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
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn enable<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(target) = plain(posted) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.enable(token, &target, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn open<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let Some(target) = plain(posted) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.open(token, &target, now);
    changed(asked(shell, posted.request(), step).await.map(|_| ()))
}

pub(crate) async fn open_all<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let request = posted.request();
    let page = paged(request, "page=", RosterPage::first(), RosterPage::new);
    let Some(page) = page.filter(|_| layer::empty(posted.body())) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.open_all(token, page, now);
    let opening = match asked(shell, request, step).await {
        Ok(opening) => opening,
        Err(answer) => return answer,
    };
    let now = shell.now();
    let ends = together(opening.steps().map(async |step| {
        let mut e = shell.entropy();
        rpc::operate(shell, step, now, &mut e).await
    }));
    let ends = ends.await;
    let opened = ends.iter().filter(|end| matches!(end, Ok(Ok(true))));
    let failed = ends.iter().filter(|end| !matches!(end, Ok(Ok(_))));
    shown(Ok(Some(api::OpenedAll {
        opened: opened.count(),
        failed: failed.count(),
        next: opening.next().map(RosterPage::number),
    })))
}

pub(crate) async fn set_groups<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let groups = body::<api::SetGroups>(posted).and_then(|body| body.read());
    let (Some(target), Some((from, groups))) = (target(posted.request()), groups) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.set_groups(token, &target, from, groups, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn change_name<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let name = body::<api::Name>(posted).and_then(|body| body.read());
    let (Some(target), Some(name)) = (target(posted.request()), name) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.change_name(token, &target, name, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn change_email<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let email = body::<api::ChangeEmail>(posted).and_then(|body| body.read());
    let (Some(target), Some((email, vouched))) = (target(posted.request()), email) else {
        return refused(ProblemType::Malformed);
    };
    let Some(token) = held(posted.request()) else {
        return refused(ProblemType::Anonymous);
    };
    let now = shell.now();
    let step = core.change_email(&token, &target, email, vouched, now);
    match rpc::noticed(shell, step, now, &mut shell.entropy()).await {
        Ok((Ok(()), Notices::Lost)) => shown(Ok(Some(api::Changed { unmailed: true }))),
        Ok((outcome, _)) => changed(outcome.map_err(|refusal| refused(ProblemType::of(refusal)))),
        Err(halt) => halt.answer(),
    }
}

pub(crate) async fn vouch<S: Shell>(shell: &S, core: &Core, posted: &Posted) -> Response<Vec<u8>> {
    let email = body::<api::Vouch>(posted).and_then(|body| body.read());
    let (Some(target), Some(email)) = (target(posted.request()), email) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.vouch(token, &target, email, now);
    changed(asked(shell, posted.request(), step).await)
}

pub(crate) async fn set_end<S: Shell>(
    shell: &S,
    core: &Core,
    posted: &Posted,
) -> Response<Vec<u8>> {
    let end = body::<api::SetEnd>(posted).and_then(|body| body.read());
    let (Some(target), Some(end)) = (target(posted.request()), end) else {
        return refused(ProblemType::Malformed);
    };
    let step = |token: &SessionToken, now| core.set_end(token, &target, end, now);
    changed(asked(shell, posted.request(), step).await)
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
    changed(asked(shell, posted.request(), step).await)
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
