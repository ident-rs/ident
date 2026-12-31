use crate::common;
use crate::token_rig;

use common::rig::{CB, CLIENT, NOW, Rig, browser, logged_in, login, query, response};
use common::{Held, Op, Result};
use http::StatusCode;
use ident_base::{Store, UnixTime};
use ident_oidc_provider::{
    Commit, ConsentPolicy, Decision, Key, Pkce, Provider, Record, Refresh, Step, Ticket,
};
use ident_testkit::{Decide, MemStore, Seeded, race, seeded};
use token_rig::Walk;

const LATER: UnixTime = UnixTime::new(1_700_000_005);

fn commit_on(
    provider: &Provider,
    store: &mut MemStore<Key, Record>,
    ticket: &Ticket,
    decision: Decision,
    entropy: &mut Seeded,
) -> Result<Commit> {
    let step = provider.resume(ticket, &browser(None)?, decision, LATER);
    let rows_only = |step: &Step| !matches!(step, Step::Load(_));
    match Walk::new(LATER)?.until(step, store, entropy, rows_only)? {
        Step::Commit(commit) => Ok(commit),
        other => Err(format!("not a commit: {other:?}").into()),
    }
}

fn resume_op<'a>(provider: &'a Provider, ticket: &'a Ticket, decision: Decision) -> Op<'a> {
    Box::new(move |store, entropy| {
        commit_on(provider, store, ticket, decision.clone(), entropy)
            .ok()
            .map(Held)
    })
}

fn kinds(rig: &Rig) -> (usize, usize) {
    let rows = rig.rows(LATER);
    let count = |f: fn(&Key) -> bool| rows.keys().filter(|k| f(k)).count();
    (
        count(|k| matches!(k, Key::Ticket(_))),
        count(|k| matches!(k, Key::Code(_))),
    )
}

fn rig_with_a_login_ticket() -> Result<(Rig, Ticket)> {
    let mut rig = Rig::new()?;
    rig.confidential(
        CLIENT,
        &[CB],
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        Refresh::Denied,
    )?;
    let n = login(rig.get(&query(&[], &[])?, &browser(None)?, NOW)?)?;
    let ticket = n.ticket().clone();
    Ok((rig, ticket))
}

#[test]
fn ticket_once() -> Result {
    let (rig, ticket) = rig_with_a_login_ticket()?;
    let (a, b) = (
        resume_op(&rig.provider, &ticket, logged_in("alice", NOW.secs())?),
        resume_op(&rig.provider, &ticket, logged_in("alice", NOW.secs() + 1)?),
    );
    let pair: [Decide<'_, Key, Record, Held>; 2] = [a.as_ref(), b.as_ref()];
    assert_eq!(
        race(&rig.store, &pair, LATER),
        2,
        "in each of the two orders the second resume loses the ticket"
    );
    let single: [Decide<'_, Key, Record, Held>; 1] = [a.as_ref()];
    assert_eq!(race(&rig.store, &single, LATER), 0);
    Ok(())
}

#[test]
fn the_loser_of_a_ticket_is_decided_again_and_refused_as_a_page() -> Result {
    for first in [0, 1] {
        let (mut rig, ticket) = rig_with_a_login_ticket()?;
        let n = &ticket;
        let (early, late) = (
            logged_in("alice", NOW.secs())?,
            logged_in("alice", NOW.secs() + 1)?,
        );
        let snapshot = || rig.store.clone();
        let a = commit_on(&rig.provider, &mut snapshot(), n, early, &mut seeded(10))?;
        let b = commit_on(&rig.provider, &mut snapshot(), n, late, &mut seeded(11))?;
        let mut commits = [Some(a), Some(b)];
        let (winner, loser) = if first == 0 { (0, 1) } else { (1, 0) };
        let win = commits
            .get_mut(winner)
            .and_then(Option::take)
            .ok_or("winner")?;
        let receipt = rig
            .store
            .apply(win.effect(), LATER)
            .map_err(|e| format!("{e:?}"))?
            .map_err(|c| format!("{c:?}"))?;
        let Step::Done(won) = win.resume(Ok(receipt)) else {
            return Err("the winner is not done".into());
        };
        let r = response(won)?;
        assert_eq!(r.status(), StatusCode::SEE_OTHER);
        assert_eq!(kinds(&rig), (0, 1));
        let lose = commits
            .get_mut(loser)
            .and_then(Option::take)
            .ok_or("loser")?;
        let conflict = rig
            .store
            .apply(lose.effect(), LATER)
            .map_err(|e| format!("{e:?}"))?
            .err()
            .ok_or("the loser applied")?;
        let Step::Load(again) = lose.resume(Err(conflict)) else {
            return Err("the loser does not load again".into());
        };
        let rows = rig
            .store
            .load(again.keys(), LATER)
            .map_err(|e| format!("{e:?}"))?;
        let Step::Done(refused) = again.resume(rows, &mut seeded(12)) else {
            return Err("the loser is not refused".into());
        };
        assert_eq!(response(refused)?.status(), StatusCode::BAD_REQUEST);
        assert_eq!(kinds(&rig), (0, 1), "one code, however the two ordered");
    }
    Ok(())
}
