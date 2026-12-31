use ident_accounts::{HashReply, HashRequest, Key, Method, Refusal, SessionToken, Signal, Visit};
use ident_base::Secret;

use crate::world;

use world::{
    Any, CODE, Check, LATER_CODE, NOW, OPENED, PASSWORD, STEP, Tried, Trip, World, ada, at,
    attempts_row, golden, ok, pair_row, peppered, phc, phc_under, step_row,
};

/// The SHA-256 of "ada@example.org", by node.
const EMAIL: &str = "cfe00dde46ef942601ffafb9e2825e802858b460e586b8305b344c1eb826357d";
const WRONG: &str = "081805";

fn another_tag(_: &HashRequest) -> HashReply {
    HashReply::Tag(Secret::new([0x7b; 32]))
}

type Case = (
    &'static str,
    &'static str,
    &'static str,
    fn(&mut World) -> Check,
);

const NOTHING: fn(&mut World) -> Check = |_| Ok(());

const FAILURES: [Case; 16] = [
    ("a wrong password", "ada", CODE, |w| {
        w.hashed = another_tag;
        Ok(())
    }),
    ("a wrong code", "ada", WRONG, NOTHING),
    ("a code of another length", "ada", "07081804", NOTHING),
    ("a wrong password and code", "ada", WRONG, |w| {
        w.hashed = another_tag;
        Ok(())
    }),
    ("a replayed code", "ada", CODE, |w| {
        w.set(w.step_key(), &step_row(STEP))
    }),
    ("a code before the last", "ada", CODE, |w| {
        w.set(w.step_key(), &step_row(STEP + 1))
    }),
    ("an unknown username", "bob", CODE, NOTHING),
    ("an unknown email", "bob@example.org", CODE, NOTHING),
    ("a retired username", "ada", CODE, |w| {
        w.set(ada()?, &[1, 15, 0])
    }),
    ("no pair", "ada", CODE, |w| w.forget(w.pair_key())),
    ("a pair that is not active", "ada", CODE, |w| {
        let mut row = pair_row(&phc(&[0x11; 16]), 2, &golden("pair")?, 7);
        let flag = row.iter_mut().rev().nth(8).ok_or("no flag")?;
        *flag = 0;
        w.set(w.pair_key(), &row)
    }),
    ("a closed throttle", "ada", CODE, |w| {
        w.set(w.attempts_key(), &attempts_row(6, NOW))
    }),
    ("a pepper version not held", "ada", CODE, |w| {
        let row = pair_row(&phc_under(9, &[0x11; 16]), 2, &golden("pair")?, 7);
        w.set(w.pair_key(), &row)
    }),
    ("a hash above the one cost", "ada", CODE, |w| {
        let hash = phc(&[0x11; 16]).replace("t=3", "t=4");
        let row = pair_row(&hash, 2, &golden("pair")?, 7);
        w.set(w.pair_key(), &row)
    }),
    ("a key that does not open", "ada", CODE, |w| {
        let row = pair_row(&phc(&[0x11; 16]), 2, &golden("other_key")?, 7);
        w.set(w.pair_key(), &row)
    }),
    ("a hasher without the pepper", "ada", CODE, |w| {
        w.hashed = |_| HashReply::PepperMissing;
        Ok(())
    }),
];

const STANDINGS: [Case; 2] = [
    ("a disabled account", "ada", CODE, |w| w.identity(2, 5)),
    ("an account not yet active", "ada", CODE, |w| {
        w.identity(0, 5)
    }),
];

fn cases(stepping: bool) -> impl Iterator<Item = Case> {
    let standings = STANDINGS.into_iter().filter(move |_| !stepping);
    FAILURES.into_iter().chain(standings)
}

fn paired() -> Any<World> {
    World::paired(peppered(&[1])?, &phc(&[0x11; 16]))
}

fn failing(prepare: fn(&mut World) -> Check) -> Any<(World, SessionToken)> {
    let mut w = paired()?;
    let token = w.session()?;
    prepare(&mut w)?;
    Ok((w, token))
}

fn attempt(w: &mut World, own: Option<&SessionToken>, who: &str, code: &str) -> Tried {
    match own {
        Some(token) => w.step_up(token, who, code),
        None => w.login(who, PASSWORD, code, NOW),
    }
}

#[test]
fn every_pair_failure_answers_alike() -> Check {
    for (stepping, loaded, guarded) in [(false, 4, 4), (true, 6, 6)] {
        for (what, who, code, prepare) in cases(stepping) {
            let (mut w, token) = failing(prepare)?;
            let before = w.rows();
            let own = stepping.then_some(&token);
            let (outcome, asked) = attempt(&mut w, own, who, code)?;
            let refused = outcome.verdict().as_ref().err();
            assert_eq!(refused, Some(&Refusal::Rejected), "{what}");
            assert_eq!(outcome.followups().len(), 0, "{what}");
            assert_eq!(outcome.signals().first(), Some(&Signal::Refused), "{what}");
            let trips = [
                Trip::Load(1),
                Trip::Load(loaded),
                Trip::Hash,
                Trip::Commit(1, guarded),
            ];
            assert_eq!(w.trips, trips, "{what}");
            let [(password, _, pepper, cost)] = &asked.hashes[..] else {
                return Err(format!("{what}: {asked:?}").into());
            };
            assert_eq!(password, PASSWORD.as_bytes(), "{what}");
            assert_eq!((*pepper, *cost), (1, [65_536, 3, 4]), "{what}");
            let after = w.rows();
            let kept = |key: &Key| !matches!(key, Key::Factor(_, ident_factor::Key::Attempts));
            assert!(before.keys().all(|key| after.contains_key(key)), "{what}");
            for (key, row) in after.iter().filter(|(key, _)| kept(key)) {
                assert_eq!(before.get(key), Some(row), "{what}");
            }
            assert_eq!(after.keys().filter(|key| !kept(key)).count(), 1, "{what}");
        }
    }
    Ok(())
}

#[test]
fn a_hasher_that_computes_nothing_tells_nothing_and_counts_nothing() -> Check {
    for stepping in [false, true] {
        for (what, who, code, prepare) in
            FAILURES.into_iter().chain([("none", "ada", CODE, NOTHING)])
        {
            let (mut w, token) = failing(prepare)?;
            w.hashed = |_| HashReply::Unavailable;
            let before = w.rows();
            let own = stepping.then_some(&token);
            let (outcome, asked) = attempt(&mut w, own, who, code)?;
            let refused = outcome.verdict().as_ref().err();
            assert_eq!(refused, Some(&Refusal::Unavailable), "{what}");
            assert_eq!(outcome.followups().len(), 0, "{what}");
            assert_eq!(asked.hashes.len(), 1, "{what}");
            assert_eq!(w.trips.len(), 3, "{what}");
            assert_eq!(w.rows(), before, "{what}");
        }
    }
    Ok(())
}

#[test]
fn a_pair_logs_in_by_username_and_by_email() -> Check {
    for who in ["ada", "ada@example.org", "Ada@example.org"] {
        let mut w = paired()?;
        let digest = <[u8; 32]>::try_from(ident_testkit::unhex(EMAIL)).map_err(|_| "no digest")?;
        let email = Key::Email(ident_base::Digest::from_bytes(digest));
        w.set(email, &[&[1, 14][..], &[9; 16]].concat())?;
        let (outcome, asked) = w.login(who, PASSWORD, CODE, NOW)?;
        assert_eq!(outcome.signals(), [Signal::Login(Method::PasswordTotp)]);
        assert_eq!(outcome.followups().len(), 0);
        let login = ok(outcome.into_parts().0)?;
        assert_eq!(login.context().account(), &w.account);
        assert_eq!(login.context().method(), Method::PasswordTotp);
        assert_eq!(login.context().auth_time(), at(NOW));
        assert_eq!(asked.hashes.len(), 1);
        assert_eq!(w.trips.len(), 6);
        assert_eq!(w.row(&w.step_key()), Some(step_row(STEP)));
        assert_eq!(w.attempts(), None);
        assert_eq!(w.sessions(), 1);
        let audit = w.row(&Key::Audit(w.account.clone(), 0));
        assert!(audit.is_some());
        let visit = w.core.visit(login.token(), at(NOW + 1));
        let (visit, _) = w.drive(visit)?;
        assert!(matches!(visit.verdict(), Visit::Session(_)));
    }
    Ok(())
}

#[test]
fn a_step_up_is_of_the_sessions_own_account() -> Check {
    let mut w = paired()?;
    let token = w.session()?;
    let (outcome, asked) = w.step_up(&token, "ada", CODE)?;
    assert_eq!(outcome.signals(), [Signal::Login(Method::PasswordTotp)]);
    let login = ok(outcome.into_parts().0)?;
    assert_eq!(login.context().method(), Method::PasswordTotp);
    assert_eq!(login.context().auth_time(), at(NOW));
    assert_eq!(asked.hashes.len(), 1);
    assert_eq!(w.sessions(), 1);
    assert_eq!(w.row(&w.step_key()), Some(step_row(STEP)));
    assert_eq!(w.attempts(), None);
    let old = w.core.visit(&token, at(NOW + 1));
    assert!(!matches!(w.drive(old)?.0.verdict(), Visit::Session(_)));

    let mut w = paired()?;
    let token = w.session()?;
    w.set(ada()?, &[&[1, 15, 1][..], &[8; 16]].concat())?;
    let (outcome, asked) = w.step_up(&token, "ada", CODE)?;
    let refused = outcome.verdict().as_ref().err();
    assert_eq!(refused, Some(&Refusal::Rejected));
    assert_eq!(outcome.signals(), [Signal::Refused]);
    assert_eq!(asked.hashes.len(), 1);
    assert_eq!(w.attempts(), Some(attempts_row(1, NOW)));
    assert_eq!(w.row(&w.step_key()), None);
    Ok(())
}

#[test]
fn a_step_up_without_a_live_session_is_anonymous_and_counts_nothing() -> Check {
    for (what, code, standing, epoch) in [
        ("a right form of an ended session", CODE, 1, 6),
        ("a wrong form of an ended session", WRONG, 1, 6),
        ("a right form of a disabled account", CODE, 2, 5),
        ("a wrong form of a disabled account", WRONG, 2, 5),
    ] {
        let mut w = paired()?;
        let token = w.session()?;
        w.identity(standing, epoch)?;
        w.set(w.attempts_key(), &attempts_row(4, OPENED))?;
        let before = w.rows();
        let (outcome, asked) = w.step_up(&token, "ada", code)?;
        let refused = outcome.verdict().as_ref().err();
        assert_eq!(refused, Some(&Refusal::Anonymous), "{what}");
        assert_eq!(outcome.signals(), [], "{what}");
        assert_eq!(asked.hashes.len(), 1, "{what}");
        assert_eq!(w.rows(), before, "{what}");
    }
    Ok(())
}

#[test]
fn a_session_that_ends_while_the_proof_is_settled_is_not_stepped_up() -> Check {
    let mut w = paired()?;
    let token = w.session()?;
    let form = ident_accounts::PairForm::new("ada", PASSWORD, LATER_CODE)?;
    let step = w.core.step_up_pair(&token, &form, at(NOW));
    let first = w.held(step)?;
    let settled = w.commit(first)?;
    let logout = w.core.logout(&token, at(NOW));
    ok(w.drive(logout)?.0.into_parts().0)?;
    let (outcome, _) = w.drive(settled)?;
    let refused = outcome.verdict().as_ref().err();
    assert_eq!(refused, Some(&Refusal::Anonymous));
    assert_eq!(w.sessions(), 0);
    assert_eq!(w.attempts(), Some(attempts_row(1, NOW)));
    Ok(())
}

#[test]
fn a_form_that_is_decided_again_is_hashed_once_for_each_hash_it_is_checked_against() -> Check {
    let form = ident_accounts::PairForm::new("ada", PASSWORD, CODE)?;
    type Between = (fn(&mut World) -> Check, Vec<[u8; 16]>, Option<Refusal>);
    let between: [Between; 3] = [
        (
            |w| w.set(w.attempts_key(), &attempts_row(1, OPENED)),
            vec![],
            None,
        ),
        (
            |w| {
                let anew = pair_row(&phc(&[0x12; 16]), 2, &golden("pair")?, 7);
                w.set(w.pair_key(), &anew)
            },
            vec![[0x12; 16]],
            None,
        ),
        (
            |w| w.forget(w.pair_key()),
            vec![*b"ident-decoy-----"],
            Some(Refusal::Rejected),
        ),
    ];
    for (n, (change, salts, refused)) in between.into_iter().enumerate() {
        for stepping in [false, true] {
            let mut w = paired()?;
            let token = w.session()?;
            let step = match stepping {
                false => w.core.login_pair(&form, &w.browser, None, at(NOW)),
                true => w.core.step_up_pair(&token, &form, at(NOW)),
            };
            let held = w.held(step)?;
            change(&mut w)?;
            let (outcome, asked) = w.release(held)?;
            let asked: Vec<_> = asked.hashes.iter().map(|hash| hash.1).collect();
            assert_eq!(asked, salts, "change {n}");
            let answer = outcome.into_parts().0.err();
            assert_eq!(answer, refused, "change {n}");
        }
    }
    Ok(())
}

#[test]
fn a_password_is_hashed_again_once_under_the_current_pepper() -> Check {
    let tag: fn(&HashRequest) -> HashReply = |_| HashReply::Tag(Secret::new(world::TAG));
    for (hashed, keyid) in [
        (tag, b"keyid=Ag"),
        (|_| HashReply::Unavailable, b"keyid=AQ"),
        (|_| HashReply::PepperMissing, b"keyid=AQ"),
    ] {
        let mut w = World::paired(peppered(&[2, 1])?, &phc(&[0x11; 16]))?;
        let form = ident_accounts::PairForm::new("ada", PASSWORD, CODE)?;
        let step = w.core.login_pair(&form, &w.browser, None, at(NOW));
        let verdict = w.held(step)?;
        let settled = w.commit(verdict)?;
        w.hashed = hashed;
        let session = w.held(settled)?;
        w.identity(1, 5)?;
        let (outcome, asked) = w.release(session)?;
        ok(outcome.into_parts().0)?;
        assert_eq!(asked.hashes, []);
        let row = w.row(&w.pair_key()).ok_or("no pair")?;
        assert!(row.windows(keyid.len()).any(|part| part == keyid));
    }
    Ok(())
}

#[test]
fn a_form_shows_nothing_of_itself() -> Check {
    let form = ident_accounts::PairForm::new("ada", PASSWORD, CODE)?;
    assert_eq!(format!("{form:?}"), "PairForm { .. }");
    Ok(())
}
