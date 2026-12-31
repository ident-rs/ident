use ident_accounts::{
    AUDIT_PAGE, AUDIT_SECS, AccountId, AdminAction, ApplicationAction, AuditCursor, AuditEvent,
    AuditPage, Domain, FRESH_SECS, Freshness, Key, Refusal, Relying, SESSION_TOUCH_SECS,
};

use crate::world;

use world::office::{
    ADA, BOSS, BY_BOSS, By, CHANGES, DEPUTY, END, Office, Person, Rows, acct, acted, acted_on,
    audit_row, head_row, note,
};
use world::{Any, CODE, Check, NOW, PASSWORD, Trip, World, at, ok};

const ACTIONS: [AdminAction; 12] = [
    AdminAction::Invited,
    AdminAction::AdminLinkIssued,
    AdminAction::Disabled,
    AdminAction::Enabled,
    AdminAction::Deleted,
    AdminAction::GroupsChanged,
    AdminAction::EmailChanged,
    AdminAction::SessionsRevoked,
    AdminAction::EndChanged,
    AdminAction::NameChanged,
    AdminAction::EmailVouched,
    AdminAction::Opened,
];

fn before(name: &str) -> u8 {
    match name {
        "enable" => 2,
        "open" => 3,
        _ => 1,
    }
}

fn logs(rows: Rows) -> Rows {
    let log = |key: &Key| matches!(key, Key::Audit(..) | Key::AuditHead(_));
    rows.into_iter().filter(|(key, _)| log(key)).collect()
}

fn changed(w: &World, name: &str) -> Any<AccountId> {
    if name != "invite" {
        return acct(ADA);
    }
    let known = [acct(ADA)?, acct(BOSS)?, acct(DEPUTY)?];
    let rows = w.rows();
    let owner = rows.keys().find_map(|key| match key {
        Key::Identity(account) if !known.contains(account) => Some(account.clone()),
        _ => None,
    });
    Ok(owner.ok_or("nobody was invited")?)
}

#[test]
fn every_change_is_one_row() -> Check {
    for (name, op, action, event) in CHANGES {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        w.identity(before(name), 5)?;
        let proof = u8::from(name == "vouch");
        if proof == 1 {
            let person = Person {
                proof,
                ..Person::new("ada", 0)
            };
            w.person(ADA, &person)?;
        }
        let mut expected = Rows::new();
        for round in 0..2 {
            if round == 1 && ["invite", "delete"].contains(&name) {
                break;
            }
            if round == 1 {
                let again = Person {
                    standing: before(name),
                    proof,
                    ..Person::new("ada", 0)
                };
                w.person(ADA, &again)?;
            }
            assert_eq!(op(w, boss, &acct(ADA)?, NOW, None)?, None, "{name}");
            let target = changed(w, name)?;
            acted(&mut expected, &target, action)?;
            note(&mut expected, &target, &[event], BY_BOSS)?;
            assert_eq!(logs(w.rows()), expected, "{name}");
        }
        let live = |now: u64| {
            let rows = w.store.contents(at(now)).into_iter();
            rows.filter(|(key, _)| matches!(key, Key::Audit(..)))
                .count()
        };
        assert_eq!(live(NOW + AUDIT_SECS - 1), expected.len() - 2, "{name}");
        assert_eq!(live(NOW + AUDIT_SECS), 0, "{name}");
    }
    Ok(())
}

#[test]
fn a_change_that_changes_nothing_leaves_the_attempt_alone() -> Check {
    for (name, person) in [
        (
            "disable",
            Person {
                standing: 2,
                ..Person::new("ada", 0)
            },
        ),
        ("enable", Person::new("ada", 0)),
        ("open", Person::new("ada", 0)),
        (
            "open",
            Person {
                standing: 2,
                ..Person::new("ada", 0)
            },
        ),
        (
            "enable",
            Person {
                standing: 3,
                ..Person::new("ada", 0)
            },
        ),
        (
            "enable",
            Person {
                standing: 0,
                ..Person::new("ada", 0)
            },
        ),
        (
            "set_groups",
            Person {
                groups: &["staff"],
                ..Person::new("ada", 0)
            },
        ),
        (
            "change_email",
            Person {
                email: "lovelace",
                ..Person::new("ada", 0)
            },
        ),
        (
            "set_end",
            Person {
                end: Some(END),
                ..Person::new("ada", 0)
            },
        ),
        (
            "change_name",
            Person {
                full: "Ada L",
                ..Person::new("ada", 0)
            },
        ),
        ("vouch", Person::new("ada", 0)),
        (
            "vouch",
            Person {
                proof: 2,
                ..Person::new("ada", 0)
            },
        ),
    ] {
        let mut office = Office::new()?;
        let w = &mut office.w;
        w.set(Key::Identity(acct(ADA)?), &person.row()?)?;
        let mut expected = w.rows();
        let change = CHANGES.iter().find(|(known, ..)| *known == name);
        let (_, op, action, _) = change.ok_or("no operation")?;
        assert_eq!(op(w, &office.boss, &acct(ADA)?, NOW, None)?, None, "{name}");
        acted(&mut expected, &acct(ADA)?, *action)?;
        assert_eq!(w.rows(), expected, "{name}");
    }
    Ok(())
}

#[test]
fn a_method_enrolled_in_a_session_names_the_session() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let step = w.core.enrol_open(&office.ada, &w.browser, at(NOW));
    let opened = ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(logs(w.rows()), Rows::new());
    ok(w.start(opened.token(), PASSWORD, NOW)?.0.into_parts().0)?;
    ok(w.finish(opened.token(), CODE, NOW)?.into_parts().0)?;
    let mut expected = Rows::new();
    let by = (Some(ADA), Some(ADA), None);
    note(&mut expected, &acct(ADA)?, &[11], by)?;
    assert_eq!(logs(w.rows()), expected);

    let step = w.core.visit(&office.ada, at(NOW + SESSION_TOUCH_SECS + 1));
    drop(w.drive(step)?);
    assert_eq!(logs(w.rows()), expected);
    Ok(())
}

#[test]
fn an_admin_action_survives_the_targets_delete() -> Check {
    for ((name, op, code, _), action) in CHANGES.into_iter().zip(ACTIONS) {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        w.identity(before(name), 5)?;
        let (before, planted) = (w.rows(), w.store.clone());
        op(w, boss, &acct(ADA)?, NOW, Some(1))?;
        let attempted = w.rows();
        let target = acted_on(&attempted, 0)?;
        let mut expected = before;
        acted(&mut expected, &target, code)?;
        assert_eq!(attempted, expected, "{name}");

        w.store = planted;
        assert_eq!(op(w, boss, &acct(ADA)?, NOW, None)?, None, "{name}");
        let target = changed(w, name)?;
        let step = w.core.delete(boss, &target, at(NOW));
        drop(w.drive(step)?);
        for key in w.rows().into_keys() {
            if key.domain() == Domain::Account(target.clone()) {
                w.forget(key)?;
            }
        }
        let page = paged(w, boss, BOSS, AuditCursor::newest())?;
        let page = ok(page)?;
        let oldest = page.entries().last().ok_or("no record")?;
        assert_eq!(oldest.event(), &AuditEvent::Acted { target, action });
        assert_eq!(oldest.actor(), Some(&acct(BOSS)?));
        assert_eq!(oldest.at(), at(NOW));
    }
    Ok(())
}

fn paged(
    w: &mut World,
    token: &ident_accounts::SessionToken,
    of: u8,
    from: AuditCursor,
) -> Any<Result<AuditPage, Refusal>> {
    let step = w.core.audit(token, &acct(of)?, from, at(NOW));
    Ok(w.drive(step)?.0.into_parts().0)
}

fn log(w: &mut World, first: u64, head: u64) -> Check {
    for row in first..head {
        let client = row.to_string();
        let by: By<'_> = (None, Some(ADA), Some(&client));
        w.set(Key::Audit(acct(ADA)?, row), &audit_row(&[23], by))?;
    }
    w.set(Key::AuditHead(acct(ADA)?), &head_row(head))
}

fn numbers(page: &AuditPage) -> Any<Vec<u64>> {
    let clients = page.entries().iter().map(|entry| {
        assert_eq!(entry.event(), &AuditEvent::Witnessed);
        assert_eq!(entry.actor(), None);
        let session = entry.session().ok_or("no session")?.to_string();
        assert_eq!(session, ident_base::b64url_encode(&[ADA; 16]));
        let client = entry.client().ok_or("no client")?;
        Ok(client.as_str().parse()?)
    });
    clients.collect()
}

#[test]
fn a_log_is_read_newest_first_by_pages() -> Check {
    let page = u64::try_from(AUDIT_PAGE)?;
    let down = |from: u64, to: u64| (to..from).rev().collect::<Vec<_>>();
    for (first, head) in [(0, 1), (0, page), (6, page + 6)] {
        let mut office = Office::new()?;
        log(&mut office.w, first, head)?;
        let all = ok(paged(
            &mut office.w,
            &office.boss,
            ADA,
            AuditCursor::newest(),
        )?)?;
        assert_eq!(numbers(&all)?, down(head, first));
        assert_eq!(all.older(), None);
    }
    for (first, head) in [(0, page + 1), (3, page + 5)] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        log(w, first, head)?;
        let newest = ok(paged(w, boss, ADA, AuditCursor::newest())?)?;
        assert_eq!(numbers(&newest)?, down(head, head - page));
        let older = newest.older().ok_or("no older page")?;
        assert_eq!(older.number(), Some(head - page));
        assert_eq!(older, AuditCursor::before(head - page));
        let rest = ok(paged(w, boss, ADA, older)?)?;
        assert_eq!(numbers(&rest)?, down(head - page, first));
        assert_eq!(rest.older(), None);

        assert_eq!(paged(w, boss, DEPUTY, older)?, Err(Refusal::Missing));
        let entry = Key::Audit(acct(ADA)?, head - 2);
        w.set(entry, &head_row(1))?;
        let newest = paged(w, boss, ADA, AuditCursor::newest())?;
        assert_eq!(newest, Err(Refusal::Busy));
        w.set(Key::AuditHead(acct(ADA)?), &audit_row(&[0], BY_BOSS))?;
        let unread = paged(w, boss, ADA, AuditCursor::newest())?;
        assert_eq!(unread, Err(Refusal::Busy));
    }
    Ok(())
}

#[test]
fn no_witness_without_a_row() -> Check {
    let client = Relying::parse("rp-1")?;
    let mut office = Office::new()?;
    let (w, ada) = (&mut office.w, &office.ada);
    let mut expected = w.rows();
    let step = w.core.witness(ada, &client, at(NOW));
    let held = w.held(step)?;
    assert_eq!(w.rows(), expected);
    let by = (Some(ADA), Some(ADA), Some("rp-1"));
    note(&mut expected, &acct(ADA)?, &[23], by)?;
    let (outcome, _) = w.release(held)?;
    assert_eq!(w.trips, [Trip::Commit(2, 5)]);
    assert_eq!(w.rows(), expected);
    let context = ok(outcome.into_parts().0)?;
    assert_eq!(context.account(), &acct(ADA)?);
    assert_eq!(context.auth_time(), at(world::OPENED));
    assert_eq!(context.epoch().get(), 5);
    assert_eq!(context.freshness(at(NOW)), Freshness::Fresh);

    let step = w.core.witness(ada, &client, at(NOW));
    let held = w.held(step)?;
    w.identity(1, 6)?;
    let ended = w.rows();
    let (outcome, _) = w.release(held)?;
    assert_eq!(outcome.verdict().as_ref().err(), Some(&Refusal::Anonymous));
    assert_eq!(w.rows(), ended);
    Ok(())
}

#[test]
fn a_change_of_the_services_is_one_row_of_a_fresh_admins_own_log() -> Check {
    let mut office = Office::new()?;
    let (w, boss, ada) = (&mut office.w, &office.boss, &office.ada);
    let mut expected = w.rows();
    for (token, now, refusal) in [
        (ada, NOW, Some(Refusal::Forbidden)),
        (boss, NOW + FRESH_SECS + 1, Some(Refusal::StepUp)),
        (boss, NOW, None),
    ] {
        let step = w.core.administers(token, at(now));
        assert_eq!(w.drive(step)?.0.into_parts().0.err(), refusal);
        assert_eq!(w.rows(), expected);
        let step = w.core.services_change(token, at(now));
        assert_eq!(w.drive(step)?.0.into_parts().0.err(), refusal);
        if refusal.is_none() {
            note(&mut expected, &acct(BOSS)?, &[26], BY_BOSS)?;
        }
        assert_eq!(w.rows(), expected);
    }
    let named = ok(Relying::parse("https://app.example/~x"))?;
    for (action, tag) in [
        (ApplicationAction::Added, 31),
        (ApplicationAction::Changed, 32),
        (ApplicationAction::SecretRenewed, 33),
        (ApplicationAction::Removed, 34),
    ] {
        for (token, now, refusal) in [
            (ada, NOW, Some(Refusal::Forbidden)),
            (boss, NOW + FRESH_SECS + 1, Some(Refusal::StepUp)),
            (boss, NOW, None),
        ] {
            let step = w.core.application_change(token, &named, action, at(now));
            assert_eq!(w.drive(step)?.0.into_parts().0.err(), refusal);
            if refusal.is_none() {
                let by = (BY_BOSS.0, BY_BOSS.1, Some(named.as_str()));
                note(&mut expected, &acct(BOSS)?, &[tag], by)?;
            }
            assert_eq!(w.rows(), expected);
        }
    }
    let step = w.core.services_change(boss, at(NOW));
    let held = w.held(step)?;
    w.set(Key::Identity(acct(BOSS)?), &Person::new("boss", 0).row()?)?;
    let demoted = w.rows();
    let (outcome, _) = w.release(held)?;
    assert_eq!(outcome.verdict().as_ref().err(), Some(&Refusal::Forbidden));
    assert_eq!(w.rows(), demoted);
    Ok(())
}
