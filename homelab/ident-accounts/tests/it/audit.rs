use ident_accounts::{
    AUDIT_PAGE, AUDIT_SECS, AccountId, AdminAction, ApplicationAction, AuditCursor, AuditEvent,
    AuditPage, FRESH_SECS, Freshness, Key, Refusal, Relying, SESSION_TOUCH_SECS,
};

use crate::world;

use world::office::{
    ADA, BOSS, BY_BOSS, By, CHANGES, DEPUTY, END, Office, Person, Rows, acct, audit_row, head_row,
    note,
};
use world::{Any, CODE, Check, NOW, PASSWORD, Trip, World, at, ok};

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
    for (name, op, event) in CHANGES {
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
            note(&mut expected, &target, &[event], BY_BOSS)?;
            assert_eq!(logs(w.rows()), expected, "{name}");
        }
        let live = |now: u64| {
            let rows = w.store.contents(at(now)).into_iter();
            rows.filter(|(key, _)| matches!(key, Key::Audit(..)))
                .count()
        };
        assert_eq!(live(NOW + AUDIT_SECS - 1), expected.len() - 1, "{name}");
        assert_eq!(live(NOW + AUDIT_SECS), 0, "{name}");
    }
    Ok(())
}

#[test]
fn a_change_that_changes_nothing_leaves_no_entry() -> Check {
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
        let expected = w.rows();
        let change = CHANGES.iter().find(|(known, ..)| *known == name);
        let (_, op, _) = change.ok_or("no operation")?;
        assert_eq!(op(w, &office.boss, &acct(ADA)?, NOW, None)?, None, "{name}");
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
fn a_fresh_admin_is_named_and_nothing_is_written() -> Check {
    let mut office = Office::new()?;
    let (w, boss, ada) = (&mut office.w, &office.boss, &office.ada);
    let expected = w.rows();
    for (token, now, refusal) in [
        (ada, NOW, Some(Refusal::Forbidden)),
        (boss, NOW + FRESH_SECS + 1, Some(Refusal::StepUp)),
        (boss, NOW, None),
    ] {
        let step = w.core.administers(token, at(now));
        let found = w.drive(step)?.0.into_parts().0;
        assert_eq!(found.as_ref().err().copied(), refusal);
        assert_eq!(w.rows(), expected);
        let Ok(found) = found else { continue };
        assert_eq!(found.account(), &acct(BOSS)?);
        assert_eq!(found.username().as_str(), "boss");
        let session = found.session().to_string();
        assert_eq!(session, ident_base::b64url_encode(&[BOSS; 16]));
        assert_eq!(found.browser(), None);
    }
    Ok(())
}

#[test]
fn an_act_that_an_older_release_wrote_is_still_read() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let of_ada = [&[24][..], &[ADA; 16], &[2]].concat();
    let rows = [&of_ada[..], &[26], &[30], &[31]];
    for (at, event) in (0..).zip(rows) {
        w.set(Key::Audit(acct(BOSS)?, at), &audit_row(event, BY_BOSS))?;
    }
    w.set(Key::AuditHead(acct(BOSS)?), &head_row(4))?;
    let page = ok(paged(w, boss, BOSS, AuditCursor::newest())?)?;
    let events: Vec<_> = page.entries().iter().map(|entry| entry.event()).collect();
    let acted = AuditEvent::Acted {
        target: acct(ADA)?,
        action: AdminAction::Disabled,
    };
    let added = AuditEvent::Application(ApplicationAction::Added);
    let want = [
        &added,
        &AuditEvent::AllOpened,
        &AuditEvent::ServicesChanged,
        &acted,
    ];
    assert_eq!(events, want);
    Ok(())
}
