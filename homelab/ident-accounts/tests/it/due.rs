use std::collections::BTreeMap;

use ident_accounts::{
    AccountId, Core, DUE_PAGE, Delivery, Followup, Key, Looked, MailTemplate, Refusal, Role, SWEEP,
};

use crate::world;

use world::office::{
    ADA, CHANGES, DEPUTY, END, NOBODY, Office, Op, Person, acct, due_row, invitee, loose_row, shown,
};
use world::{Any, Check, NOW, OPENED, World, at, ok};

const HOUR: u64 = 3_600;
const DAY: u64 = 86_400;
const LAST: u64 = NOW + 30 * DAY;
const NEAR: u64 = LAST - 604_800;
const SETTLE: u64 = 300;
const COME: u64 = END + SETTLE;

fn op(name: &str) -> Any<Op> {
    let found = CHANGES.iter().find(|(known, ..)| *known == name);
    Ok(found.ok_or("no operation")?.1)
}

fn due(w: &mut World, now: u64) -> Any<Vec<AccountId>> {
    let due = ok(w.drive(Core::due(at(now)))?.0.into_parts().0)?;
    Ok(due.accounts().into_iter().cloned().collect())
}

fn look(w: &mut World, account: &AccountId, now: u64) -> Any<Looked> {
    ok(w.drive(Core::look_at(account, at(now)))?.0.into_parts().0)
}

type Mailed = (String, String, Option<u64>);

fn swept(w: &mut World, now: u64) -> Any<(Vec<AccountId>, Vec<Mailed>)> {
    let due = ok(w.drive(Core::due(at(now)))?.0.into_parts().0)?;
    let (mut looked, mut ended, mut mails) = (Vec::new(), Vec::new(), Vec::new());
    for account in due.accounts() {
        let (one, followups, _) = w.drive(Core::look_at(account, at(now)))?.0.into_parts();
        let one = ok(one)?;
        assert_eq!(usize::from(one.told()), followups.len());
        for followup in followups {
            let Followup::Mail(mail) = followup else {
                return Err("not a mail".into());
            };
            assert_eq!(mail.template(), MailTemplate::LastDay);
            assert!(mail.link().is_none() && mail.account() == account);
            mails.push((
                mail.username().as_str().to_owned(),
                mail.to().as_str().to_owned(),
                mail.end().map(ident_base::UnixTime::secs),
            ));
        }
        if one.ended() {
            ended.push(account.clone());
        }
        assert!(one.untold() || !one.ended());
        if one.untold() {
            let step = Core::untold(account, at(now));
            let untold = ok(w.drive(step)?.0.into_parts().0)?.ok_or("nothing untold")?;
            ok(w.drive(Core::told(untold, at(now)))?.0.into_parts().0)?;
        }
        looked.push(one);
    }
    ok(w.drive(Core::settle_due(due, looked, at(now)))?
        .0
        .into_parts()
        .0)?;
    Ok((ended, mails))
}

fn sweep(w: &mut World, now: u64) -> Any<Vec<AccountId>> {
    Ok(swept(w, now)?.0)
}

fn told(w: &mut World, now: u64) -> Any<Vec<Option<u64>>> {
    Ok(swept(w, now)?.1.into_iter().map(|mail| mail.2).collect())
}

fn set_end(office: &mut Office, end: Option<u64>, now: u64) -> Check {
    let from = shown(&mut office.w, &office.boss, &acct(ADA)?, now)?.and_then(|view| view.end());
    let step = office
        .w
        .core
        .set_end(&office.boss, &acct(ADA)?, from, end.map(at), at(now));
    ok(office.w.drive(step)?.0.into_parts().0)
}

#[test]
fn an_end_that_has_come_is_handed_on_once() -> Check {
    let mut office = Office::new()?;
    set_end(&mut office, Some(END), NOW)?;
    let w = &mut office.w;
    assert_eq!(sweep(w, NOW)?, []);
    assert_eq!(w.row(&Key::Due(0)), Some(due_row(&[(acct(ADA)?, COME)])?));
    assert_eq!(due(w, COME - 1)?, []);
    assert!(!look(w, &acct(ADA)?, COME - 1)?.ended());
    assert_eq!(due(w, COME)?, [acct(ADA)?]);
    assert!(look(w, &acct(ADA)?, COME)?.ended());
    assert_eq!(due(w, END + 3 * DAY)?, [acct(ADA)?]);
    assert_eq!(sweep(w, END + 3 * DAY)?, []);
    let again = END + 3 * DAY + HOUR;
    assert_eq!(w.row(&Key::Due(0)), Some(due_row(&[(acct(ADA)?, again)])?));
    assert_eq!(sweep(w, again)?, []);
    assert_eq!(w.row(&Key::Due(0)), Some(due_row(&[])?));
    let person = Person {
        end: Some(END),
        ..Person::new("ada", 0)
    };
    assert_eq!(w.row(&Key::Identity(acct(ADA)?)), Some(person.row()?));
    Ok(())
}

#[test]
fn an_end_that_moves_is_handed_on_when_it_comes_and_no_sooner() -> Check {
    let (later, sooner) = (END + 40 * DAY, END - 5);
    for (next, times) in [
        (None, vec![(END, false), (later, false)]),
        (
            Some(later),
            vec![
                (END, false),
                (later + SETTLE - 1, false),
                (later + SETTLE, true),
                (later + SETTLE + 1, false),
            ],
        ),
        (
            Some(sooner),
            vec![
                (sooner + SETTLE - 1, false),
                (sooner + SETTLE, true),
                (COME, false),
            ],
        ),
        (Some(OPENED), vec![(OPENED + SETTLE, true), (COME, false)]),
    ] {
        let mut office = Office::new()?;
        set_end(&mut office, Some(END), NOW)?;
        set_end(&mut office, next, NOW)?;
        for (now, ended) in times {
            let found = sweep(&mut office.w, now)?;
            assert_eq!(found.len(), usize::from(ended), "{next:?} at {now}");
        }
    }
    let mut office = Office::new()?;
    let (end, come) = (OPENED - 100, OPENED - 100 + SETTLE);
    set_end(&mut office, Some(end), NOW)?;
    assert_eq!(sweep(&mut office.w, come)?, [acct(ADA)?]);
    set_end(&mut office, Some(later), come)?;
    assert_eq!(sweep(&mut office.w, come)?, []);
    set_end(&mut office, Some(end), come + 1)?;
    assert_eq!(sweep(&mut office.w, come + 1)?, [acct(ADA)?]);
    Ok(())
}

#[test]
fn an_account_that_is_disabled_or_gone_has_no_end_to_hand_on() -> Check {
    for (what, then) in [
        ("disable", Some("enable")),
        ("disable", None),
        ("delete", None),
    ] {
        let mut office = Office::new()?;
        set_end(&mut office, Some(END), NOW)?;
        let (w, boss) = (&mut office.w, &office.boss);
        assert_eq!(op(what)?(w, boss, &acct(ADA)?, NOW, None)?, None);
        if let Some(then) = then {
            assert_eq!(op(then)?(w, boss, &acct(ADA)?, NOW, None)?, None);
        }
        assert_eq!(sweep(w, COME)?.len(), usize::from(then.is_some()), "{what}");
        assert_eq!(sweep(w, COME + HOUR)?, [], "{what}");
        assert_eq!(due(w, u64::from(u32::MAX))?, [], "{what}");
    }
    Ok(())
}

#[test]
fn a_sweep_between_the_entry_and_the_end_loses_neither() -> Check {
    let mut office = Office::new()?;
    set_end(&mut office, Some(END + DAY), NOW)?;
    let step = office.w.core.set_end(
        &office.boss,
        &acct(ADA)?,
        Some(at(END + DAY)),
        Some(at(END)),
        at(NOW),
    );
    drop(office.w.cut(step, 1)?);
    assert_eq!(sweep(&mut office.w, COME)?, []);
    assert_eq!(sweep(&mut office.w, COME + DAY)?, [acct(ADA)?]);

    let mut office = Office::new()?;
    let step = office
        .w
        .core
        .set_end(&office.boss, &acct(ADA)?, None, Some(at(NOW)), at(NOW));
    let step = {
        let held = office.w.held(step)?;
        let step = office.w.commit(held)?;
        let held = office.w.held(step)?;
        office.w.commit(held)?
    };
    assert_eq!(sweep(&mut office.w, NOW)?, []);
    assert_eq!(due(&mut office.w, NOW)?, []);
    let answer = office.w.drive(step)?.0.into_parts().0;
    assert_eq!(answer, Err(Refusal::Busy));
    let person = Person::new("ada", 0).row()?;
    assert_eq!(office.w.row(&Key::Identity(acct(ADA)?)), Some(person));
    set_end(&mut office, Some(NOW), NOW)?;
    assert_eq!(sweep(&mut office.w, NOW + SETTLE)?, [acct(ADA)?]);

    let mut office = Office::new()?;
    set_end(&mut office, Some(NOW), NOW)?;
    let read = ok(office.w.drive(Core::due(at(NOW)))?.0.into_parts().0)?;
    let looked = look(&mut office.w, &acct(ADA)?, NOW)?;
    set_end(&mut office, Some(END), NOW)?;
    let step = Core::settle_due(read, vec![looked], at(NOW));
    ok(office.w.drive(step)?.0.into_parts().0)?;
    assert_eq!(sweep(&mut office.w, NOW)?, []);
    assert_eq!(sweep(&mut office.w, COME)?, [acct(ADA)?]);
    Ok(())
}

#[test]
fn an_invitation_with_an_end_is_listed_before_its_account_is_made() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let grace = invitee("grace", "grace", Role::Member)?;
    let grace = grace.until(at(END)).ok_or("an admin")?;
    let account = w.newcomer();
    let step = (w.core).invite(boss, &account, grace, Delivery::Copy, at(NOW));
    let invited = ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(sweep(w, COME)?, [invited.account().clone()]);

    let mut office = Office::new()?;
    let w = &mut office.w;
    w.set(
        Key::Loose(acct(NOBODY)?),
        &loose_row(0, "grace", &["grace"])?,
    )?;
    w.set(Key::Due(0), &due_row(&[(acct(NOBODY)?, END)])?)?;
    assert_eq!(sweep(w, END)?, []);
    assert_eq!(due(w, END + DAY - 1)?, []);
    assert_eq!(due(w, END + DAY)?, [acct(NOBODY)?]);
    let boss = &office.boss;
    assert_eq!(op("delete")?(w, boss, &acct(NOBODY)?, NOW, None)?, None);
    assert_eq!(sweep(w, END + DAY)?, []);
    assert_eq!(sweep(w, END + DAY + HOUR)?, []);
    assert_eq!(due(w, END + 9 * DAY)?, []);
    Ok(())
}

#[test]
fn one_sweep_looks_at_so_many_and_the_next_at_the_rest() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let mut ends = BTreeMap::new();
    let mut page = Vec::new();
    for id in (100..).take(2 * DUE_PAGE) {
        let place = u64::from(id);
        let end = if page.len() < DUE_PAGE {
            END + place
        } else {
            END - place
        };
        page.push((acct(id)?, end));
        ends.insert(acct(id)?, end);
    }
    let (first, second) = page.split_at(DUE_PAGE);
    w.set(Key::Due(0), &due_row(first)?)?;
    w.set(Key::Due(1), &due_row(second)?)?;
    let last = END + 604_800;
    set_end(&mut office, Some(last), NOW)?;
    let w = &mut office.w;
    assert_eq!(w.row(&Key::Due(2)), Some(due_row(&[(acct(ADA)?, END)])?));

    let now = END + HOUR;
    let early = due(w, now)?;
    assert_eq!(early.len(), SWEEP);
    assert!(early.iter().all(|account| ends.get(account) < Some(&END)));
    let read = ok(w.drive(Core::due(at(now)))?.0.into_parts().0)?;
    let failed = early.iter().map(|one| Looked::failed(one.clone(), at(now)));
    let step = Core::settle_due(read, failed.collect(), at(now));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(told(w, now + HOUR)?, [Some(last)]);
    let rest = due(w, now + HOUR)?;
    assert_eq!(rest.len(), SWEEP);
    assert!(rest.iter().filter(|one| ends.get(one) > Some(&END)).count() == 1);
    assert_eq!(due(w, NOW)?, []);
    assert!(!rest.contains(&acct(DEPUTY)?));
    Ok(())
}

#[test]
fn a_person_is_told_seven_days_before_the_last_day_and_once_for_each_end() -> Check {
    let mut office = Office::new()?;
    set_end(&mut office, Some(LAST), NOW)?;
    let w = &mut office.w;
    assert_eq!(w.row(&Key::Due(0)), Some(due_row(&[(acct(ADA)?, NEAR)])?));
    assert_eq!(due(w, NEAR - 1)?, []);
    let mail = ("ada".to_owned(), "ada@example.org".to_owned(), Some(LAST));
    assert_eq!(swept(w, NEAR)?, (vec![], vec![mail]));
    for now in [NEAR, NEAR + DAY, LAST - 1, LAST, LAST + DAY] {
        assert_eq!(told(w, now)?, [], "{now}");
    }

    let (sooner, far) = (NOW + 5 * DAY, Some(LAST));
    for (ends, now, mails) in [
        (vec![Some(sooner)], NOW, vec![Some(sooner)]),
        (vec![Some(sooner)], sooner - 1, vec![Some(sooner)]),
        (vec![Some(sooner)], sooner, vec![]),
        (vec![Some(NOW)], NOW, vec![]),
        (vec![Some(sooner), None], NOW, vec![]),
        (vec![far, None], NEAR, vec![]),
        (vec![Some(sooner), far], NOW, vec![]),
        (vec![Some(sooner), far], NEAR, vec![far]),
        (vec![far, Some(sooner)], NOW, vec![Some(sooner)]),
    ] {
        let mut office = Office::new()?;
        for end in &ends {
            set_end(&mut office, *end, NOW)?;
        }
        assert_eq!(told(&mut office.w, now)?, mails, "{ends:?} at {now}");
        assert_eq!(told(&mut office.w, now)?, [], "{ends:?} at {now}");
    }

    let mut office = Office::new()?;
    for (end, now, mails) in [
        (Some(sooner), NOW, vec![Some(sooner)]),
        (far, NOW, vec![]),
        (Some(sooner), NOW, vec![]),
        (None, NOW, vec![]),
        (Some(sooner), NOW, vec![]),
        (Some(sooner + DAY), NOW, vec![Some(sooner + DAY)]),
        (far, NEAR, vec![far]),
    ] {
        set_end(&mut office, end, NOW)?;
        assert_eq!(told(&mut office.w, now)?, mails, "{end:?} at {now}");
    }
    Ok(())
}

#[test]
fn a_disabled_person_is_told_once_enabled_and_a_deleted_one_never() -> Check {
    let end = NOW + 5 * DAY;
    for (stop, start, wait) in [("disable", "enable", HOUR), ("hold", "open", DAY)] {
        let mut office = Office::new()?;
        set_end(&mut office, Some(end), NOW)?;
        let (w, boss) = (&mut office.w, &office.boss);
        if stop == "hold" {
            let held = Person {
                standing: 3,
                end: Some(end),
                ..Person::new("ada", 0)
            };
            w.person(ADA, &held)?;
        } else {
            assert_eq!(op(stop)?(w, boss, &acct(ADA)?, NOW, None)?, None);
        }
        assert_eq!(told(w, NOW)?, []);
        assert_eq!(op(start)?(w, boss, &acct(ADA)?, NOW, None)?, None);
        assert_eq!(told(w, NOW + wait - 1)?, []);
        assert_eq!(told(w, NOW + wait)?, [Some(end)]);
    }

    let mut office = Office::new()?;
    set_end(&mut office, Some(end), NOW)?;
    let (w, boss) = (&mut office.w, &office.boss);
    assert_eq!(op("delete")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    assert_eq!(told(w, NOW)?, []);
    assert_eq!(told(w, NOW + HOUR)?, []);
    assert_eq!(due(w, LAST)?, []);
    Ok(())
}
