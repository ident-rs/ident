use ident_accounts::{
    AuditCursor, Core, Group, Key, Membership, Refusal, Regroup, Regrouped, Untold,
};
use ident_oidc_provider::Ended;

use crate::world;

use world::office::{ADA, BOSS, CHANGES, NOBODY, Office, Op, Person, acct, due_row, note};
use world::{Any, Check, NOW, World, at, ok};

const SWEPT: u64 = NOW + 600;

fn op(name: &str) -> Any<Op> {
    let found = CHANGES.iter().find(|(known, ..)| *known == name);
    Ok(found.ok_or("no operation")?.1)
}

fn untold(w: &mut World, id: u8) -> Any<Option<Untold>> {
    ok(w.drive(Core::untold(&acct(id)?, at(NOW)))?.0.into_parts().0)
}

fn seen(w: &mut World) -> Any<Option<(Vec<String>, bool)>> {
    let Some(untold) = untold(w, ADA)? else {
        return Ok(None);
    };
    let ended = untold.ended().iter().map(|ended| match ended {
        Ended::Session(sid) => sid.as_str().to_owned(),
        Ended::Groups(groups) => groups.iter().map(|group| group.as_str()).collect(),
        other => format!("{other:?}"),
    });
    Ok(Some((ended.collect(), untold.open())))
}

fn tell(w: &mut World, untold: Untold) -> Check {
    ok(w.drive(Core::told(untold, at(NOW)))?.0.into_parts().0)
}

fn all(open: bool) -> Option<(Vec<String>, bool)> {
    Some((vec!["All".into()], open))
}

#[test]
fn what_was_lost_is_told_once_and_says_who_may_come_back() -> Check {
    for (name, open) in [
        ("user_sessions_end", true),
        ("change_email", true),
        ("disable", false),
        ("delete", false),
    ] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        assert_eq!(seen(w)?, None);
        assert_eq!(op(name)?(w, boss, &acct(ADA)?, NOW, None)?, None);
        assert_eq!(seen(w)?, all(open), "{name}");
        let handed = untold(w, ADA)?.ok_or("nothing")?;
        tell(w, handed)?;
        assert_eq!(seen(w)?, None, "{name}");
    }
    Ok(())
}

#[test]
fn a_held_person_is_told_of_as_one_who_can_not_come_back() -> Check {
    let end = NOW + 9 * 86_400;
    for before in [None, Some("user_sessions_end")] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        if let Some(before) = before {
            assert_eq!(op(before)?(w, boss, &acct(ADA)?, NOW, None)?, None);
        }
        let held = Person {
            standing: 3,
            end: Some(end),
            ..Person::new("ada", 0)
        };
        w.person(ADA, &held)?;
        let looked = w.drive(Core::look_at(&acct(ADA)?, at(end + 300)))?.0;
        let looked = ok(looked.into_parts().0)?;
        assert_eq!((looked.ended(), looked.untold()), (false, before.is_some()));
        assert_eq!(seen(w)?, before.and_then(|_| all(false)));
        assert_eq!(op("open")?(w, boss, &acct(ADA)?, NOW, None)?, None);
        assert_eq!(seen(w)?, before.and_then(|_| all(true)));
        w.person(ADA, &held)?;
        assert_eq!(op("disable")?(w, boss, &acct(ADA)?, NOW, None)?, None);
        assert_eq!(seen(w)?, all(false));
    }
    Ok(())
}

#[test]
fn a_session_that_a_login_replaces_ends_and_is_told_of_with_no_word_in_the_log() -> Check {
    for (replaced, more) in [(true, 0), (false, 1)] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let entries = |w: &mut World| -> Any<usize> {
            let log = w
                .core
                .audit(boss, &acct(ADA)?, AuditCursor::newest(), at(NOW));
            let log = w.drive(log)?.0.into_parts().0;
            Ok(log.map_or(0, |page| page.entries().len()))
        };
        let before = entries(w)?;
        let ends = if replaced {
            w.core.session_replaced(&office.ada, at(NOW))
        } else {
            w.core.logout(&office.ada, at(NOW))
        };
        ok(w.drive(ends)?.0.into_parts().0)?;
        assert_eq!(entries(w)?, before + more);
        let own = ident_base::b64url_encode(&[ADA; 16]);
        assert_eq!(seen(w)?, Some((vec![own], true)));
        let gone = w.core.sessions(&office.ada, at(NOW));
        let gone = w.drive(gone)?.0.into_parts().0;
        assert_eq!(gone.err(), Some(Refusal::Anonymous));
    }
    Ok(())
}

#[test]
fn the_applications_are_told_of_the_session_an_admin_ended_and_not_of_the_admins() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let own = ident_base::b64url_encode(&[ADA; 16]);
    let session = ident_accounts::SessionId::parse(&own)?;
    let step = w
        .core
        .user_session_end(boss, &acct(ADA)?, &session, at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(seen(w)?, Some((vec![own], true)));
    Ok(())
}

#[test]
fn a_loss_while_another_is_told_of_stays() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    ok(w.drive(w.core.logout(&office.ada, at(NOW)))?
        .0
        .into_parts()
        .0)?;
    let own = ident_base::b64url_encode(&[ADA; 16]);
    assert_eq!(seen(w)?, Some((vec![own], true)));
    let first = untold(w, ADA)?.ok_or("nothing")?;
    assert_eq!(op("disable")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    tell(w, first)?;
    assert_eq!(seen(w)?, all(false));
    Ok(())
}

#[test]
fn a_lost_group_is_told_with_the_groups_that_are_left() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let ada = Person {
        groups: &["admins", "staff"],
        ..Person::new("ada", 0)
    };
    w.person(ADA, &ada)?;
    let was = ident_accounts::Groups::new(vec![
        ident_accounts::Group::parse("staff")?,
        ident_accounts::Group::parse("admins")?,
    ])?;
    let left = ident_accounts::Groups::new(vec![ident_accounts::Group::parse("staff")?])?;
    let step = (w.core).set_groups(&office.boss, &acct(ADA)?, was, left, at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(seen(w)?, Some((vec!["staff".into()], true)));
    Ok(())
}

#[test]
fn a_row_that_does_not_read_is_all_that_there_was() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    w.set(Key::Untold(acct(ADA)?), &[1, 26, 0, 1, 0])?;
    w.garble(Key::Untold(acct(ADA)?))?;
    assert_eq!(seen(w)?, all(true));
    let handed = untold(w, ADA)?.ok_or("nothing")?;
    tell(w, handed)?;
    assert_eq!(w.row(&Key::Untold(acct(ADA)?)), None);
    Ok(())
}

#[test]
fn a_sweep_between_the_entry_and_the_loss_leaves_an_entry() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let step = w.cut(w.core.logout(&office.ada, at(NOW)), 1)?;
    assert_eq!(w.row(&Key::Due(0)), Some(due_row(&[(acct(ADA)?, SWEPT)])?));
    let due = ok(w.drive(Core::due(at(SWEPT)))?.0.into_parts().0)?;
    let looked = ok(w
        .drive(Core::look_at(&acct(ADA)?, at(SWEPT)))?
        .0
        .into_parts()
        .0)?;
    assert!(!looked.untold());
    let settled = Core::settle_due(due, vec![looked], at(SWEPT));
    ok(w.drive(settled)?.0.into_parts().0)?;
    assert_eq!(w.row(&Key::Due(0)), Some(due_row(&[])?));

    assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
    let due = ok(w.drive(Core::due(at(SWEPT)))?.0.into_parts().0)?;
    assert_eq!(
        due.accounts().into_iter().collect::<Vec<_>>(),
        [&acct(ADA)?]
    );
    let looked = ok(w
        .drive(Core::look_at(&acct(ADA)?, at(SWEPT)))?
        .0
        .into_parts()
        .0)?;
    assert!(looked.untold());
    Ok(())
}

#[test]
fn a_deleted_account_is_looked_at_until_its_applications_are_told() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    assert_eq!(op("delete")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    for told in [false, true] {
        let looked = ok(w
            .drive(Core::look_at(&acct(ADA)?, at(SWEPT)))?
            .0
            .into_parts()
            .0)?;
        assert_eq!(looked.untold(), !told);
        if let Some(handed) = untold(w, ADA)? {
            tell(w, handed)?;
        }
    }
    assert!(untold(w, NOBODY)?.is_none());
    let gone = op("disable")?(w, boss, &acct(ADA)?, NOW, None)?;
    assert_eq!(gone, Some(Refusal::Missing));
    Ok(())
}

#[test]
fn a_renamed_group_is_kept_and_nobody_told_and_a_removed_one_is_lost() -> Check {
    let named = |name| Group::parse(name);
    let (staff, crew) = (named("staff")?, named("crew")?);
    for (held, to, left, told) in [
        (
            &["admins", "staff"][..],
            Some(&crew),
            &["admins", "crew"][..],
            false,
        ),
        (&["crew", "staff"], Some(&crew), &["crew"], false),
        (&["admins", "staff"], None, &["admins"], true),
    ] {
        let mut office = Office::new()?;
        let w = &mut office.w;
        let ada = |groups| Person {
            groups,
            ..Person::new("ada", 0)
        };
        w.person(ADA, &ada(held))?;
        let mut expected = w.rows();
        let regroup = Regroup::new(staff.clone(), to.cloned());
        let (ada_id, boss) = (acct(ADA)?, acct(BOSS)?);
        let in_staff = |w: &mut World| -> Any<Membership> {
            let step = Core::membership(&ada_id, staff.clone(), at(NOW));
            ok(w.drive(step)?.0.into_parts().0)
        };
        let Membership::Held(seen) = in_staff(w)? else {
            return Err("not in the group".into());
        };
        let step = || Core::regroup(&ada_id, seen, regroup.clone(), Some(&boss), at(NOW));
        let followed = ok(w.drive(step())?.0.into_parts().0)?;
        assert_eq!(followed, Regrouped::Followed);
        let now = w.rows();
        assert_eq!(now.contains_key(&Key::Untold(acct(ADA)?)), told);
        expected.insert(Key::Identity(acct(ADA)?), ada(left).row()?);
        note(&mut expected, &acct(ADA)?, &[19], (Some(BOSS), None, None))?;
        let losses = |key: &Key| matches!(key, Key::Untold(_) | Key::Due(_));
        let rest = now.clone().into_iter().filter(|(key, _)| !losses(key));
        assert_eq!(
            rest.collect::<Vec<_>>(),
            expected.into_iter().collect::<Vec<_>>()
        );
        let again = w.drive(step())?.0.into_parts().0;
        assert_eq!(again, Err(Refusal::Changed));
        assert_eq!(in_staff(w)?, Membership::Absent);
        assert_eq!(w.rows(), now);
    }
    Ok(())
}
