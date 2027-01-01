use std::slice::from_ref;

use ident_accounts::{
    ADMIN_LINK_SECS, AccountId, AccountView, AuditCursor, AuditEvent, Cause, Core, Delivery,
    Domain, EmailProof, Enrolment, FRESH_SECS, Followup, FullName, Group, Groups, INVITE_SECS,
    Identifier, Invited, Key, LinkToken, MAIL_PER_DAY, MailTemplate, Older, Outcome, PairForm,
    ROSTER_PAGE, Refusal, Role, Roster, RosterPage, SessionToken, Signal, Standing, Step,
    THROTTLE_FIRST_SECS, THROTTLE_FREE, Username, Visit,
};
use ident_factor::{OtpCode, RecoveryCode};
use ident_webauthn_rp::CredentialId;

use crate::world;

use world::office::{
    ADA, BOSS, BY_BOSS, CHANGES, DEPUTY, END, NOBODY, Office, Op, Person, READS, Rows, acct,
    address, email_key, email_of, email_row, gated, head_row, invitee, link_row, loose_row, note,
    raw, roster_row, username_key, username_row, withdrawn_row,
};
use world::{Any, CODE, Check, LATER_CODE, NOW, OPENED, PASSWORD, World, at, ok};

/// 1,111,111,109 is in day 12,860.
const DAY: Key = Key::MailDay(12_860);

fn mail_row(count: u32) -> Vec<u8> {
    [&[1, 18][..], &count.to_be_bytes()].concat()
}

fn op(name: &str) -> Any<Op> {
    let found = CHANGES.iter().find(|(known, ..)| *known == name);
    Ok(found.ok_or("no operation")?.1)
}

type Asked = Outcome<Result<Invited, Refusal>>;

fn invited(
    w: &mut World,
    boss: &SessionToken,
    name: &str,
    email: &str,
    delivery: Delivery,
) -> Any<Asked> {
    let (account, person) = (w.newcomer(), invitee(name, email, Role::Member)?);
    let step = (w.core).invite(boss, &account, person, delivery, at(NOW));
    Ok(w.drive(step)?.0)
}

fn mails<T>(outcome: &Outcome<T>) -> Vec<(MailTemplate, String, AccountId, bool)> {
    let mails = outcome.followups().iter().filter_map(|left| match left {
        Followup::Mail(mail) => Some((
            mail.template(),
            mail.to().as_str().to_owned(),
            mail.account().clone(),
            mail.link().is_some(),
        )),
        _ => None,
    });
    mails.collect()
}

fn purges<T>(outcome: &Outcome<T>) -> Vec<AccountId> {
    let purges = outcome.followups().iter().filter_map(|left| match left {
        Followup::Purge(account) => Some(account.clone()),
        _ => None,
    });
    purges.collect()
}

fn enrolled(w: &mut World, link: &LinkToken) -> Any<Cause> {
    let step = w.core.redeem(link, &w.browser, at(NOW));
    let enrolment = ok(w.drive(step)?.0.into_parts().0)?;
    ok(w.start(enrolment.token(), PASSWORD, NOW)?.0.into_parts().0)?;
    ok(w.finish(enrolment.token(), CODE, NOW)?.into_parts().0)?;
    Ok(enrolment.cause())
}

fn identity(w: &World, account: &AccountId) -> Option<Vec<u8>> {
    w.row(&Key::Identity(account.clone()))
}

fn listed(more: &[(AccountId, &'static str)]) -> Any<Vec<u8>> {
    let mut all = vec![
        (acct(ADA)?, "ada"),
        (acct(BOSS)?, "boss"),
        (acct(DEPUTY)?, "deputy"),
    ];
    all.extend_from_slice(more);
    roster_row(&all)
}

fn link_key(link: &LinkToken) -> Any<(Key, Vec<u8>)> {
    let text = link.display().to_string();
    let (_, secret) = text.split_once('.').ok_or("no secret")?;
    let secret = <[u8; 32]>::try_from(ident_base::b64url_decode(secret)?).map_err(|_| "size")?;
    let digest = ident_base::Secret::new(secret).digest();
    Ok((Key::Link(link.account().clone(), digest), secret.to_vec()))
}

fn newest_row(key: &Key) -> Any<Vec<u8>> {
    match key {
        Key::Link(_, digest) => Ok([&[1, 21][..], digest.as_bytes()].concat()),
        _ => Err("no link".into()),
    }
}

fn linked(w: &mut World, admin: &SessionToken, target: &AccountId) -> Any<LinkToken> {
    let step = w.core.admin_link(admin, target, at(NOW));
    ok(w.drive(step)?.0.into_parts().0)
}

fn redeemed(w: &mut World, link: &LinkToken) -> Any<Result<Enrolment, Refusal>> {
    let step = w.core.redeem(link, &w.browser, at(NOW));
    Ok(w.drive(step)?.0.into_parts().0)
}

#[test]
fn a_member_is_forbidden_everywhere() -> Check {
    for (name, op) in gated() {
        let mut office = Office::new()?;
        let w = &mut office.w;
        let before = w.rows();
        for now in [NOW, OPENED + 86_400] {
            for target in [BOSS, NOBODY] {
                let verdict = op(w, &office.ada, &acct(target)?, now, None)?;
                assert_eq!(verdict, Some(Refusal::Forbidden), "{name}");
                assert_eq!(w.trips.len(), 1, "{name}");
            }
        }
        let text = format!("{}.{}", acct(BOSS)?, ident_base::b64url_encode(&[3; 32]));
        let nobody = SessionToken::parse(&text)?;
        let verdict = op(w, &nobody, &acct(ADA)?, NOW, None)?;
        assert_eq!(verdict, Some(Refusal::Anonymous), "{name}");
        assert_eq!(w.trips.len(), 1, "{name}");
        assert_eq!(w.rows(), before, "{name}");
    }
    Ok(())
}

#[test]
fn an_invite_mail_is_counted() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let start = w.store.clone();
    w.set(DAY, &mail_row(MAIL_PER_DAY - 1))?;
    let person = invitee("grace", "grace", Role::Member)?;
    let account = w.newcomer();
    let step = (w.core).invite(boss, &account, person, Delivery::Mail, at(NOW));
    drop(w.cut(step, 1)?);
    assert_eq!(w.row(&DAY), Some(mail_row(MAIL_PER_DAY)));
    let begun = |key: &Key| matches!(key, Key::Loose(_)) || key == &username_key("grace");
    assert!(!w.rows().keys().any(begun));

    let expected = w.rows();
    let full = invited(w, boss, "grace", "grace", Delivery::Mail)?;
    assert_eq!(full.verdict().as_ref().err(), Some(&Refusal::Full));
    assert_eq!(full.signals(), [Signal::MailCapped]);
    assert_eq!(full.followups().len(), 0);
    assert_eq!(w.rows(), expected);
    let copied = invited(w, boss, "grace", "grace", Delivery::Copy)?;
    ok(copied.into_parts().0)?;
    assert_eq!(w.row(&DAY), Some(mail_row(MAIL_PER_DAY)));

    w.store = start;
    ok(invited(w, boss, "grace", "grace", Delivery::Mail)?
        .into_parts()
        .0)?;
    assert_eq!(w.row(&DAY), Some(mail_row(1)));
    Ok(())
}

#[test]
fn a_username_is_claimed_once_and_never_reused() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let mut expected = w.rows();
    let made = invited(w, boss, "grace", "hopper", Delivery::Copy)?;
    let made = ok(made.into_parts().0)?;
    let grace = made.account().clone();
    let person = Person {
        email: "hopper",
        standing: 0,
        epoch: 0,
        proof: 1,
        ..Person::new("grace", 0)
    };
    expected.insert(username_key("grace"), username_row(&grace)?);
    expected.insert(email_key("hopper"), email_row(&grace)?);
    let roster = listed(&[(grace.clone(), "grace")])?;
    expected.insert(Key::Roster(0), roster.clone());
    expected.insert(Key::Identity(grace.clone()), person.row()?);
    let (link, _) = link_key(made.link().ok_or("no link")?)?;
    expected.insert(Key::AdminLink(grace.clone()), newest_row(&link)?);
    expected.insert(link, link_row(1, 0));
    note(&mut expected, &grace, &[6], BY_BOSS)?;
    assert_eq!(w.rows(), expected);

    for (name, email) in [("grace", "other"), ("other", "hopper"), ("ada", "hopper")] {
        let taken = invited(w, boss, name, email, Delivery::Copy)?;
        assert_eq!(taken.verdict().as_ref().err(), Some(&Refusal::Taken));
        let [Followup::Purge(account)] = taken.followups() else {
            return Err("no purge".into());
        };
        let loose = Key::Loose(account.clone());
        assert_eq!(w.row(&loose), Some(loose_row(0, name, &[email])?));
        w.forget(loose)?;
        assert_eq!(w.rows(), expected);
    }

    let step = w.core.delete(boss, &grace, at(NOW));
    assert_eq!(purges(&w.drive(step)?.0), from_ref(&grace));
    assert_eq!(w.row(&username_key("grace")), Some(vec![1, 15, 0]));
    assert_eq!(w.row(&email_key("hopper")), None);
    assert_eq!(w.row(&Key::Roster(0)), Some(listed(&[])?));
    let again = invited(w, boss, "grace", "hopper", Delivery::Copy)?;
    assert_eq!(again.verdict().as_ref().err(), Some(&Refusal::Taken));
    let other = invited(w, boss, "hopper", "hopper", Delivery::Copy)?;
    ok(other.into_parts().0)?;
    Ok(())
}

#[test]
fn two_invites_of_one_name_leave_one_account() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let person = invitee("grace", "hopper", Role::Member)?;
    let account = w.newcomer();
    let step = (w.core).invite(boss, &account, person, Delivery::Copy, at(NOW));
    let step = w.cut(step, 1)?;
    let held = w.held(step)?;
    let won = invited(w, boss, "grace", "grace", Delivery::Copy)?;
    let won = ok(won.into_parts().0)?.account().clone();
    let (lost, _) = w.release(held)?;
    assert_eq!(lost.verdict().as_ref().err(), Some(&Refusal::Taken));
    assert_eq!(purges(&lost).len(), 1);
    assert_eq!(w.row(&username_key("grace")), Some(username_row(&won)?));
    assert_eq!(w.row(&email_key("hopper")), None);
    assert_eq!(w.row(&Key::Roster(0)), Some(listed(&[(won, "grace")])?));
    Ok(())
}

fn announced(w: &World) -> Any<AccountId> {
    let rows = w.rows();
    let account = rows.keys().find_map(|key| match key {
        Key::Loose(account) => Some(account.clone()),
        _ => None,
    });
    Ok(account.ok_or("nothing announced")?)
}

#[test]
fn an_invite_cut_short_is_cleaned_by_a_delete() -> Check {
    for (commits, username) in [(1, None), (2, Some(vec![1, 15, 0]))] {
        for purged in [false, true] {
            let mut office = Office::new()?;
            let (w, boss) = (&mut office.w, &office.boss);
            let person = invitee("grace", "hopper", Role::Member)?;
            let account = w.newcomer();
            let step = (w.core).invite(boss, &account, person, Delivery::Copy, at(NOW));
            let step = w.cut(step, commits)?;
            let grace = announced(w)?;
            let held = w.held(step)?;

            let step = w.core.delete(boss, &grace, at(NOW));
            let (outcome, _) = w.drive(step)?;
            assert_eq!(outcome.verdict(), &Ok(()));
            assert_eq!(purges(&outcome), from_ref(&grace));
            let loose = Key::Loose(grace.clone());
            let gone = loose_row(2, "grace", &["hopper"])?;
            assert_eq!(w.row(&loose), Some(gone));
            assert_eq!(w.row(&username_key("grace")), username);
            if purged {
                for key in w.rows().into_keys() {
                    if key.domain() == Domain::Account(grace.clone()) {
                        w.forget(key)?;
                    }
                }
            }

            let (outcome, _) = w.release(held)?;
            assert_eq!(outcome.verdict().as_ref().err(), Some(&Refusal::Missing));
            assert_eq!(purges(&outcome), from_ref(&grace));
            assert_eq!(w.row(&username_key("grace")), Some(vec![1, 15, 0]));
            assert_eq!(w.row(&email_key("hopper")), None);
            assert_eq!(w.row(&Key::Roster(0)), Some(listed(&[])?));
            assert_eq!(identity(w, &grace), None);
        }
    }

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let person = invitee("grace", "hopper", Role::Member)?;
    let account = w.newcomer();
    let step = (w.core).invite(boss, &account, person, Delivery::Copy, at(NOW));
    let step = w.cut(step, 2)?;
    let loose = Key::Loose(announced(w)?);
    w.set(loose, &mail_row(1))?;
    let rows = w.rows();
    let verdict = w.drive(step)?.0.into_parts().0;
    assert_eq!(verdict.err(), Some(Refusal::Busy));
    assert_eq!(w.rows(), rows);
    Ok(())
}

#[test]
fn a_link_goes_one_way() -> Check {
    for delivery in [Delivery::Mail, Delivery::Copy] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let outcome = invited(w, boss, "grace", "grace", delivery)?;
        assert_eq!(outcome.signals(), []);
        let left = mails(&outcome);
        let (verdict, mut followups, _) = outcome.into_parts();
        let made = ok(verdict)?;
        let grace = made.account().clone();
        let mailed = delivery == Delivery::Mail;
        let link = if mailed {
            let to = "grace@example.org".to_owned();
            assert_eq!(left, [(MailTemplate::Invite, to, grace.clone(), true)]);
            assert!(made.link().is_none());
            let Some(Followup::Mail(mail)) = followups.pop() else {
                return Err("no mail".into());
            };
            mail.link().ok_or("no link")?.display().to_string()
        } else {
            assert_eq!(followups.len(), 0);
            made.link().ok_or("no link")?.display().to_string()
        };
        let link = LinkToken::parse(&link)?;
        let (key, secret) = link_key(&link)?;
        let cause = if mailed { 0x81 } else { 1 };
        assert_eq!(w.row(&key), Some(link_row(cause, 0)));
        for row in w.rows().values() {
            assert!(!row.windows(32).any(|bytes| bytes == secret));
        }
        let live = |now| {
            let rows = w.store.contents(at(now));
            rows.into_iter().any(|(stored, _)| stored == key)
        };
        assert!(live(NOW + INVITE_SECS - 1));
        assert!(!live(NOW + INVITE_SECS));

        assert_eq!(enrolled(w, &link)?, Cause::Invite);
        let person = Person {
            epoch: 1,
            proof: u8::from(!mailed),
            ..Person::new("grace", 0)
        };
        assert_eq!(identity(w, &grace), Some(person.row()?));
    }

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let mut expected = w.rows();
    let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
    let (outcome, _) = w.drive(step)?;
    assert_eq!(outcome.followups().len(), 0);
    let link = ok(outcome.into_parts().0)?;
    let (key, secret) = link_key(&link)?;
    note(&mut expected, &acct(ADA)?, &[16], BY_BOSS)?;
    expected.insert(Key::AdminLink(acct(ADA)?), newest_row(&key)?);
    expected.insert(key, link_row(3, 5));
    let rows = w.rows();
    assert_eq!(rows, expected);
    let shown = |row: &Vec<u8>| row.windows(32).any(|bytes| bytes == secret);
    assert!(!rows.values().any(shown));
    assert_eq!(enrolled(w, &link)?, Cause::AdminLink);
    Ok(())
}

fn moved(w: &mut World, boss: &SessionToken, to: &str) -> Any<Outcome<Result<(), Refusal>>> {
    let from = email_of(w, boss, &acct(ADA)?, NOW)?;
    let step = w
        .core
        .change_email(boss, &acct(ADA)?, from, address(to)?, false, at(NOW));
    Ok(w.drive(step)?.0)
}

fn losing(rows: &mut Rows, account: &AccountId) -> Check {
    rows.insert(Key::Untold(account.clone()), vec![1, 26, 1, 0, 0]);
    let page = rows.entry(Key::Due(0)).or_insert_with(|| vec![1, 24, 0]);
    let entry = [raw(account)?, (NOW + 600).to_be_bytes().to_vec()].concat();
    if !page.windows(entry.len()).any(|one| *one == entry[..]) {
        if let Some(count) = page.get_mut(2) {
            *count += 1;
        }
        page.extend(entry);
    }
    Ok(())
}

fn at_lovelace(before: &Rows) -> Any<Rows> {
    let (mut rows, ada) = (before.clone(), acct(ADA)?);
    let person = Person {
        email: "lovelace",
        epoch: 6,
        proof: 1,
        ..Person::new("ada", 0)
    };
    rows.insert(Key::Identity(ada.clone()), person.row()?);
    rows.remove(&email_key("ada"));
    rows.insert(email_key("lovelace"), email_row(&ada)?);
    note(&mut rows, &ada, &[18], BY_BOSS)?;
    losing(&mut rows, &ada)?;
    Ok(rows)
}

#[test]
fn an_email_change_revokes_and_notifies_both() -> Check {
    let told = |to: &str| -> Any<_> {
        let to = format!("{to}@example.org");
        Ok((MailTemplate::EmailChanged, to, acct(ADA)?, false))
    };
    for cut in 0..=6 {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let before = w.rows();
        drop(cut_move(w, boss, "lovelace", cut)?);
        let rows = w.rows();
        let holds = |name: &str| rows.contains_key(&email_key(name));
        assert_eq!(holds("lovelace"), cut >= 2, "{cut}");
        assert_eq!(holds("ada"), cut < 5, "{cut}");
        let left = match cut {
            1..=3 => Some(loose_row(3, "ada", &["lovelace"])?),
            4 | 5 => Some(loose_row(1, "ada", &["ada"])?),
            _ => None,
        };
        assert_eq!(rows.get(&Key::Loose(acct(ADA)?)), left.as_ref(), "{cut}");

        let outcome = moved(w, boss, "lovelace")?;
        assert_eq!(outcome.verdict(), &Ok(()), "{cut}");
        let both = if cut < 4 {
            vec![told("ada")?, told("lovelace")?]
        } else {
            Vec::new()
        };
        assert_eq!(mails(&outcome), both, "{cut}");
        assert_eq!(w.rows(), at_lovelace(&before)?, "{cut}");
        let step = w.core.visit(&office.ada, at(NOW));
        let (visit, _) = w.drive(step)?;
        assert!(matches!(visit.verdict(), Visit::Anonymous), "{cut}");
    }
    Ok(())
}

fn cut_move(
    w: &mut World,
    boss: &SessionToken,
    to: &str,
    commits: usize,
) -> Any<Step<Result<(), Refusal>>> {
    let from = email_of(w, boss, &acct(ADA)?, NOW)?;
    let step = w
        .core
        .change_email(boss, &acct(ADA)?, from, address(to)?, false, at(NOW));
    w.cut(step, commits)
}

fn settled_at(w: &World, email: &'static str, epoch: u64) -> Check {
    let person = Person {
        email,
        epoch,
        proof: 1,
        ..Person::new("ada", 0)
    };
    assert_eq!(identity(w, &acct(ADA)?), Some(person.row()?));
    for name in ["ada", "lovelace", "byron"] {
        let own = (name == email)
            .then(|| email_row(&acct(ADA)?))
            .transpose()?;
        assert_eq!(w.row(&email_key(name)), own, "{name}");
    }
    assert_eq!(w.row(&Key::Loose(acct(ADA)?)), None);
    Ok(())
}

#[test]
fn an_email_change_ends_the_one_before_it() -> Check {
    for cut in 1..=5 {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        drop(cut_move(w, boss, "lovelace", cut)?);
        let outcome = moved(w, boss, "byron")?;
        assert_eq!(outcome.verdict(), &Ok(()), "{cut}");
        let to: Vec<_> = mails(&outcome).into_iter().map(|mail| mail.1).collect();
        let from = if cut < 4 { "ada" } else { "lovelace" };
        let from = format!("{from}@example.org");
        assert_eq!(to, [from.as_str(), "byron@example.org"], "{cut}");
        settled_at(w, "byron", if cut < 4 { 6 } else { 7 })?;
    }
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    drop(cut_move(w, boss, "lovelace", 2)?);
    let outcome = moved(w, boss, "ada")?;
    assert_eq!(outcome.verdict(), &Ok(()));
    assert_eq!(outcome.followups().len(), 0);
    assert_eq!(identity(w, &acct(ADA)?), Some(Person::new("ada", 0).row()?));
    assert_eq!(w.row(&email_key("lovelace")), None);
    assert_eq!(w.row(&Key::Loose(acct(ADA)?)), None);
    Ok(())
}

#[test]
fn an_email_change_outrun_by_another_strands_no_claim() -> Check {
    let busy = Err(Refusal::Busy);
    for (commits, second, verdict, email, epoch) in [
        (1, "lovelace", busy, "lovelace", 6),
        (2, "lovelace", busy, "lovelace", 6),
        (0, "byron", Err(Refusal::Changed), "byron", 6),
        (1, "byron", busy, "byron", 6),
        (2, "byron", busy, "byron", 6),
        (3, "byron", busy, "byron", 6),
        (4, "byron", Ok(()), "byron", 7),
        (4, "ada", Ok(()), "ada", 7),
        (5, "ada", Ok(()), "ada", 7),
    ] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let step = cut_move(w, boss, "lovelace", commits)?;
        let held = w.held(step)?;
        assert_eq!(moved(w, boss, second)?.verdict(), &Ok(()));
        let (outcome, _) = w.release(held)?;
        assert_eq!(outcome.verdict(), &verdict, "{commits} {second}");
        let sent = if verdict == Ok(()) { 2 } else { 0 };
        assert_eq!(outcome.followups().len(), sent, "{commits} {second}");
        settled_at(w, email, epoch)?;
    }

    for (commits, hold, left) in [(3, 3, "byron"), (6, 1, "ada")] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let step = cut_move(w, boss, "lovelace", 1)?;
        let held = w.held(step)?;
        let other = cut_move(w, boss, "byron", commits)?;
        assert_eq!(w.release(held)?.0.verdict(), &busy);
        let left = loose_row(hold, "ada", &[left])?;
        assert_eq!(w.row(&Key::Loose(acct(ADA)?)), Some(left));
        assert_eq!(w.row(&email_key("lovelace")), None);
        assert_eq!(w.drive(other)?.0.verdict(), &Ok(()));
        settled_at(w, "byron", 6)?;
    }

    for invites in [false, true] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let first = cut_move(w, boss, "lovelace", 2)?;
        let second = cut_move(w, boss, "lovelace", 4)?;
        let announced = loose_row(3, "ada", &["lovelace"])?;
        assert_eq!(w.row(&Key::Loose(acct(ADA)?)), Some(announced.clone()));
        assert_eq!(w.row(&email_key("lovelace")), None);
        let (outcome, _) = w.drive(first)?;
        assert_eq!(outcome.verdict(), &busy);
        assert_eq!(outcome.followups().len(), 0);
        assert_eq!(identity(w, &acct(ADA)?), Some(Person::new("ada", 0).row()?));
        assert_eq!(w.row(&Key::Loose(acct(ADA)?)), Some(announced));
        if !invites {
            assert_eq!(w.drive(second)?.0.verdict(), &Ok(()));
            settled_at(w, "lovelace", 6)?;
            continue;
        }
        let asked = invited(w, boss, "grace", "lovelace", Delivery::Copy)?;
        let grace = ok(asked.verdict().as_ref())?.account().clone();
        assert_eq!(w.drive(second)?.0.verdict(), &Err(Refusal::Taken));
        assert_eq!(w.row(&email_key("lovelace")), Some(email_row(&grace)?));
        assert_eq!(identity(w, &acct(ADA)?), Some(Person::new("ada", 0).row()?));
        assert_eq!(w.row(&email_key("ada")), Some(email_row(&acct(ADA)?)?));
        assert_eq!(w.row(&Key::Loose(acct(ADA)?)), None);
    }

    for (other, verdicts) in [("lovelace", [Ok(()), busy]), ("byron", [busy, Ok(())])] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let first = cut_move(w, boss, "lovelace", 1)?;
        let second = cut_move(w, boss, other, 3)?;
        assert_eq!(w.drive(first)?.0.verdict(), &verdicts[0], "{other}");
        assert_eq!(w.drive(second)?.0.verdict(), &verdicts[1], "{other}");
        settled_at(w, other, 6)?;
    }

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = cut_move(w, boss, "lovelace", 1)?;
    let held = w.held(step)?;
    w.person(
        ADA,
        &Person {
            epoch: 6,
            ..Person::new("ada", 0)
        },
    )?;
    assert_eq!(w.release(held)?.0.verdict(), &busy);
    let announced = loose_row(3, "ada", &["lovelace"])?;
    assert_eq!(w.row(&Key::Loose(acct(ADA)?)), Some(announced));
    let claim = email_row(&acct(ADA)?)?;
    assert_eq!(w.row(&email_key("lovelace")), Some(claim));
    assert_eq!(moved(w, boss, "lovelace")?.verdict(), &Ok(()));
    settled_at(w, "lovelace", 7)?;

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    drop(cut_move(w, boss, "lovelace", 4)?);
    let step = cut_move(w, boss, "byron", 2)?;
    let held = w.held(step)?;
    drop(cut_move(w, boss, "other", 1)?);
    let rows = w.rows();
    assert_eq!(w.release(held)?.0.verdict(), &busy);
    assert_eq!(w.rows(), rows);
    Ok(())
}

#[test]
fn an_email_change_frees_and_takes_only_its_own() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let expected = w.rows();
    let taken = moved(w, boss, "deputy")?;
    assert_eq!(taken.verdict(), &Err(Refusal::Taken));
    assert_eq!(taken.followups().len(), 0);
    assert_eq!(w.rows(), expected);

    for read in [false, true] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let mut step = cut_move(w, boss, "lovelace", 4)?;
        if read {
            step = Step::Commit(*w.held(step)?.0);
        }
        let foreign = email_row(&acct(DEPUTY)?)?;
        w.set(email_key("ada"), &foreign)?;
        let (outcome, _) = w.drive(step)?;
        assert_eq!(outcome.verdict(), &Ok(()));
        assert_eq!(mails(&outcome).len(), 2);
        assert_eq!(w.row(&email_key("ada")), Some(foreign));
        assert_eq!(w.row(&Key::Loose(acct(ADA)?)), None);
    }
    Ok(())
}

#[test]
fn a_delete_frees_every_address_of_a_change() -> Check {
    for (commits, verdict) in [
        (0, Err(Refusal::Missing)),
        (1, Err(Refusal::Missing)),
        (2, Err(Refusal::Missing)),
        (3, Err(Refusal::Missing)),
        (4, Ok(())),
        (5, Ok(())),
    ] {
        for crashed in [false, true] {
            let mut office = Office::new()?;
            let (w, boss) = (&mut office.w, &office.boss);
            let step = cut_move(w, boss, "lovelace", commits)?;
            let held = w.held(step)?;
            assert_eq!(op("delete")?(w, boss, &acct(ADA)?, NOW, None)?, None);
            if !crashed {
                let (outcome, _) = w.release(held)?;
                assert_eq!(outcome.verdict(), &verdict, "{commits}");
            }
            assert_eq!(w.row(&email_key("ada")), None, "{commits}");
            assert_eq!(w.row(&email_key("lovelace")), None, "{commits}");
            assert_eq!(identity(w, &acct(ADA)?), None);
        }
    }
    Ok(())
}

#[test]
fn an_action_on_nobody_changes_nothing() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let expected = w.rows();
    let missing = CHANGES.iter().filter(|(name, ..)| *name != "invite");
    for (name, op, _) in missing {
        let verdict = op(w, boss, &acct(NOBODY)?, NOW, None)?;
        assert_eq!(verdict, Some(Refusal::Missing), "{name}");
        assert_eq!(w.rows(), expected, "{name}");
    }
    for (name, op) in READS {
        let verdict = op(w, boss, &acct(NOBODY)?, NOW, None)?;
        let refusal = (name != "users").then_some(Refusal::Missing);
        assert_eq!(verdict, refusal, "{name}");
    }
    assert_eq!(w.rows(), expected);
    Ok(())
}

#[test]
fn a_disabled_account_has_no_way_in() -> Check {
    no_way_in(2, Standing::Disabled, ("enable", 21))
}

#[test]
fn an_account_that_a_restore_holds_has_no_way_in_until_it_is_opened() -> Check {
    no_way_in(3, Standing::Held, ("open", 29))
}

fn no_way_in(kept: u8, seen: Standing, (back, event): (&str, u8)) -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let code = RecoveryCode::parse("000000-000000-000000-000000")?;
    let ident_factor::Key::Recovery(digest) = code.key() else {
        return Err("no code".into());
    };
    let digest = digest.as_bytes();
    w.set(Key::Codes(acct(ADA)?), &[&[1, 8, 1][..], digest].concat())?;
    let row = [&[1, 9, 1, 2][..], digest].concat();
    w.set(Key::Factor(acct(ADA)?, code.key()), &row)?;
    let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
    let early = ok(w.drive(step)?.0.into_parts().0)?;
    let open = w.enrolment(1, 3, None)?;

    let mut expected = w.rows();
    let mut person = Person {
        standing: kept,
        epoch: 6,
        ..Person::new("ada", 0)
    };
    if seen == Standing::Disabled {
        assert_eq!(op("disable")?(w, boss, &acct(ADA)?, NOW, None)?, None);
        note(&mut expected, &acct(ADA)?, &[20], BY_BOSS)?;
        losing(&mut expected, &acct(ADA)?)?;
    } else {
        w.person(ADA, &person)?;
    }
    expected.insert(Key::Identity(acct(ADA)?), person.row()?);
    assert_eq!(w.rows(), expected);

    let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
    let late = w.drive(step)?.0.into_parts().0;
    assert_eq!(late.err(), Some(Refusal::Forbidden));
    assert_eq!(w.rows(), expected);
    let (login, _) = w.login("ada", PASSWORD, CODE, NOW)?;
    assert_eq!(login.verdict().as_ref().err(), Some(&Refusal::Rejected));
    let who = Identifier::parse("ada")?;
    let step = w.core.recover_with_code(&who, code, &w.browser, at(NOW));
    let recovered = w.drive(step)?.0.into_parts().0;
    assert_eq!(recovered.err(), Some(Refusal::Rejected));
    let step = w.core.recover_by_email(&address("ada")?, at(NOW));
    assert_eq!(w.drive(step)?.0.followups().len(), 0);

    for (standing, seen) in [(kept, seen), (1, Standing::Active)] {
        person.standing = standing;
        if standing == 1 {
            assert_eq!(op(back)?(w, boss, &acct(ADA)?, NOW, None)?, None);
            note(&mut expected, &acct(ADA)?, &[event], BY_BOSS)?;
            let head = Key::AuditHead(acct(ADA)?);
            assert_eq!(w.row(&head).as_ref(), expected.get(&head));
        }
        assert_eq!(identity(w, &acct(ADA)?), Some(person.row()?));
        let step = w.core.subject(&acct(ADA)?, None, at(NOW));
        let subject = w.drive(step)?.0.into_parts().0.ok_or("no subject")?;
        assert_eq!(subject.standing(), seen);
        assert_eq!(subject.epoch().get(), 6);
        let step = w.core.visit(&office.ada, at(NOW));
        let (visit, _) = w.drive(step)?;
        assert!(matches!(visit.verdict(), Visit::Anonymous));
        let step = w.core.redeem(&early, &w.browser, at(NOW));
        let redeemed = w.drive(step)?.0.into_parts().0;
        assert_eq!(redeemed.err(), Some(Refusal::Gone));
        let (offer, _) = w.start(&open, PASSWORD, NOW)?;
        assert_eq!(offer.into_parts().0.err(), Some(Refusal::Gone));
    }
    ok(w.login("ada", PASSWORD, CODE, NOW)?.0.into_parts().0)?;
    Ok(())
}

#[test]
fn an_admin_who_is_held_does_not_count_and_can_be_disabled() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let deputy = Person {
        standing: 3,
        ..Person::new("deputy", 1)
    };
    w.person(DEPUTY, &deputy)?;
    let last = op("disable")?(w, boss, &acct(BOSS)?, NOW, None)?;
    assert_eq!(last, Some(Refusal::LastAdmin));
    assert_eq!(op("disable")?(w, boss, &acct(DEPUTY)?, NOW, None)?, None);
    let stopped = Person {
        standing: 2,
        epoch: 6,
        ..deputy
    };
    assert_eq!(op("open")?(w, boss, &acct(DEPUTY)?, NOW, None)?, None);
    assert_eq!(identity(w, &acct(DEPUTY)?), Some(stopped.row()?));
    Ok(())
}

#[test]
fn an_end_closes_every_door_from_its_second_on() -> Check {
    for (now, open) in [(END - 1, true), (END, false)] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let code = RecoveryCode::parse("000000-000000-000000-000000")?;
        let ident_factor::Key::Recovery(digest) = code.key() else {
            return Err("no code".into());
        };
        let digest = digest.as_bytes();
        w.set(Key::Codes(acct(ADA)?), &[&[1, 8, 1][..], digest].concat())?;
        let row = [&[1, 9, 1, 2][..], digest].concat();
        w.set(Key::Factor(acct(ADA)?, code.key()), &row)?;
        let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
        let link = ok(w.drive(step)?.0.into_parts().0)?;
        let enrolment = w.enrolment(1, 3, None)?;
        ok(w.start(&enrolment, PASSWORD, NOW)?.0.into_parts().0)?;
        assert_eq!(op("set_end")?(w, boss, &acct(ADA)?, NOW, None)?, None);
        let refused = |refusal| (!open).then_some(refusal);

        let step = w.core.visit(&office.ada, at(now));
        let live = matches!(w.drive(step)?.0.verdict(), Visit::Session(_));
        assert_eq!(live, open, "visit");
        let step = w.core.user_sessions(boss, &acct(ADA)?, at(now));
        let sessions = ok(w.drive(step)?.0.into_parts().0)?;
        assert_eq!(sessions.len(), usize::from(open), "sessions");
        let form = PairForm::new("ada", PASSWORD, CODE)?;
        let step = w.core.login_pair(&form, &w.browser, None, at(now));
        let login = w.drive(step)?.0.into_parts().0;
        assert_eq!(login.err(), refused(Refusal::Rejected), "login");
        let form = PairForm::new("ada", PASSWORD, LATER_CODE)?;
        let step = w.core.step_up_pair(&office.ada, &form, at(now));
        let stepped = w.drive(step)?.0.into_parts().0;
        assert_eq!(stepped.err(), refused(Refusal::Anonymous), "step-up");
        let step = w.core.subject(&acct(ADA)?, None, at(now));
        let subject = w.drive(step)?.0.into_parts().0.ok_or("no subject")?;
        let standing = if open {
            Standing::Active
        } else {
            Standing::Ended
        };
        assert_eq!(subject.standing(), standing);
        assert_eq!(subject.epoch().get(), 5);

        let step = w.core.admin_link(boss, &acct(ADA)?, at(now));
        let late = w.drive(step)?.0.into_parts().0;
        assert_eq!(
            late.as_ref().err(),
            refused(Refusal::Forbidden).as_ref(),
            "admin link"
        );
        let link = late.unwrap_or(link);
        let step = w.core.redeem(&link, &w.browser, at(now));
        let redeemed = w.drive(step)?.0.into_parts().0;
        assert_eq!(redeemed.err(), refused(Refusal::Gone), "redeem");
        let step = w.core.recover_by_email(&address("ada")?, at(now));
        let left = w.drive(step)?.0.followups().len();
        assert_eq!(left, usize::from(open), "recovery by email");
        let who = Identifier::parse("ada")?;
        let step = w.core.recover_with_code(&who, code, &w.browser, at(now));
        let recovered = w.drive(step)?.0.into_parts().0;
        assert_eq!(recovered.err(), refused(Refusal::Rejected), "recovery");
        let done = w.finish(&enrolment, CODE, now)?.into_parts().0;
        assert_eq!(done.err(), refused(Refusal::Gone), "enrolment");
        if open {
            let step = w.core.subject(&acct(ADA)?, None, at(END));
            let subject = w.drive(step)?.0.into_parts().0.ok_or("no subject")?;
            assert_eq!(subject.standing(), Standing::Ended, "after an enrolment");
        }
    }
    Ok(())
}

#[test]
fn an_end_that_is_moved_or_taken_away_brings_back_nothing_it_ended() -> Check {
    for (then, epoch) in [(END - 1, 5), (END, 6)] {
        for next in [None, Some(NOW + 3_600), Some(OPENED)] {
            let mut office = Office::new()?;
            let (w, boss) = (&mut office.w, &office.boss);
            let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
            let link = ok(w.drive(step)?.0.into_parts().0)?;
            assert_eq!(op("set_end")?(w, boss, &acct(ADA)?, NOW, None)?, None);
            let step = w
                .core
                .set_end(boss, &acct(ADA)?, Some(at(END)), next.map(at), at(then));
            ok(w.drive(step)?.0.into_parts().0)?;
            let person = Person {
                end: next,
                epoch,
                ..Person::new("ada", 0)
            };
            assert_eq!(identity(w, &acct(ADA)?), Some(person.row()?));

            let (kept, enters) = (epoch == 5 && next != Some(OPENED), next != Some(OPENED));
            let step = w.core.visit(&office.ada, at(then));
            let live = matches!(w.drive(step)?.0.verdict(), Visit::Session(_));
            assert_eq!(live, kept, "{then} {next:?}");
            let step = w.core.redeem(&link, &w.browser, at(then));
            let redeemed = w.drive(step)?.0.into_parts().0;
            assert_eq!(
                redeemed.err(),
                (!kept).then_some(Refusal::Gone),
                "{then} {next:?}"
            );
            let (login, _) = w.login("ada", PASSWORD, CODE, then)?;
            let refusal = (!enters).then_some(Refusal::Rejected);
            assert_eq!(login.into_parts().0.err(), refusal, "{then} {next:?}");
        }
    }
    Ok(())
}

#[test]
fn an_end_outlasts_a_disabling_and_is_no_admins() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let standing = |w: &mut World| -> Any<Standing> {
        let step = w.core.user(boss, &acct(ADA)?, at(END));
        let view = ok(w.drive(step)?.0.into_parts().0)?;
        assert_eq!(view.end(), Some(at(END)));
        Ok(view.standing())
    };
    assert_eq!(op("set_end")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    assert_eq!(op("disable")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    assert_eq!(standing(w)?, Standing::Disabled);
    assert_eq!(op("enable")?(w, boss, &acct(ADA)?, END, None)?, None);
    assert_eq!(standing(w)?, Standing::Ended);

    let expected = w.rows();
    for admin in [BOSS, DEPUTY] {
        let verdict = op("set_end")?(w, boss, &acct(admin)?, NOW, None)?;
        assert_eq!(verdict, Some(Refusal::Forbidden));
        let step = w.core.set_end(boss, &acct(admin)?, None, None, at(NOW));
        assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
        assert_eq!(w.rows(), expected);
    }
    assert!(
        invitee("grace", "grace", Role::Admin)?
            .until(at(END))
            .is_none()
    );
    Ok(())
}

#[test]
fn the_operator_link_is_for_admins_only() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let idle = |standing| Person {
        standing,
        ..Person::new("idle", 1)
    };
    w.person(3, &idle(0))?;
    w.person(4, &idle(2))?;
    let mut expected = w.rows();
    for (target, refusal) in [
        (ADA, Refusal::Forbidden),
        (3, Refusal::Forbidden),
        (4, Refusal::Forbidden),
        (NOBODY, Refusal::Missing),
    ] {
        let step = w.core.operator_link(&acct(target)?, at(NOW));
        let verdict = w.drive(step)?.0.into_parts().0;
        assert_eq!(verdict.err(), Some(refusal), "{target}");
    }
    assert_eq!(w.rows(), expected);

    for (name, found) in [
        ("deputy", Ok(acct(DEPUTY)?)),
        ("nobody", Err(Refusal::Missing)),
    ] {
        let step = Core::named(&ok(Username::parse(name))?, at(NOW));
        assert_eq!(w.drive(step)?.0.into_parts().0, found);
    }
    assert_eq!(w.rows(), expected);
    let step = w.core.operator_link(&acct(DEPUTY)?, at(NOW));
    let (outcome, _) = w.drive(step)?;
    assert_eq!(outcome.followups().len(), 0);
    let link = ok(outcome.into_parts().0)?;
    let (key, _) = link_key(&link)?;
    note(&mut expected, &acct(DEPUTY)?, &[16], (None, None, None))?;
    expected.insert(Key::AdminLink(acct(DEPUTY)?), newest_row(&key)?);
    expected.insert(key.clone(), link_row(3, 5));
    assert_eq!(w.rows(), expected);
    let live = |now| {
        let rows = w.store.contents(at(now));
        rows.into_iter().any(|(stored, _)| stored == key)
    };
    assert!(live(NOW + ADMIN_LINK_SECS - 1));
    assert!(!live(NOW + ADMIN_LINK_SECS));
    assert_eq!(enrolled(w, &link)?, Cause::AdminLink);
    Ok(())
}

fn admins(w: &World) -> Any<usize> {
    let mut active = 0;
    for (id, name) in [(BOSS, "boss"), (DEPUTY, "deputy")] {
        let row = Person::new(name, 1).row()?;
        active += usize::from(identity(w, &acct(id)?) == Some(row));
    }
    Ok(active)
}

#[test]
fn never_the_last_admin() -> Check {
    let last = Some(Refusal::LastAdmin);
    for name in ["disable", "delete"] {
        let run = op(name)?;
        for (commits, first, second) in [(0, last, None), (1, None, last), (2, None, last)] {
            let mut office = Office::new()?;
            let (w, boss, deputy) = (&mut office.w, &office.boss, &office.deputy);
            let step = if name == "disable" {
                w.core.disable(boss, &acct(DEPUTY)?, at(NOW))
            } else {
                w.core.delete(boss, &acct(DEPUTY)?, at(NOW))
            };
            let step = w.cut(step, commits)?;
            let held = w.held(step)?;
            let other = run(w, deputy, &acct(BOSS)?, NOW, None)?;
            let verdict = w.release(held)?.0.into_parts().0;
            assert_eq!(verdict.err(), first, "{name} {commits}");
            assert_eq!(other, second, "{name} {commits}");
            assert_eq!(admins(w)?, 1, "{name} {commits}");
        }

        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        assert_eq!(run(w, boss, &acct(DEPUTY)?, NOW, None)?, None);
        let expected = w.rows();
        assert_eq!(run(w, boss, &acct(BOSS)?, NOW, None)?, last);
        assert_eq!(w.rows(), expected);
        assert_eq!(run(w, boss, &acct(ADA)?, NOW, None)?, None);

        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        assert_eq!(run(w, boss, &acct(BOSS)?, NOW, None)?, None);
        assert_eq!(admins(w)?, 1);
    }
    Ok(())
}

fn role_step(
    w: &World,
    by: &SessionToken,
    who: &AccountId,
    role: Role,
) -> Step<Result<(), Refusal>> {
    let from = match role {
        Role::Admin => Role::Member,
        _ => Role::Admin,
    };
    w.core.set_role(by, who, from, role, at(NOW))
}

fn set_role(w: &mut World, by: &SessionToken, who: u8, role: Role) -> Any<Result<(), Refusal>> {
    let step = role_step(w, by, &acct(who)?, role);
    Ok(w.drive(step)?.0.into_parts().0)
}

fn lives(w: &mut World, token: &SessionToken) -> Any<Option<Role>> {
    let step = w.core.visit(token, at(NOW));
    Ok(match w.drive(step)?.0.verdict() {
        Visit::Session(live) => Some(live.role()),
        _ => None,
    })
}

#[test]
fn two_admins_who_take_each_others_role_at_once_leave_one() -> Check {
    for (commits, first, second) in [
        (0, Err(Refusal::LastAdmin), Ok(())),
        (1, Ok(()), Err(Refusal::LastAdmin)),
        (2, Ok(()), Err(Refusal::Forbidden)),
    ] {
        let mut office = Office::new()?;
        let (w, boss, deputy) = (&mut office.w, &office.boss, &office.deputy);
        let step = role_step(w, boss, &acct(DEPUTY)?, Role::Member);
        let step = w.cut(step, commits)?;
        let held = w.held(step)?;
        let other = set_role(w, deputy, BOSS, Role::Member)?;
        assert_eq!(w.release(held)?.0.into_parts().0, first, "{commits}");
        assert_eq!(other, second, "{commits}");
        assert_eq!(admins(w)?, 1, "{commits}");
    }
    Ok(())
}

#[test]
fn the_last_admin_keeps_the_role_and_one_of_two_can_give_it_up() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    assert_eq!(set_role(w, boss, BOSS, Role::Member)?, Ok(()));
    assert_eq!(admins(w)?, 1);
    assert_eq!(lives(w, boss)?, Some(Role::Member));
    let again = set_role(w, boss, BOSS, Role::Admin)?;
    assert_eq!(again, Err(Refusal::Forbidden));

    let deputy = &office.deputy;
    let expected = w.rows();
    let last = set_role(w, deputy, DEPUTY, Role::Member)?;
    assert_eq!(last, Err(Refusal::LastAdmin));
    assert_eq!(w.rows(), expected);
    Ok(())
}

#[test]
fn a_role_taken_twice_at_once_and_given_back_between_leaves_an_admin() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = role_step(w, boss, &acct(DEPUTY)?, Role::Member);
    let step = w.cut(step, 1)?;
    let held = w.held(step)?;
    assert_eq!(set_role(w, boss, DEPUTY, Role::Member)?, Ok(()));
    assert_eq!(set_role(w, boss, DEPUTY, Role::Admin)?, Ok(()));
    assert_eq!(set_role(w, boss, BOSS, Role::Member)?, Ok(()));
    assert_eq!(w.release(held)?.0.verdict(), &Err(Refusal::Busy));
    let deputy = Person {
        epoch: 6,
        ..Person::new("deputy", 1)
    };
    assert_eq!(identity(w, &acct(DEPUTY)?), Some(deputy.row()?));
    Ok(())
}

#[test]
fn who_loses_the_role_stays_signed_in_and_ends_only_the_act_under_way() -> Check {
    let mut office = Office::new()?;
    let (w, boss, deputy) = (&mut office.w, &office.boss, &office.deputy);
    let mut expected = w.rows();
    let name = |name: &str| FullName::parse(name);
    let step = w
        .core
        .change_name(deputy, &acct(ADA)?, name("ada")?, name("Ada L")?, at(NOW));
    let held = w.held(step)?;
    assert_eq!(set_role(w, boss, DEPUTY, Role::Member)?, Ok(()));
    let member = Person::new("deputy", 0);
    expected.insert(Key::Identity(acct(DEPUTY)?), member.row()?);
    expected.insert(Key::Withdrawn, withdrawn_row(&[])?);
    expected.insert(Key::AuditHead(acct(DEPUTY)?), head_row(0));
    assert_eq!(w.rows(), expected);
    assert_eq!(lives(w, deputy)?, Some(Role::Member));

    assert_eq!(w.release(held)?.0.verdict(), &Ok(()));
    for (name, op) in gated() {
        let verdict = op(w, deputy, &acct(ADA)?, NOW, None)?;
        assert_eq!(verdict, Some(Refusal::Forbidden), "{name}");
    }
    let step = w.core.sessions(deputy, at(NOW));
    assert_eq!(ok(w.drive(step)?.0.into_parts().0)?.len(), 1);
    Ok(())
}

#[test]
fn who_becomes_an_admin_signs_in_anew_and_no_link_of_before_opens() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let shown = linked(w, boss, &acct(ADA)?)?;
    let step = w.core.recover_by_email(&address("ada")?, at(NOW));
    let (outcome, _) = w.drive(step)?;
    let [Followup::Mail(mail)] = outcome.followups() else {
        return Err("no mail".into());
    };
    let mailed = mail.link().ok_or("no link")?;
    let enrolment = w.enrolment(1, 3, None)?;
    ok(w.start(&enrolment, PASSWORD, NOW)?.0.into_parts().0)?;
    assert_eq!(op("set_end")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    let mut expected = w.rows();

    assert_eq!(set_role(w, boss, ADA, Role::Admin)?, Ok(()));
    let admin = Person {
        epoch: 6,
        ..Person::new("ada", 1)
    };
    expected.insert(Key::Identity(acct(ADA)?), admin.row()?);
    note(&mut expected, &acct(ADA)?, &[5], BY_BOSS)?;
    expected.insert(Key::Untold(acct(ADA)?), vec![1, 26, 1, 0, 0]);
    let mut rows = w.rows();
    for rows in [&mut rows, &mut expected] {
        rows.remove(&Key::Due(0));
    }
    assert_eq!(rows, expected);

    assert_eq!(lives(w, &office.ada)?, None);
    for link in [&shown, mailed] {
        assert_eq!(redeemed(w, link)?.err(), Some(Refusal::Gone));
    }
    let done = w.finish(&enrolment, CODE, NOW)?.into_parts().0;
    assert_eq!(done.err(), Some(Refusal::Gone));
    let (login, _) = w.login("ada", PASSWORD, CODE, END)?;
    let login = ok(login.into_parts().0)?;
    assert_eq!(lives(w, login.token())?, Some(Role::Admin));
    Ok(())
}

#[test]
fn an_invitation_outlives_a_change_of_role_and_gives_the_role_of_the_day() -> Check {
    for (invited_as, role, byte) in [
        (Role::Member, Role::Admin, 1),
        (Role::Admin, Role::Member, 0),
    ] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let account = w.newcomer();
        let person = invitee("grace", "grace", invited_as)?;
        let person = match invited_as {
            Role::Member => person.until(at(END)).ok_or("an admin")?,
            _ => person,
        };
        let step = (w.core).invite(boss, &account, person, Delivery::Copy, at(NOW));
        let made = ok(w.drive(step)?.0.into_parts().0)?;
        let grace = made.account().clone();
        let step = role_step(w, boss, &grace, role);
        assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
        let link = made.link().ok_or("no link")?;
        assert_eq!(enrolled(w, link)?, Cause::Invite);
        let joined = Person {
            epoch: 1,
            proof: 1,
            ..Person::new("grace", byte)
        };
        assert_eq!(identity(w, &grace), Some(joined.row()?));
    }
    Ok(())
}

#[test]
fn an_invitation_whose_last_day_has_passed_makes_no_admin() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let account = w.newcomer();
    let person = invitee("grace", "grace", Role::Member)?;
    let person = person.until(at(NOW + 1)).ok_or("an admin")?;
    let step = (w.core).invite(boss, &account, person, Delivery::Copy, at(NOW));
    let made = ok(w.drive(step)?.0.into_parts().0)?;
    let (grace, link) = (made.account(), made.link().ok_or("no link")?);
    let step = (w.core).set_role(boss, grace, Role::Member, Role::Admin, at(NOW + 1));
    assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
    assert_eq!(redeemed(w, link)?.err(), Some(Refusal::Gone));
    Ok(())
}

#[test]
fn an_admin_whom_a_restore_holds_loses_the_role_and_stays_held() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let held = |role| Person {
        standing: 3,
        ..Person::new("deputy", role)
    };
    w.person(DEPUTY, &held(1))?;
    assert_eq!(set_role(w, boss, DEPUTY, Role::Member)?, Ok(()));
    assert_eq!(identity(w, &acct(DEPUTY)?), Some(held(0).row()?));
    let last = set_role(w, boss, BOSS, Role::Member)?;
    assert_eq!(last, Err(Refusal::LastAdmin));
    Ok(())
}

#[test]
fn a_role_that_somebody_else_changed_is_not_changed_back() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    assert_eq!(set_role(w, boss, ADA, Role::Admin)?, Ok(()));
    let expected = w.rows();
    for (from, verdict) in [(Role::Member, Ok(())), (Role::Admin, Ok(()))] {
        let step = (w.core).set_role(boss, &acct(ADA)?, from, Role::Admin, at(NOW));
        assert_eq!(w.drive(step)?.0.into_parts().0, verdict);
    }
    let step = (w.core).set_role(boss, &acct(ADA)?, Role::Member, Role::Member, at(NOW));
    assert_eq!(w.drive(step)?.0.verdict(), &Err(Refusal::Changed));
    assert_eq!(w.rows(), expected);
    Ok(())
}

#[test]
fn a_role_is_changed_by_a_passkey_and_by_no_password() -> Check {
    let mut office = Office::new()?;
    let (w, ada) = (&mut office.w, &office.ada);
    w.person(ADA, &Person::new("ada", 1))?;
    let form = PairForm::new("ada", PASSWORD, CODE)?;
    let step = w.core.step_up_pair(ada, &form, at(NOW));
    let login = ok(w.drive(step)?.0.into_parts().0)?;
    let expected = w.rows();
    for role in [Role::Member, Role::Admin] {
        let refused = set_role(w, login.token(), DEPUTY, role)?;
        assert_eq!(refused, Err(Refusal::NoPasskey));
    }
    assert_eq!(w.rows(), expected);
    assert_eq!(set_role(w, &office.boss, DEPUTY, Role::Member)?, Ok(()));
    Ok(())
}

#[test]
fn a_withdrawal_is_for_one_epoch_and_an_admin_who_is_active() -> Check {
    let deputy = acct(DEPUTY)?;
    let (mut office, ..) = with_passkeys(&deputy)?;
    let (w, boss) = (&mut office.w, &office.boss);
    let mut expected = w.rows();
    op("disable")?(w, boss, &deputy, NOW, Some(1))?;
    expected.insert(Key::Withdrawn, withdrawn_row(&[(deputy.clone(), 5)])?);
    assert_eq!(w.rows(), expected);
    let self_disable = op("disable")?(w, boss, &acct(BOSS)?, NOW, None)?;
    assert_eq!(self_disable, Some(Refusal::LastAdmin));
    assert_eq!(op("disable")?(w, boss, &deputy, NOW, None)?, None);
    note(&mut expected, &deputy, &[20], BY_BOSS)?;
    let person = Person {
        standing: 2,
        epoch: 6,
        ..Person::new("deputy", 1)
    };
    expected.insert(Key::Identity(deputy.clone()), person.row()?);
    expected.insert(Key::Withdrawn, withdrawn_row(&[])?);
    losing(&mut expected, &deputy)?;
    assert_eq!(w.rows(), expected);

    assert_eq!(op("enable")?(w, boss, &deputy, NOW, None)?, None);
    op("disable")?(w, boss, &deputy, NOW, Some(1))?;
    let withdrawn = |w: &World| w.row(&Key::Withdrawn);
    assert_eq!(withdrawn(w), Some(withdrawn_row(&[(deputy.clone(), 6)])?));
    assert_eq!(op("disable")?(w, boss, &deputy, NOW, None)?, None);
    assert_eq!(withdrawn(w), Some(withdrawn_row(&[])?));
    assert_eq!(op("enable")?(w, boss, &deputy, NOW, None)?, None);
    let step = w.core.disable(boss, &deputy, at(NOW));
    let step = w.cut(step, 1)?;
    let held = w.held(step)?;
    let ended = op("user_sessions_end")?(w, boss, &deputy, NOW, None)?;
    assert_eq!(ended, None);
    let (outcome, _) = w.release(held)?;
    assert_eq!(outcome.verdict(), &Err(Refusal::Busy));
    assert_eq!(op("disable")?(w, boss, &acct(BOSS)?, NOW, None)?, None);
    Ok(())
}

#[test]
fn a_withdrawal_searches_every_page_and_holds_so_many() -> Check {
    let crowd = |first: u8, count: u8| -> Any<Vec<_>> {
        (first..first + count)
            .map(|id| Ok((acct(id)?, 5)))
            .collect()
    };
    for (gone, verdict) in [(63, None), (64, Some(Refusal::Full))] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let mut entries = crowd(100, gone)?;
        w.set(Key::Withdrawn, &withdrawn_row(&entries)?)?;
        let run = op("disable")?;
        if verdict.is_none() {
            run(w, boss, &acct(DEPUTY)?, NOW, Some(1))?;
            entries.push((acct(DEPUTY)?, 5));
            assert_eq!(w.row(&Key::Withdrawn), Some(withdrawn_row(&entries)?));
            entries.pop();
        }
        assert_eq!(run(w, boss, &acct(DEPUTY)?, NOW, None)?, verdict);
        assert_eq!(w.row(&Key::Withdrawn), Some(withdrawn_row(&entries)?));
        w.set(Key::Withdrawn, &[1, 11, 0, 0, 0, 0, 0, 0, 0, 0])?;
        assert_eq!(run(w, boss, &acct(BOSS)?, NOW, None)?, Some(Refusal::Busy));
    }

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let members = [(acct(ADA)?, "ada"), (acct(BOSS)?, "boss")];
    w.set(Key::Roster(0), &roster_row(&members)?)?;
    let admins = [(acct(NOBODY)?, "nobody"), (acct(DEPUTY)?, "deputy")];
    w.set(Key::Roster(1), &roster_row(&admins)?)?;
    let run = op("delete")?;
    assert_eq!(run(w, boss, &acct(BOSS)?, NOW, None)?, None);
    assert_eq!(w.row(&Key::Roster(0)), Some(roster_row(&members[..1])?));

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.disable(boss, &acct(DEPUTY)?, at(NOW));
    let held = w.held(step)?;
    let entries = crowd(100, 2)?;
    w.set(Key::Withdrawn, &withdrawn_row(&entries)?)?;
    let step = w.commit(held)?;
    let step = w.cut(step, 1)?;
    let withdrawn = [entries.clone(), vec![(acct(DEPUTY)?, 5)]].concat();
    assert_eq!(w.row(&Key::Withdrawn), Some(withdrawn_row(&withdrawn)?));
    assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
    assert_eq!(w.row(&Key::Withdrawn), Some(withdrawn_row(&entries)?));
    Ok(())
}

#[test]
fn a_late_disable_leaves_a_newer_withdrawal() -> Check {
    let deputy = acct(DEPUTY)?;
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.disable(boss, &deputy, at(NOW));
    let held = w.held(step)?;
    let step = w.core.user_sessions_end(boss, &deputy, at(NOW));
    assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
    let step = w.core.disable(boss, &deputy, at(NOW));
    drop(w.cut(step, 1)?);
    let newer = Some(withdrawn_row(&[(deputy, 6)])?);
    assert_eq!(w.row(&Key::Withdrawn), newer);
    assert_eq!(w.release(held)?.0.verdict(), &Err(Refusal::Busy));
    assert_eq!(w.row(&Key::Withdrawn), newer);
    Ok(())
}

#[test]
fn a_disable_drops_its_own_withdrawal() -> Check {
    let deputy = acct(DEPUTY)?;
    let withdrawn = |w: &World| w.row(&Key::Withdrawn);
    let one = |epoch| withdrawn_row(&[(deputy.clone(), epoch)]);

    let (mut office, ..) = with_passkeys(&deputy)?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.disable(boss, &deputy, at(NOW));
    let step = w.cut(step, 3)?;
    let held = w.held(step)?;
    assert_eq!(withdrawn(w), Some(one(5)?));
    assert_eq!(op("enable")?(w, boss, &deputy, NOW, None)?, None);
    op("disable")?(w, boss, &deputy, NOW, Some(1))?;
    assert_eq!(w.release(held)?.0.verdict(), &Ok(()));
    assert_eq!(withdrawn(w), Some(one(6)?));

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.disable(boss, &deputy, at(NOW));
    let held = w.held(step)?;
    assert_eq!(op("disable")?(w, boss, &deputy, NOW, None)?, None);
    assert_eq!(w.release(held)?.0.verdict(), &Ok(()));
    assert_eq!(withdrawn(w), Some(withdrawn_row(&[])?));

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.disable(boss, &deputy, at(NOW));
    let step = w.cut(step, 3)?;
    let unread = [1, 11, 0, 0, 0, 0, 0, 0, 0, 0];
    w.set(Key::Withdrawn, &unread)?;
    assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
    assert_eq!(withdrawn(w), Some(unread.to_vec()));

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.disable(boss, &deputy, at(NOW));
    let mut step = w.cut(step, 3)?;
    for _ in 0..=ident_base::REDECIDE {
        let held = w.held(step)?;
        w.set(Key::Withdrawn, &one(5)?)?;
        step = w.commit(held)?;
    }
    assert!(matches!(&step, Step::Done(done) if done.verdict() == &Ok(())));
    assert_eq!(withdrawn(w), Some(one(5)?));

    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    for id in 100..170 {
        w.person(id, &Person::new("other", 1))?;
        assert_eq!(op("disable")?(w, boss, &acct(id)?, NOW, None)?, None);
    }
    assert_eq!(withdrawn(w), Some(withdrawn_row(&[])?));
    Ok(())
}

#[test]
fn an_account_enabled_or_opened_has_the_standing_its_methods_support() -> Check {
    let deputy = acct(DEPUTY)?;
    let paired = Office::new()?.w.row(&Key::Pair(acct(ADA)?));
    let paired = paired.ok_or("no pair")?;
    let mut idle = paired.clone();
    let active = idle.len().checked_sub(9).ok_or("short")?;
    *idle.get_mut(active).ok_or("short")? = 0;
    let listed = with_passkeys(&deputy)?.0.w;
    let listed = listed.row(&Key::PasskeysOf(deputy.clone()));
    let listed = listed.ok_or("no list")?;
    let (list, pair) = (Key::PasskeysOf(deputy.clone()), Key::Pair(deputy.clone()));
    let busy = Some(Refusal::Busy);
    for (rows, refusal, standing) in [
        (vec![], None, 0),
        (vec![(&list, vec![1, 6, 0]), (&pair, idle.clone())], None, 0),
        (vec![(&list, listed.clone())], None, 1),
        (vec![(&list, listed.clone()), (&pair, idle)], None, 1),
        (vec![(&pair, paired.clone())], None, 1),
        (vec![(&list, mail_row(1)), (&pair, paired)], busy, 2),
        (vec![(&list, listed), (&pair, mail_row(1))], busy, 2),
    ] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        for (key, row) in &rows {
            w.set((*key).clone(), row)?;
        }
        let person = |standing| Person {
            standing,
            epoch: 6,
            ..Person::new("deputy", 1)
        };
        assert_eq!(op("disable")?(w, boss, &deputy, NOW, None)?, None);
        let told = op("enable")?(w, boss, &deputy, NOW, None)?;
        assert_eq!(told, refusal, "{rows:?}");
        assert_eq!(identity(w, &deputy), Some(person(standing).row()?));

        w.person(DEPUTY, &person(3))?;
        let step = w.core.user(boss, &deputy, at(NOW));
        let view = w.drive(step)?.0.into_parts().0.ok();
        let seen = view.map(|view| (view.standing(), view.opened()));
        let opened = [Standing::Pending, Standing::Active];
        let opened = opened.get(usize::from(standing)).copied();
        assert_eq!(seen, opened.map(|to| (Standing::Held, Some(to))));
        assert_eq!(op("open")?(w, boss, &deputy, NOW, None)?, refusal);
        let left = if refusal.is_some() { 3 } else { standing };
        assert_eq!(identity(w, &deputy), Some(person(left).row()?));
    }
    Ok(())
}

fn passkey(w: &mut World, id: &[u8], owner: &AccountId) -> Any<Key> {
    let golden = include_str!("../golden/records.txt").lines();
    let mut golden = golden.filter_map(|line| line.strip_prefix("passkey_credential "));
    let golden = ident_testkit::unhex(golden.next().ok_or("no golden")?);
    let user = b"\0\0\0\x04user";
    let at = golden.windows(user.len()).position(|bytes| bytes == user);
    let (head, tail) = golden.split_at(at.ok_or("no user")?);
    let row = [
        head,
        &[0, 0, 0, 16],
        &raw(owner)?,
        tail.get(user.len()..).ok_or("cut")?,
    ]
    .concat();
    let key = ident_webauthn_rp::Key::Credential(CredentialId::from_bytes(id)?);
    let key = Key::Passkey(key);
    w.set(key.clone(), &row)?;
    Ok(key)
}

fn with_passkeys(target: &AccountId) -> Any<(Office, Key, Key)> {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let own = passkey(w, &[0xaa], target)?;
    let foreign = passkey(w, &[0xbb], &acct(NOBODY)?)?;
    let entry = |id: u8| [&[0, 1, id, 0, 1, b'k'][..], &NOW.to_be_bytes()].concat();
    let listed = [vec![1, 6, 2], entry(0xaa), entry(0xbb)].concat();
    w.set(Key::PasskeysOf(target.clone()), &listed)?;
    Ok((office, own, foreign))
}

#[test]
fn a_delete_is_resumable() -> Check {
    for (id, name, steps) in [(ADA, "ada", 4), (DEPUTY, "deputy", 5)] {
        let target = acct(id)?;
        let role = u8::from(id == DEPUTY);
        for cut in 0..=steps {
            let (mut office, own, foreign) = with_passkeys(&target)?;
            let (w, boss) = (&mut office.w, &office.boss);
            let mut expected = w.rows();
            let step = w.core.delete(boss, &target, at(NOW));
            drop(w.cut(step, cut)?);
            let rows = w.rows();
            let gone = cut + 3 > steps;
            let owner = Key::Identity(target.clone());
            assert_eq!(rows.contains_key(&owner), !gone, "{name} {cut}");
            let claimed = rows.contains_key(&email_key(name));
            assert_eq!(claimed, cut + 1 < steps, "{name} {cut}");
            assert_eq!(rows.contains_key(&own), cut < steps, "{name} {cut}");

            let step = w.core.delete(boss, &target, at(NOW));
            let (outcome, _) = w.drive(step)?;
            assert_eq!(outcome.verdict(), &Ok(()), "{name} {cut}");
            assert_eq!(purges(&outcome), from_ref(&target), "{name} {cut}");
            assert_eq!(outcome.followups().len(), 1);
            note(&mut expected, &target, &[22], BY_BOSS)?;
            let loose = loose_row(2, name, &[name])?;
            expected.insert(Key::Loose(target.clone()), loose);
            expected.remove(&owner);
            expected.remove(&own);
            expected.remove(&email_key(name));
            expected.insert(username_key(name), vec![1, 15, 0]);
            let mut roster = vec![
                (acct(ADA)?, "ada"),
                (acct(BOSS)?, "boss"),
                (acct(DEPUTY)?, "deputy"),
            ];
            roster.retain(|(account, _)| *account != target);
            expected.insert(Key::Roster(0), roster_row(&roster)?);
            if role == 1 {
                expected.insert(Key::Withdrawn, withdrawn_row(&[])?);
            }
            losing(&mut expected, &target)?;
            assert!(expected.contains_key(&foreign));
            assert_eq!(w.rows(), expected, "{name} {cut}");
        }
    }
    Ok(())
}

fn page(w: &mut World, boss: &SessionToken, page: RosterPage) -> Any<Result<Roster, Refusal>> {
    let step = w.core.users(boss, page, at(NOW));
    Ok(w.drive(step)?.0.into_parts().0)
}

fn names(page: &Roster) -> Vec<(AccountId, String)> {
    let entries = page.entries();
    entries
        .map(|(account, name)| (account.clone(), name.as_str().to_owned()))
        .collect()
}

#[test]
fn the_roster_is_filled_and_read_page_by_page() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let mut full = (100..163)
        .map(|id| Ok((acct(id)?, "x")))
        .collect::<Any<Vec<_>>>()?;
    w.set(Key::Roster(0), &roster_row(&full)?)?;
    let last = ok(invited(w, boss, "last", "last", Delivery::Copy)?
        .into_parts()
        .0)?;
    full.push((last.account().clone(), "last"));
    assert_eq!(full.len(), ROSTER_PAGE);
    assert_eq!(w.row(&Key::Roster(0)), Some(roster_row(&full)?));
    let first = ok(page(w, boss, RosterPage::first())?)?;
    assert_eq!(first.next(), None);
    let next = ok(invited(w, boss, "next", "next", Delivery::Copy)?
        .into_parts()
        .0)?;
    let next = next.account().clone();

    let first = ok(page(w, boss, RosterPage::first())?)?;
    let owned = |(account, name): (AccountId, &str)| (account, name.to_owned());
    let all: Vec<_> = full.iter().cloned().map(owned).collect();
    assert_eq!(names(&first), all);
    let second = first.next().ok_or("no second page")?;
    let rest = ok(page(w, boss, second)?)?;
    assert_eq!(names(&rest), [(next.clone(), "next".to_owned())]);
    assert_eq!(rest.next(), None);

    assert_eq!(op("delete")?(w, boss, &next, NOW, None)?, None);
    assert_eq!(names(&ok(page(w, boss, second)?)?), []);
    assert_eq!(w.row(&Key::Roster(0)), Some(roster_row(&full)?));
    w.set(Key::Roster(1), &mail_row(1))?;
    let cut = page(w, boss, RosterPage::first())?;
    assert_eq!(cut, Err(Refusal::Busy));
    w.set(Key::Roster(0), &mail_row(1))?;
    let unread = page(w, boss, RosterPage::first())?;
    assert_eq!(unread, Err(Refusal::Busy));
    Ok(())
}

#[test]
fn a_page_shows_each_account_as_an_admin_is_shown_it_alone() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let listed = [
        (acct(ADA)?, "ada"),
        (acct(NOBODY)?, "cut-short"),
        (acct(BOSS)?, "boss"),
    ];
    w.set(Key::Roster(0), &roster_row(&listed)?)?;
    let first = ok(page(w, boss, RosterPage::first())?)?;
    let before = w.rows();
    let mut shown = Vec::new();
    let views: Vec<_> = w.core.views(&first).collect();
    for view in views {
        shown.push(w.drive(view)?.0.into_parts().0);
    }
    let mut alone = Vec::new();
    for (account, _) in &listed {
        let step = w.core.user(boss, account, at(NOW));
        alone.push(w.drive(step)?.0.into_parts().0);
    }
    assert_eq!(shown, alone);
    assert_eq!(shown.get(1), Some(&Err(Refusal::Missing)));
    assert_eq!(w.rows(), before);
    Ok(())
}

fn walked(w: &mut World, page: RosterPage) -> Any<Result<Roster, Refusal>> {
    let step = Core::roster(page, at(NOW));
    Ok(w.drive(step)?.0.into_parts().0)
}

#[test]
fn a_walk_gives_each_account_that_stays_once_while_others_come_and_go() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let staff = [(acct(ADA)?, "ada"), (acct(BOSS)?, "boss")];
    let filler = (100..162).map(|id| Ok((acct(id)?, "x")));
    let mut first = filler.collect::<Any<Vec<_>>>()?;
    first.extend(staff.clone());
    w.set(Key::Roster(0), &roster_row(&first)?)?;
    w.set(Key::Roster(1), &roster_row(&[])?)?;
    let last = [(acct(DEPUTY)?, "deputy"), (acct(200)?, "stays")];
    w.set(Key::Roster(2), &roster_row(&last)?)?;

    let before = w.rows();
    let one = ok(walked(w, RosterPage::first())?)?;
    assert_eq!(w.rows(), before);
    assert_eq!(one, ok(page(w, boss, RosterPage::first())?)?);

    assert_eq!(op("delete")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    assert_eq!(op("delete")?(w, boss, &acct(DEPUTY)?, NOW, None)?, None);
    let behind = invited(w, boss, "behind", "behind", Delivery::Copy)?;
    ok(behind.into_parts().0)?;
    let ahead = invited(w, boss, "ahead", "ahead", Delivery::Copy)?;
    let ahead = ok(ahead.into_parts().0)?.account().clone();

    let two = ok(walked(w, one.next().ok_or("no second page")?)?)?;
    let three = ok(walked(w, two.next().ok_or("no third page")?)?)?;
    assert_eq!(three.next(), None);
    let owned = |(account, name): (AccountId, &str)| (account, name.to_owned());
    let mut want: Vec<_> = first.into_iter().map(owned).collect();
    want.push((ahead, "ahead".to_owned()));
    want.push((acct(200)?, "stays".to_owned()));
    assert_eq!([names(&one), names(&two), names(&three)].concat(), want);

    w.set(Key::Roster(1), &mail_row(1))?;
    for page in [0, 1] {
        assert_eq!(walked(w, RosterPage::new(page))?, Err(Refusal::Busy));
    }
    Ok(())
}

fn regrouped(
    w: &mut World,
    boss: &SessionToken,
    from: &[&str],
    to: &[&str],
) -> Any<Option<Refusal>> {
    let groups = |names: &[&str]| -> Any<Groups> {
        let names = names.iter().map(|name| Group::parse(name));
        Ok(Groups::new(names.collect::<Result<_, _>>()?)?)
    };
    let (from, to) = (groups(from)?, groups(to)?);
    let step = w.core.set_groups(boss, &acct(ADA)?, from, to, at(NOW));
    Ok(w.drive(step)?.0.into_parts().0.err())
}

#[test]
fn a_change_of_groups_gives_back_none_that_was_taken_away_meanwhile() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let both = ["family", "finance"];
    assert_eq!(regrouped(w, boss, &[], &both)?, None);
    assert_eq!(regrouped(w, boss, &both, &["family"])?, None);
    let kept = identity(w, &acct(ADA)?);
    let late = regrouped(w, boss, &both, &["family", "finance", "photos"])?;
    assert_eq!(late, Some(Refusal::Changed));
    assert_eq!(identity(w, &acct(ADA)?), kept);
    assert_eq!(regrouped(w, boss, &both, &["family"])?, None);
    assert_eq!(
        regrouped(w, boss, &["family"], &["photos", "family"])?,
        None
    );
    Ok(())
}

#[test]
fn a_person_changes_the_own_name_without_a_fresh_login_and_nothing_else() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let mut expected = w.rows();
    let mut person = Person::new("ada", 0);
    for full in ["Ada L", "Ada L", "Countess"] {
        let step = w.core.rename(&office.ada, FullName::parse(full)?, at(NOW));
        let (outcome, _) = w.drive(step)?;
        assert_eq!(outcome.verdict(), &Ok(()));
        assert_eq!(outcome.followups().len(), 0);
        if person.full != full {
            person.full = full;
            note(
                &mut expected,
                &acct(ADA)?,
                &[27],
                (Some(ADA), Some(ADA), None),
            )?;
            expected.insert(Key::Identity(acct(ADA)?), person.row()?);
        }
        assert_eq!(w.rows(), expected, "{full}");
    }
    let late = at(OPENED + FRESH_SECS + 1);
    let step = w.core.rename(&office.ada, FullName::parse("Ada")?, late);
    assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
    let step = w.core.subject(&acct(ADA)?, None, late);
    let subject = w.drive(step)?.0.into_parts().0.ok_or("no subject")?;
    assert_eq!(subject.claims().name().as_str(), "Ada");
    assert_eq!(subject.epoch().get(), 5);
    Ok(())
}

#[test]
fn an_admin_changes_a_name_whatever_the_standing_and_brings_nobody_in() -> Check {
    for (standing, end) in [(0, None), (1, None), (2, None), (1, Some(OPENED))] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let mut person = Person {
            standing,
            end,
            ..Person::new("ada", 0)
        };
        w.person(ADA, &person)?;
        let lives = |w: &mut World| -> Any<bool> {
            let step = w.core.visit(&office.ada, at(NOW));
            Ok(matches!(w.drive(step)?.0.verdict(), Visit::Session(_)))
        };
        let before = lives(w)?;
        assert_eq!(op("change_name")?(w, boss, &acct(ADA)?, NOW, None)?, None);
        person.full = "Ada L";
        assert_eq!(identity(w, &acct(ADA)?), Some(person.row()?));
        assert_eq!(lives(w)?, before, "{standing} {end:?}");
        assert_eq!(before, (standing, end) == (1, None));
        let step = w.core.rename(&office.ada, FullName::parse("Eve")?, at(NOW));
        let own = w.drive(step)?.0.into_parts().0;
        assert_eq!(own.err(), (!before).then_some(Refusal::Anonymous));
    }
    Ok(())
}

#[test]
fn of_two_names_at_once_the_later_stands_and_both_are_recorded() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let mut expected = w.rows();
    let step = w
        .core
        .rename(&office.ada, FullName::parse("Countess")?, at(NOW));
    let held = w.held(step)?;
    assert_eq!(op("change_name")?(w, boss, &acct(ADA)?, NOW, None)?, None);
    assert_eq!(w.release(held)?.0.verdict(), &Ok(()));
    note(&mut expected, &acct(ADA)?, &[27], BY_BOSS)?;
    note(
        &mut expected,
        &acct(ADA)?,
        &[27],
        (Some(ADA), Some(ADA), None),
    )?;
    let person = Person {
        full: "Countess",
        ..Person::new("ada", 0)
    };
    expected.insert(Key::Identity(acct(ADA)?), person.row()?);
    assert_eq!(w.rows(), expected);
    Ok(())
}

#[test]
fn an_address_is_one_whatever_its_case() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let asked = invited(w, boss, "grace", "Ada", Delivery::Copy)?;
    assert_eq!(asked.verdict().as_ref().err(), Some(&Refusal::Taken));
    assert_eq!(moved(w, boss, "DEPUTY")?.verdict(), &Err(Refusal::Taken));

    let outcome = moved(w, boss, "Ada")?;
    assert_eq!(outcome.verdict(), &Ok(()));
    let to: Vec<_> = mails(&outcome).into_iter().map(|mail| mail.1).collect();
    assert_eq!(to, ["ada@example.org", "Ada@example.org"]);
    let person = Person {
        email: "Ada",
        epoch: 6,
        proof: 1,
        ..Person::new("ada", 0)
    };
    assert_eq!(identity(w, &acct(ADA)?), Some(person.row()?));
    assert_eq!(w.row(&email_key("ada")), Some(email_row(&acct(ADA)?)?));
    assert_eq!(w.row(&email_key("Ada")), None);
    assert_eq!(w.row(&Key::Loose(acct(ADA)?)), None);

    assert_eq!(moved(w, boss, "Byron")?.verdict(), &Ok(()));
    assert_eq!(w.row(&email_key("ada")), None);
    assert_eq!(w.row(&email_key("byron")), Some(email_row(&acct(ADA)?)?));
    assert_eq!(w.row(&Key::Loose(acct(ADA)?)), None);
    Ok(())
}

#[test]
fn an_admin_sees_an_account_and_its_live_sessions() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    assert_eq!(regrouped(w, boss, &[], &["staff"])?, None);
    let person = Person {
        groups: &["staff"],
        ..Person::new("ada", 0)
    };
    assert_eq!(identity(w, &acct(ADA)?), Some(person.row()?));
    let step = w.core.user(boss, &acct(ADA)?, at(NOW));
    let view = ok(w.drive(step)?.0.into_parts().0)?;
    let step = w.core.overview(&office.ada, at(NOW));
    let own = ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!((view.id(), view.username()), (own.id(), own.username()));
    assert_eq!((view.email(), view.name()), (own.email(), own.name()));
    assert_eq!((view.role(), view.standing()), (own.role(), own.standing()));
    assert_eq!((view.groups(), view.pair()), (own.groups(), own.pair()));
    assert_eq!(view.id(), &acct(ADA)?);
    assert_eq!(view.email_proof(), EmailProof::Verified);
    for key in [
        Key::PasskeysOf(acct(ADA)?),
        Key::Pair(acct(ADA)?),
        Key::Codes(acct(ADA)?),
    ] {
        let store = w.store.clone();
        w.set(key, &mail_row(1))?;
        let step = w.core.user(boss, &acct(ADA)?, at(NOW));
        let verdict = w.drive(step)?.0.into_parts().0;
        assert_eq!(verdict, Err(Refusal::Busy));
        w.store = store;
    }

    let ids = |w: &mut World, boss: &SessionToken, of: u8| -> Any<Result<Vec<String>, Refusal>> {
        let step = w.core.user_sessions(boss, &acct(of)?, at(NOW));
        let listed = w.drive(step)?.0.into_parts().0;
        Ok(listed.map(|all| all.iter().map(|one| one.id().to_string()).collect()))
    };
    let own = ident_base::b64url_encode(&[ADA; 16]);
    assert_eq!(ids(w, boss, ADA)?, Ok(vec![own.clone()]));
    let (login, _) = w.login("ada", PASSWORD, CODE, NOW)?;
    let session = ok(login.into_parts().0)?.context().session().to_string();
    assert_eq!(ids(w, boss, ADA)?, Ok(vec![own.clone(), session.clone()]));
    let step = w.core.logout(&office.ada, at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(ids(w, boss, ADA)?, Ok(vec![session]));

    let mut expected = w.rows();
    assert_eq!(
        op("user_sessions_end")?(w, boss, &acct(ADA)?, NOW, None)?,
        None
    );
    note(&mut expected, &acct(ADA)?, &[5], BY_BOSS)?;
    let person = Person { epoch: 6, ..person };
    expected.insert(Key::Identity(acct(ADA)?), person.row()?);
    losing(&mut expected, &acct(ADA)?)?;
    assert_eq!(w.rows(), expected);
    assert_eq!(ids(w, boss, ADA)?, Ok(Vec::new()));
    w.forget(Key::Sessions(acct(DEPUTY)?))?;
    assert_eq!(ids(w, boss, DEPUTY)?, Ok(Vec::new()));
    Ok(())
}

#[test]
fn an_admin_who_never_enrolled_is_not_one_who_remains() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    assert_eq!(op("disable")?(w, boss, &acct(DEPUTY)?, NOW, None)?, None);
    let account = w.newcomer();
    let step = w.core.invite(
        boss,
        &account,
        invitee("idle", "idle", Role::Admin)?,
        Delivery::Copy,
        at(NOW),
    );
    let idle = ok(w.drive(step)?.0.into_parts().0)?.account().clone();
    for operation in ["disable", "enable"] {
        op(operation)?(w, boss, &idle, NOW, None)?;
    }
    let left = op("disable")?(w, boss, &acct(BOSS)?, NOW, None)?;
    assert_eq!(left, Some(Refusal::LastAdmin));
    Ok(())
}

#[test]
fn a_disabled_account_is_given_no_link() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
    let held = w.held(step)?;
    op("disable")?(w, boss, &acct(ADA)?, NOW, None)?;
    let link = w.release(held)?.0.into_parts().0;
    assert_eq!(link.err(), Some(Refusal::Forbidden));
    assert!(!w.rows().keys().any(|key| matches!(key, Key::Link(..))));
    op("enable")?(w, boss, &acct(ADA)?, NOW, None)?;
    let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
    let link = ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(enrolled(w, &link)?, Cause::AdminLink);
    Ok(())
}

#[test]
fn an_admin_link_completes_a_pending_account() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let made = invited(w, boss, "idle", "idle", Delivery::Copy)?;
    let idle = ok(made.into_parts().0)?.account().clone();
    let step = w.core.admin_link(boss, &idle, at(NOW));
    let link = ok(w.drive(step)?.0.into_parts().0)?;
    let (key, _) = link_key(&link)?;
    let live = |w: &World, now| w.store.contents(at(now)).contains_key(&key);
    assert!(live(w, NOW + INVITE_SECS - 1) && !live(w, NOW + INVITE_SECS));
    let step = w.core.redeem(&link, &w.browser, at(NOW + INVITE_SECS - 1));
    ok(w.drive(step)?.0.into_parts().0)?;
    let open = ok(redeemed(w, &link)?)?;
    assert!(!open.recovers(), "nobody has joined yet");
    ok(w.start(open.token(), PASSWORD, NOW)?.0.into_parts().0)?;
    let done = w.finish(open.token(), CODE, NOW)?;
    assert_eq!(done.followups().len(), 0, "and nothing was recovered");
    let joined = ok(done.into_parts().0)?;
    assert_eq!(joined.before(), None);
    assert_eq!(joined.codes().map(<[_]>::len), Some(10));
    let step = w.core.audit(boss, &idle, AuditCursor::newest(), at(NOW));
    let log = ok(w.drive(step)?.0.into_parts().0)?;
    let events: Vec<_> = log.entries().iter().map(|entry| entry.event()).collect();
    let made = [&AuditEvent::PairSet, &AuditEvent::AdminLinkIssued];
    assert_eq!(events, [&made[..], &[&AuditEvent::Invited]].concat());

    let link = linked(w, boss, &idle)?;
    assert!(ok(redeemed(w, &link)?)?.recovers());
    let step = w.core.subject(&idle, None, at(NOW));
    let subject = w.drive(step)?.0.into_parts().0.ok_or("no subject")?;
    assert_eq!(subject.standing(), Standing::Active);
    Ok(())
}

#[test]
fn a_new_link_of_an_admin_ends_the_one_before_it() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let made = ok(invited(w, boss, "grace", "grace", Delivery::Copy)?
        .into_parts()
        .0)?;
    let grace = made.account();
    let invite = made.link().ok_or("no link")?;
    let half = ok(redeemed(w, invite)?)?;
    ok(w.start(half.token(), PASSWORD, NOW)?.0.into_parts().0)?;

    let second = linked(w, boss, grace)?;
    let before = w.rows();
    assert_eq!(redeemed(w, invite)?.err(), Some(Refusal::Gone));
    let done = w.finish(half.token(), CODE, NOW)?.into_parts().0;
    assert_eq!(done.err(), Some(Refusal::Gone));
    assert_eq!(w.rows(), before);

    let third = linked(w, &office.deputy, grace)?;
    assert_eq!(redeemed(w, &second)?.err(), Some(Refusal::Gone));
    assert_eq!(enrolled(w, &third)?, Cause::Invite);
    for link in [invite, &second, &third] {
        assert_eq!(redeemed(w, link)?.err(), Some(Refusal::Gone));
    }
    Ok(())
}

#[test]
fn of_two_admins_at_once_one_link_is_open() -> Check {
    let mut office = Office::new()?;
    let w = &mut office.w;
    let step = w.core.admin_link(&office.boss, &acct(ADA)?, at(NOW));
    let held = w.held(step)?;
    let other = linked(w, &office.deputy, &acct(ADA)?)?;
    let last = ok(w.release(held)?.0.into_parts().0)?;
    assert_eq!(redeemed(w, &other)?.err(), Some(Refusal::Gone));
    assert_eq!(enrolled(w, &last)?, Cause::AdminLink);
    Ok(())
}

#[test]
fn of_a_completion_and_a_new_link_at_once_the_first_stands() -> Check {
    for finishes in [false, true] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let first = linked(w, boss, &acct(ADA)?)?;
        let half = ok(redeemed(w, &first)?)?;
        ok(w.start(half.token(), PASSWORD, NOW)?.0.into_parts().0)?;
        let code = OtpCode::parse(CODE)?;
        let finish =
            w.core
                .enrol_pair_finish(half.token(), code, Older::Removed, &w.browser, at(NOW));
        let finish = w.held(finish)?;
        let step = w.core.admin_link(boss, &acct(ADA)?, at(NOW));
        let link = w.held(step)?;
        let next = if finishes {
            ok(w.release(finish)?.0.into_parts().0)?;
            ok(w.release(link)?.0.into_parts().0)?
        } else {
            let next = ok(w.release(link)?.0.into_parts().0)?;
            let done = w.release(finish)?.0.into_parts().0;
            assert_eq!(done.err(), Some(Refusal::Gone));
            next
        };
        ok(redeemed(w, &next)?)?;
    }
    Ok(())
}

#[test]
fn an_enrolment_ends_every_link_and_an_admin_link_ends_no_mailed_one() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.recover_by_email(&address("ada")?, at(NOW));
    let (outcome, _) = w.drive(step)?;
    let [Followup::Mail(mail)] = outcome.followups() else {
        return Err("no mail".into());
    };
    let mailed = mail.link().ok_or("no link")?;
    let link = linked(w, boss, &acct(ADA)?)?;
    ok(redeemed(w, mailed)?)?;
    assert_eq!(enrolled(w, mailed)?, Cause::EmailLink);
    for one in [mailed, &link] {
        assert_eq!(redeemed(w, one)?.err(), Some(Refusal::Gone));
    }
    Ok(())
}

fn proved(email: &'static str, proof: u8, epoch: u64) -> Person {
    Person {
        email,
        proof,
        epoch,
        ..Person::new("ada", 0)
    }
}

#[test]
fn an_admin_vouches_for_the_address_they_saw_until_it_changes() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let ada = acct(ADA)?;
    w.person(ADA, &proved("ada", 1, 5))?;
    let vouch = |w: &mut World, to: &str| -> Any<_> {
        let step = w.core.vouch(boss, &ada, address(to)?, at(NOW));
        Ok(w.drive(step)?.0)
    };
    assert_eq!(vouch(w, "byron")?.verdict(), &Err(Refusal::Changed));
    assert_eq!(identity(w, &ada), Some(proved("ada", 1, 5).row()?));
    let outcome = vouch(w, "ada")?;
    assert_eq!(outcome.verdict(), &Ok(()));
    assert_eq!(mails(&outcome), []);
    assert_eq!(identity(w, &ada), Some(proved("ada", 2, 5).row()?));
    let step = w.core.subject(&ada, None, at(NOW));
    let subject = w.drive(step)?.0.into_parts().0.ok_or("no subject")?;
    assert_eq!(subject.claims().email_proof(), EmailProof::Vouched);
    assert!(subject.claims().email_proof().confirmed());
    let step = w.core.visit(&office.ada, at(NOW));
    assert!(matches!(w.drive(step)?.0.verdict(), Visit::Session(_)));
    assert_eq!(moved(w, boss, "lovelace")?.verdict(), &Ok(()));
    assert_eq!(identity(w, &ada), Some(proved("lovelace", 1, 6).row()?));
    Ok(())
}

#[test]
fn an_admin_vouches_for_the_own_address() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let mut own = Person {
        proof: 1,
        ..Person::new("boss", 1)
    };
    w.person(BOSS, &own)?;
    let step = w.core.vouch(boss, &acct(BOSS)?, address("boss")?, at(NOW));
    assert_eq!(w.drive(step)?.0.verdict(), &Ok(()));
    own.proof = 2;
    assert_eq!(identity(w, &acct(BOSS)?), Some(own.row()?));
    Ok(())
}

#[test]
fn a_name_an_address_or_an_end_that_somebody_else_changed_is_not_replaced() -> Check {
    type Set = fn(&World, &SessionToken, &str, &str) -> Any<Step<Result<(), Refusal>>>;
    let name: Set = |w, boss, from, to| {
        let (from, to) = (FullName::parse(from)?, FullName::parse(to)?);
        Ok(w.core.change_name(boss, &acct(ADA)?, from, to, at(NOW)))
    };
    let email: Set = |w, boss, from, to| {
        let (from, to) = (address(from)?, address(to)?);
        Ok(w.core
            .change_email(boss, &acct(ADA)?, from, to, true, at(NOW)))
    };
    let end: Set = |w, boss, from, to| {
        let day = |text: &str| text.parse().ok().map(|days: u64| at(END + days));
        Ok(w.core
            .set_end(boss, &acct(ADA)?, day(from), day(to), at(NOW)))
    };
    for (what, set, [first, theirs, mine]) in [
        ("name", name, ["ada", "Countess", "Ada L"]),
        ("email", email, ["ada", "byron", "lovelace"]),
        ("end", end, ["none", "1", "2"]),
        ("no end", end, ["none", "1", "none"]),
    ] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let mut told = |from: &str, to: &str| -> Any<(Result<(), Refusal>, Rows)> {
            let step = set(w, boss, from, to)?;
            Ok((w.drive(step)?.0.into_parts().0, w.rows()))
        };
        let (done, rows) = told(first, theirs)?;
        assert_eq!(done, Ok(()), "{what}");
        let stale = if mine == first { "2" } else { first };
        assert!(
            told(stale, mine)? == (Err(Refusal::Changed), rows.clone()),
            "{what}"
        );
        assert!(told(stale, theirs)? == (Ok(()), rows), "{what}");
        assert_eq!(told(theirs, mine)?.0, Ok(()), "{what}");
    }
    Ok(())
}

#[test]
fn an_address_is_vouched_for_as_it_is_changed_or_when_it_is_the_same() -> Check {
    for (from, to, events, epoch) in [
        ("ada", "lovelace", &[18, 28][..], 6),
        ("ada", "Ada", &[18, 28], 6),
        ("ada", "ada", &[28], 5),
    ] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        w.person(ADA, &proved(from, 1, 5))?;
        let mut expected = w.rows();
        for _ in 0..2 {
            let (had, new) = (address(from)?, address(to)?);
            let step = w
                .core
                .change_email(boss, &acct(ADA)?, had, new, true, at(NOW));
            assert_eq!(w.drive(step)?.0.verdict(), &Ok(()), "{to}");
        }
        for event in events {
            note(&mut expected, &acct(ADA)?, &[*event], BY_BOSS)?;
        }
        expected.insert(Key::Identity(acct(ADA)?), proved(to, 2, epoch).row()?);
        expected.remove(&email_key("ada"));
        expected.insert(email_key(&to.to_lowercase()), email_row(&acct(ADA)?)?);
        if epoch > 5 {
            losing(&mut expected, &acct(ADA)?)?;
        }
        assert_eq!(w.rows(), expected, "{to}");
    }
    Ok(())
}

#[test]
fn an_invited_address_is_vouched_for_and_a_mailed_link_proves_it_all_the_same() -> Check {
    for (delivery, after) in [
        (Delivery::Copy, EmailProof::Vouched),
        (Delivery::Mail, EmailProof::Verified),
    ] {
        let mut office = Office::new()?;
        let (w, boss) = (&mut office.w, &office.boss);
        let person = invitee("grace.h", "grace", Role::Member)?.vouched();
        let account = w.newcomer();
        let step = (w.core).invite(boss, &account, person, delivery, at(NOW));
        let outcome = w.drive(step)?.0;
        let sent = outcome.followups().iter().find_map(|left| match left {
            Followup::Mail(mail) => mail.link().map(|link| link.display().to_string()),
            _ => None,
        });
        let made = ok(outcome.into_parts().0)?;
        let shown = made.link().map(|link| link.display().to_string());
        let link = LinkToken::parse(&sent.or(shown).ok_or("no link")?)?;
        let proof = |w: &mut World| -> Any<_> {
            let step = w.core.user(boss, made.account(), at(NOW));
            Ok(ok(w.drive(step)?.0.into_parts().0)?.email_proof())
        };
        assert_eq!(proof(w)?, EmailProof::Vouched);
        let step = w
            .core
            .audit(boss, made.account(), AuditCursor::newest(), at(NOW));
        let log = ok(w.drive(step)?.0.into_parts().0)?;
        let events: Vec<_> = log.entries().iter().map(|entry| entry.event()).collect();
        assert_eq!(events, [&AuditEvent::EmailVouched, &AuditEvent::Invited]);
        enrolled(w, &link)?;
        assert_eq!(proof(w)?, after);
    }
    Ok(())
}

fn one(w: &mut World, admin: &SessionToken, who: &AccountId, now: u64) -> Any<AccountView> {
    let step = w.core.user(admin, who, at(now));
    ok(w.drive(step)?.0.into_parts().0)
}

#[test]
fn an_account_is_seen_as_late_as_its_standing_sessions() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let ada = acct(ADA)?;
    let seen = |w: &mut World, now| {
        Ok::<_, Box<dyn std::error::Error>>(one(w, boss, &acct(ADA)?, now)?.seen())
    };
    assert_eq!(seen(w, NOW)?, Some(at(OPENED)));
    ok(w.login("ada", PASSWORD, CODE, NOW)?.0.into_parts().0)?;
    assert_eq!(seen(w, NOW)?, Some(at(NOW)), "the latest of two");
    assert_eq!(op("disable")?(w, boss, &ada, NOW, None)?, None);
    assert_eq!(op("enable")?(w, boss, &ada, NOW, None)?, None);
    assert_eq!(seen(w, NOW)?, None, "an ended session is still listed");
    Ok(())
}

#[test]
fn an_invitation_has_an_end_only_while_it_opens() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let made = ok(invited(w, boss, "grace", "grace", Delivery::Copy)?
        .into_parts()
        .0)?;
    let grace = made.account();
    let until = |w: &mut World, now| {
        Ok::<_, Box<dyn std::error::Error>>(one(w, boss, grace, now)?.invited_until())
    };
    let end = NOW + INVITE_SECS;
    assert_eq!(until(w, NOW)?, Some(at(end)));
    assert_eq!(op("user_sessions_end")?(w, boss, grace, NOW, None)?, None);
    assert_eq!(until(w, NOW)?, None, "the link of an older epoch");
    let link = linked(w, boss, grace)?;
    assert_eq!(until(w, NOW)?, Some(at(end)), "a new link");
    // an admin's login is no longer fresh by then, so the steps that ask for no session
    let ran_out = |w: &mut World, now| {
        let step = Core::roster(RosterPage::first(), at(now));
        let roster = ok(w.drive(step)?.0.into_parts().0)?;
        let mut views: Vec<_> = w.core.views(&roster).collect();
        let last = views.pop().ok_or("no view")?;
        Ok::<_, Box<dyn std::error::Error>>(ok(w.drive(last)?.0.into_parts().0)?.invited_until())
    };
    assert_eq!(ran_out(w, end - 1)?, Some(at(end)));
    assert_eq!(ran_out(w, end)?, None);
    enrolled(w, &link)?;
    assert_eq!(until(w, NOW)?, None, "joined");
    Ok(())
}

#[test]
fn a_password_held_by_wrong_tries_says_until_when() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let ada = acct(ADA)?;
    for tried in 0..=THROTTLE_FREE {
        assert_eq!(one(w, boss, &ada, NOW)?.locked_until(), None, "{tried}");
        drop(w.login("ada", "a wrong password", CODE, NOW)?);
    }
    let until = NOW + THROTTLE_FIRST_SECS;
    assert_eq!(one(w, boss, &ada, NOW)?.locked_until(), Some(at(until)));
    assert_eq!(one(w, boss, &ada, until)?.locked_until(), None);
    Ok(())
}

#[test]
fn a_mailed_link_is_a_new_invitation() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let made = ok(invited(w, boss, "grace", "grace", Delivery::Copy)?
        .into_parts()
        .0)?;
    let grace = made.account();
    let first = made.link().ok_or("no link")?;
    let step = w.core.mail_link(boss, grace, at(NOW));
    let (outcome, _) = w.drive(step)?;
    assert_eq!(outcome.verdict(), &Ok(()));
    let to = "grace@example.org".to_owned();
    assert_eq!(
        mails(&outcome),
        [(MailTemplate::Invite, to, grace.clone(), true)]
    );
    assert_eq!(w.row(&DAY), Some(mail_row(1)));
    let [Followup::Mail(mail)] = outcome.followups() else {
        return Err("no mail".into());
    };
    assert_eq!(redeemed(w, first)?.err(), Some(Refusal::Gone));
    assert_eq!(enrolled(w, mail.link().ok_or("no link")?)?, Cause::Invite);
    let proof = one(w, boss, grace, NOW)?.email_proof();
    assert_eq!(proof, EmailProof::Verified, "the link came by mail");
    Ok(())
}

#[test]
fn only_an_account_that_has_not_joined_is_invited_again_and_within_the_day() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let step = w.core.mail_link(boss, &acct(ADA)?, at(NOW));
    let (joined, _) = w.drive(step)?;
    assert_eq!(joined.verdict(), &Err(Refusal::Forbidden));
    assert_eq!(joined.followups().len(), 0);

    let made = invited(w, boss, "grace", "grace", Delivery::Copy)?;
    let grace = ok(made.into_parts().0)?.account().clone();
    w.set(DAY, &mail_row(MAIL_PER_DAY))?;
    let before = w.row(&Key::AdminLink(grace.clone()));
    let step = w.core.mail_link(boss, &grace, at(NOW));
    let (full, _) = w.drive(step)?;
    assert_eq!(full.verdict(), &Err(Refusal::Full));
    assert_eq!(full.signals(), [Signal::MailCapped]);
    assert_eq!(w.row(&Key::AdminLink(grace)), before);
    Ok(())
}

#[test]
fn an_admin_ends_one_session_and_the_others_stay() -> Check {
    let mut office = Office::new()?;
    let (w, boss) = (&mut office.w, &office.boss);
    let ada = acct(ADA)?;
    ok(w.login("ada", PASSWORD, CODE, NOW)?.0.into_parts().0)?;
    let step = w.core.user_sessions(boss, &ada, at(NOW));
    let before = ok(w.drive(step)?.0.into_parts().0)?;
    let [first, second] = before.as_slice() else {
        return Err("not two".into());
    };
    let step = w.core.user_session_end(boss, &ada, first.id(), at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    let step = w.core.visit(&office.ada, at(NOW));
    assert!(matches!(w.drive(step)?.0.verdict(), Visit::Anonymous));
    let step = w.core.user_sessions(boss, &ada, at(NOW));
    let left = ok(w.drive(step)?.0.into_parts().0)?;
    assert_eq!(left, from_ref(second));

    let step = w.core.user_session_end(boss, &ada, first.id(), at(NOW));
    let again = w.drive(step)?.0.into_parts().0;
    assert_eq!(again, Err(Refusal::Missing));
    let step = w.core.audit(boss, &ada, AuditCursor::newest(), at(NOW));
    let log = ok(w.drive(step)?.0.into_parts().0)?;
    let newest = log.entries().first().ok_or("no entry")?;
    assert_eq!(newest.event(), &AuditEvent::SessionRevoked);
    assert_eq!(newest.actor(), Some(&acct(BOSS)?));
    Ok(())
}
