use ident_accounts::{
    BrowserToken, Followup, Key, LoggedIn, MAX_BROWSERS, MailTemplate, NEW_BROWSER_MAIL_PER_DAY,
    PairForm,
};
use ident_base::b64url_encode;

use crate::world;

use world::{
    Any, CODE, Check, NOW, PASSWORD, World, at, identity_row, ok, peppered, phc, step_row,
};

const RECOVERY_CODE: u8 = 2;
/// RFC 6238 appendix B: a later time and its code.
const LATER: (u64, &str) = (1_234_567_890, "005924");

fn browser(n: u8) -> Any<BrowserToken> {
    Ok(BrowserToken::parse(&b64url_encode(&[n; 32]))?)
}

fn paired() -> Any<World> {
    World::paired(peppered(&[1])?, &phc(&[0x11; 16]))
}

fn login_at(w: &mut World, n: u8, (now, code): (u64, &str)) -> Any<(LoggedIn, bool)> {
    w.set(w.step_key(), &step_row(1))?;
    let form = PairForm::new("ada", PASSWORD, code)?;
    let step = w.core.login_pair(&form, &browser(n)?, None, at(now));
    let (login, followups, _) = w.drive(step)?.0.into_parts();
    let told = match followups.as_slice() {
        [] => false,
        [Followup::Mail(mail)] => {
            assert_eq!(mail.template(), MailTemplate::NewBrowser);
            assert_eq!(mail.to().as_str(), "ada@example.org");
            assert_eq!(mail.account(), &w.account);
            assert_eq!(mail.username().as_str(), "ada");
            assert!(mail.link().is_none());
            true
        }
        _ => return Err("other followups".into()),
    };
    Ok((ok(login)?, told))
}

fn told(w: &mut World, n: u8) -> Any<bool> {
    Ok(login_at(w, n, (NOW, CODE))?.1)
}

#[test]
fn a_login_is_told_of_the_first_time_in_a_browser_and_never_on_an_old_account() -> Check {
    let mut w = paired()?;
    let mut unverified = identity_row(1, 5);
    *unverified.last_mut().ok_or("no proof")? = 1;
    w.set(Key::Identity(w.account.clone()), &unverified)?;
    for (n, new) in [
        (20, false),
        (20, false),
        (21, true),
        (21, false),
        (20, false),
    ] {
        assert_eq!(told(&mut w, n)?, new, "{n}");
    }
    for (key, row) in w.rows() {
        assert!(!row.windows(32).any(|part| part == [21; 32]), "{key:?}");
    }
    Ok(())
}

#[test]
fn an_account_has_five_such_mails_a_day_and_an_untold_browser_stays_new() -> Check {
    let mut w = paired()?;
    assert!(!told(&mut w, 20)?);
    for n in 0..5 {
        assert!(told(&mut w, 30 + n)?);
    }
    assert_eq!(NEW_BROWSER_MAIL_PER_DAY, 5);
    assert!(!told(&mut w, 40)?);
    assert!(login_at(&mut w, 40, LATER)?.1);
    assert!(!login_at(&mut w, 40, LATER)?.1);
    Ok(())
}

#[test]
fn the_browser_used_longest_ago_makes_room() -> Check {
    let mut w = paired()?;
    assert_eq!(MAX_BROWSERS, 32);
    let key = Key::Browsers(w.account.clone());
    let known =
        (100..132_u8).map(|n| Ok([browser(n)?.binding().digest().as_bytes(), &[0][..]].concat()));
    let known = known.collect::<Any<Vec<_>>>()?.concat();
    let head = [&[1, 23][..], &5_u64.to_be_bytes(), &[0; 8], &[32]].concat();
    w.set(key, &[head, known].concat())?;
    for (n, new) in [(100, false), (20, true), (100, false), (101, true)] {
        assert_eq!(told(&mut w, n)?, new, "{n}");
    }
    Ok(())
}

#[test]
fn ending_a_session_forgets_its_browser_and_ending_all_forgets_every_one() -> Check {
    let mut w = paired()?;
    let (own, _) = login_at(&mut w, 20, (NOW, CODE))?;
    let (other, _) = login_at(&mut w, 21, (NOW, CODE))?;
    let step = w
        .core
        .session_revoke(own.token(), other.context().session(), at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert!(!told(&mut w, 20)?);
    let (last, new) = login_at(&mut w, 21, (NOW, CODE))?;
    assert!(new);

    let step = w.core.logout(last.token(), at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert!(!told(&mut w, 21)?, "a logout forgets none");

    let step = w.core.sessions_end(own.token(), at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert!(told(&mut w, 20)?);
    assert!(told(&mut w, 21)?);
    Ok(())
}

#[test]
fn a_recovery_leaves_its_own_browser_known_alone_and_a_sessions_enrolment_adds_none() -> Check {
    let mut w = paired()?;
    assert!(!told(&mut w, 20)?);
    w.browser = browser(22)?;
    let enrol = w.enrolment(50, RECOVERY_CODE, None)?;
    ok(w.start(&enrol, PASSWORD, NOW)?.0.into_parts().0)?;
    ok(w.finish(&enrol, CODE, NOW)?.into_parts().0)?;
    assert!(!told(&mut w, 22)?);
    assert!(told(&mut w, 20)?);

    let (own, _) = login_at(&mut w, 22, (NOW, CODE))?;
    w.browser = browser(23)?;
    let step = w.core.enrol_open(own.token(), &w.browser, at(NOW));
    let open = ok(w.drive(step)?.0.into_parts().0)?;
    ok(w.start(open.token(), PASSWORD, NOW)?.0.into_parts().0)?;
    w.forget(w.step_key())?;
    ok(w.finish(open.token(), CODE, NOW)?.into_parts().0)?;
    assert!(told(&mut w, 23)?);
    Ok(())
}

#[test]
fn a_step_up_is_not_told_of_and_adds_no_browser() -> Check {
    let mut w = paired()?;
    let (own, _) = login_at(&mut w, 20, (NOW, CODE))?;
    let key = Key::Browsers(w.account.clone());
    let before = w.row(&key);
    w.set(w.step_key(), &step_row(1))?;
    let (up, followups, _) = w.step_up(own.token(), "ada", CODE)?.0.into_parts();
    ok(up)?;
    assert_eq!(followups.len(), 0);
    assert_eq!(w.row(&key), before);
    Ok(())
}

#[test]
fn ending_an_earlier_session_of_a_browser_forgets_it_too() -> Check {
    let mut w = paired()?;
    let (own, _) = login_at(&mut w, 20, (NOW, CODE))?;
    let (first, _) = login_at(&mut w, 21, (NOW, CODE))?;
    assert!(!told(&mut w, 21)?);
    let step = w
        .core
        .session_revoke(own.token(), first.context().session(), at(NOW));
    ok(w.drive(step)?.0.into_parts().0)?;
    assert!(told(&mut w, 21)?);
    Ok(())
}

fn unpaired(w: &mut World, own: &LoggedIn) -> Check {
    let passkeys = [&[1, 6, 1, 0, 1, 7, 0, 1][..], b"k", &[0; 8]].concat();
    w.set(Key::PasskeysOf(w.account.clone()), &passkeys)?;
    let key = Key::Pair(w.account.clone());
    let pair = w.row(&key).ok_or("no pair")?;
    let step = w.core.pair_remove(own.token(), at(NOW));
    let (removed, followups, _) = w.drive(step)?.0.into_parts();
    ok(removed)?;
    assert_eq!(followups.len(), 0);
    w.set(key, &pair)
}

#[test]
fn removing_the_pair_forgets_the_browsers_of_the_sessions_it_ends() -> Check {
    let mut w = paired()?;
    let (own, _) = login_at(&mut w, 20, (NOW, CODE))?;
    assert!(told(&mut w, 21)?);
    unpaired(&mut w, &own)?;
    assert_eq!(w.sessions(), 1);
    assert!(!told(&mut w, 20)?, "the browser that asked");
    assert!(told(&mut w, 21)?);
    Ok(())
}

fn broken(garbled: bool) -> Any<(World, LoggedIn)> {
    let mut w = paired()?;
    let (own, _) = login_at(&mut w, 20, (NOW, CODE))?;
    let key = Key::Browsers(w.account.clone());
    if garbled {
        w.garble(key)?;
    } else {
        w.set(key, &step_row(1))?;
    }
    Ok((w, own))
}

#[test]
fn a_login_replaces_a_row_that_cannot_be_read_and_is_told_once_that_day() -> Check {
    for garbled in [true, false] {
        let (mut w, _) = broken(garbled)?;
        for (n, new) in [(20, true), (20, false), (30, false), (31, false)] {
            assert_eq!(told(&mut w, n)?, new, "{garbled} {n}");
        }
        assert!(login_at(&mut w, 30, LATER)?.1, "{garbled}");
    }
    Ok(())
}

#[test]
fn a_row_that_cannot_be_read_stops_no_end_of_a_session_and_is_left() -> Check {
    for garbled in [true, false] {
        let (mut w, own) = broken(garbled)?;
        let key = Key::Browsers(w.account.clone());
        let before = w.row(&key);
        let step = w
            .core
            .session_revoke(own.token(), own.context().session(), at(NOW));
        ok(w.drive(step)?.0.into_parts().0)?;
        assert_eq!(w.sessions(), 0);
        assert_eq!(w.row(&key), before);
        assert!(told(&mut w, 20)?);
    }
    Ok(())
}

#[test]
fn a_row_that_cannot_be_read_stops_no_removal_and_is_left() -> Check {
    for garbled in [true, false] {
        let mut w = paired()?;
        let (own, _) = login_at(&mut w, 20, (NOW, CODE))?;
        login_at(&mut w, 21, (NOW, CODE))?;
        let key = Key::Browsers(w.account.clone());
        if garbled {
            w.garble(key.clone())?;
        } else {
            w.set(key.clone(), &step_row(1))?;
        }
        let before = w.row(&key);
        unpaired(&mut w, &own)?;
        assert_eq!(w.sessions(), 1);
        assert_eq!(w.row(&key), before);
    }
    Ok(())
}

#[test]
fn a_row_that_cannot_be_read_stops_no_enrolment() -> Check {
    for garbled in [true, false] {
        let (mut w, _) = broken(garbled)?;
        w.browser = browser(22)?;
        let enrol = w.enrolment(50, RECOVERY_CODE, None)?;
        ok(w.start(&enrol, PASSWORD, NOW)?.0.into_parts().0)?;
        ok(w.finish(&enrol, CODE, NOW)?.into_parts().0)?;
        for (n, new) in [(22, false), (20, false)] {
            assert_eq!(told(&mut w, n)?, new, "{garbled} {n}");
        }
        assert!(login_at(&mut w, 20, LATER)?.1);

        let (mut w, own) = broken(garbled)?;
        let key = Key::Browsers(w.account.clone());
        let before = w.row(&key);
        w.browser = browser(23)?;
        let step = w.core.enrol_open(own.token(), &w.browser, at(NOW));
        let open = ok(w.drive(step)?.0.into_parts().0)?;
        ok(w.start(open.token(), PASSWORD, NOW)?.0.into_parts().0)?;
        w.forget(w.step_key())?;
        ok(w.finish(open.token(), CODE, NOW)?.into_parts().0)?;
        assert_eq!(w.row(&key), before, "a session's enrolment leaves it");
        assert!(told(&mut w, 23)?);
    }
    Ok(())
}
