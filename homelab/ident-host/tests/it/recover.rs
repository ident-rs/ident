use crate::common;

use common::enrol::{FINISH, Jar, challenged, finish_of};
use common::member::{BY_CODE, BY_EMAIL, Member, code_body, email_body, mail_of, run_later};
use common::passkey::{Authenticator, run, twin};
use common::setup::{OWN, post};
use common::site::json;
use common::{
    Check, Mem, Script, address, bare, block_on, browser_line, ok, pages, problem, provider, shape,
};
use http::header::SET_COOKIE;
use ident_accounts::{BrowserToken, ENROL_COOKIE, Identifier, MailTemplate};
use ident_factor::RecoveryCode;
use ident_host::{Counter, Deployment, Object, ProviderKey, RpcError, serve};
use ident_testkit::seeded;

const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const REJECTED: &str = r#"{"type":"https://ident.rs/problem/rejected","title":"The request was rejected","status":400}"#;

#[test]
fn a_recovery_code_opens_an_enrolment_and_no_session() -> Check {
    for (who, known) in [("bob", true), ("bob@example.org", false)] {
        let mut member = Member::new()?;
        let code = member.codes.first().ok_or("no code")?.clone();
        let mut jar = if known {
            member.jar.clone()
        } else {
            Jar::default()
        };
        let oracle = twin(member.mem());
        let mut e = seeded(760);
        let browser = if known {
            jar.browser()?
        } else {
            BrowserToken::generate(&mut e)
        };
        let step = member.site.rig.core.recover_with_code(
            &ok(Identifier::parse(who))?,
            ok(RecoveryCode::parse(&code))?,
            &browser,
            oracle.clock(),
        );
        let enrolment = ok(run(&oracle, step, &mut e)?)?;
        let mut want = json(r#"{"username":"bob","recovery":true}"#.to_owned());
        let line = format!(
            "__Host-ident-enrol={}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=900",
            enrolment.token().display()
        );
        want.1.push(("set-cookie".to_owned(), line.into_bytes()));
        if !known {
            let line = browser_line(&browser);
            want.1.push(("set-cookie".to_owned(), line.into_bytes()));
        }
        let got = jar.send(&member.site.rig, BY_CODE, &code_body(who, &code), 760)?;
        assert_eq!(shape(&got), want, "{who}");
        let home = Object::Account(member.account.clone());
        assert!(member.mem().core_contents(&home) == oracle.core_contents(&home));

        let device = Authenticator::named(b"the-new-credential");
        let made = device.register(&challenged(&member.site.rig, &mut jar, 761)?);
        let got = jar.send(&member.site.rig, FINISH, &finish_of("Key", &made), 762)?;
        assert_eq!(got.status().as_u16(), 200, "{who}");
        let mails = mail_of(member.mem())?;
        let to = "bob@example.org".to_owned();
        let (id, name) = (member.account.to_string(), "bob".to_owned());
        let notice = (MailTemplate::Notice, to, id, name, None);
        assert_eq!(mails, [notice], "{who}");

        let again = code_body(who, &code);
        let got = member.jar.send(&member.site.rig, BY_CODE, &again, 763)?;
        assert_eq!(shape(&got), problem(400, REJECTED), "{who}: spent");
    }
    Ok(())
}

#[test]
fn a_recovery_is_answered_and_mailed_though_no_reservation_can_be_deleted() -> Check {
    let mut last: usize = 0;
    for failing in [None, Some(2), Some(1)] {
        let member = Member::new()?;
        let (rig, mut jar) = (&member.site.rig, Jar::default());
        let code = member.codes.first().ok_or("no code")?;
        jar.send(rig, BY_CODE, &code_body("bob", code), 780)?;
        let device = Authenticator::named(b"the-new-credential");
        let made = device.register(&challenged(rig, &mut jar, 781)?);
        rig.mem.forget();
        let nth = failing.map(|back| last.saturating_sub(back));
        if let Some(nth) = nth {
            rig.mem.script(nth, Script::Fail(RpcError::Store));
        }
        let got = jar.send(rig, FINISH, &finish_of("Key", &made), 782)?;
        let mut calls = rig.mem.calls();
        let note = [(Object::Provider, "load"), (Object::Provider, "apply")];
        assert_eq!(calls.split_off(calls.len().saturating_sub(2)), note);
        if failing.is_none() {
            let home = Object::Account(member.account.clone());
            let of = |object: &Object| [(object.clone(), "load"), (object.clone(), "apply")];
            let mut want = vec![(home.clone(), "load")];
            want.extend(note);
            want.extend([(home.clone(), "load"), (home.clone(), "load")]);
            want.extend(of(&Object::Passkeys));
            want.extend(of(&Object::Directory));
            want.push((home, "apply"));
            want.extend(of(&Object::Passkeys));
            assert_eq!(calls, want);
        }
        last = nth.map_or(calls.len(), |_| last);
        let kind = if failing == Some(2) { "load" } else { "apply" };
        assert_eq!(calls.last(), Some(&(Object::Passkeys, kind)), "{failing:?}");
        assert_eq!(
            calls.len(),
            nth.map_or(last, |nth| nth.saturating_add(3)),
            "{failing:?}"
        );
        assert_eq!(got.status().as_u16(), 200, "{failing:?}");
        let text = ok(String::from_utf8(got.body().clone()))?;
        assert!(text.starts_with(r#"{"codes":[""#), "{failing:?}: {text}");
        let mails = mail_of(member.mem())?;
        let kinds: Vec<MailTemplate> = mails.iter().map(|mail| mail.0).collect();
        assert_eq!(kinds, [MailTemplate::Notice], "{failing:?}");
    }
    Ok(())
}

#[test]
fn a_code_that_opens_nothing_is_rejected_in_one_answer() -> Check {
    let member = Member::new()?;
    let code = member.codes.first().ok_or("no code")?;
    let first = code.chars().next().ok_or("an empty code")?;
    let other = code.chars().find(|c| c.is_alphanumeric() && *c != first);
    let wrong = code.replacen(first, &other.ok_or("one letter")?.to_string(), 1);
    ok(RecoveryCode::parse(&wrong))?;
    let ask = |who: &str, code: &str, seed: u64| {
        let got = Jar::default().send(&member.site.rig, BY_CODE, &code_body(who, code), seed)?;
        Ok::<_, String>(shape(&got))
    };
    assert_eq!(ask("bob", &wrong, 770)?, problem(400, REJECTED));
    assert_eq!(ask("eve", code, 771)?, problem(400, REJECTED));
    member.disable(772)?;
    assert_eq!(ask("bob", code, 773)?, problem(400, REJECTED));

    member.mem().forget();
    member.mem().script(0, Script::Fail(RpcError::Transport));
    assert_eq!(ask("bob", code, 774)?, bare(503));
    Ok(())
}

#[test]
fn a_recovery_that_is_not_read_reaches_no_object() -> Check {
    let member = Member::new()?;
    let (mem, core) = (member.mem(), &member.site.rig.core);
    let code = member.codes.first().ok_or("no code")?;
    let draws = mem.draws.get();
    let good = code_body("bob", code);
    let more = good.replace('}', r#","session":true}"#);
    for body in [
        "",
        "{}",
        "[]",
        &format!("[{good}]"),
        &more,
        &code_body("", code),
    ] {
        let got = common::setup::served(mem, core, post(BY_CODE, body.as_bytes(), &[])?)?;
        assert_eq!(shape(&got), problem(400, MALFORMED), "{body}");
    }
    let unread = code_body("bob", "x");
    let got = common::setup::served(mem, core, post(BY_CODE, unread.as_bytes(), &[])?)?;
    assert_eq!(shape(&got), problem(400, MALFORMED));
    let good = email_body("bob@example.org");
    let more = good.replace('}', r#","to":"eve@example.org"}"#);
    for body in [
        "",
        "{}",
        "[]",
        &format!("[{good}]"),
        &more,
        &email_body("bob"),
    ] {
        let got = common::setup::served(mem, core, post(BY_EMAIL, body.as_bytes(), &[])?)?;
        assert_eq!(shape(&got), problem(400, MALFORMED), "{body}");
    }
    assert_eq!(mem.later.borrow().len(), 0);
    assert_eq!(mem.calls(), Vec::new());
    assert_eq!(mem.draws.get(), draws);
    Ok(())
}

#[test]
fn a_recovery_mail_that_is_not_queued_is_lost_and_counted() -> Check {
    assert_eq!(Counter::FollowupUnqueued.name(), "followup-unqueued");
    assert_eq!(Counter::FollowupUndecided.name(), "followup-undecided");
    let healthy = Member::new()?;
    let want = shape(&healthy.ask("bob@example.org", 780)?);
    run_later(healthy.mem())?;
    let home = Object::Account(healthy.account.clone());

    let member = Member::new()?;
    let mem = member.mem();
    mem.post.takes.set(false);
    mem.counted.take();
    let got = member.ask("bob@example.org", 780)?;
    let known = mem.counted.take();
    assert_eq!(shape(&got), want);
    assert_eq!(run_later(mem)?, 1);
    assert_eq!(mem.counted.take(), [Counter::FollowupUnqueued]);
    assert_eq!(mem.post.sent.borrow().len(), 1, "tried once");
    assert!(mem.core_contents(&home) == healthy.mem().core_contents(&home));
    assert_eq!(known, [Counter::LimitUnknown]);

    assert_eq!(shape(&member.ask("eve@example.org", 781)?), want);
    mem.counted.take();
    assert_eq!(run_later(mem)?, 1);
    assert_eq!(mem.counted.take(), []);

    let member = Member::new()?;
    let mem = member.mem();
    mem.post.hold(&[]);
    assert_eq!(shape(&member.ask("bob@example.org", 780)?), want);
    mem.counted.take();
    assert_eq!(run_later(mem)?, 1);
    assert_eq!(mem.counted.take(), [Counter::FollowupUnqueued], "unsealed");
    assert_eq!(mem.post.sent.borrow().len(), 0);
    assert!(mem.core_contents(&home) == healthy.mem().core_contents(&home));

    let steps = healthy.mem().calls().len();
    assert_eq!(steps, 7);
    for (who, failing) in (0..steps)
        .map(|nth| ("bob@example.org", nth))
        .chain([("eve@example.org", 0)])
    {
        let member = Member::new()?;
        let mem = member.mem();
        mem.script(failing, Script::Fail(RpcError::Transport));
        let got = member.ask(who, 782)?;
        assert_eq!(shape(&got), want);
        assert_eq!(got.headers().get(SET_COOKIE), None, "no {ENROL_COOKIE}");
        mem.counted.take();
        assert_eq!(run_later(mem)?, 1);
        let counted = mem.counted.take();
        assert_eq!(counted, [Counter::FollowupUndecided], "{who}: {failing}");
        assert_eq!(mem.post.sent.borrow().len(), 0);
    }
    Ok(())
}

#[test]
fn a_mail_counted_meanwhile_is_counted_beside_this_one() -> Check {
    let day = |mem: &Mem| {
        let mut rows = mem.store.borrow().contents(mem.clock());
        rows.retain(|key, _| matches!(key, ProviderKey::Core(_)));
        rows
    };
    let other = Member::new()?;
    other.ask("bob@example.org", 790)?;
    run_later(other.mem())?;
    let first = other.mem().store.borrow().clone();
    let one = day(other.mem());
    assert_eq!(one.len(), 1);
    other.ask("bob@example.org", 791)?;
    run_later(other.mem())?;
    let two = day(other.mem());
    assert!(one != two);

    let member = Member::new()?;
    let mem = member.mem();
    let meanwhile = Script::Hook(Box::new(move |store| {
        *store = first;
        Ok(())
    }));
    mem.script(4, meanwhile);
    member.ask("bob@example.org", 792)?;
    assert_eq!(run_later(mem)?, 1);
    assert_eq!(mem.calls().get(4), Some(&(Object::Provider, "apply")));
    assert!(day(mem) == two);
    assert_eq!(mail_of(mem)?.len(), 1);
    Ok(())
}

#[test]
fn a_deployment_without_mail_takes_no_recovery_and_no_invitation_by_mail() -> Check {
    let member = Member::new()?;
    let mem = member.mem();
    let deployment = Deployment::new(address(OWN)?, provider()?.lifetimes(), pages::bundle()?);
    let deployment = deployment.without_mail();
    let home = Object::Account(member.account.clone());
    let before = mem.core_contents(&home);
    for body in [email_body("bob@example.org"), email_body("eve@example.org")] {
        let request = post(BY_EMAIL, body.as_bytes(), &[])?;
        let got = block_on(serve(mem, &member.site.rig.core, &deployment, request))?;
        assert_eq!(got.status().as_u16(), 404, "{body}");
    }
    assert_eq!(run_later(mem)?, 0);
    let invite = |delivery| -> Result<_, String> {
        let body = format!(
            r#"{{"username":"eve","email":"eve@example.org","name":"Eve","role":"member","groups":[],"delivery":"{delivery}"}}"#
        );
        let cookies = member.site.cookies(&member.site.first);
        let request = post("/api/v1/admin/users", body.as_bytes(), &cookies)?;
        let got = block_on(serve(mem, &member.site.rig.core, &deployment, request))?;
        Ok((got.status().as_u16(), got.into_body()))
    };
    assert_eq!(invite("mail")?, (400, MALFORMED.as_bytes().to_vec()));
    assert_eq!(mem.calls(), Vec::new());
    assert!(mem.core_contents(&home) == before);
    assert_eq!(invite("copy")?.0, 200, "nothing of the refused one is left");
    Ok(())
}
