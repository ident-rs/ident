use crate::common;

use common::passkey::{Authenticator, login};
use common::site::json;
use common::{Check, Script, Shape, T0, at, bare, ok, problem};
use ident_accounts::FRESH_SECS;
use ident_base::{Effect, Slot, Store as _, b64url_decode, b64url_encode};
use ident_host::{LastBackup, Object, ProviderKey, Route, RpcError};
use ident_testkit::seeded;
use serde::Deserialize;

use crate::services::{Home, LONE, WIKI};

const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const FORBIDDEN: &str =
    r#"{"type":"https://ident.rs/problem/forbidden","title":"Not allowed","status":403}"#;
const STEP_UP: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Confirm your sign-in to continue","status":403}"#;
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const MISSING: &str =
    r#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;
const FULL: &str =
    r#"{"type":"https://ident.rs/problem/full","title":"The limit is reached","status":409}"#;
const NOBODY: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const HELLO: &str = r#"{"to":"everybody","text":"Hello"}"#;

#[derive(Deserialize)]
struct Sent {
    id: String,
}

#[derive(Deserialize)]
struct Page {
    #[serde(default)]
    reminders: Vec<Reminder>,
}

#[derive(Deserialize)]
struct Reminder {
    kind: String,
    #[serde(default)]
    text: String,
}

fn send(home: &Home, body: &str) -> Result<String, String> {
    let got = home.admin(Route::MessageSend, "", body)?;
    let Sent { id } = ok(serde_json::from_slice(&got.2))?;
    assert_eq!(got, json(format!(r#"{{"id":"{id}"}}"#)));
    Ok(id)
}

fn to(home: &Home, to: &str, text: &str) -> Result<String, String> {
    send(home, &format!(r#"{{"to":{to},"text":"{text}"}}"#))
}

fn page(home: &Home, who: &[String]) -> Result<Vec<Reminder>, String> {
    let got = home.ask(who, Route::Services, "", "")?;
    assert_eq!(got.0, 200);
    let page: Page = ok(serde_json::from_slice(&got.2))?;
    Ok(page.reminders)
}

fn texts(home: &Home, who: &[String]) -> Result<Vec<String>, String> {
    let all = page(home, who)?.into_iter();
    let messages = all.filter(|one| one.kind == "message");
    Ok(messages.map(|one| one.text).collect())
}

fn kinds(home: &Home, who: &[String]) -> Result<Vec<String>, String> {
    Ok(page(home, who)?.into_iter().map(|one| one.kind).collect())
}

fn list(home: &Home) -> Result<String, String> {
    let got = home.admin(Route::Messages, "", "")?;
    assert_eq!(got.0, 200);
    ok(String::from_utf8(got.2))
}

fn dismiss(home: &Home, who: &[String], id: &str) -> Result<Shape, String> {
    home.ask(who, Route::ReminderDismiss, id, "")
}

fn take_back(home: &Home, id: &str) -> Result<Shape, String> {
    home.admin(Route::MessageRemove, id, "")
}

fn put(store: &mut common::Object0, seed: u64, key: &ProviderKey, row: Option<Vec<u8>>) -> Check {
    let (now, mut e) = (at(T0), seeded(seed));
    let rows = ok(store.load(std::slice::from_ref(key), now))?;
    let effect = match (rows.get(key), row) {
        (Some(Slot::Row(seen)), Some(row)) => Effect::updated(&mut e, key.clone(), seen, row, None),
        (_, Some(row)) => Effect::created(&mut e, key.clone(), row, None),
        (_, None) => Effect::consumed(&mut e, key.clone()),
    };
    ok(ok(store.apply(&effect, now))?).map(|_| ())
}

fn with_dismissal(row: &[u8], who: [u8; 16]) -> Result<Vec<u8>, String> {
    let ([format, _, count], rest) = row.split_first_chunk().ok_or("a short row")?;
    Ok([&[*format, 0, count + 1], &who[..], rest].concat())
}

#[test]
fn only_an_admin_with_a_fresh_login_reaches_the_messages() -> Check {
    let home = Home::new()?;
    let id = send(&home, HELLO)?;
    let mem = home.member.mem();
    let own = home.member.site.home();
    let bob = Object::Account(home.member.account.clone());
    let (rows, log) = (home.rows(), mem.core_contents(&own));
    for (route, body) in [
        (Route::Messages, ""),
        (Route::MessageSend, HELLO),
        (Route::MessageRemove, ""),
    ] {
        let got = home.ask(&home.bob, route, &id, body)?;
        assert_eq!(got, problem(403, FORBIDDEN), "{route:?}");
        assert_eq!(mem.calls(), [(bob.clone(), "load")]);
        let got = home.ask(&[], route, &id, body)?;
        assert_eq!(got, problem(403, ANONYMOUS), "{route:?}");
        assert_eq!(mem.calls(), []);
        let now = mem.now.replace(T0 + FRESH_SECS + 1);
        let got = home.admin(route, &id, body)?;
        mem.now.set(now);
        assert_eq!(got, problem(403, STEP_UP), "{route:?}");
        assert_eq!(mem.calls(), [(own.clone(), "load")]);
    }
    assert_eq!(dismiss(&home, &[], &id)?, problem(403, ANONYMOUS));
    assert_eq!(mem.calls(), []);
    assert!(home.rows() == rows);
    assert!(mem.core_contents(&own) == log);
    Ok(())
}

#[test]
fn a_message_outside_its_bounds_reaches_no_object() -> Check {
    let home = Home::new()?;
    let now = home.member.mem().now.get();
    let text = |text: &str| format!(r#"{{"to":"everybody","text":"{text}"}}"#);
    let until = |until: &str| format!(r#"{{"to":"everybody","text":"x","until":{until}}}"#);
    let group = |name: &str| format!(r#"{{"to":{{"group":"{name}"}},"text":"x"}}"#);
    let several = |groups: &[String], people: &[String]| {
        format!(r#"{{"to":{{"several":{{"groups":{groups:?},"people":{people:?}}}}},"text":"x"}}"#)
    };
    let (staff, nobody) = (["staff".to_owned()], [NOBODY.to_owned()]);
    let many = |count: u8| (0..count).map(|n| b64url_encode(&[n; 16]));
    for body in [
        text(""),
        text(r" \n\t"),
        text(&"x".repeat(501)),
        text(r"a\u0007"),
        text(r"a\r"),
        until(&now.to_string()),
        until("0"),
        until("100000000001"),
        until("null"),
        group(""),
        group("Two words"),
        r#"{"to":{"person":"bob"},"text":"x"}"#.to_owned(),
        r#"{"to":"nobody","text":"x"}"#.to_owned(),
        several(&[], &[]),
        several(&["Two words".to_owned()], &nobody),
        several(&staff, &["bob".to_owned()]),
        several(&[staff.clone(), staff.clone()].concat(), &[]),
        several(&[], &[nobody.clone(), nobody.clone()].concat()),
        several(&(0..97).map(|n| format!("g{n}")).collect::<Vec<_>>(), &[]),
        several(&[], &many(129).collect::<Vec<_>>()),
        r#"{"to":{"several":{"groups":["staff"]}},"text":"x"}"#.to_owned(),
        r#"{"to":"everybody"}"#.to_owned(),
        r#"{"text":"x"}"#.to_owned(),
        r#"{"to":"everybody","text":"x","more":1}"#.to_owned(),
        r#"["everybody","x"]"#.to_owned(),
    ] {
        let got = home.admin(Route::MessageSend, "", &body)?;
        assert_eq!(got, problem(400, MALFORMED), "{body}");
        assert_eq!(home.member.mem().calls(), [], "{body}");
    }
    for route in [Route::MessageRemove, Route::ReminderDismiss] {
        for id in ["x", &format!("{NOBODY}A")] {
            let got = home.admin(route, id, "")?;
            assert_eq!(got, problem(400, MALFORMED), "{route:?} {id}");
            assert_eq!(home.member.mem().calls(), []);
        }
    }
    for body in [
        text(&"\u{e9}".repeat(500)),
        text(r"One\n\tline <b>and</b>"),
        until(&(now + 1).to_string()),
        until("100000000000"),
    ] {
        send(&home, &body)?;
    }
    Ok(())
}

#[test]
fn a_message_is_shown_to_whom_it_is_addressed_alone() -> Check {
    let home = Home::new()?;
    let bob = home.member.account.to_string();
    let groups = |from: &str, groups: &str| {
        let body = format!(r#"{{"from":[{from}],"groups":[{groups}]}}"#);
        assert_eq!(home.admin(Route::SetGroups, &bob, &body)?, bare(204));
        Ok::<_, String>(())
    };
    let mem = home.member.mem();
    mem.define(&["staff"])?;
    to(&home, r#""everybody""#, "all")?;
    mem.now.set(mem.now.get() + 1);
    to(&home, r#"{"group":"staff"}"#, "staff")?;
    mem.now.set(mem.now.get() + 1);
    to(&home, &format!(r#"{{"person":"{bob}"}}"#), "bob")?;
    assert_eq!(texts(&home, &home.ada)?, ["all"]);
    assert_eq!(texts(&home, &home.bob)?, ["bob", "all"]);
    groups(r#""readers""#, r#""staff""#)?;
    assert_eq!(texts(&home, &home.bob)?, ["bob", "staff", "all"]);
    groups(r#""staff""#, "")?;
    assert_eq!(texts(&home, &home.bob)?, ["bob", "all"]);
    Ok(())
}

#[test]
fn a_message_to_several_reaches_each_of_them_once_and_nobody_else() -> Check {
    let home = Home::new()?;
    home.member.mem().define(&["readers", "staff"])?;
    let ada = home.member.site.first.context().account().to_string();
    let bob = home.member.account.to_string();
    let several = |groups: &str, people: &str, text: &str| {
        home.member.mem().now.set(home.member.mem().now.get() + 1);
        let all = format!(r#"{{"several":{{"groups":[{groups}],"people":[{people}]}}}}"#);
        to(&home, &all, text)
    };
    several(r#""staff","readers""#, "", "a group")?;
    several("", &format!(r#""{bob}""#), "bob")?;
    several(r#""staff""#, &format!(r#""{ada}""#), "ada")?;
    let twice = several(r#""readers""#, &format!(r#""{bob}""#), "both")?;
    assert_eq!(texts(&home, &home.bob)?, ["both", "bob", "a group"]);
    assert_eq!(texts(&home, &home.ada)?, ["both", "ada", "a group"]);
    let all = list(&home)?;
    let told = format!(r#""to":{{"several":{{"groups":["readers"],"people":["{bob}"]}}}}"#);
    assert!(all.contains(&told), "{all}");
    assert_eq!(dismiss(&home, &home.bob, &twice)?, bare(204));
    assert_eq!(texts(&home, &home.bob)?, ["bob", "a group"]);
    assert_eq!(texts(&home, &home.ada)?.len(), 3);
    Ok(())
}

#[test]
fn a_message_to_a_group_that_does_not_exist_is_not_sent() -> Check {
    let home = Home::new()?;
    let bob = home.member.account.to_string();
    home.member.mem().define(&["staff"])?;
    for to in [
        r#"{"group":"stuff"}"#.to_owned(),
        format!(r#"{{"several":{{"groups":["staff","stuff"],"people":["{bob}"]}}}}"#),
    ] {
        let body = format!(r#"{{"to":{to},"text":"x"}}"#);
        let got = home.admin(Route::MessageSend, "", &body)?;
        let text = String::from_utf8_lossy(&got.2).into_owned();
        assert_eq!(got.0, 422, "{text}");
        assert!(text.contains(r#""reason":"unknown""#), "{text}");
        assert!(text.contains(r#""names":["stuff"]"#), "{text}");
    }
    assert!(!home.rows().contains_key(&ProviderKey::Message(0)));
    to(&home, r#"{"group":"staff"}"#, "x").map(|_| ())
}

#[test]
fn a_message_to_as_many_as_it_takes_is_sent_when_each_has_an_account() -> Check {
    let home = Home::new()?;
    let mut people = vec![home.member.account.to_string()];
    for n in 1..128 {
        let body = format!(
            r#"{{"username":"eve{n}","email":"eve{n}@example.org","name":"Eve","role":"member","groups":[],"delivery":"copy"}}"#
        );
        let got = home.admin(Route::Invite, "", &body)?;
        assert_eq!(got.0, 200, "{n}");
        people.push(ok(serde_json::from_slice::<Sent>(&got.2))?.id);
    }
    let groups: Vec<_> = (0..96).map(|n| format!("g{n:0>31}")).collect();
    let names: Vec<_> = groups.iter().map(String::as_str).collect();
    home.member.mem().define(&names)?;
    let all = |people: &[String]| {
        format!(r#"{{"to":{{"several":{{"groups":{groups:?},"people":{people:?}}}}},"text":"x"}}"#)
    };
    let messages = || home.rows().contains_key(&ProviderKey::Message(0));
    let mut gone = people.clone();
    gone.splice(64..65, [NOBODY.to_owned()]);
    let got = home.admin(Route::MessageSend, "", &all(&gone))?;
    assert_eq!(got, problem(404, MISSING));
    assert!(!messages());
    send(&home, &all(&people))?;
    assert!(messages());
    assert_eq!(texts(&home, &home.bob)?, ["x"]);
    Ok(())
}

#[test]
fn a_person_is_told_the_text_alone_and_the_administrators_not_who_dismissed_it() -> Check {
    let home = Home::new()?;
    let mem = home.member.mem();
    let ada = home.member.site.first.context().account().to_string();
    let bob = home.member.account.to_string();
    let now = mem.now.get();
    mem.define(&["staff"])?;
    let staff = r#"{"from":["readers"],"groups":["staff"]}"#;
    assert_eq!(home.admin(Route::SetGroups, &bob, staff)?, bare(204));
    let body = r#"{"to":{"group":"staff"},"text":"a <b>\n\"b\"","until":1900000000}"#;
    let one = send(&home, body)?;
    mem.now.set(now + 1);
    let two = to(&home, &format!(r#"{{"person":"{bob}"}}"#), "you")?;
    let got = home.ask(&home.bob, Route::Services, "", "")?;
    let later = now + 1;
    let want = format!(
        r#"{{"services":[],"reminders":[{{"kind":"message","id":"{two}","text":"you","sent":{later}}},{{"kind":"message","id":"{one}","text":"a <b>\n\"b\"","sent":{now}}},{{"kind":"one-passkey"}}]}}"#
    );
    assert_eq!(got, json(want));
    let want = format!(
        r#"{{"messages":[{{"id":"{two}","by":"{ada}","sent":{later},"to":{{"person":"{bob}"}},"text":"you"}},{{"id":"{one}","by":"{ada}","sent":{now},"until":1900000000,"to":{{"group":"staff"}},"text":"a <b>\n\"b\""}}]}}"#
    );
    assert_eq!(list(&home)?, want);
    assert_eq!(dismiss(&home, &home.bob, &one)?, bare(204));
    assert_eq!(list(&home)?, want);
    Ok(())
}

#[test]
fn a_dismissed_message_stays_away_for_that_person_alone() -> Check {
    let home = Home::new()?;
    let id = send(&home, HELLO)?;
    let mem = home.member.mem();
    assert_eq!(dismiss(&home, &home.bob, &id)?, bare(204));
    let rows = home.rows();
    assert_eq!(dismiss(&home, &home.bob, &id)?, bare(204));
    assert!(home.rows() == rows);
    let mut device = Authenticator::named(b"the-members-credential");
    let (site, bob) = (&home.member.site, &home.member.account);
    let (core, now) = (&site.rig.core, mem.now.get());
    // counts one signature on from the login of the first session
    device.assert(b"", bob);
    let again = login(mem, core, &site.browser, &mut device, bob, 11, now)?;
    assert_eq!(texts(&home, &site.cookies(&again))?, Vec::<String>::new());
    assert_eq!(texts(&home, &home.bob)?, Vec::<String>::new());
    assert_eq!(texts(&home, &home.ada)?, ["Hello"]);
    Ok(())
}

#[test]
fn a_message_to_somebody_else_is_dismissed_like_one_that_does_not_exist() -> Check {
    let home = Home::new()?;
    let ada = home.member.site.first.context().account().to_string();
    home.member.mem().define(&["staff"])?;
    let hers = to(&home, &format!(r#"{{"person":"{ada}"}}"#), "hers")?;
    let staff = to(&home, r#"{"group":"staff"}"#, "staff")?;
    let rows = home.rows();
    for id in [&hers, &staff, NOBODY] {
        let got = dismiss(&home, &home.bob, id)?;
        assert_eq!(got, problem(404, MISSING), "{id}");
    }
    assert!(home.rows() == rows);
    Ok(())
}

#[test]
fn two_dismissals_at_once_both_count() -> Check {
    let home = Home::new()?;
    let id = send(&home, HELLO)?;
    let ada = *home.member.site.first.context().account().as_bytes();
    let hers = move |store: &mut common::Object0| {
        let key = ProviderKey::Message(0);
        let row = store.contents(at(T0)).remove(&key).ok_or("no message")?;
        put(store, 70, &key, Some(with_dismissal(&row, ada)?))
    };
    let mem = home.member.mem();
    mem.script(2, Script::Hook(Box::new(hers)));
    assert_eq!(dismiss(&home, &home.bob, &id)?, bare(204));
    assert_eq!(mem.calls().len(), 5);
    assert_eq!(texts(&home, &home.ada)?, Vec::<String>::new());
    assert_eq!(texts(&home, &home.bob)?, Vec::<String>::new());

    let id = send(&home, HELLO)?;
    for (seed, nth) in [(80, 2), (81, 4), (82, 6)] {
        let same = move |store: &mut common::Object0| {
            let key = ProviderKey::Message(1);
            let row = store.contents(at(T0)).remove(&key);
            put(store, seed, &key, row)
        };
        mem.script(nth, Script::Hook(Box::new(same)));
    }
    assert_eq!(dismiss(&home, &home.bob, &id)?.0, 503);
    assert_eq!(texts(&home, &home.bob)?, ["Hello"]);
    Ok(())
}

#[test]
fn an_id_does_nothing_to_the_message_that_has_its_slot_now() -> Check {
    let home = Home::new()?;
    let first = send(&home, HELLO)?;
    let was = home.rows();
    assert_eq!(take_back(&home, &first)?, bare(204));
    let second = to(&home, r#""everybody""#, "Second")?;
    let rows = home.rows();
    let key = ProviderKey::Message(0);
    let (old, new) = (was.get(&key).cloned(), rows.get(&key).cloned());
    assert_ne!((&first, &old), (&second, &new));
    for id in [&first, NOBODY] {
        assert_eq!(dismiss(&home, &home.bob, id)?, problem(404, MISSING));
        assert_eq!(take_back(&home, id)?, problem(404, MISSING));
    }
    assert!(home.rows() == rows);

    let mem = home.member.mem();
    for (seed, taking, nth) in [(60, false, 2), (62, true, 3)] {
        put(&mut mem.store.borrow_mut(), seed, &key, old.clone())?;
        let next = new.clone();
        let swap =
            move |store: &mut common::Object0| put(store, seed + 1, &ProviderKey::Message(0), next);
        mem.script(nth, Script::Hook(Box::new(swap)));
        let got = if taking {
            take_back(&home, &first)?
        } else {
            dismiss(&home, &home.bob, &first)?
        };
        assert_eq!(got, problem(404, MISSING), "taking back: {taking}");
        assert_eq!(home.rows().get(&key), new.as_ref());
    }
    Ok(())
}

#[test]
fn after_its_end_a_message_is_gone_and_its_slot_is_free() -> Check {
    let home = Home::new()?;
    let mem = home.member.mem();
    let end = mem.now.get() + 60;
    let body = format!(r#"{{"to":"everybody","text":"Soon","until":{end}}}"#);
    let id = send(&home, &body)?;
    for _ in 1..8 {
        send(&home, HELLO)?;
    }
    assert_eq!(dismiss(&home, &home.ada, &id)?, bare(204));
    mem.now.set(end - 1);
    assert_eq!(texts(&home, &home.bob)?.len(), 8);
    let full = home.admin(Route::MessageSend, "", HELLO)?;
    assert_eq!(full, problem(409, FULL));
    mem.now.set(end);
    assert_eq!(texts(&home, &home.bob)?, ["Hello"; 7]);
    assert!(!list(&home)?.contains("Soon"));
    assert_eq!(dismiss(&home, &home.bob, &id)?, problem(404, MISSING));
    assert_eq!(take_back(&home, &id)?, problem(404, MISSING));
    to(&home, r#""everybody""#, "Next")?;
    assert_eq!(texts(&home, &home.bob)?.len(), 8);
    Ok(())
}

#[test]
fn a_ninth_message_waits_until_one_is_taken_back() -> Check {
    let home = Home::new()?;
    let ids = (0..8).map(|_| send(&home, HELLO));
    let ids = ids.collect::<Result<Vec<_>, _>>()?;
    let rows = home.rows();
    let full = home.admin(Route::MessageSend, "", HELLO)?;
    assert_eq!(full, problem(409, FULL));
    assert!(home.rows() == rows);
    assert_eq!(take_back(&home, ids.get(4).ok_or("no fifth")?)?, bare(204));
    to(&home, r#""everybody""#, "Ninth")?;
    let mut shown = texts(&home, &home.bob)?;
    shown.sort();
    assert_eq!(shown.last().map(String::as_str), Some("Ninth"));
    assert_eq!(shown.len(), 8);
    Ok(())
}

#[test]
fn a_message_needs_its_person_when_it_is_sent_and_not_later() -> Check {
    let home = Home::new()?;
    let rows = home.rows();
    let gone = format!(r#"{{"to":{{"person":"{NOBODY}"}},"text":"x"}}"#);
    let got = home.admin(Route::MessageSend, "", &gone)?;
    assert_eq!(got, problem(404, MISSING));
    assert!(home.rows() == rows);
    let bob = home.member.account.to_string();
    let id = to(&home, &format!(r#"{{"person":"{bob}"}}"#), "you")?;
    assert_eq!(home.admin(Route::Delete, &bob, "")?.0, 204);
    assert_eq!(texts(&home, &home.ada)?, Vec::<String>::new());
    assert!(list(&home)?.contains(&bob));
    assert_eq!(take_back(&home, &id)?, bare(204));
    Ok(())
}

#[test]
fn a_message_row_that_is_not_read_harms_nothing_and_is_not_written_over() -> Check {
    let home = Home::new()?;
    let key = ProviderKey::Message(0);
    let later = br#"{"more":"than this version knows"}"#.to_vec();
    let row = [&[2, 0, 0][..], &later].concat();
    let mem = home.member.mem();
    put(&mut mem.store.borrow_mut(), 50, &key, Some(row.clone()))?;
    for _ in 1..8 {
        send(&home, HELLO)?;
    }
    let full = home.admin(Route::MessageSend, "", HELLO)?;
    assert_eq!(full, problem(409, FULL));
    assert_eq!(texts(&home, &home.bob)?, ["Hello"; 7]);
    assert_eq!(list(&home)?.matches("Hello").count(), 7);
    assert_eq!(home.rows().get(&key), Some(&row));
    Ok(())
}

#[test]
fn sending_and_taking_back_are_in_the_log_before_the_row_changes() -> Check {
    let home = Home::new()?;
    let mem = home.member.mem();
    let own = home.member.site.home();
    let mut calls = vec![
        (own, "load"),
        (Object::Provider, "load"),
        (Object::Provider, "apply"),
        (Object::Provider, "load"),
        (Object::Provider, "apply"),
        (Object::Provider, "load"),
        (Object::Provider, "apply"),
    ];
    let id = send(&home, HELLO)?;
    assert_eq!(mem.calls(), calls);
    assert_eq!(home.recorded()?, 1);
    assert_eq!(take_back(&home, &id)?, bare(204));
    calls.insert(1, (Object::Provider, "load"));
    assert_eq!(mem.calls(), calls);
    assert_eq!(home.recorded()?, 2);
    let rows = home.rows();
    for nth in [1, 2] {
        mem.script(nth, Script::Fail(RpcError::Store));
        let got = home.admin(Route::MessageSend, "", HELLO)?;
        assert_eq!(got, bare(503), "{nth}");
        mem.stuck.borrow_mut().clear();
    }
    assert!(home.rows() == rows);
    assert_eq!(home.recorded()?, 2);
    Ok(())
}

#[test]
fn only_an_administrator_is_reminded_of_a_late_backup_and_needs_no_fresh_login() -> Check {
    let home = Home::new()?;
    let mem = home.member.mem();
    let now = T0 + FRESH_SECS + 1;
    mem.now.set(now);
    let made = |ago: u64| LastBackup::At(Some(at(now - ago)));
    for (last, late) in [
        (LastBackup::At(None), true),
        (made(97_201), true),
        (made(97_200), false),
        (LastBackup::Off, false),
        (LastBackup::Unknown, false),
    ] {
        mem.last_backup.set(last);
        let want: &[&str] = if late {
            &["backup-overdue", "one-passkey"]
        } else {
            &["one-passkey"]
        };
        assert_eq!(kinds(&home, &home.ada)?, want, "{last:?}");
        assert_eq!(kinds(&home, &home.bob)?, ["one-passkey"], "{last:?}");
    }
    Ok(())
}

#[test]
fn only_an_administrator_is_reminded_of_a_rotation_that_waits_for_its_next_run() -> Check {
    const BOTH: &[&str] = &["rotate-kek", "rotate-pepper", "one-passkey"];
    let home = Home::new()?;
    let mem = home.member.mem();
    let now = T0 + FRESH_SECS + 1;
    mem.now.set(now);
    let row = |[kek, pepper]: [(u32, u64); 2]| {
        let of = |(version, ago): (u32, u64)| {
            let at = (now - ago).to_be_bytes();
            [&version.to_be_bytes()[..], &at].concat()
        };
        Some([vec![1], of(kek), of(pepper)].concat())
    };
    // SETTLED_SECS is 25 hours
    for (seed, held, row, want) in [
        (1, &[1, 2][..], None, BOTH),
        (
            2,
            &[1, 2],
            row([(2, 90_000), (2, 89_999)]),
            &["rotate-kek", "one-passkey"],
        ),
        (
            3,
            &[1, 2],
            row([(2, 89_999), (2, 90_000)]),
            &["rotate-pepper", "one-passkey"],
        ),
        (
            4,
            &[1, 2],
            row([(2, 89_999), (2, 89_999)]),
            &["one-passkey"],
        ),
        (5, &[1, 2], row([(1, 10), (1, 10)]), BOTH),
        (6, &[1, 2], Some(vec![9]), &["one-passkey"]),
        (7, &[2], row([(1, 90_000), (1, 90_000)]), &["one-passkey"]),
    ] {
        mem.post.hold(held);
        if row.is_some() {
            put(&mut mem.store.borrow_mut(), seed, &ProviderKey::Turned, row)?;
        }
        assert_eq!(kinds(&home, &home.ada)?, want, "{seed}");
        assert_eq!(kinds(&home, &home.bob)?, ["one-passkey"], "{seed}");
    }
    Ok(())
}

#[test]
fn eight_messages_cost_the_services_page_no_call_more() -> Check {
    let home = Home::new()?;
    let mem = home.member.mem();
    let bob = Object::Account(home.member.account.clone());
    let none = json([r#"{"services":[]"#, LONE].concat());
    assert_eq!(home.ask(&home.bob, Route::Services, "", "")?, none);
    let two = [(bob.clone(), "load"), (Object::Provider, "load")];
    assert_eq!(mem.calls(), two);
    for _ in 0..8 {
        send(&home, HELLO)?;
    }
    assert_eq!(texts(&home, &home.bob)?.len(), 8);
    assert_eq!(mem.calls(), two);
    home.add(WIKI)?;
    assert_eq!(texts(&home, &home.bob)?.len(), 8);
    let provider = (Object::Provider, "load");
    assert_eq!(mem.calls(), [(bob, "load"), provider.clone(), provider]);
    assert_eq!(mem.backup_reads.get(), 0);
    assert_eq!(texts(&home, &home.ada)?.len(), 8);
    assert_eq!(mem.backup_reads.get(), 1);
    Ok(())
}

#[test]
fn a_backup_made_while_messages_stand_restores() -> Check {
    let home = Home::new()?;
    home.member.mem().post.hold(&[1, 2]);
    let id = send(&home, HELLO)?;
    assert_eq!(ok(b64url_decode(&id))?.len(), 16);
    assert!(home.rows().contains_key(&ProviderKey::Message(0)));
    crate::restore::restorable(home.member.mem())
}
