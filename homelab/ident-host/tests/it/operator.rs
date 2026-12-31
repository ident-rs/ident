use std::collections::BTreeMap;

use crate::backup::{Shelf, made, place, recipient};
use crate::common;

use aes_gcm::aead::{Aead as _, Payload};
use aes_gcm::{Aes256Gcm, KeyInit as _};
use common::custody::{derive, held};
use common::member::Member;
use common::pair::paired;
use common::passkey::{core_turned, run as passkey_run};
use common::{Check, Mem, Rig, Script, address, block_on, lent, ok};
use ident_accounts::{
    Core, Delivery, Email, FullName, Groups, Invitee, KeyVersion, Role, Username,
};
use ident_base::{Secret, Store as _};
use ident_host::{
    Asked, Backup, BackupPlace, Command, CommandError, KeyCustody as _, KeyInfo, Left, Object,
    Order, Reply, Rewrapped, Ring, RingEntry, SETTLED_SECS, SoftCustody, Tally, operator_key,
    run_command, run_schedule,
};
use ident_oidc_provider::{KeyLead, KeyPurpose, TokenAlg};
use ident_testkit::seeded;

fn kek(version: u32) -> Result<[u8; 32], String> {
    Ok([ok(u8::try_from(version * 0x11))?; 32])
}

fn key(version: u32) -> Result<Secret<32>, String> {
    operator_key(&Secret::new(kek(version)?)).ok_or_else(|| "no key".to_owned())
}

fn asked() -> Result<Asked, String> {
    ok(Asked::read(None, &address("https://example.org")?))
}

fn run(
    mem: &Mem,
    core: &Core,
    custody: &SoftCustody,
    sealed: &[u8],
) -> Result<Result<Vec<u8>, CommandError>, String> {
    let none = None::<BackupPlace<'_, Shelf>>;
    block_on(run_command(
        &lent(mem, custody),
        core,
        &asked()?,
        none,
        sealed,
    ))
}

fn answer(
    (mem, core): (&Mem, &Core),
    custody: &SoftCustody,
    version: u32,
    order: Order,
    seed: u64,
) -> Result<Reply, String> {
    let (mut e, key) = (seeded(seed), key(version)?);
    mem.seed.set(seed + 1000);
    let command = Command::new(order, &mut e);
    let sealed = command.seal(version, &key, mem.clock(), &mut e);
    let message = ok(run(mem, core, custody, &sealed.ok_or("not sealed")?)?)?;
    assert!(command.is_answered_by(&message));
    command
        .answer(&message, &key)
        .ok_or_else(|| "no answer".to_owned())
}

fn link(username: &str) -> Order {
    let username = username.to_owned();
    Order::Link { username }
}

fn keys_of(reply: Reply) -> Result<Vec<KeyInfo>, String> {
    match reply {
        Reply::Keys(keys) => Ok(keys),
        other => Err(format!("{other:?}")),
    }
}

fn rows(mem: &Mem) -> String {
    format!("{:?}", mem.store.borrow())
}

#[test]
fn a_command_and_its_answer_are_sealed_under_the_operators_key() -> Check {
    let member = Member::new()?;
    let (mem, core) = (&member.site.rig.mem, &member.site.rig.core);
    let custody = held(&[(1, 7)])?;
    let key_bytes = derive(&kek(1)?, b"operator/v1/seal")?;
    let mut e = seeded(1);
    let command = Command::new(Order::Keys, &mut e);
    let sealed = command.seal(1, &key(1)?, mem.clock(), &mut e);
    let sealed = sealed.ok_or("not sealed")?;
    let (prefix, rest) = sealed.split_at(12);
    let (nonce, text) = rest.split_first_chunk::<12>().ok_or("short")?;
    let now = mem.now.get().to_be_bytes();
    assert_eq!(prefix, [&1_u32.to_be_bytes()[..], &now].concat());
    let cipher = ok(Aes256Gcm::new_from_slice(&key_bytes))?;
    let aad = [&b"operator/v1/command"[..], prefix].concat();
    let payload = |msg| Payload { msg, aad: &aad };
    let clear = ok(cipher.decrypt(nonce.into(), payload(text)))?;
    let clear = ok(String::from_utf8(clear))?;
    assert!(clear.ends_with(r#","order":"keys"}"#), "{clear}");

    let before = rows(mem);
    let later = clear.replace(r#""keys""#, r#"{"later":{}}"#);
    let later = ok(cipher.encrypt(nonce.into(), payload(later.as_bytes())))?;
    let message = ok(run(mem, core, &custody, &[prefix, nonce, &later].concat())?)?;
    assert_eq!(command.answer(&message, &key(1)?), Some(Reply::Unknown));
    assert_eq!(command.answer(&message, &key(2)?), None);
    let other = Command::new(Order::Keys, &mut e);
    assert!(!other.is_answered_by(&message));
    assert_eq!(other.answer(&message, &key(1)?), None);

    for at in [0, 11, 12, 30, sealed.len() - 1] {
        let mut bent = sealed.clone();
        *bent.get_mut(at).ok_or("short")? ^= 1;
        let got = run(mem, core, &custody, &bent)?;
        let refused = matches!(got, Err(CommandError::Refused | CommandError::Newer));
        assert!(refused, "{at}");
    }
    let forged = command.seal(1, &key(2)?, mem.clock(), &mut e);
    let forged = run(mem, core, &custody, &forged.ok_or("not sealed")?)?;
    assert_eq!(forged, Err(CommandError::Refused));
    for short in [&[][..], prefix] {
        let got = run(mem, core, &custody, short)?;
        assert_eq!(got, Err(CommandError::Refused));
    }
    let newer = command.seal(2, &key(2)?, mem.clock(), &mut e);
    let newer = run(mem, core, &custody, &newer.ok_or("not sealed")?)?;
    assert_eq!(newer, Err(CommandError::Newer));
    mem.post.hold(&[1, 2]);
    let older = run(mem, core, &custody, &sealed)?;
    assert_eq!(older, Err(CommandError::Refused));
    assert_eq!(rows(mem), before);
    Ok(())
}

#[test]
fn an_administrator_gets_one_link_and_nobody_else_does() -> Check {
    let member = Member::new()?;
    let (mem, core) = (&member.site.rig.mem, &member.site.rig.core);
    let custody = held(&[(1, 7)])?;
    let mut e = seeded(20);
    let command = Command::new(link("ada"), &mut e);
    let sealed = command.seal(1, &key(1)?, mem.clock(), &mut e);
    let sealed = sealed.ok_or("not sealed")?;
    mem.seed.set(21);
    let message = ok(run(mem, core, &custody, &sealed)?)?;
    let Some(Reply::Link(made)) = command.answer(&message, &key(1)?) else {
        return Err("no link".to_owned());
    };
    let token = made.as_str().strip_prefix("/link#").ok_or("no link")?;
    assert!(!format!("{made:?}").contains(token));
    let body = format!(r#"{{"token":"{token}"}}"#);
    let mut jar = common::enrol::Jar::default();
    let got = jar.send(&member.site.rig, common::member::REDEEM, &body, 22)?;
    assert_eq!(got.status().as_u16(), 200);

    mem.forget();
    mem.seed.set(23);
    let again = run(mem, core, &custody, &sealed)?;
    assert_eq!(again, Err(CommandError::Done));
    assert_eq!(mem.calls().len(), 1);

    for (seed, order, reply) in [
        (24, link("bob"), Reply::Forbidden),
        (25, link("carol"), Reply::Missing),
        (26, link("no name"), Reply::Missing),
    ] {
        assert_eq!(answer((mem, core), &custody, 1, order, seed)?, reply);
    }
    Ok(())
}

#[test]
fn a_command_is_good_for_ten_minutes() -> Check {
    let member = Member::new()?;
    let (mem, core) = (&member.site.rig.mem, &member.site.rig.core);
    let custody = held(&[(1, 7)])?;
    let made = mem.clock();
    let from = made.secs();
    for (seed, now, timely) in [
        (32, from - 300, true),
        (33, from - 301, false),
        (30, from + 600, true),
        (31, from + 601, false),
    ] {
        let mut e = seeded(seed);
        let command = Command::new(link("ada"), &mut e);
        let sealed = command.seal(1, &key(1)?, made, &mut e);
        let sealed = sealed.ok_or("not sealed")?;
        mem.now.set(now);
        mem.seed.set(seed + 10);
        let before = rows(mem);
        let message = ok(run(mem, core, &custody, &sealed)?)?;
        let reply = command.answer(&message, &key(1)?);
        if timely {
            assert!(matches!(reply, Some(Reply::Link(_))), "{now} {reply:?}");
            mem.now.set(from + 600);
            mem.seed.set(seed + 20);
            let again = run(mem, core, &custody, &sealed)?;
            assert_eq!(again, Err(CommandError::Done), "{now}");
        } else {
            assert_eq!(reply, Some(Reply::Untimely(now)));
            assert_eq!(rows(mem), before);
        }
    }
    Ok(())
}

#[test]
fn a_backup_that_is_asked_for_stands_beside_that_of_the_night() -> Check {
    let night = 1_798_357_260;
    let member = Member::new()?;
    let (mem, core) = (&member.site.rig.mem, &member.site.rig.core);
    let (custody, shelf) = (held(&[(1, 7)])?, Shelf::default());
    mem.post.hold(&[1]);
    ok(made(mem, &shelf, night)?)?;
    let first = shelf.file("nightly/2026-12-27.age")?;
    let (address, recipient) = (address("https://example.org")?, recipient());
    let ask = |seed, now, place| {
        mem.now.set(now);
        mem.seed.set(seed + 1000);
        let mut e = seeded(seed);
        let command = Command::new(Order::Backup, &mut e);
        let sealed = command.seal(1, &key(1)?, mem.clock(), &mut e);
        let sealed = sealed.ok_or("not sealed")?;
        let shell = lent(mem, &custody);
        let asked = asked()?;
        let run = block_on(run_command(&shell, core, &asked, place, &sealed));
        let message = ok(run?)?;
        command
            .answer(&message, &key(1)?)
            .ok_or_else(|| "no answer".to_owned())
    };
    let place = place(&shelf, &recipient, &address);
    let reply = ask(60, night + 63, Some(place))?;
    let latest = shelf.latest()?;
    assert_eq!(latest.name, "nightly/2026-12-27-074203.age");
    assert_eq!(latest.time, night + 63);
    assert_eq!(reply, Reply::Backup(latest.clone()));
    assert_eq!(shelf.file("nightly/2026-12-27.age")?, first);

    assert_eq!(made(mem, &shelf, night + 7_200)?, Ok(Backup::Held));
    assert_eq!(shelf.names().len(), 3);
    ok(made(mem, &shelf, night + 86_400)?)?;
    let next = shelf.latest()?;
    assert_eq!(next.name, "nightly/2026-12-28.age");

    shelf.fails.set(Some("complete"));
    let failed = ask(61, night + 90_000, Some(place))?;
    assert_eq!(failed, Reply::NoBackup("Storage".to_owned()));
    assert!(matches!(ask(62, night + 90_000, None)?, Reply::NoBackup(_)));
    assert_eq!(shelf.latest()?, next);
    Ok(())
}

fn started() -> Result<(Rig, SoftCustody), String> {
    let (rig, _, _) = paired(40)?;
    rig.mem.post.open(&[1]);
    let custody = held(&[(1, 7)])?;
    rig.mem.seed.set(50);
    let shell = lent(&rig.mem, &custody);
    ok(block_on(run_schedule(&shell, &asked()?, rig.mem.clock()))?)?;
    Ok((rig, custody))
}

fn ring(mem: &Mem, custody: &SoftCustody) -> Result<Ring, String> {
    let read = block_on(Ring::read(&lent(mem, custody), mem.clock()))?;
    ok(read)?.ok_or_else(|| "no ring".to_owned())
}

fn replace(kids: &[&str], leaked: bool) -> Order {
    let kids = kids.iter().map(|&kid| kid.to_owned()).collect();
    Order::Replace { kids, leaked }
}

#[test]
fn a_leaked_key_is_gone_at_once_and_another_takes_its_place() -> Check {
    let (rig, custody) = started()?;
    let here = (&rig.mem, &rig.core);
    rig.mem.now.set(rig.mem.now.get() + 7_200);
    let now = rig.mem.now.get();
    let keys = keys_of(answer(here, &custody, 1, Order::Keys, 60)?)?;
    let algs = keys.iter().map(|key| (key.alg.as_str(), key.id_token));
    let mut algs: Vec<_> = algs.collect();
    algs.sort_unstable();
    let all = [
        ("ES256", false),
        ("ES256", true),
        ("RS256", false),
        ("RS256", true),
    ];
    assert_eq!(algs, all);
    assert!(keys.iter().all(|key| key.leaves.is_none()));

    let (stolen, kept) = keys.split_first().ok_or("no keys")?;
    let before = ring(&rig.mem, &custody)?;
    for (seed, leaked) in [(61, true), (62, false)] {
        let order = replace(&[&stolen.kid, "unknown"], leaked);
        assert_eq!(answer(here, &custody, 1, order, seed)?, Reply::Missing);
    }
    assert_eq!(ring(&rig.mem, &custody)?, before);

    let order = replace(&[&stolen.kid], true);
    let left = keys_of(answer(here, &custody, 1, order, 63)?)?;
    let (new, others) = left.split_last().ok_or("no keys")?;
    assert_eq!(others, kept);
    assert_eq!((&new.alg, new.id_token), (&stolen.alg, stolen.id_token));
    assert_ne!(new.kid, stolen.kid);
    assert_eq!((new.signs_from, new.leaves), (now + 1_200, None));
    let ring = ring(&rig.mem, &custody)?;
    let held: Vec<_> = ring.entries().iter().map(|k| k.kid().as_str()).collect();
    let named: Vec<_> = left.iter().map(|key| key.kid.as_str()).collect();
    assert_eq!(held, named);
    Ok(())
}

#[test]
fn a_key_that_did_not_leak_stays_until_its_tokens_have_run_out() -> Check {
    let (rig, custody) = started()?;
    let here = (&rig.mem, &rig.core);
    let now = rig.mem.now.get() + 7_200;
    rig.mem.now.set(now);
    let keys = keys_of(answer(here, &custody, 1, Order::Keys, 70)?)?;
    let kid = keys.first().ok_or("no keys")?.kid.clone();
    let order = replace(&[&kid], false);
    let after = keys_of(answer(here, &custody, 1, order.clone(), 71)?)?;
    assert_eq!(after.len(), 5);
    let leaves = now + 1_200 + 87_600;
    assert_eq!(after.first().and_then(|key| key.leaves), Some(leaves));
    assert_eq!(answer(here, &custody, 1, order, 73)?, Reply::Keys(after));
    for (seed, at, stays) in [(75, leaves - 1, true), (76, leaves, false)] {
        rig.mem.now.set(at);
        rig.mem.seed.set(seed);
        let shell = lent(&rig.mem, &custody);
        ok(block_on(run_schedule(&shell, &asked()?, rig.mem.clock()))?)?;
        let ring = ring(&rig.mem, &custody)?;
        let found = ring.entries().iter().any(|key| key.kid().as_str() == kid);
        assert_eq!(found, stays, "{at}");
    }
    Ok(())
}

#[test]
fn a_key_that_nobody_asks_for_leaves_early() -> Check {
    let (rig, custody) = started()?;
    let here = (&rig.mem, &rig.core);
    rig.mem.now.set(20_000_000);
    let old = ring(&rig.mem, &custody)?;
    let (purpose, alg) = (KeyPurpose::IdToken, TokenAlg::MlDsa65);
    let made = ok(block_on(custody.generate(purpose, alg, &mut seeded(80)))?)?;
    let published = rig.mem.clock();
    let extra = RingEntry::new(made, purpose, alg, KeyLead::Standard, published);
    let extra = ok(extra)?;
    let kid = extra.kid().as_str().to_owned();
    let added = ok(old.change(vec![extra], &[], &mut seeded(81)))?;
    ok(ok(rig.mem.store.borrow_mut().apply(&added, published))?)?;
    let now = rig.mem.now.get() + 86_400;
    rig.mem.now.set(now);
    let order = replace(&[&kid], false);
    let keys = keys_of(answer(here, &custody, 1, order, 82)?)?;
    let leaves = |key: &KeyInfo| (key.kid == kid).then_some(key.leaves);
    assert_eq!(keys.iter().find_map(leaves), Some(Some(now + 87_600)));
    assert_eq!(keys.len(), 5);
    Ok(())
}

#[test]
fn everything_is_sealed_under_the_new_key_and_what_is_left_is_told() -> Check {
    let (rig, _) = started()?;
    let core = core_turned()?;
    let here = (&rig.mem, &core);
    let both = held(&[(1, 7), (2, 8)])?;
    rig.mem.post.hold(&[1, 2]);
    let before = ring(&rig.mem, &both)?;
    let since = rig.mem.now.get();
    let moved = |moved| Tally {
        moved,
        ..Tally::default()
    };
    let first = Rewrapped {
        kek: 2,
        older_kek: Some(1),
        pepper: 2,
        kek_clear_at: since + 90_000,
        pepper_clear_at: since + 90_000,
        keys: moved(4),
        accounts: moved(1),
        peppers: BTreeMap::from([(1, 1)]),
        people: vec![("ada".to_owned(), Left::Password)],
        next: None,
    };
    assert_eq!(SETTLED_SECS, 90_000);
    let page = Order::Rewrap { page: 0 };
    let got = answer(here, &both, 2, page.clone(), 90)?;
    assert_eq!(got, Reply::Rewrapped(first.clone()));
    let after = ring(&rig.mem, &both)?;
    assert!(after.head() > before.head());
    for (old, new) in before.entries().iter().zip(after.entries()) {
        assert_eq!(new.kek(), KeyVersion::new(2));
        assert_eq!(new.kid(), old.kid());
        assert_eq!(new.public().signs_from(), old.public().signs_from());
        let alone = held(&[(2, 8)])?;
        let signed = block_on(alone.sign(new, b"input", &mut seeded(93)))?;
        assert!(ok(signed)?.len() >= 64);
    }
    rig.mem.now.set(since + 5_000);
    let second = Rewrapped {
        keys: Tally::default(),
        accounts: Tally::default(),
        ..first
    };
    let got = answer(here, &both, 2, page, 91)?;
    assert_eq!(got, Reply::Rewrapped(second));
    Ok(())
}

#[test]
fn keys_that_do_not_open_are_counted_and_left() -> Check {
    for (custody, lost, shut) in [
        (held(&[(3, 9), (2, 8)])?, 4, 0),
        (held(&[(1, 9), (2, 8)])?, 0, 4),
    ] {
        let (rig, _) = started()?;
        let before = ring(&rig.mem, &custody)?;
        rig.mem.post.hold(&[1, 2]);
        let here = (&rig.mem, &core_turned()?);
        let got = answer(here, &custody, 2, Order::Rewrap { page: 0 }, 95)?;
        let Reply::Rewrapped(found) = got else {
            return Err(format!("{got:?}"));
        };
        let left = Tally {
            lost,
            shut,
            ..Tally::default()
        };
        assert_eq!(found.keys, left);
        assert_eq!(ring(&rig.mem, &custody)?, before);
    }
    Ok(())
}

#[test]
fn a_change_of_the_ring_that_overtakes_a_rewrap_stands() -> Check {
    let (rig, _) = started()?;
    let both = held(&[(1, 7), (2, 8)])?;
    rig.mem.post.hold(&[1, 2]);
    let before = ring(&rig.mem, &both)?;
    let gone = before.entries().first().ok_or("no key")?.kid().clone();
    let named = core::slice::from_ref(&gone);
    let overtakes = ok(before.change(vec![], named, &mut seeded(101)))?;
    let now = rig.mem.clock();
    rig.mem.forget();
    let hook = move |store: &mut common::Object0| {
        ok(ok(store.apply(&overtakes, now))?)?;
        Ok(())
    };
    rig.mem.script(5, Script::Hook(Box::new(hook)));
    let here = (&rig.mem, &core_turned()?);
    let got = answer(here, &both, 2, Order::Rewrap { page: 0 }, 102)?;
    let Reply::Rewrapped(found) = got else {
        return Err(format!("{got:?}"));
    };
    assert_eq!(found.keys.moved, 3);
    let after = ring(&rig.mem, &both)?;
    let kids = |ring: &Ring| -> Vec<_> { ring.entries().iter().map(|k| k.kid().clone()).collect() };
    assert_eq!(kids(&after), kids(&before).split_off(1));
    let newest = KeyVersion::new(2);
    assert!(after.entries().iter().all(|key| key.kek() == newest));
    Ok(())
}

#[test]
fn a_long_roster_is_walked_in_more_than_one_command() -> Check {
    let member = Member::new()?;
    let (mem, core) = (&member.site.rig.mem, &member.site.rig.core);
    let custody = held(&[(1, 7)])?;
    for n in 2..385_u32 {
        let invitee = Invitee::new(
            ok(Username::parse(&format!("u{n}")))?,
            ok(Email::parse(&format!("u{n}@example.org")))?,
            ok(FullName::parse("Somebody"))?,
            Role::Member,
            ok(Groups::new(Vec::new()))?,
        );
        let admin = member.site.first.token();
        let step = core.invite(admin, invitee, Delivery::Copy, mem.clock());
        ok(passkey_run(mem, step, &mut seeded(2_000 + u64::from(n)))?)?;
    }
    let mut looked = Vec::new();
    for (seed, page, next) in [(110, 0, Some(6)), (111, 6, None)] {
        mem.forget();
        let got = answer((mem, core), &custody, 1, Order::Rewrap { page }, seed)?;
        let Reply::Rewrapped(found) = got else {
            return Err(format!("{got:?}"));
        };
        assert_eq!(found.next, next);
        let calls = mem.calls();
        assert!(calls.len() < 1_000);
        looked.extend(
            calls
                .into_iter()
                .map(|(object, _)| object)
                .filter(|object| matches!(object, Object::Account(_))),
        );
    }
    assert_eq!(looked.len(), 385);
    looked.dedup();
    assert_eq!(looked.len(), 385);
    Ok(())
}
