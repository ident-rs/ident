use std::collections::{BTreeMap, BTreeSet};

use crate::backup::{Shelf, made, place, recipient};
use crate::common;
use crate::services::Home;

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
use ident_base::{Entropy, Secret, Store as _, UnixTime};
use ident_host::{
    Asked, Backup, BackupPlace, Command, CommandError, DEPLOY_KEY, KeyCustody as _, KeyInfo, Left,
    Object, Order, Received, Reply, Rewrapped, Ring, RingEntry, Route, RpcError, SETTLED_SECS,
    SoftCustody, Tally, operator_key, run_command, run_schedule,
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

pub(crate) fn answer(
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

pub(crate) fn link(username: &str) -> Order {
    let username = username.to_owned();
    Order::Link { username }
}

fn keys_of(reply: Reply) -> Result<Vec<KeyInfo>, String> {
    match reply {
        Reply::Keys(keys) => Ok(keys),
        other => Err(format!("{other:?}")),
    }
}

/// What the operator did, as the log of the deployment has it, the newest first.
fn noted(mem: &Mem) -> Result<Vec<String>, String> {
    let acts = common::log::log(mem)?
        .into_iter()
        .zip(common::log::acts(mem)?);
    let own = acts.filter(|(one, _)| one.who.kind == "operator");
    Ok(own
        .map(|(_, (act, on, how))| format!("{act} {on} {how}"))
        .collect())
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
    assert_eq!(
        noted(mem)?,
        ["link-made bob forbidden", "link-made ada done"]
    );
    Ok(())
}

fn question(
    (mem, core): (&Mem, &Core),
    order: Order,
    seed: u64,
) -> Result<Result<Reply, CommandError>, String> {
    let (mut e, key) = (seeded(seed), Secret::new([9; 32]));
    mem.seed.set(seed + 1000);
    let command = Command::new(order, &mut e);
    let sealed = command.seal(DEPLOY_KEY, &key, mem.clock(), &mut e);
    let message = run(mem, core, &held(&[(1, 7)])?, &sealed.ok_or("not sealed")?)?;
    let read = |message: Vec<u8>| command.answer(&message, &key).ok_or("no answer");
    Ok(match message {
        Ok(message) => Ok(read(message)?),
        Err(error) => Err(error),
    })
}

#[test]
fn the_key_of_a_deploy_learns_whether_there_is_an_administrator_and_opens_nothing_else() -> Check {
    let member = Member::new()?;
    let here = (&member.site.rig.mem, &member.site.rig.core);
    let post = &here.0.post;
    for (seed, key) in [(200, None), (201, Some([8; 32]))] {
        post.deploys.set(key);
        let got = question(here, Order::Administrator, seed)?;
        assert_eq!(got, Err(CommandError::Refused));
    }
    post.deploys.set(Some([9; 32]));
    let got = question(here, Order::Administrator, 202)?;
    assert_eq!(got, Ok(Reply::Administrator(true)));
    for (seed, order) in [
        (203, link("ada")),
        (204, Order::Keys),
        (205, Order::Backup),
        (206, Order::Rewrap { page: 0 }),
        (208, Order::Administrators),
        (207, replace(&["one"], true)),
    ] {
        assert_eq!(question(here, order, seed)?, Ok(Reply::Forbidden));
    }
    assert_eq!(noted(here.0)?, Vec::<String>::new());
    Ok(())
}

#[test]
fn the_length_of_an_answer_to_a_deploy_does_not_tell_what_it_says() -> Check {
    let (mut e, key, now) = (seeded(260), Secret::new([9; 32]), UnixTime::new(common::T0));
    let command = Command::new(Order::Administrator, &mut e);
    let sealed = command.seal(DEPLOY_KEY, &key, now, &mut e);
    let received = Received::open(&sealed.ok_or("not sealed")?, &key).ok_or("not opened")?;
    let mut lengths = BTreeSet::new();
    for reply in [
        Reply::Administrator(true),
        Reply::Administrator(false),
        Reply::Forbidden,
        Reply::Failed,
        Reply::Unknown,
        Reply::Untimely(u64::MAX),
    ] {
        let message = received.answered(&reply, DEPLOY_KEY, &key, now, &mut e);
        let message = message.ok_or("no answer")?;
        assert_eq!(command.answer(&message, &key), Some(reply));
        lengths.insert(message.len());
    }
    assert_eq!(lengths.len(), 1, "{lengths:?}");
    Ok(())
}

#[test]
fn a_founder_without_a_passkey_is_no_administrator_yet() -> Check {
    let rig = Rig::new()?;
    let here = (&rig.mem, &rig.core);
    rig.mem.now.set(common::T0);
    rig.mem.post.open(&[1]);
    rig.mem.post.deploys.set(Some([9; 32]));
    let no = Ok(Reply::Administrator(false));
    assert_eq!(question(here, Order::Administrator, 210)?, no);
    rig.mem.seed.set(211);
    let got = common::setup::setup_of(&rig.mem, &rig.core, &rig.setup)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(question(here, Order::Administrator, 212)?, no);
    Ok(())
}

#[test]
fn an_active_member_beside_an_administrator_whom_a_restore_holds_is_no_administrator() -> Check {
    let mut member = Member::new()?;
    member.account = member.site.first.token().account().clone();
    member.hold(240)?;
    member.mem().post.deploys.set(Some([9; 32]));
    let here = (member.mem(), &member.site.rig.core);
    let got = question(here, Order::Administrator, 241)?;
    assert_eq!(got, Ok(Reply::Administrator(false)));
    Ok(())
}

#[test]
fn the_administrators_who_are_active_are_named_and_nobody_else() -> Check {
    let mut member = Member::new()?;
    let named = |member: &Member, seed| {
        let here = (member.mem(), &member.site.rig.core);
        answer(here, &held(&[(1, 7)])?, 1, Order::Administrators, seed)
    };
    let ada = Reply::Administrators(vec!["ada".to_owned()]);
    assert_eq!(named(&member, 270)?, ada);
    member.account = member.site.first.token().account().clone();
    member.hold(271)?;
    assert_eq!(named(&member, 272)?, Reply::Administrators(Vec::new()));
    Ok(())
}

#[test]
fn whoever_is_made_an_administrator_or_a_member_is_one_for_the_operator_at_once() -> Check {
    let home = Home::new()?;
    let (ada, bob) = (
        home.member.site.first.context().account().to_string(),
        home.member.account.to_string(),
    );
    let here = (home.member.mem(), &home.member.site.rig.core);
    let custody = held(&[(1, 7)])?;
    for (seed, who, change, now) in [
        (
            280,
            &bob,
            r#"{"from":"member","role":"admin"}"#,
            &["ada", "bob"][..],
        ),
        (281, &ada, r#"{"from":"admin","role":"member"}"#, &["bob"]),
    ] {
        assert_eq!(home.admin(Route::SetRole, who, change)?.0, 204);
        let said = answer(here, &custody, 1, Order::Administrators, seed)?;
        let Reply::Administrators(mut names) = said else {
            return Err(format!("{said:?}"));
        };
        names.sort();
        assert_eq!(names, now);
    }
    Ok(())
}

#[test]
fn to_look_for_administrators_costs_one_call_a_person() -> Check {
    let member = Member::new()?;
    let here = (member.mem(), &member.site.rig.core);
    here.0.forget();
    answer(here, &held(&[(1, 7)])?, 1, Order::Administrators, 275)?;
    let calls = here.0.calls().into_iter();
    let people = calls.filter(|(object, _)| matches!(object, Object::Account(_)));
    assert_eq!(people.count(), 2);
    Ok(())
}

#[test]
fn an_administrator_that_cannot_be_read_is_no_answer() -> Check {
    for (seed, nth) in [(220, 1), (230, 2)] {
        let member = Member::new()?;
        let here = (&member.site.rig.mem, &member.site.rig.core);
        here.0.post.deploys.set(Some([9; 32]));
        here.0.script(nth, Script::Fail(RpcError::Store));
        let got = question(here, Order::Administrator, seed)?;
        assert_eq!(got, Ok(Reply::Failed), "{nth}");
    }
    Ok(())
}

struct Named([u8; 16]);

impl Entropy for Named {
    fn fill(&mut self, out: &mut [u8]) {
        for (byte, own) in out.iter_mut().zip(self.0.iter().cycle()) {
            *byte = *own;
        }
    }
}

#[test]
fn a_command_whose_id_is_the_key_of_another_row_is_refused() -> Check {
    let member = Member::new()?;
    let (mem, core) = (&member.site.rig.mem, &member.site.rig.core);
    let custody = held(&[(1, 7)])?;
    for (id, good) in [
        (*b"ident/groups/all", false),
        (*b"ident/groups/now", false),
        (*b"ident/hidden/all", false),
        (*b"ident/messages/\x03", false),
        (*b"ident/log/\0\0\0\0\0\x09", false),
        (*b"ident/log/\xff\xff\xff\xff\xff\xff", false),
        (*b"ident/messages/\x08", true),
    ] {
        let command = Command::new(Order::Keys, &mut Named(id));
        let sealed = command.seal(1, &key(1)?, mem.clock(), &mut seeded(40));
        let before = rows(mem);
        let got = run(mem, core, &custody, &sealed.ok_or("not sealed")?)?;
        if good {
            assert!(command.is_answered_by(&ok(got)?));
        } else {
            assert_eq!(got, Err(CommandError::Refused), "{id:?}");
            assert_eq!(rows(mem), before);
        }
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
    assert_eq!(
        noted(&rig.mem)?,
        [
            "key-replaced  done",
            "key-replaced  missing",
            "key-replaced  missing"
        ]
    );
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
        let account = ident_accounts::AccountId::generate(&mut seeded(4_000 + u64::from(n)));
        let step = core.invite(admin, &account, invitee, Delivery::Copy, mem.clock());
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
