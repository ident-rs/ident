use crate::common;

use common::enrol::{FINISH, Jar, challenged, finish_of};
use common::log::{acts, changes, log, rows, texts};
use common::member::{BY_CODE, code_body};
use common::passkey::Authenticator;
use common::setup::{JSON, OWN, SETUP, body_of, sent};
use common::table::TABLE;
use common::{Check, Rig, Script, Shape, T0, at, lent, ok, shape};
use ident_base::{Codec as _, Effect, Slot, Store as _};
use ident_host::{API_PREFIX, Object, ProviderKey, Route, RpcError};
use ident_testkit::seeded;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::services::{Home, WIKI, illustrated, jpeg, logo_form, picture_form, png, sections};

const SESSION: &str = "AAAAAAAAAAAAAAAAAAAAAA";
const DAY: u64 = 86_400;

/// What a request asks for: its route, what stands for `{id}`, and the body.
type Ask = (Route, String, String);

/// A home with the signing keys that applications and groups are read with.
fn desk() -> Result<Home, String> {
    let (home, site) = (Home::new()?, crate::token::Site::new()?);
    let keys = site.rig.object_contents().into_iter();
    for (key, row) in keys.filter(|(key, _)| matches!(key, ProviderKey::Ring(_))) {
        put(&home, key, row)?;
    }
    Ok(home)
}

fn send(home: &Home, request: http::Request<Vec<u8>>) -> Result<Shape, String> {
    let (mem, custody) = (home.member.mem(), common::custody::held(&[(1, 7)])?);
    mem.fresh.set(true);
    mem.forget();
    let (shell, core) = (lent(mem, &custody), &home.member.site.rig.core);
    let got = common::setup::dressed(&shell, core, request)?;
    Ok(shape(&common::undressed(got)?))
}

fn ask(home: &Home, who: &[String], (route, rest, body): &Ask) -> Result<Shape, String> {
    let path = route.path().replace("{id}/sessions/{session}", "{id}");
    let path = format!("{API_PREFIX}{}", path.replace("{id}", rest));
    let (origins, types): (&[&str], &[&str]) = match route.method() {
        "GET" => (&[], &[]),
        "DELETE" => (&[OWN], &[]),
        _ => (&[OWN], &[JSON]),
    };
    let body = body.as_bytes();
    send(
        home,
        sent(route.method(), &path, origins, types, body, who)?,
    )
}

fn admin(home: &Home, route: Route, rest: &str, body: &str) -> Result<Shape, String> {
    ask(home, &home.ada, &(route, rest.to_owned(), body.to_owned()))
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Reply {
    id: String,
    version: Option<u64>,
    since: Option<u64>,
    secret: Option<String>,
    link: Option<String>,
    reason: String,
    detail: String,
    next: Option<u64>,
    entries: Vec<Shown>,
    sessions: Vec<Reply>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct Shown {
    number: u64,
    act: Option<String>,
    lost: Option<String>,
    on: common::log::Named,
    who: common::log::Named,
    request: Option<String>,
    end: Option<common::log::End>,
}

fn reply(got: &Shape) -> Reply {
    serde_json::from_slice(&got.2).unwrap_or_default()
}

const APP: &str = r#"{"client_id":"photos","client_name":"Photos","redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"client_secret_basic","id_token_signed_response_alg":"ES256"}"#;
const INVITE: &str = r#"{"username":"eve","email":"eve@example.org","name":"Eve","role":"member","groups":["staff"],"delivery":"copy"}"#;
const HELLO: &str = r#"{"to":"everybody","text":"Hello"}"#;

fn version(home: &Home, route: Route) -> Result<u64, String> {
    let got = admin(home, route, "", "")?;
    reply(&got).version.ok_or_else(|| "no version".to_owned())
}

fn app_form(home: &Home, entry: &str) -> Result<String, String> {
    let got = reply(&admin(home, Route::Applications, "", "")?).version;
    let at = got.map_or_else(String::new, |at| format!(r#""version":{at},"#));
    Ok(format!(r#"{{{at}"application":{entry}}}"#))
}

fn make(home: &Home, group: &str) -> Check {
    let body = naming(home, group)?;
    assert_eq!(admin(home, Route::GroupMake, "", &body)?.0, 204);
    Ok(())
}

fn groups_seen(home: &Home) -> Result<String, String> {
    #[derive(Deserialize)]
    struct Seen {
        version: String,
    }
    let got = admin(home, Route::Groups, "", "")?;
    ok(serde_json::from_slice::<Seen>(&got.2)).map(|seen| seen.version)
}

fn naming(home: &Home, group: &str) -> Result<String, String> {
    let seen = groups_seen(home)?;
    Ok(format!(r#"{{"version":"{seen}","name":"{group}"}}"#))
}

/// Sets the stage for a route that changes something, and gives the act and how to ask for it.
/// Nothing for a route on which nobody acts as an administrator.
fn act_on(home: &Home, route: Route) -> Result<Option<(&'static str, Ask)>, String> {
    let bob = home.member.account.to_string();
    let empty = || "{}".to_owned();
    let add_app = || -> Result<String, String> {
        let form = app_form(home, APP)?;
        let got = admin(home, Route::ApplicationAdd, "", &form)?;
        assert_eq!(got.0, 200, "{}", String::from_utf8_lossy(&got.2));
        Ok(common::digest("photos").to_b64url())
    };
    let (act, rest, body) = match route {
        Route::Invite => {
            make(home, "staff")?;
            ("invited", String::new(), INVITE.to_owned())
        }
        Route::Delete => ("deleted", bob, String::new()),
        Route::Disable => ("disabled", bob, empty()),
        Route::Enable => ("enabled", bob, empty()),
        Route::Open => ("opened", bob, empty()),
        Route::SetGroups => {
            make(home, "staff")?;
            let body = r#"{"from":["readers"],"groups":["staff"]}"#;
            ("groups-changed", bob, body.to_owned())
        }
        Route::ChangeName => (
            "name-changed",
            bob,
            r#"{"from":"Bob","name":"Bobby"}"#.to_owned(),
        ),
        Route::ChangeEmail => {
            let body = r#"{"from":"bob@example.org","email":"new@example.org"}"#;
            ("email-changed", bob, body.to_owned())
        }
        Route::Vouch => {
            let body = r#"{"email":"bob@example.org"}"#;
            ("email-vouched", bob, body.to_owned())
        }
        Route::SetEnd => (
            "end-changed",
            bob,
            r#"{"from":null,"end":100000000000}"#.to_owned(),
        ),
        Route::SetRole => (
            "role-changed",
            bob,
            r#"{"from":"member","role":"admin"}"#.to_owned(),
        ),
        Route::AdminLink => ("link-made", bob, empty()),
        Route::UserSessionsEnd => ("sessions-ended", bob, String::new()),
        Route::UserSessionEnd => {
            let all = reply(&admin(home, Route::UserSessions, &bob, "")?).sessions;
            let one = all.first().ok_or("no session")?;
            let rest = format!("{bob}/sessions/{}", one.id);
            ("session-ended", rest, String::new())
        }
        Route::GroupMake => ("group-made", String::new(), naming(home, "crew")?),
        Route::GroupRename => {
            make(home, "crew")?;
            let body = naming(home, "writers")?;
            ("group-renamed", "crew".to_owned(), body)
        }
        Route::GroupRemove => {
            make(home, "crew")?;
            let rest = format!("crew?version={}", groups_seen(home)?);
            ("group-removed", rest, String::new())
        }
        Route::ApplicationAdd => ("application-added", String::new(), app_form(home, APP)?),
        Route::ApplicationReplace => {
            let id = add_app()?;
            let form = app_form(home, &APP.replace("Photos", "Pictures"))?;
            ("application-changed", id, form)
        }
        Route::ApplicationRemove => {
            let id = add_app()?;
            let at = version(home, Route::Applications)?;
            let rest = format!("{id}?version={at}");
            ("application-removed", rest, String::new())
        }
        Route::ApplicationSecret => {
            let id = add_app()?;
            let at = version(home, Route::Applications)?;
            ("secret-renewed", id, format!(r#"{{"version":{at}}}"#))
        }
        Route::ServiceAdd => ("service-added", String::new(), home.form(WIKI)?),
        Route::ServicesOrder => {
            let wiki = home.add(WIKI)?;
            let at = version(home, Route::AdminServices)?;
            let body = sections(at, &[("Work", &[&wiki])]);
            ("services-ordered", String::new(), body)
        }
        Route::ServiceReplace => {
            let wiki = home.add(WIKI)?;
            let form =
                home.form(&WIKI.replace(r#""description":"""#, r#""description":"Hello""#))?;
            ("service-changed", wiki, form)
        }
        Route::ServiceRemove => {
            let wiki = home.add(WIKI)?;
            let at = version(home, Route::AdminServices)?;
            let rest = format!("{wiki}?version={at}");
            ("service-removed", rest, String::new())
        }
        Route::LogoReplace => {
            let wiki = home.add(WIKI)?;
            let at = version(home, Route::AdminServices)?;
            ("logo-changed", wiki, logo_form(at, &png(b"one")))
        }
        Route::PictureAdd => {
            let wiki = home.add(&illustrated(&[&jpeg(b"one")]))?;
            let at = version(home, Route::AdminServices)?;
            ("picture-added", wiki, picture_form(at, &jpeg(b"one")))
        }
        Route::ServiceHide => {
            let alone = home.add(&WIKI.replace(r#"["readers"]"#, "[]"))?;
            ("service-hidden", alone, empty())
        }
        Route::Export => ("exported", String::new(), empty()),
        Route::MessageSend => ("message-sent", String::new(), HELLO.to_owned()),
        Route::MessageRemove => {
            let id = reply(&admin(home, Route::MessageSend, "", HELLO)?).id;
            ("message-removed", id, String::new())
        }
        other if !other.path().starts_with("/admin/") || other.method() == "GET" => {
            return Ok(None);
        }
        other => return Err(format!("{other:?} has no act")),
    };
    Ok(Some((act, (route, rest, body))))
}

fn all_rows(home: &Home) -> Vec<BTreeMap<Vec<u8>, Vec<u8>>> {
    let mem = home.member.mem();
    let objects = [
        home.member.site.home(),
        Object::Account(home.member.account.clone()),
        Object::Directory,
        Object::Passkeys,
    ];
    let core = objects.iter().map(|object| {
        let rows = mem.core_contents(object).into_iter();
        rows.map(|(key, row)| (key.encode(), row)).collect()
    });
    let own = home.rows().into_iter();
    let own = own.map(|(key, row)| (key.encode(), row)).collect();
    core.chain([own]).collect()
}

fn put(home: &Home, key: ProviderKey, row: Vec<u8>) -> Check {
    let mut store = home.member.mem().store.borrow_mut();
    store_row(&mut store, key, row)
}

/// No effect may have the id of another.
static NEXT: AtomicU64 = AtomicU64::new(50_000_000);

fn store_row(store: &mut common::Object0, key: ProviderKey, row: Vec<u8>) -> Check {
    let seen = ok(store.load(std::slice::from_ref(&key), at(T0)))?;
    let mut e = seeded(NEXT.fetch_add(1, Ordering::Relaxed));
    let effect = match seen.get(&key) {
        Some(Slot::Row(held)) => Effect::updated(&mut e, key, held, row, None),
        _ => Effect::created(&mut e, key, row, None),
    };
    ok(ok(store.apply(&effect, at(T0)))?).map(|_| ())
}

/// The head as it is stored: the next number, the day, and how many each account has made.
fn head(next: u64, day: u64, counts: &[(&ident_accounts::AccountId, u16)]) -> Vec<u8> {
    let mut row = vec![1];
    row.extend(next.to_be_bytes());
    row.extend(day.to_be_bytes());
    for (account, count) in counts {
        row.extend(account.as_bytes());
        row.extend(count.to_be_bytes());
    }
    row
}

#[test]
fn every_route_that_changes_something_for_an_administrator_leaves_one_entry() -> Check {
    let mut seen = 0;
    for &(route, ..) in TABLE {
        let home = desk()?;
        let Some((act, asked)) = act_on(&home, route)? else {
            continue;
        };
        seen += 1;
        let before = log(home.member.mem())?.len();
        let refused = ask(&home, &home.bob, &asked)?;
        assert_eq!(refused.0, 403, "{route:?}");
        assert_eq!(log(home.member.mem())?.len(), before, "{route:?}");

        let got = ask(&home, &home.ada, &asked)?;
        assert!([200, 204].contains(&got.0), "{route:?} {}", got.0);
        let all = log(home.member.mem())?;
        let one = all.first().ok_or("no entry")?;
        assert_eq!(all.len(), before + 1, "{route:?}");
        assert_eq!((one.act.as_str(), one.how()), (act, "done"), "{route:?}");
        let who = (one.who.kind.as_str(), one.who.username.as_deref());
        assert_eq!(who, ("administrator", Some("ada")), "{route:?}");
        assert!(one.who.session.is_some(), "{route:?}");
        assert!(!one.on.kind.is_empty(), "{route:?}");

        let text = texts(home.member.mem())?.concat();
        let (sent, got) = (&asked.2, reply(&got));
        let hidden = [
            got.secret.as_deref(),
            got.link.as_deref(),
            Some("@"),
            Some("://"),
            Some("Hello"),
        ];
        let images = sent.split('"').filter(|text| text.len() > 60);
        for hidden in hidden.into_iter().flatten().chain(images) {
            assert!(!text.contains(hidden), "{route:?} tells {hidden}");
        }
    }
    assert_eq!(seen, 31);
    Ok(())
}

#[test]
fn an_act_whose_entry_cannot_be_written_is_not_done() -> Check {
    for &(route, ..) in TABLE {
        let home = desk()?;
        let Some((_, asked)) = act_on(&home, route)? else {
            continue;
        };
        put(&home, ProviderKey::LogHead, vec![9])?;
        let before = all_rows(&home);
        let got = ask(&home, &home.ada, &asked)?;
        assert_eq!(got.0, 500, "{route:?}");
        assert!(all_rows(&home) == before, "{route:?}");
    }
    Ok(())
}

fn renaming(home: &Home) -> Ask {
    let body = r#"{"from":"Bob","name":"Bobby"}"#.to_owned();
    (Route::ChangeName, home.member.account.to_string(), body)
}

#[test]
fn a_stop_leaves_no_act_without_its_entry() -> Check {
    let home = desk()?;
    assert_eq!(ask(&home, &home.ada, &renaming(&home))?.0, 204);
    let calls = home.member.mem().calls().len();
    let mut kinds = std::collections::BTreeSet::new();
    for nth in 0..calls {
        for script in [Script::Fail, |_| Script::Lose] {
            let home = desk()?;
            let (mem, before) = (home.member.mem(), all_rows(&home));
            mem.script(nth, script(RpcError::Store));
            for next in nth + 1..nth + 4 {
                mem.script(next, Script::Fail(RpcError::Store));
            }
            let status = ask(&home, &home.ada, &renaming(&home))?.0;
            let done = all_rows(&home) != before;
            let how = match log(mem)?.as_slice() {
                [] => "nothing".to_owned(),
                [one] => one.how().to_owned(),
                more => return Err(format!("{} entries", more.len())),
            };
            assert!(status == 503 || status == 204 && done, "{nth}: {status}");
            assert!(!done || how != "nothing", "{nth}");
            assert!(done || how != "done", "{nth}");
            kinds.insert((how, done));
        }
    }
    let want = [
        ("done", true),
        ("nothing", false),
        ("open", false),
        ("open", true),
    ];
    let want = want.map(|(how, done)| (how.to_owned(), done));
    assert_eq!(kinds, want.into());
    Ok(())
}

#[test]
fn two_acts_at_once_have_two_numbers() -> Check {
    let twin = desk()?;
    assert_eq!(ask(&twin, &twin.ada, &renaming(&twin))?.0, 204);
    let calls = twin.member.mem().calls();
    let write = calls
        .iter()
        .position(|call| *call == (Object::Provider, "apply"));
    let theirs: Vec<_> = {
        let rows = twin.member.mem().store.borrow().contents(at(T0));
        let logged = |key: &ProviderKey| matches!(key, ProviderKey::Log(_) | ProviderKey::LogHead);
        rows.into_iter().filter(|(key, _)| logged(key)).collect()
    };
    assert_eq!(theirs.len(), 2);

    let home = desk()?;
    let mem = home.member.mem();
    let hook = move |store: &mut common::Object0| {
        let mut theirs = theirs.into_iter();
        theirs.try_for_each(|(key, row)| store_row(store, key, row))
    };
    mem.script(write.ok_or("no apply")?, Script::Hook(Box::new(hook)));
    assert_eq!(ask(&home, &home.ada, &renaming(&home))?.0, 204);
    let keys: Vec<_> = rows(mem).into_keys().collect();
    assert_eq!(keys, [ProviderKey::Log(0), ProviderKey::Log(1)]);
    assert!(log(mem)?.iter().all(|one| one.how() == "done"));
    Ok(())
}

#[test]
fn the_last_act_of_a_day_is_the_thousandth_for_that_administrator_alone() -> Check {
    let home = desk()?;
    let mem = home.member.mem();
    let ada = home.member.site.first.context().account().clone();
    let today = mem.now.get() / DAY;
    put(&home, ProviderKey::LogHead, head(0, today, &[(&ada, 999)]))?;
    assert_eq!(ask(&home, &home.ada, &renaming(&home))?.0, 204);
    let before = all_rows(&home);
    let back: Ask = (
        Route::ChangeName,
        home.member.account.to_string(),
        r#"{"from":"Bobby","name":"Bob"}"#.to_owned(),
    );
    let got = ask(&home, &home.ada, &back)?;
    let said = reply(&got);
    assert_eq!((got.0, said.reason.as_str()), (409, "log"));
    assert!(said.detail.contains("not made"), "{}", said.detail);
    assert!(all_rows(&home) == before);
    assert_eq!(log(mem)?.len(), 1);

    let (other, _) = home.member.site.other()?;
    let other = home.member.site.cookies(&other);
    assert_eq!(ask(&home, &other, &back)?.0, 204);
    assert_eq!(log(mem)?.len(), 2);

    Ok(())
}

#[test]
fn a_session_that_used_up_its_day_does_not_keep_its_person_from_recovering() -> Check {
    let home = desk()?;
    let (member, mem) = (&home.member, home.member.mem());
    let today = mem.now.get() / DAY;
    let used = head(0, today, &[(&member.account, 1_000)]);
    put(&home, ProviderKey::LogHead, used)?;
    let mut jar = Jar::default();
    let code = member.codes.first().ok_or("no code")?;
    let got = jar.send(&member.site.rig, BY_CODE, &code_body("bob", code), 760)?;
    assert_eq!(got.status().as_u16(), 200);
    let device = Authenticator::named(b"the-new-credential");
    let made = device.register(&challenged(&member.site.rig, &mut jar, 761)?);
    let got = jar.send(&member.site.rig, FINISH, &finish_of("Key", &made), 762)?;
    assert_eq!(got.status().as_u16(), 200);
    let want = ("recovered".to_owned(), "bob".to_owned(), "done".to_owned());
    assert_eq!(acts(mem)?, [want]);
    Ok(())
}

#[test]
fn the_longest_entry_fits() -> Check {
    let home = desk()?;
    let names = |letter: &str| -> Result<String, String> {
        let long = |n: usize| format!("{}{n:02}", letter.repeat(30));
        let names: Vec<_> = (0..96).map(long).collect();
        names.iter().try_for_each(|name| make(&home, name))?;
        Ok(format!("{names:?}"))
    };
    let (a, b) = (names("a")?, names("b")?);
    let bob = home.member.account.to_string();
    let first = format!(r#"{{"from":["readers"],"groups":{a}}}"#);
    let then = format!(r#"{{"from":{a},"groups":{b}}}"#);
    for body in [first, then] {
        let got = ask(&home, &home.ada, &(Route::SetGroups, bob.clone(), body))?;
        assert_eq!(got.0, 204);
    }
    let text = texts(home.member.mem())?;
    let longest = text.first().ok_or("no entry")?;
    assert!((6_700..8_192).contains(&longest.len()), "{}", longest.len());
    assert!(longest.contains(&"a".repeat(30)) && longest.contains(&"b".repeat(30)));
    Ok(())
}

#[test]
fn a_refused_act_has_the_word_of_its_refusal() -> Check {
    let home = desk()?;
    let ada = home.member.site.first.context().account().to_string();
    make(&home, "crew")?;
    let asks = [
        (Route::Disable, ada, "{}".to_owned()),
        (Route::Delete, SESSION.to_owned(), String::new()),
        (Route::GroupMake, String::new(), naming(&home, "crew")?),
        (
            Route::SetGroups,
            home.member.account.to_string(),
            r#"{"from":["staff"],"groups":[]}"#.to_owned(),
        ),
    ];
    for asked in &asks {
        assert!(ask(&home, &home.ada, asked)?.0 >= 400, "{asked:?}");
    }
    let log = log(home.member.mem())?;
    let how: Vec<_> = log
        .iter()
        .rev()
        .skip(1)
        .map(|one| one.how().to_owned())
        .collect();
    assert_eq!(how, ["last-admin", "missing", "taken", "changed"]);
    Ok(())
}

#[test]
fn what_was_changed_is_told_with_its_old_and_its_new_value() -> Check {
    let home = desk()?;
    make(&home, "staff")?;
    for (route, body, want) in [
        (
            Route::SetGroups,
            r#"{"from":["readers"],"groups":["staff"]}"#,
            r#"[{"what":"groups","old":["readers"],"new":["staff"]}]"#,
        ),
        (
            Route::ChangeName,
            r#"{"from":"Bob","name":"Bobby"}"#,
            r#"[{"what":"name","old":"Bob","new":"Bobby"}]"#,
        ),
        (
            Route::SetEnd,
            r#"{"from":null,"end":100000000000}"#,
            r#"[{"what":"last-day","new":100000000000}]"#,
        ),
        (
            Route::ChangeEmail,
            r#"{"from":"bob@example.org","email":"new@example.org"}"#,
            r#"[{"what":"setting","name":"email"}]"#,
        ),
    ] {
        let asked = (route, home.member.account.to_string(), body.to_owned());
        assert_eq!(ask(&home, &home.ada, &asked)?.0, 204);
        assert_eq!(changes(home.member.mem())?, want, "{route:?}");
    }
    Ok(())
}

#[test]
fn a_wrong_setup_token_writes_nothing_and_a_setup_is_one_entry_when_it_is_finished() -> Check {
    let rig = Rig::new()?;
    rig.mem.now.set(T0);
    let mut jar = Jar::default();
    let wrong = ident_accounts::SetupToken::generate(&mut seeded(9_999));
    let got = jar.send(&rig, SETUP, &body_of(&wrong, "eve"), 50)?;
    assert!(got.status().as_u16() >= 400);
    assert_eq!(log(&rig.mem)?, []);
    let got = jar.send(&rig, SETUP, &body_of(&rig.setup, "ada"), 51)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(log(&rig.mem)?, []);
    let made = Authenticator::new().register(&challenged(&rig, &mut jar, 52)?);
    let got = jar.send(&rig, FINISH, &finish_of("Key", &made), 53)?;
    assert_eq!(got.status().as_u16(), 200);
    let want = ("set-up".to_owned(), "ada".to_owned(), "done".to_owned());
    assert_eq!(acts(&rig.mem)?, [want]);
    Ok(())
}

fn history(home: &Home, query: &str) -> Result<Reply, String> {
    let path = format!("{OWN}{API_PREFIX}/admin/history{query}");
    let request = common::request("GET", &path, &home.ada)?;
    let got = send(home, request)?;
    assert_eq!(got.0, 200, "{query}");
    ok(serde_json::from_slice(&got.2))
}

fn words(reply: &Reply) -> Vec<&str> {
    let words = reply.entries.iter();
    words
        .filter_map(|one| one.act.as_deref().or(one.lost.as_deref()))
        .collect()
}

#[test]
fn a_deleted_persons_entries_keep_their_name_and_a_gap_is_shown() -> Check {
    let home = desk()?;
    let bob = home.member.account.to_string();
    for (route, body) in [
        (Route::Disable, "{}"),
        (Route::Enable, "{}"),
        (Route::Delete, ""),
    ] {
        let asked = (route, bob.clone(), body.to_owned());
        assert_eq!(ask(&home, &home.ada, &asked)?.0, 204);
    }
    let asked = (Route::GroupMake, String::new(), naming(&home, "crew")?);
    assert_eq!(ask(&home, &home.ada, &asked)?.0, 204);

    let all = history(&home, "")?;
    assert_eq!(
        words(&all),
        ["group-made", "deleted", "enabled", "disabled"]
    );
    assert_eq!(all.next, None);
    let of_bob = history(&home, &format!("?person={bob}"))?;
    assert_eq!(words(&of_bob), ["deleted", "enabled", "disabled"]);
    let named = |one: &Shown| one.on.name.as_deref() == Some("bob");
    assert!(of_bob.entries.iter().all(named));
    assert_eq!(words(&history(&home, "?act=enabled")?), ["enabled"]);
    assert_eq!(
        words(&history(&home, "?kind=group&thing=crew")?),
        ["group-made"]
    );
    assert_eq!(words(&history(&home, "?before=1")?), ["disabled"]);
    assert_eq!(
        words(&history(&home, "?from=99999999999")?),
        Vec::<&str>::new()
    );

    let gone = Effect::consumed(&mut seeded(8_800), ProviderKey::Log(1));
    let mem = home.member.mem();
    ok(ok(mem.store.borrow_mut().apply(&gone, at(T0)))?)?;
    put(&home, ProviderKey::Log(2), b"\x01{}".to_vec())?;
    let all = history(&home, "")?;
    assert_eq!(words(&all), ["group-made", "unread", "missing", "disabled"]);

    for query in [
        "?",
        "?act=",
        "?act=nothing",
        "?person=x",
        "?before=01",
        "?before=1&before=1",
        "?since=-1",
        "?more=1",
    ] {
        let path = format!("{OWN}{API_PREFIX}/admin/history{query}");
        let request = common::request("GET", &path, &home.ada)?;
        assert_eq!(send(&home, request)?.0, 400, "{query}");
    }
    let request = common::request(
        "GET",
        &format!("{OWN}{API_PREFIX}/admin/history"),
        &home.bob,
    )?;
    assert_eq!(send(&home, request)?.0, 403);
    Ok(())
}

#[test]
fn the_history_tells_who_changed_a_service_or_an_application_after_it_was_read() -> Check {
    let home = desk()?;
    let (other, _) = home.member.site.other()?;
    let other = home.member.site.cookies(&other);
    let wiki = home.add(WIKI)?;
    let notes = home.add(&WIKI.replace("Wiki", "Notes"))?;
    let app = common::digest("photos").to_b64url();
    let form = app_form(&home, APP)?;
    assert_eq!(admin(&home, Route::ApplicationAdd, "", &form)?.0, 200);

    let service = |name: &str| home.form(&WIKI.replace("Wiki", name));
    let entry = |name: &str| app_form(&home, &APP.replace("Photos", name));
    type Form<'a> = &'a dyn Fn(&str) -> Result<String, String>;
    let cases: [(&str, Route, &str, Route, &str, Form<'_>); 3] = [
        (
            "service",
            Route::AdminService,
            &wiki,
            Route::ServiceReplace,
            &wiki,
            &service,
        ),
        (
            "service",
            Route::AdminServices,
            "",
            Route::ServiceReplace,
            &notes,
            &service,
        ),
        (
            "application",
            Route::Applications,
            "",
            Route::ApplicationReplace,
            &app,
            &entry,
        ),
    ];
    for (kind, read, rest, save, id, form) in cases {
        let change = |who: &[String], body: String| ask(&home, who, &(save, id.to_owned(), body));
        assert!(change(&home.ada, form("Before")?)?.0 < 300);
        let since = reply(&admin(&home, read, rest, "")?).since;
        let query = format!("?kind={kind}&thing={id}&since={}", since.ok_or("no since")?);
        assert_eq!(words(&history(&home, &query)?), Vec::<&str>::new());

        let stale = form("Mine")?;
        assert!(change(&other, form("Theirs")?)?.0 < 300);
        assert_eq!(change(&home.ada, stale)?.0, 409, "{kind}");
        let found = history(&home, &query)?;
        let told = found.entries.iter().map(|one| {
            let how = one.end.as_ref().map(|end| end.how.as_str());
            (one.who.username.as_deref(), how)
        });
        let want = [(Some("ada"), Some("refused")), (Some("bob"), Some("done"))];
        assert_eq!(told.collect::<Vec<_>>(), want, "{kind}");
        assert_eq!(found.next, None);
    }
    Ok(())
}

#[test]
fn a_message_to_several_is_in_the_history_of_each_person_it_names() -> Check {
    let home = desk()?;
    let ada = home.member.site.first.context().account().to_string();
    let bob = home.member.account.to_string();
    home.member.mem().define(&["staff"])?;
    let to = format!(r#"{{"several":{{"groups":["staff"],"people":["{bob}"]}}}}"#);
    let body = format!(r#"{{"to":{to},"text":"Hello"}}"#);
    assert_eq!(admin(&home, Route::MessageSend, "", &body)?.0, 200);
    let told = changes(home.member.mem())?;
    assert_eq!(told, format!(r#"[{{"what":"to","to":{to}}}]"#));
    for (person, want) in [(&bob, 1), (&ada, 1), (&SESSION.to_owned(), 0)] {
        let found = history(&home, &format!("?person={person}"))?;
        assert_eq!(found.entries.len(), want, "{person}");
    }
    Ok(())
}

#[test]
fn an_export_is_noted_for_an_administrator_who_signed_in_just_now() -> Check {
    let home = desk()?;
    let mem = home.member.mem();
    for body in ["", r#"{"of":"people"}"#, "[]"] {
        assert_eq!(admin(&home, Route::Export, "", body)?.0, 400, "{body}");
    }
    let now = mem.now.replace(T0 + ident_accounts::FRESH_SECS + 1);
    assert_eq!(admin(&home, Route::Export, "", "{}")?.0, 403);
    mem.now.set(now);
    assert_eq!(log(mem)?, []);
    assert_eq!(admin(&home, Route::Export, "", "{}")?.0, 204);
    let found = history(&home, "?act=exported&kind=deployment")?;
    assert_eq!(words(&found), ["exported"]);
    Ok(())
}

#[test]
fn a_filter_that_finds_nothing_says_where_to_go_on_and_a_time_is_found_at_once() -> Check {
    let home = desk()?;
    let disable = (
        Route::Disable,
        home.member.account.to_string(),
        "{}".to_owned(),
    );
    assert_eq!(ask(&home, &home.ada, &disable)?.0, 204);
    let first = texts(home.member.mem())?.pop().ok_or("no entry")?;
    let asked = (Route::Enable, disable.1.clone(), "{}".to_owned());
    assert_eq!(ask(&home, &home.ada, &asked)?.0, 204);
    let newest = texts(home.member.mem())?.swap_remove(0);
    let start = home.member.mem().now.get();
    let at = |secs: u64| {
        [
            b"\x01",
            newest
                .replace(&start.to_string(), &secs.to_string())
                .as_bytes(),
        ]
        .concat()
    };
    put(
        &home,
        ProviderKey::Log(0),
        [b"\x01", first.as_bytes()].concat(),
    )?;
    let count = 2_100;
    for number in 1..count {
        put(&home, ProviderKey::Log(number), at(start + number * 7_200))?;
    }
    put(&home, ProviderKey::LogHead, head(count, 0, &[]))?;

    let part = history(&home, "?act=disabled")?;
    assert_eq!((words(&part), part.next), (Vec::new(), Some(count - 2_048)));
    let rest = history(&home, &format!("?act=disabled&before={}", count - 2_048))?;
    assert_eq!((words(&rest), rest.next), (vec!["disabled"], None));

    for (since, entries, next) in [
        (count - 3, 3, None),
        (count - 64, 64, None),
        (5, 64, Some(count - 64)),
        (count + 9, 0, None),
    ] {
        let page = history(&home, &format!("?since={since}"))?;
        assert_eq!((page.entries.len(), page.next), (entries, next), "{since}");
    }
    let none = history(&home, &format!("?act=disabled&since={}", count - 200))?;
    assert_eq!((words(&none), none.next), (Vec::new(), None));

    let page = history(&home, "")?;
    assert_eq!((page.entries.len(), page.next), (64, Some(count - 64)));
    let until = start + 500 * 7_200;
    let found = history(&home, &format!("?until={until}"))?;
    assert_eq!(found.entries.first().map(|one| one.number), Some(500));
    assert!(home.member.mem().calls().len() < 10);
    Ok(())
}

/// What the page asks the history for, where a name stands for each id.
#[derive(Deserialize, Serialize)]
struct Asked {
    ask: String,
    status: u16,
    body: Box<RawValue>,
}

/// The tests of the page have a host of their own, which has to answer the same.
#[test]
fn the_host_that_the_page_is_tested_with_answers_as_this_one() -> Check {
    let home = desk()?;
    let (ada, bob) = (
        home.member.site.first.context().account().to_string(),
        home.member.account.to_string(),
    );
    let end = r#"{"from":1000000,"end":100000000000}"#;
    for (route, rest, body) in [
        (Route::Disable, &ada, "{}"),
        (Route::SetEnd, &bob, end),
        (Route::Enable, &bob, "{}"),
    ] {
        admin(&home, route, rest, body)?;
    }
    for route in [
        Route::ServiceReplace,
        Route::SetGroups,
        Route::SetRole,
        Route::GroupRename,
        Route::ApplicationAdd,
        Route::Export,
    ] {
        let (_, asked) = act_on(&home, route)?.ok_or("no act")?;
        assert!(ask(&home, &home.ada, &asked)?.0 < 300, "{route:?}");
    }
    let to = format!(r#"{{"several":{{"groups":["staff"],"people":["{bob}"]}}}}"#);
    let body = format!(r#"{{"to":{to},"text":"Hello"}}"#);
    assert_eq!(admin(&home, Route::MessageSend, "", &body)?.0, 200);
    let mut all = texts(home.member.mem())?;
    let count = u64::try_from(all.len()).map_err(|e| format!("{e}"))?;
    let newest = all.swap_remove(0);
    let (open, _) = newest.split_once(r#","end""#).ok_or("no end")?;
    let open = format!("{open}}}");
    let operator = format!(
        r#"{{"act":"key-replaced","at":{T0},"who":{{"kind":"operator"}},"on":{{"kind":"keys"}},"changes":[{{"what":"keys","kids":["a","b"],"leaked":true}}],"end":{{"at":{T0},"how":"done"}}}}"#
    );
    for (number, text) in [(count - 1, open.as_str()), (0, &operator), (2, "{}")] {
        let row = [b"\x01", text.as_bytes()].concat();
        put(&home, ProviderKey::Log(number), row)?;
    }
    let gone = Effect::consumed(&mut seeded(8_801), ProviderKey::Log(4));
    ok(ok(home
        .member
        .mem()
        .store
        .borrow_mut()
        .apply(&gone, at(T0)))?)?;

    let mut ids = vec![(ada, "@ada@".to_owned()), (bob, "@bob@".to_owned())];
    for one in history(&home, "")?.entries {
        if let (Some(id), Some(name)) = (one.on.id, one.on.name) {
            ids.push((id, format!("@{name}@")));
        }
        ids.extend(one.request.map(|id| (id, "a-request".to_owned())));
        ids.extend(one.who.session.map(|id| (id, "a-session".to_owned())));
    }
    let want = include_str!("../history.json");
    let asked: Vec<Asked> = ok(serde_json::from_str(want))?;
    let mut got = Vec::new();
    for Asked { ask, .. } in asked {
        let query = ids
            .iter()
            .fold(ask.clone(), |text, (id, name)| text.replace(name, id));
        let path = format!("{OWN}{API_PREFIX}/admin/history{query}");
        let answer = send(&home, common::request("GET", &path, &home.ada)?)?;
        let text = ok(String::from_utf8(answer.2))?;
        let text = ids
            .iter()
            .fold(text, |text, (id, name)| text.replace(id, name));
        let body = ok(RawValue::from_string(text))?;
        let status = answer.0;
        got.push(ok(serde_json::to_string(&Asked { ask, status, body }))?);
    }
    let got = format!("[\n{}\n]\n", got.join(",\n"));
    assert!(got == want, "tests/history.json has to be:\n{got}");
    Ok(())
}

#[test]
fn an_older_release_takes_the_keys_of_the_log_for_those_of_commands() -> Check {
    for (key, end) in [
        (ProviderKey::Log(0), [0; 6]),
        (ProviderKey::Log(0x0102_0304_0506), [1, 2, 3, 4, 5, 6]),
        (ProviderKey::LogHead, [0xff; 6]),
    ] {
        let bytes = key.encode();
        let command = ProviderKey::Command([3; 16]).encode();
        assert_eq!(
            (bytes.len(), bytes.first()),
            (command.len(), command.first())
        );
        assert_eq!(
            bytes.get(1..),
            Some(&[&b"ident/log/"[..], &end].concat()[..])
        );
        assert_eq!(ProviderKey::decode(&bytes), Some(key));
    }
    Ok(())
}
