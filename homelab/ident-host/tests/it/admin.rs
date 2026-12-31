use crate::common;

use common::enrol::{FINISH, Jar, challenged, finish_of};
use common::member::{Member, REDEEM, mail_of};
use common::passkey::{Authenticator, login};
use common::setup::{JSON, OWN, sent};
use common::site::json;
use common::table::TABLE;
use common::{Check, Shape, T0, bare, ok, problem, shape};
use ident_accounts::{AUDIT_PAGE, AccountId, FRESH_SECS, LoggedIn, MailTemplate, ROSTER_PAGE};
use ident_base::b64url_encode;
use ident_host::{API_PREFIX, Object, Route, RpcError};
use ident_testkit::seeded;
use serde::Deserialize;

const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const FORBIDDEN: &str =
    r#"{"type":"https://ident.rs/problem/forbidden","title":"Not allowed","status":403}"#;
const STEP_UP: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Confirm your sign-in to continue","status":403}"#;
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const MISSING: &str =
    r#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;
const TAKEN: &str =
    r#"{"type":"https://ident.rs/problem/taken","title":"Already in use","status":409}"#;
const CHANGED: &str =
    r#"{"type":"https://ident.rs/problem/changed","title":"Changed in the meantime","status":409}"#;
const LAST_ADMIN: &str = r#"{"type":"https://ident.rs/problem/last-admin","title":"The last administrator cannot be removed","status":409}"#;
const INVITE: &str = r#"{"username":"eve","email":"eve@example.org","name":"Eve","role":"member","groups":["staff"],"delivery":"copy"}"#;

const SERVED: [(Route, &str, u16); 17] = [
    (Route::Users, "", 200),
    (Route::Invite, INVITE, 200),
    (Route::User, "", 200),
    (Route::Delete, "", 204),
    (Route::Disable, "{}", 204),
    (Route::Enable, "{}", 204),
    (Route::Open, "{}", 204),
    (Route::OpenAll, "{}", 200),
    (Route::SetGroups, r#"{"from":[],"groups":["staff"]}"#, 204),
    (Route::ChangeName, r#"{"name":"Bobby"}"#, 204),
    (Route::Vouch, r#"{"email":"bob@example.org"}"#, 204),
    (Route::ChangeEmail, r#"{"email":"new@example.org"}"#, 204),
    (Route::SetEnd, r#"{"end":null}"#, 204),
    (Route::AdminLink, "{}", 200),
    (Route::UserSessions, "", 200),
    (Route::UserSessionsEnd, "", 204),
    (Route::Audit, "", 200),
];

fn ask(
    member: &Member,
    route: Route,
    id: &str,
    body: &str,
    cookies: &[String],
) -> Result<Shape, String> {
    let path = format!("{API_PREFIX}{}", route.path().replace("{id}", id));
    let types: &[&str] = if matches!(route.method(), "GET" | "DELETE") {
        &[]
    } else {
        &[JSON]
    };
    let request = sent(
        route.method(),
        &path,
        &[OWN],
        types,
        body.as_bytes(),
        cookies,
    )?;
    let seed = member.mem().seed.get().saturating_add(100);
    Ok(shape(&member.site.send(request, seed)?))
}

fn admin(member: &Member, route: Route, body: &str) -> Result<Shape, String> {
    let cookies = member.site.cookies(&member.site.first);
    ask(member, route, &member.account.to_string(), body, &cookies)
}

fn bob(member: &Member) -> Result<(LoggedIn, Vec<String>), String> {
    let mut device = Authenticator::named(b"the-members-credential");
    again(member, &mut device, 9)
}

fn again(
    member: &Member,
    device: &mut Authenticator,
    round: u8,
) -> Result<(LoggedIn, Vec<String>), String> {
    let (mem, core) = (member.mem(), &member.site.rig.core);
    let now = mem.now.get();
    let live = login(
        mem,
        core,
        &member.site.browser,
        device,
        &member.account,
        round,
        now,
    )?;
    let cookies = member.site.cookies(&live);
    Ok((live, cookies))
}

fn objects(member: &Member) -> [Object; 4] {
    let bob = Object::Account(member.account.clone());
    [member.site.home(), bob, Object::Directory, Object::Passkeys]
}

#[derive(Deserialize)]
struct Made {
    #[serde(default)]
    id: String,
    link: String,
}

#[derive(Deserialize)]
struct Seen {
    email: String,
    standing: String,
    groups: Vec<String>,
}

fn made(shape: &Shape) -> Result<Made, String> {
    ok(serde_json::from_slice(&shape.2))
}

fn opens(member: &Member, link: &str) -> Check {
    let token = link.strip_prefix("/link#").ok_or("no /link#")?;
    let body = format!(r#"{{"token":"{token}"}}"#);
    let request = sent("POST", REDEEM, &[OWN], &[JSON], body.as_bytes(), &[])?;
    assert_eq!(member.site.send(request, 801)?.status().as_u16(), 200);
    Ok(())
}

#[test]
fn every_route_is_refused_to_all_but_an_admin_with_a_fresh_login() -> Check {
    let nobody = AccountId::generate(&mut seeded(9)).to_string();
    let routes = TABLE.iter().filter(|row| row.2.starts_with("/admin/users"));
    let mut served = 0_usize;
    for (route, _, _) in routes {
        let member = Member::new()?;
        let (_, cookies) = bob(&member)?;
        let own = member.site.cookies(&member.site.first);
        let id = member.account.to_string();
        let line = SERVED.iter().find(|line| line.0 == *route);
        let (_, body, status) = line.ok_or(format!("{route:?} has no line"))?;
        let rows = || objects(&member).map(|object| member.mem().core_contents(&object));
        let before = rows();
        for id in [&nobody, &id, &own_id(&member)] {
            let got = ask(&member, *route, id, body, &cookies)?;
            assert_eq!(got, problem(403, FORBIDDEN), "{route:?} by a member");
            let home = Object::Account(member.account.clone());
            assert_eq!(member.mem().calls(), [(home, "load")], "{route:?}");
            let got = ask(&member, *route, id, body, &[])?;
            assert_eq!(got, problem(403, ANONYMOUS), "{route:?} by nobody");
            assert_eq!(member.mem().calls(), [], "{route:?}");
        }
        let now = member.mem().now.replace(T0 + FRESH_SECS + 1);
        for id in [&id, &nobody] {
            let got = ask(&member, *route, id, body, &own)?;
            assert_eq!(got, problem(403, STEP_UP), "{route:?} by a stale login");
        }
        assert!(rows() == before, "{route:?} wrote");
        member.mem().now.set(now);
        assert_eq!(member.mem().post.sealed(), Vec::<Vec<u8>>::new());
        let got = ask(&member, *route, &id, body, &own)?;
        assert_eq!(got.0, *status, "{route:?} by an admin");
        let end = ask(&member, Route::UserSessionsEnd, &own_id(&member), "", &own)?;
        assert_eq!(end, bare(204), "{route:?}");
        let before = rows();
        for id in [&nobody, &id, &own_id(&member)] {
            let got = ask(&member, *route, id, body, &own)?;
            assert_eq!(
                got,
                problem(403, ANONYMOUS),
                "{route:?} by an ended session"
            );
        }
        assert!(rows() == before, "{route:?} wrote for an ended session");
        served += 1;
    }
    assert_eq!(served, SERVED.len());
    Ok(())
}

fn own_id(member: &Member) -> String {
    member.site.first.context().account().to_string()
}

#[test]
fn a_request_that_is_not_read_reaches_no_object() -> Check {
    let member = Member::new()?;
    let own = member.site.cookies(&member.site.first);
    let id = member.account.to_string();
    let bad = |route, id: &str, body: &str| {
        let got = ask(&member, route, id, body, &own)?;
        assert_eq!(got, problem(400, MALFORMED), "{route:?} {id} {body}");
        assert_eq!(member.mem().calls(), [], "{route:?} {id} {body}");
        Ok::<_, String>(())
    };
    for (route, body, _) in SERVED
        .into_iter()
        .filter(|line| line.0.path().contains("{id}"))
    {
        for id in ["x", &format!("{id}A")] {
            bad(route, id, body)?;
        }
    }
    for route in [
        Route::Disable,
        Route::Enable,
        Route::Open,
        Route::OpenAll,
        Route::AdminLink,
    ] {
        bad(route, &id, "{ }")?;
    }
    for body in [
        "{}",
        r#"[["staff"]]"#,
        r#"{"groups":["staff"]}"#,
        r#"{"from":[],"groups":[""]}"#,
        r#"{"from":[""],"groups":[]}"#,
        r#"{"from":[],"groups":[],"more":1}"#,
    ] {
        bad(Route::SetGroups, &id, body)?;
    }
    for body in ["{}", r#"["Bobby"]"#, r#"{"name":""}"#, r#"{"name":"a\nb"}"#] {
        bad(Route::ChangeName, &id, body)?;
    }
    for body in ["{}", r#"["a@example.org"]"#, r#"{"email":"x"}"#] {
        bad(Route::ChangeEmail, &id, body)?;
        bad(Route::Vouch, &id, body)?;
    }
    let more = r#"{"email":"a@example.org","vouched":1}"#;
    bad(Route::ChangeEmail, &id, more)?;
    bad(Route::Vouch, &id, &more.replace('1', "true"))?;
    for body in [
        "{}",
        "null",
        "[5]",
        r#"{"end":-1}"#,
        r#"{"end":1.5}"#,
        r#"{"end":"5"}"#,
        r#"{"end":5,"more":1}"#,
        r#"{"end":100000000001}"#,
        r#"{"end":1767225600000}"#,
    ] {
        bad(Route::SetEnd, &id, body)?;
    }
    for (from, to) in [
        (r#""eve""#, r#""""#),
        ("eve@example.org", "eve"),
        (r#""Eve""#, r#""""#),
        ("member", "root"),
        ("staff", ""),
        ("copy", "fax"),
        (r#","delivery":"copy""#, ""),
        (r#""copy""#, r#""copy","more":1"#),
        (r#""copy""#, r#""copy","end":null"#),
        (r#""copy""#, r#""copy","vouched":"yes""#),
        (r#""copy""#, r#""copy","end":1767225600000"#),
        (
            r#""member","groups":["staff"]"#,
            r#""admin","groups":["staff"],"end":5"#,
        ),
    ] {
        bad(Route::Invite, &id, &INVITE.replace(from, to))?;
    }
    Ok(())
}

#[test]
fn an_invited_persons_link_is_shown_once_or_mailed() -> Check {
    let member = Member::new()?;
    let copied = admin(&member, Route::Invite, INVITE)?;
    let Made { id, link: shown } = made(&copied)?;
    assert_eq!(copied, json(format!(r#"{{"id":"{id}","link":"{shown}"}}"#)));
    assert_eq!(member.mem().post.sealed(), Vec::<Vec<u8>>::new());
    let events = format!("{:?}", member.mem().events.borrow());
    assert!(!events.contains(shown.trim_start_matches("/link#")));
    opens(&member, &shown)?;

    let cookies = member.site.cookies(&member.site.first);
    let got = ask(&member, Route::User, &id, "", &cookies)?;
    let want = format!(
        r#"{{"id":"{id}","username":"eve","email":"eve@example.org","email_verified":false,"email_proof":"none","name":"Eve","role":"member","standing":"pending","groups":["staff"],"passkeys":[],"pair":false,"codes_left":0}}"#
    );
    assert_eq!(got, json(want));

    let again = admin(&member, Route::Invite, INVITE)?;
    assert_eq!(again, problem(409, TAKEN));

    let mailed = INVITE.replace("eve", "kim").replace("copy", "mail");
    let mailed = mailed.replace("member", "admin");
    let unsent = mailed.replace("kim", "lee");
    member.mem().post.takes.set(false);
    let got = admin(&member, Route::Invite, &unsent)?;
    assert_eq!(got.0, 503, "the mail is what the person needs");
    member.mem().post.takes.set(true);
    member.mem().post.sent.take();
    assert_eq!(admin(&member, Route::Invite, &unsent)?, problem(409, TAKEN));
    let got = admin(&member, Route::Invite, &mailed)?;
    let sent = mail_of(member.mem())?;
    let [(template, to, id, name, Some(mail))] = sent.as_slice() else {
        return Err(format!("{} mails", sent.len()));
    };
    assert_eq!(*template, MailTemplate::Invite);
    assert_eq!((to.as_str(), name.as_str()), ("kim@example.org", "kim"));
    assert_eq!(got, json(format!(r#"{{"id":"{id}"}}"#)));
    opens(&member, mail)?;
    let kim = ask(&member, Route::User, id, "", &cookies)?;
    assert!(String::from_utf8_lossy(&kim.2).contains(r#""role":"admin""#));
    Ok(())
}

fn listed(member: &Member, query: &str) -> Result<Shape, String> {
    queried(member, Route::Users.path(), query)
}

fn history(member: &Member, id: &str, query: &str) -> Result<Shape, String> {
    queried(member, &Route::Audit.path().replace("{id}", id), query)
}

fn queried(member: &Member, path: &str, query: &str) -> Result<Shape, String> {
    let path = format!("{API_PREFIX}{path}{query}");
    let cookies = member.site.cookies(&member.site.first);
    let request = sent("GET", &path, &[], &[], b"", &cookies)?;
    Ok(shape(&member.site.send(request, 820)?))
}

fn eve(id: &str, name: &str) -> String {
    format!(
        r#"{{"id":"{id}","username":"{name}","email":"{name}@example.org","email_proof":"none","name":"Eve","role":"member","standing":"pending","groups":["staff"],"passkey":false,"pair":false,"codes":false}}"#
    )
}

fn two(member: &Member) -> [String; 2] {
    let entry = |id: &str, name: &str, proof: &str, full: &str, role: &str| {
        format!(
            r#"{{"id":"{id}","username":"{name}","email":"{name}@example.org","email_proof":"{proof}","name":"{full}","role":"{role}","standing":"active","groups":[],"passkey":true,"pair":false,"codes":true}}"#
        )
    };
    [
        entry(&own_id(member), "ada", "vouched", "Ada", "admin"),
        entry(&member.account.to_string(), "bob", "none", "Bob", "member"),
    ]
}

#[test]
fn the_accounts_are_listed_page_by_page() -> Check {
    let member = Member::new()?;
    let mut entries = two(&member).to_vec();
    let both = json(format!(r#"{{"users":[{}]}}"#, entries.join(",")));
    assert_eq!(listed(&member, "")?, both);
    let cookies = member.site.cookies(&member.site.first);
    for n in entries.len()..=ROSTER_PAGE {
        let name = format!("eve{n}");
        let path = format!("{API_PREFIX}{}", Route::Invite.path());
        let body = INVITE.replace("eve", &name);
        let request = sent("POST", &path, &[OWN], &[JSON], body.as_bytes(), &cookies)?;
        let seed = ok(u64::try_from(n))?.saturating_add(900);
        let invited = made(&shape(&member.site.send(request, seed)?))?;
        entries.push(eve(&invited.id, &name));
    }
    let last = entries.pop().ok_or("no entries")?;
    let first = format!(r#"{{"users":[{}],"next":1}}"#, entries.join(","));
    member.mem().forget();
    assert_eq!(listed(&member, "")?, json(first));
    assert_eq!(member.mem().calls().len(), 2 + ROSTER_PAGE);
    let second = format!(r#"{{"users":[{last}]}}"#);
    assert_eq!(listed(&member, "?page=1")?, json(second));
    let none = json(r#"{"users":[]}"#.to_owned());
    for past in ["?page=2", "?page=4294967295"] {
        assert_eq!(listed(&member, past)?, none, "{past}");
    }
    Ok(())
}

#[test]
fn an_account_that_cannot_be_read_spoils_no_other() -> Check {
    let member = Member::new()?;
    let [ada, _] = two(&member);
    let bob = |fault: &str| {
        let id = &member.account;
        json(format!(
            r#"{{"users":[{ada},{{"id":"{id}","username":"bob","fault":"{fault}"}}]}}"#
        ))
    };
    member
        .mem()
        .script(3, common::Script::Fail(RpcError::Store));
    assert_eq!(listed(&member, "")?, bob("unread"));
    let member = Member::new()?;
    member
        .mem()
        .script(6, common::Script::Fail(RpcError::Store));
    assert_eq!(admin(&member, Route::Delete, "")?, bare(503));
    assert_eq!(listed(&member, "")?, bob("missing"));
    Ok(())
}

fn happened(at: u64, event: &str, actor: &str) -> String {
    format!(r#"{{"at":{at},"event":"{event}","actor":"{actor}"}}"#)
}

fn acted(at: u64, action: &str, actor: &str, target: &str) -> String {
    format!(
        r#"{{"at":{at},"event":"acted","actor":"{actor}","action":"{action}","target":"{target}"}}"#
    )
}

#[test]
fn an_admins_act_is_in_the_history_of_both_accounts() -> Check {
    let member = Member::new()?;
    let (ada, bob) = (own_id(&member), member.account.to_string());
    let start = member.mem().now.get();
    let mut of_bob = vec![
        happened(start, "passkey-added", &bob),
        happened(start, "invited", &ada),
    ];
    let mut of_ada = vec![
        acted(start, "invited", &ada, &bob),
        happened(T0 + 1, "logged-in", &ada),
        happened(T0, "logged-in", &ada),
        happened(T0, "passkey-added", &ada),
        happened(T0, "email-vouched", &ada),
        happened(T0, "founded", &ada),
    ];
    for (route, body, word) in [
        (Route::Disable, "{}", "disabled"),
        (Route::Enable, "{}", "enabled"),
        (Route::Open, "{}", "opened"),
        (
            Route::SetGroups,
            r#"{"from":[],"groups":["staff"]}"#,
            "groups-changed",
        ),
        (Route::ChangeName, r#"{"name":"Bobby"}"#, "name-changed"),
        (
            Route::Vouch,
            r#"{"email":"bob@example.org"}"#,
            "email-vouched",
        ),
        (
            Route::ChangeEmail,
            r#"{"email":"bob@example.net"}"#,
            "email-changed",
        ),
        (Route::SetEnd, r#"{"end":100000000000}"#, "end-changed"),
        (Route::AdminLink, "{}", "admin-link-issued"),
        (Route::UserSessionsEnd, "", "sessions-revoked"),
    ] {
        let now = member.mem().now.get() + 1;
        member.mem().now.set(now);
        if route == Route::Open {
            member.hold(770)?;
        }
        let got = admin(&member, route, body)?.0;
        assert!([200, 204].contains(&got), "{route:?}");
        of_bob.insert(0, happened(now, word, &ada));
        of_ada.insert(0, acted(now, word, &ada, &bob));
    }
    let page = |of: &[String]| json(format!(r#"{{"entries":[{}]}}"#, of.join(",")));
    assert_eq!(history(&member, &bob, "")?, page(&of_bob));
    let now = member.mem().now.get();
    let cookies = member.site.cookies(&member.site.first);
    let refused = ask(&member, Route::Disable, &ada, "{}", &cookies)?;
    assert_eq!(refused, problem(409, LAST_ADMIN));
    of_ada.insert(0, acted(now, "disabled", &ada, &ada));
    assert_eq!(admin(&member, Route::Delete, "")?, bare(204));
    of_ada.insert(0, acted(now, "deleted", &ada, &bob));
    assert_eq!(history(&member, &ada, "")?, page(&of_ada));
    Ok(())
}

#[test]
fn a_history_is_read_newest_first_page_by_page() -> Check {
    let member = Member::new()?;
    let (ada, bob) = (own_id(&member), member.account.to_string());
    let start = member.mem().now.get();
    let mut entries = vec![
        happened(start, "passkey-added", &bob),
        happened(start, "invited", &ada),
    ];
    let mut from = String::new();
    let mut change = || {
        let now = member.mem().now.get() + 1;
        member.mem().now.set(now);
        member.mem().seed.set(now);
        let to = format!(r#""g{now}""#);
        let groups = format!(r#"{{"from":[{from}],"groups":[{to}]}}"#);
        assert_eq!(admin(&member, Route::SetGroups, &groups)?, bare(204));
        from = to;
        entries.insert(0, happened(now, "groups-changed", &ada));
        Ok::<_, String>(entries.clone())
    };
    let mut all = change()?;
    while all.len() < AUDIT_PAGE {
        all = change()?;
    }
    let page = |of: &[String], next: &str| {
        let entries = of.join(",");
        json(format!(r#"{{"entries":[{entries}]{next}}}"#))
    };
    assert_eq!(history(&member, &bob, "")?, page(&all, ""));
    change()?;
    let all = change()?;
    let (first, second) = all.split_at(AUDIT_PAGE);
    assert_eq!(history(&member, &bob, "")?, page(first, r#","next":2"#));
    let past = history(&member, &bob, "?before=4294967295")?;
    assert_eq!(past, page(first, r#","next":2"#));
    change()?;
    assert_eq!(history(&member, &bob, "?before=2")?, page(second, ""));
    Ok(())
}

#[test]
fn a_query_that_is_not_one_number_reaches_no_object() -> Check {
    let member = Member::new()?;
    let bob = member.account.to_string();
    for query in [
        "?",
        "?page",
        "?page=",
        "?page=0",
        "?page=01",
        "?page=x",
        "?page=%31",
        "?page=4294967296",
        "?page=1&page=2",
        "?page=1&more=1",
        "?Page=1",
        "?more=1",
    ] {
        let got = listed(&member, query)?;
        assert_eq!(got, problem(400, MALFORMED), "{query}");
        assert_eq!(member.mem().calls(), [], "{query}");
        let query = query.replace("page", "before");
        let got = history(&member, &bob, &query)?;
        assert_eq!(got, problem(400, MALFORMED), "{query}");
        assert_eq!(member.mem().calls(), [], "{query}");
    }
    assert_eq!(history(&member, &bob, "?page=1")?, problem(400, MALFORMED));
    Ok(())
}

#[test]
fn an_invitation_nobody_took_up_is_deleted_whole() -> Check {
    let member = Member::new()?;
    let Made { id, .. } = made(&admin(&member, Route::Invite, INVITE)?)?;
    member.mem().post.sent.take();
    let cookies = member.site.cookies(&member.site.first);
    let got = ask(&member, Route::Delete, &id, "", &cookies)?;
    assert_eq!(got, bare(204));
    assert_eq!(member.mem().post.sealed().len(), 1, "the purge");
    let got = ask(&member, Route::User, &id, "", &cookies)?;
    assert_eq!(got, problem(404, MISSING));
    Ok(())
}

#[test]
fn a_link_an_admin_makes_is_in_its_answers_body_alone() -> Check {
    let member = Member::new()?;
    let got = admin(&member, Route::AdminLink, "{}")?;
    let shown = made(&got)?.link;
    assert_eq!(got, json(format!(r#"{{"link":"{shown}"}}"#)));
    let events = format!("{:?}", member.mem().events.borrow());
    assert!(!events.contains(shown.trim_start_matches("/link#")));
    assert_eq!(member.mem().post.sealed(), Vec::<Vec<u8>>::new());
    opens(&member, &shown)?;
    let next = made(&admin(&member, Route::AdminLink, "{}")?)?.link;
    assert_ne!(next, shown);
    let user = admin(&member, Route::User, "")?;
    assert!(!String::from_utf8_lossy(&user.2).contains("link"));
    Ok(())
}

#[test]
fn an_admin_sees_an_account_and_ends_its_sessions() -> Check {
    let member = Member::new()?;
    let (live, _) = bob(&member)?;
    let now = member.mem().now.get();
    let got = admin(&member, Route::UserSessions, "")?;
    let one = format!(
        r#"{{"id":"{}","created":{now},"auth_time":{now},"last_seen":{now},"browser":"A browser","method":"passkey","passkey":"{}"}}"#,
        live.context().session(),
        b64url_encode(b"the-members-credential")
    );
    assert_eq!(got, json(format!(r#"{{"sessions":[{one}]}}"#)));
    let got = admin(&member, Route::User, "")?;
    let want = format!(
        concat!(
            r#"{{"id":"{}","username":"bob","email":"bob@example.org","email_verified":false,"email_proof":"none","name":"Bob","#,
            r#""role":"member","standing":"active","groups":[],"passkeys":[{{"id":"{}","label":"Phone","added":{}}}],"#,
            r#""pair":false,"codes_left":10,"codes_made":{}}}"#
        ),
        member.account,
        b64url_encode(b"the-members-credential"),
        now,
        now
    );
    assert_eq!(got, json(want));

    assert_eq!(admin(&member, Route::UserSessionsEnd, "")?, bare(204));
    assert_eq!(member.site.alive(&live, 802)?, None);
    let first = member.site.first.context().session().clone();
    assert_eq!(member.site.alive(&member.site.first, 803)?, Some(first));
    let got = admin(&member, Route::UserSessions, "")?;
    assert_eq!(got, json(r#"{"sessions":[]}"#.to_owned()));
    Ok(())
}

#[test]
fn an_account_is_changed_as_core_changes_it() -> Check {
    let member = Member::new()?;
    let mut device = Authenticator::named(b"the-members-credential");
    let (live, _) = again(&member, &mut device, 9)?;
    assert_eq!(admin(&member, Route::Disable, "{}")?, bare(204));
    assert_eq!(member.site.alive(&live, 804)?, None);
    let seen: Seen = ok(serde_json::from_slice(&admin(&member, Route::User, "")?.2))?;
    assert_eq!(seen.standing, "disabled");
    let refused = again(&member, &mut device, 10).map(|_| ()).err();
    assert_eq!(refused.as_deref(), Some("Rejected"));
    assert_eq!(admin(&member, Route::Enable, "{}")?, bare(204));
    assert_eq!(member.site.alive(&live, 805)?, None);
    let (live, _) = again(&member, &mut device, 11)?;

    let groups = r#"{"from":[],"groups":["staff","ops"]}"#;
    assert_eq!(admin(&member, Route::SetGroups, groups)?, bare(204));
    let late = r#"{"from":[],"groups":["guests"]}"#;
    let got = admin(&member, Route::SetGroups, late)?;
    assert_eq!(got, problem(409, CHANGED));
    let id = live.context().session().clone();
    assert_eq!(member.site.alive(&live, 806)?, Some(id));
    let email = r#"{"email":"bob@example.net"}"#;
    assert_eq!(admin(&member, Route::ChangeEmail, email)?, bare(204));
    assert_eq!(member.site.alive(&live, 807)?, None);
    let mut told: Vec<_> = mail_of(member.mem())?
        .into_iter()
        .map(|(template, to, _, name, link)| (template, to, name, link))
        .collect();
    told.sort_by(|one, other| one.1.cmp(&other.1));
    let both = ["bob@example.net", "bob@example.org"];
    let want = both.map(|to| {
        (
            MailTemplate::EmailChanged,
            to.to_owned(),
            "bob".to_owned(),
            None,
        )
    });
    assert_eq!(told, want);
    let user = admin(&member, Route::User, "")?;
    let Seen {
        email,
        standing,
        mut groups,
    } = ok(serde_json::from_slice(&user.2))?;
    assert_eq!(standing, "active");
    assert_eq!(email, "bob@example.net");
    groups.sort();
    assert_eq!(groups, ["ops", "staff"]);

    for (lost, to) in [(0, "bob@example.com"), (1, "bob@example.org")] {
        member.mem().post.sent.take();
        member.mem().post.fails.set(Some(lost));
        let email = format!(r#"{{"email":"{to}"}}"#);
        let got = admin(&member, Route::ChangeEmail, &email)?;
        assert_eq!(
            (got.0, got.2.as_slice()),
            (200, &br#"{"unmailed":true}"#[..])
        );
        let user = admin(&member, Route::User, "")?;
        let seen: Seen = ok(serde_json::from_slice(&user.2))?;
        assert_eq!(seen.email, to, "the change is made");
    }
    member.mem().post.fails.set(None);

    let taken = r#"{"email":"ada@example.org"}"#;
    let got = admin(&member, Route::ChangeEmail, taken)?;
    assert_eq!(got, problem(409, TAKEN));
    Ok(())
}

#[test]
fn an_account_that_a_restore_holds_is_opened_alone_or_with_all_others() -> Check {
    let member = Member::new()?;
    let mut device = Authenticator::named(b"the-members-credential");
    let cookies = member.site.cookies(&member.site.first);
    let shows = |held: &str| -> Check {
        for route in [Route::User, Route::Users] {
            let got = admin(&member, route, "")?;
            let got = String::from_utf8_lossy(&got.2).into_owned();
            let want = format!(r#""standing":"active",{held}"groups""#);
            let count = if route == Route::Users && held.is_empty() {
                2
            } else {
                1
            };
            assert_eq!(got.matches(&want).count(), count, "{got}");
        }
        Ok(())
    };
    let all = |query: &str, seed| {
        let path = format!("/api/v1/admin/users/open{query}");
        let request = sent("POST", &path, &[OWN], &[JSON], b"{}", &cookies)?;
        Ok::<_, String>(shape(&member.site.send(request, seed)?))
    };
    let opened = |counts: &str| json(format!("{{{counts}}}"));
    for (round, one) in [(9, true), (11, false)] {
        member.hold(740 + u64::from(round))?;
        shows(r#""held":true,"#)?;
        let refused = again(&member, &mut device, round).map(|_| ()).err();
        assert_eq!(refused.as_deref(), Some("Rejected"));
        if one {
            assert_eq!(admin(&member, Route::Open, "{}")?, bare(204));
        } else {
            member
                .mem()
                .script(4, common::Script::Fail(RpcError::Store));
            assert_eq!(all("", 830)?, opened(r#""opened":0,"failed":1"#));
            member.mem().stuck.borrow_mut().clear();
            assert_eq!(all("?page=0", 831)?, problem(400, MALFORMED));
            assert_eq!(all("", 832)?, opened(r#""opened":1,"failed":0"#));
        }
        shows("")?;
        again(&member, &mut device, round + 1)?;
    }
    member.disable(760)?;
    assert_eq!(all("", 833)?, opened(r#""opened":0,"failed":0"#));
    let refused = again(&member, &mut device, 13).map(|_| ()).err();
    assert_eq!(refused.as_deref(), Some("Rejected"));
    Ok(())
}

#[test]
fn an_account_ends_at_the_time_it_was_given() -> Check {
    let member = Member::new()?;
    let mut device = Authenticator::named(b"the-members-credential");
    let (live, cookies) = again(&member, &mut device, 9)?;
    let end = member.mem().now.get() + 60;
    let body = format!(r#"{{"end":{end}}}"#);
    assert_eq!(admin(&member, Route::SetEnd, &body)?, bare(204));
    let named = |shape: &Shape, standing: &str| {
        let text = String::from_utf8_lossy(&shape.2).into_owned();
        assert!(
            text.contains(&format!(r#"{standing}"end":{end},"groups""#)),
            "{text}"
        );
    };
    named(&admin(&member, Route::User, "")?, r#""standing":"active","#);
    named(
        &ask(&member, Route::Account, "", "", &cookies)?,
        r#""role":"member","#,
    );

    member.mem().now.set(end - 1);
    again(&member, &mut device, 10)?;
    member.mem().now.set(end);
    assert_eq!(member.site.alive(&live, 821)?, None);
    let refused = again(&member, &mut device, 11).map(|_| ()).err();
    assert_eq!(refused.as_deref(), Some("Rejected"));
    named(&admin(&member, Route::User, "")?, r#""standing":"ended","#);

    let none = r#"{"end":null}"#;
    assert_eq!(admin(&member, Route::SetEnd, none)?, bare(204));
    let user = admin(&member, Route::User, "")?;
    assert!(String::from_utf8_lossy(&user.2).contains(r#""standing":"active","groups""#));
    assert_eq!(member.site.alive(&live, 822)?, None);
    again(&member, &mut device, 12)?;

    let own = member.site.cookies(&member.site.first);
    let got = ask(&member, Route::SetEnd, &own_id(&member), &body, &own)?;
    assert_eq!(got, problem(403, FORBIDDEN));

    let invite = INVITE.replace(r#""copy""#, &format!(r#""copy","end":{end}"#));
    let id = made(&admin(&member, Route::Invite, &invite)?)?.id;
    let eve = ask(&member, Route::User, &id, "", &own)?;
    named(&eve, r#""standing":"ended","#);
    Ok(())
}

fn second_admin(member: &Member) -> Check {
    let invite = INVITE.replace("member", "admin");
    let link = made(&admin(member, Route::Invite, &invite)?)?.link;
    let token = link.strip_prefix("/link#").ok_or("no /link#")?;
    let (rig, mut jar) = (&member.site.rig, Jar::default());
    let redeemed = jar.send(rig, REDEEM, &format!(r#"{{"token":"{token}"}}"#), 811)?;
    assert_eq!(redeemed.status().as_u16(), 200);
    let device = Authenticator::named(b"the-second-admins-credential");
    let grant = device.register(&challenged(rig, &mut jar, 812)?);
    let finished = jar.send(rig, FINISH, &finish_of("Key", &grant), 813)?;
    assert_eq!(finished.status().as_u16(), 200);
    Ok(())
}

#[test]
fn a_change_of_the_admins_own_account_sets_no_cookie() -> Check {
    for (route, body, _) in SERVED.into_iter().filter(|line| line.2 == 204) {
        let member = Member::new()?;
        second_admin(&member)?;
        let own = member.site.cookies(&member.site.first);
        let body = body.replace("bob@", "ada@");
        let got = ask(&member, route, &own_id(&member), &body, &own)?;
        assert_eq!(got, bare(204), "{route:?}");
        let lives = member.site.alive(&member.site.first, 814)?.is_some();
        let stays = matches!(
            route,
            Route::Enable
                | Route::Open
                | Route::SetGroups
                | Route::ChangeName
                | Route::Vouch
                | Route::SetEnd
        );
        assert_eq!(lives, stays, "{route:?}");
    }
    Ok(())
}

#[test]
fn a_refusal_of_core_is_its_problem_and_a_failed_step_the_bare_503() -> Check {
    let member = Member::new()?;
    let cookies = member.site.cookies(&member.site.first);
    let own = own_id(&member);
    for (route, body) in [(Route::Delete, ""), (Route::Disable, "{}")] {
        let got = ask(&member, route, &own, body, &cookies)?;
        assert_eq!(got, problem(409, LAST_ADMIN), "{route:?}");
    }
    let nobody = AccountId::generate(&mut seeded(9)).to_string();
    for (route, body, _) in SERVED
        .into_iter()
        .filter(|line| line.0.path().contains("{id}"))
    {
        let got = ask(&member, route, &nobody, body, &cookies)?;
        assert_eq!(got, problem(404, MISSING), "{route:?}");
    }
    for (route, body, _) in SERVED {
        member
            .mem()
            .script(0, common::Script::Fail(RpcError::Store));
        let got = admin(&member, route, body)?;
        assert_eq!(got, bare(503), "{route:?}");
    }
    Ok(())
}

#[test]
fn an_administrator_vouches_for_the_address_the_page_showed() -> Check {
    let member = Member::new()?;
    let told = |proof: &str, verified: bool| -> Check {
        let got = admin(&member, Route::User, "")?;
        let want = format!(r#""email_verified":{verified},"email_proof":"{proof}""#);
        let got = String::from_utf8_lossy(&got.2).into_owned();
        assert!(got.contains(&want), "{got}");
        Ok(())
    };
    told("none", false)?;
    let other = r#"{"email":"bob@example.net"}"#;
    let got = admin(&member, Route::Vouch, other)?;
    assert_eq!(got, problem(409, CHANGED));
    told("none", false)?;
    let own = r#"{"email":"bob@example.org"}"#;
    assert_eq!(admin(&member, Route::Vouch, own)?, bare(204));
    told("vouched", true)?;
    assert_eq!(admin(&member, Route::ChangeEmail, other)?, bare(204));
    told("none", false)?;
    let back = r#"{"email":"bob@example.org","vouched":true}"#;
    assert_eq!(admin(&member, Route::ChangeEmail, back)?, bare(204));
    told("vouched", true)?;

    let invite = INVITE.replace(r#""copy""#, r#""copy","vouched":true"#);
    let id = made(&admin(&member, Route::Invite, &invite)?)?.id;
    let cookies = member.site.cookies(&member.site.first);
    let eve = ask(&member, Route::User, &id, "", &cookies)?;
    let eve = String::from_utf8_lossy(&eve.2).into_owned();
    assert!(eve.contains(r#""email_proof":"vouched""#), "{eve}");
    Ok(())
}
