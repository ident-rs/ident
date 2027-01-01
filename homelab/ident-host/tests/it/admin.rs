use crate::common;

use common::enrol::{FINISH, Jar, challenged, finish_of};
use common::member::{Member, REDEEM, mail_of};
use common::pair::{LOGIN, by_password, form, hashing};
use common::passkey::{Authenticator, login};
use common::setup::{JSON, OWN, sent};
use common::site::json;
use common::table::TABLE;
use common::{Check, Shape, T0, bare, ok, problem, shape};
use ident_accounts::{
    AUDIT_PAGE, AccountId, FRESH_SECS, INVITE_SECS, LoggedIn, MailTemplate, ROSTER_PAGE,
    THROTTLE_FIRST_SECS,
};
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

const MADE_ADMIN: &str = r#"{"from":"member","role":"admin"}"#;
const MADE_MEMBER: &str = r#"{"from":"admin","role":"member"}"#;
const PASSKEY_WANTED: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Confirm your sign-in to continue","status":403,"reason":"passkey","detail":"Confirm with a passkey to change a role."}"#;

/// A session's id in the path of a DELETE, which has no body.
const SESSION: &str = "AAAAAAAAAAAAAAAAAAAAAA";

const SERVED: [(Route, &str, u16); 18] = [
    (Route::Users, "", 200),
    (Route::Invite, INVITE, 200),
    (Route::User, "", 200),
    (Route::Delete, "", 204),
    (Route::Disable, "{}", 204),
    (Route::Enable, "{}", 204),
    (Route::Open, "{}", 204),
    (Route::SetGroups, r#"{"from":[],"groups":["staff"]}"#, 204),
    (Route::ChangeName, r#"{"from":"Bob","name":"Bobby"}"#, 204),
    (Route::Vouch, r#"{"email":"bob@example.org"}"#, 204),
    (
        Route::ChangeEmail,
        r#"{"from":"bob@example.org","email":"new@example.org"}"#,
        204,
    ),
    (Route::SetEnd, r#"{"from":null,"end":null}"#, 204),
    (Route::SetRole, MADE_ADMIN, 204),
    (Route::AdminLink, "{}", 200),
    (Route::UserSessions, "", 200),
    (Route::UserSessionsEnd, "", 204),
    (Route::UserSessionEnd, SESSION, 204),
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
    let (path, body) = match path.contains("{session}") {
        true => (path.replace("{session}", body), ""),
        false => (path, body),
    };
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

fn staffed() -> Result<Member, String> {
    let member = Member::new()?;
    member.mem().define(&["guests", "ops", "staff"])?;
    Ok(member)
}

#[test]
fn every_route_is_refused_to_all_but_an_admin_with_a_fresh_login() -> Check {
    let nobody = AccountId::generate(&mut seeded(9)).to_string();
    let routes = TABLE.iter().filter(|row| row.2.starts_with("/admin/users"));
    let mut served = 0_usize;
    for (route, _, _) in routes {
        let member = staffed()?;
        let (theirs, cookies) = bob(&member)?;
        let session = theirs.context().session().to_string();
        let own = member.site.cookies(&member.site.first);
        let id = member.account.to_string();
        let line = SERVED.iter().find(|line| line.0 == *route);
        let (_, body, status) = line.ok_or(format!("{route:?} has no line"))?;
        let body = if *body == SESSION { &session } else { *body };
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
            let wanted = match route {
                Route::SetRole => PASSKEY_WANTED,
                _ => STEP_UP,
            };
            assert_eq!(got, problem(403, wanted), "{route:?} by a stale login");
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
    let member = staffed()?;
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
    for route in [Route::Disable, Route::Enable, Route::Open, Route::AdminLink] {
        bad(route, &id, "{ }")?;
    }
    for body in [
        r#"["mail"]"#,
        r#"{"delivery":"fax"}"#,
        r#"{"delivery":"mail","more":1}"#,
    ] {
        bad(Route::AdminLink, &id, body)?;
    }
    bad(Route::UserSessionEnd, &id, "x")?;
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
    for body in [
        "{}",
        r#"["Bobby"]"#,
        r#"{"name":""}"#,
        r#"{"name":"a\nb"}"#,
        r#"{"from":null,"name":"Bobby"}"#,
        r#"{"from":"","name":"Bobby"}"#,
    ] {
        bad(Route::ChangeName, &id, body)?;
    }
    let from = r#"{"from":null,"email":"a@example.org"}"#;
    for body in ["{}", r#"["a@example.org"]"#, r#"{"email":"x"}"#, from] {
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
        r#"{"from":null}"#,
        r#"{"from":-1,"end":5}"#,
        r#"{"end":100000000001}"#,
        r#"{"end":1767225600000}"#,
    ] {
        bad(Route::SetEnd, &id, body)?;
    }
    for body in [
        "{}",
        r#"["member","admin"]"#,
        r#"{"role":"admin"}"#,
        r#"{"from":"member","role":"root"}"#,
        r#"{"from":"","role":"admin"}"#,
        r#"{"from":"member","role":"admin","end":5}"#,
    ] {
        bad(Route::SetRole, &id, body)?;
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
    let member = staffed()?;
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
        r#"{{"id":"{id}","username":"eve","email":"eve@example.org","email_verified":false,"email_proof":"none","name":"Eve","role":"member","standing":"pending","groups":["staff"],"passkeys":[],"pair":false,"codes_left":0,"invited_until":{}}}"#,
        member.mem().now.get() + INVITE_SECS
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

fn eve(id: &str, name: &str, until: u64) -> String {
    format!(
        r#"{{"id":"{id}","username":"{name}","email":"{name}@example.org","email_proof":"none","name":"Eve","role":"member","standing":"pending","groups":["staff"],"passkey":false,"pair":false,"codes":false,"invited_until":{until}}}"#
    )
}

fn two(member: &Member) -> [String; 2] {
    let entry = |id: &str, name: &str, proof: &str, full: &str, role: &str, seen: &str| {
        format!(
            r#"{{"id":"{id}","username":"{name}","email":"{name}@example.org","email_proof":"{proof}","name":"{full}","role":"{role}","standing":"active","groups":[],"passkey":true,"pair":false,"codes":true{seen}}}"#
        )
    };
    [
        entry(
            &own_id(member),
            "ada",
            "vouched",
            "Ada",
            "admin",
            &format!(r#","seen":{}"#, T0 + 1),
        ),
        entry(
            &member.account.to_string(),
            "bob",
            "none",
            "Bob",
            "member",
            "",
        ),
    ]
}

#[test]
fn the_accounts_are_listed_page_by_page() -> Check {
    let member = staffed()?;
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
        let until = member.mem().now.get() + INVITE_SECS;
        entries.push(eve(&invited.id, &name, until));
    }
    let last = entries.pop().ok_or("no entries")?;
    let first = format!(r#"{{"users":[{}],"next":1}}"#, entries.join(","));
    member.mem().forget();
    assert_eq!(listed(&member, "")?, json(first));
    // one more for each account whose session or invitation is read
    assert_eq!(member.mem().calls().len(), 2 * ROSTER_PAGE + 2);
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
    let member = staffed()?;
    let [ada, _] = two(&member);
    let bob = |fault: &str| {
        let id = &member.account;
        json(format!(
            r#"{{"users":[{ada},{{"id":"{id}","username":"bob","fault":"{fault}"}}]}}"#
        ))
    };
    member
        .mem()
        .script(5, common::Script::Fail(RpcError::Store));
    assert_eq!(listed(&member, "")?, bob("unread"));
    let member = staffed()?;
    member
        .mem()
        .script(10, common::Script::Fail(RpcError::Store));
    assert_eq!(admin(&member, Route::Delete, "")?, bare(503));
    assert_eq!(listed(&member, "")?, bob("missing"));
    Ok(())
}

fn log_word(event: &str) -> &str {
    match event {
        "admin-link-issued" => "link-made",
        "sessions-revoked" => "sessions-ended",
        same => same,
    }
}

fn happened(at: u64, event: &str, actor: &str) -> String {
    format!(r#"{{"at":{at},"event":"{event}","actor":"{actor}"}}"#)
}

#[test]
fn an_act_is_in_the_history_of_its_person_and_in_the_log_of_the_deployment() -> Check {
    let member = staffed()?;
    let (ada, bob) = (own_id(&member), member.account.to_string());
    let start = member.mem().now.get();
    let mut of_bob = vec![
        happened(start, "passkey-added", &bob),
        happened(start, "invited", &ada),
    ];
    let of_ada = vec![
        happened(T0 + 1, "logged-in", &ada),
        happened(T0, "logged-in", &ada),
        happened(T0, "passkey-added", &ada),
        happened(T0, "email-vouched", &ada),
        happened(T0, "founded", &ada),
    ];
    let mut acts = Vec::new();
    for (route, body, word) in [
        (Route::Disable, "{}", "disabled"),
        (Route::Enable, "{}", "enabled"),
        (Route::Open, "{}", "opened"),
        (
            Route::SetGroups,
            r#"{"from":[],"groups":["staff"]}"#,
            "groups-changed",
        ),
        (
            Route::ChangeName,
            r#"{"from":"Bob","name":"Bobby"}"#,
            "name-changed",
        ),
        (
            Route::Vouch,
            r#"{"email":"bob@example.org"}"#,
            "email-vouched",
        ),
        (
            Route::ChangeEmail,
            r#"{"from":"bob@example.org","email":"bob@example.net"}"#,
            "email-changed",
        ),
        (
            Route::SetEnd,
            r#"{"from":null,"end":100000000000}"#,
            "end-changed",
        ),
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
        acts.insert(
            0,
            (
                log_word(word).to_owned(),
                "bob".to_owned(),
                "done".to_owned(),
            ),
        );
    }
    let page = |of: &[String]| json(format!(r#"{{"entries":[{}]}}"#, of.join(",")));
    assert_eq!(history(&member, &bob, "")?, page(&of_bob));
    let cookies = member.site.cookies(&member.site.first);
    let refused = ask(&member, Route::Disable, &ada, "{}", &cookies)?;
    assert_eq!(refused, problem(409, LAST_ADMIN));
    assert_eq!(admin(&member, Route::Delete, "")?, bare(204));
    assert_eq!(history(&member, &ada, "")?, page(&of_ada));
    let last = [
        ("deleted", "bob", "done"),
        ("disabled", "ada", "last-admin"),
    ];
    acts.splice(
        ..0,
        last.map(|(a, b, c)| (a.to_owned(), b.to_owned(), c.to_owned())),
    );
    assert_eq!(common::log::acts(member.mem())?, acts);
    Ok(())
}

#[test]
fn a_history_is_read_newest_first_page_by_page() -> Check {
    let member = staffed()?;
    let (ada, bob) = (own_id(&member), member.account.to_string());
    let start = member.mem().now.get();
    let mut entries = vec![
        happened(start, "passkey-added", &bob),
        happened(start, "invited", &ada),
    ];
    let mut from = "";
    let mut change = || {
        let now = member.mem().now.get() + 1;
        member.mem().now.set(now);
        member.mem().seed.set(now);
        let to = if now % 2 == 0 {
            r#""ops""#
        } else {
            r#""staff""#
        };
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
    let member = staffed()?;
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
    let member = staffed()?;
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
    let member = staffed()?;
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
    let member = staffed()?;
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
            r#""pair":false,"codes_left":10,"codes_made":{},"seen":{}}}"#
        ),
        member.account,
        b64url_encode(b"the-members-credential"),
        now,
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
    let member = staffed()?;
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
    let email = r#"{"from":"bob@example.org","email":"bob@example.net"}"#;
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

    for (lost, from, to) in [
        (0, "bob@example.net", "bob@example.com"),
        (1, "bob@example.com", "bob@example.org"),
    ] {
        member.mem().post.sent.take();
        member.mem().post.fails.set(Some(lost));
        let email = format!(r#"{{"from":"{from}","email":"{to}"}}"#);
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

    let taken = r#"{"from":"bob@example.org","email":"ada@example.org"}"#;
    let got = admin(&member, Route::ChangeEmail, taken)?;
    assert_eq!(got, problem(409, TAKEN));
    Ok(())
}

#[test]
fn an_account_that_a_restore_holds_is_opened_and_a_disabled_one_stays_so() -> Check {
    let member = staffed()?;
    let mut device = Authenticator::named(b"the-members-credential");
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
    for round in [9, 11] {
        member.hold(740 + u64::from(round))?;
        shows(r#""held":true,"#)?;
        let refused = again(&member, &mut device, round).map(|_| ()).err();
        assert_eq!(refused.as_deref(), Some("Rejected"));
        assert_eq!(admin(&member, Route::Open, "{}")?, bare(204));
        shows("")?;
        again(&member, &mut device, round + 1)?;
    }
    member.disable(760)?;
    assert_eq!(admin(&member, Route::Open, "{}")?, bare(204));
    let refused = again(&member, &mut device, 13).map(|_| ()).err();
    assert_eq!(refused.as_deref(), Some("Rejected"));
    Ok(())
}

#[test]
fn an_account_ends_at_the_time_it_was_given() -> Check {
    let member = staffed()?;
    let mut device = Authenticator::named(b"the-members-credential");
    let (live, cookies) = again(&member, &mut device, 9)?;
    let end = member.mem().now.get() + 60;
    let body = format!(r#"{{"from":null,"end":{end}}}"#);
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

    let none = format!(r#"{{"from":{end},"end":null}}"#);
    assert_eq!(admin(&member, Route::SetEnd, &none)?, bare(204));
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
        let member = staffed()?;
        second_admin(&member)?;
        let own = member.site.cookies(&member.site.first);
        let body = body.replace("bob@", "ada@").replace(r#""Bob""#, r#""Ada""#);
        let body = body.replace(MADE_ADMIN, MADE_MEMBER);
        let session = member.site.first.context().session().to_string();
        let body = if body == SESSION { session } else { body };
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
                | Route::SetRole
        );
        assert_eq!(lives, stays, "{route:?}");
    }
    Ok(())
}

#[test]
fn a_role_changes_after_a_passkey_alone_and_the_log_has_what_went_with_it() -> Check {
    let member = staffed()?;
    let site = &member.site;
    let jar = by_password(&site.rig, &site.first, &site.browser, 820)?;
    let (passkey, _) = site.other()?;
    let (passkey, bob) = (site.cookies(&passkey), member.account.to_string());
    let role = |body: &str, by: &[String]| ask(&member, Route::SetRole, &bob, body, by);
    let end = r#"{"from":null,"end":100000000000}"#;
    let got = ask(&member, Route::SetEnd, &bob, end, &passkey)?;
    assert_eq!(got, bare(204));

    let before = common::log::texts(member.mem())?;
    let got = role(MADE_ADMIN, &jar.lines())?;
    assert_eq!(got, problem(403, PASSKEY_WANTED));
    assert_eq!(common::log::texts(member.mem())?, before);

    for (body, changes, seen) in [
        (
            MADE_ADMIN,
            r#"[{"what":"role","old":"member","new":"admin"},{"what":"last-day","old":100000000000}]"#,
            r#""role":"admin","standing":"active","groups""#,
        ),
        (
            MADE_MEMBER,
            r#"[{"what":"role","old":"admin","new":"member"}]"#,
            r#""role":"member","standing":"active","groups""#,
        ),
    ] {
        assert_eq!(role(body, &passkey)?, bare(204));
        assert_eq!(common::log::changes(member.mem())?, changes);
        let newest = common::log::acts(member.mem())?.into_iter().next();
        let want = ["role-changed", "bob", "done"].map(str::to_owned);
        assert_eq!(newest, Some(want.into()));
        let history = ask(&member, Route::Audit, &bob, "", &passkey)?;
        let history = ok(String::from_utf8(history.2))?;
        let first = history.split("},{").next().unwrap_or_default();
        assert!(first.contains(r#""sessions-revoked""#), "{first}");
        let user = ok(String::from_utf8(
            ask(&member, Route::User, &bob, "", &passkey)?.2,
        ))?;
        assert!(user.contains(seen), "{user}");
    }
    Ok(())
}

#[test]
fn a_refusal_of_core_is_its_problem_and_a_failed_step_the_bare_503() -> Check {
    let member = staffed()?;
    let cookies = member.site.cookies(&member.site.first);
    let own = own_id(&member);
    for (route, body) in [
        (Route::Delete, ""),
        (Route::Disable, "{}"),
        (Route::SetRole, MADE_MEMBER),
    ] {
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
fn a_value_that_somebody_else_changed_is_not_replaced_nor_by_a_page_that_says_no_from() -> Check {
    for (route, member_name, [had, theirs, mine]) in [
        (
            Route::ChangeName,
            "name",
            [r#""Bob""#, r#""Robert""#, r#""Bobby""#],
        ),
        (
            Route::ChangeEmail,
            "email",
            [
                r#""bob@example.org""#,
                r#""b@example.net""#,
                r#""c@example.net""#,
            ],
        ),
        (Route::SetEnd, "end", ["null", "99999999999", "99999999998"]),
        (Route::SetEnd, "end", ["99999999998", "99999999999", "null"]),
    ] {
        let member = staffed()?;
        let set = |from: Option<&str>, to: &str| {
            let from = from.map_or_else(String::new, |from| format!(r#""from":{from},"#));
            admin(
                &member,
                route,
                &format!(r#"{{{from}"{member_name}":{to}}}"#),
            )
        };
        if had == "99999999998" {
            assert_eq!(set(Some("null"), had)?, bare(204));
        }
        assert_eq!(set(None, theirs)?, problem(409, CHANGED), "{route:?}");
        assert_eq!(set(Some(had), theirs)?, bare(204), "{route:?}");
        let now = admin(&member, Route::User, "")?;
        for from in [Some(had), None] {
            assert_eq!(set(from, mine)?, problem(409, CHANGED), "{route:?}");
            assert_eq!(set(from, theirs)?, bare(204), "{route:?}");
        }
        assert_eq!(admin(&member, Route::User, "")?, now, "{route:?}");
        assert_eq!(set(Some(theirs), mine)?, bare(204), "{route:?}");
    }
    Ok(())
}

#[test]
fn an_administrator_vouches_for_the_address_the_page_showed() -> Check {
    let member = staffed()?;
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
    let moved = r#"{"from":"bob@example.org","email":"bob@example.net"}"#;
    assert_eq!(admin(&member, Route::ChangeEmail, moved)?, bare(204));
    told("none", false)?;
    let back = r#"{"from":"bob@example.net","email":"bob@example.org","vouched":true}"#;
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

#[test]
fn a_new_link_is_mailed_or_shown_as_asked() -> Check {
    let member = staffed()?;
    let made = made(&admin(&member, Route::Invite, INVITE)?)?;
    let cookies = member.site.cookies(&member.site.first);
    let ask = |body| ask(&member, Route::AdminLink, &made.id, body, &cookies);
    member.mem().post.sent.take();

    let shown = ask(r#"{"delivery":"copy"}"#)?;
    assert_eq!(shown.0, 200);
    assert_eq!(mail_of(member.mem())?.len(), 0);

    assert_eq!(ask(r#"{"delivery":"mail"}"#)?, bare(204));
    let sent = mail_of(member.mem())?;
    let [(template, to, id, _, Some(mailed))] = sent.as_slice() else {
        return Err(format!("{} mails", sent.len()));
    };
    assert_eq!(*template, MailTemplate::Invite);
    assert_eq!((to.as_str(), id), ("eve@example.org", &made.id));
    opens(&member, mailed)?;
    Ok(())
}

#[test]
fn the_list_and_the_person_say_until_when_an_invitation_opens() -> Check {
    let member = staffed()?;
    let made = made(&admin(&member, Route::Invite, INVITE)?)?;
    let cookies = member.site.cookies(&member.site.first);
    let until = member.mem().now.get() + INVITE_SECS;
    let until = format!(r#""invited_until":{until}"#);
    let one = ask(&member, Route::User, &made.id, "", &cookies)?;
    assert!(String::from_utf8_lossy(&one.2).contains(&until));
    let all = listed(&member, "")?;
    assert!(String::from_utf8_lossy(&all.2).contains(&until));
    Ok(())
}

#[test]
fn only_an_admin_is_told_until_when_a_password_is_locked() -> Check {
    let member = Member::new()?;
    let (_, theirs) = bob(&member)?;
    hashing(&member.site.rig);
    for seed in (840..).take(6) {
        let wrong = form("bob", "a wrong password", "000000");
        let got = Jar::default().send(&member.site.rig, LOGIN, &wrong, seed)?;
        assert_eq!(got.status(), 400);
    }
    let until = member.mem().now.get() + THROTTLE_FIRST_SECS;
    let until = format!(r#""locked_until":{until}"#);
    let seen = admin(&member, Route::User, "")?;
    assert!(String::from_utf8_lossy(&seen.2).contains(&until));
    let own = ask(&member, Route::Account, "", "", &theirs)?;
    assert_eq!(own.0, 200);
    assert!(!String::from_utf8_lossy(&own.2).contains("locked_until"));
    Ok(())
}
