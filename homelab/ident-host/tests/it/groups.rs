use std::collections::BTreeSet;

use crate::common;
use crate::operator::{answer, link};
use crate::restore::restored;
use crate::token::{BROWSER, ID, Site, code_in, entry_of, listing, tokens, userinfo};

use common::custody::held;
use common::member::joined;
use common::passkey::{Authenticator, core_turned, login, run};
use common::{
    Check, Script, T0, at, authorize_request, block_on, browser_cookie, ok, resume_request,
};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Request, Response};
use ident_accounts::{AccountId, BrowserToken, FRESH_SECS, Group, Groups, Key};
use ident_base::{Effect, Slot, Store as _, b64url_decode};
use ident_host::{
    Counter, Deployment, Object, Order, ProviderKey, Reply as Said, RpcError, Sweep, Tally,
    run_sweep,
};
use ident_testkit::{form, seeded, vector};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

const ALL: &str = "/admin/groups";
const FAMILY: &str = "/admin/groups/family";
const APP: &str = r#""redirect_uris":["https://app.example/cb"],"token_endpoint_auth_method":"client_secret_basic","id_token_signed_response_alg":"ES256","preauthorized":true"#;

/// Ada administers, Bob is in `family` and holds `crew`, which nothing else names. The
/// applications file names `pinned`.
struct Home {
    site: Site,
    list: Deployment,
    bob: AccountId,
    his: [String; 2],
    secret: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Reply {
    #[serde(rename = "type")]
    kind: String,
    reason: String,
    names: Vec<String>,
    version: Option<Box<RawValue>>,
    since: Option<Box<RawValue>>,
    following: bool,
    secret: Option<String>,
    groups: Vec<Listed>,
    services: Vec<Service>,
    users: Vec<Service>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
struct Listed {
    name: String,
    defined: bool,
    stored: bool,
    declared: bool,
    members: Vec<String>,
    services: Vec<Service>,
    applications: Vec<Application>,
    messages: usize,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(default)]
struct Service {
    id: String,
    name: String,
    username: String,
    only: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
struct Application {
    name: String,
    declared: bool,
    opens: bool,
    only: bool,
    role: bool,
}

#[derive(Deserialize)]
struct Claims {
    groups: Vec<String>,
}

type Got = (u16, String);

fn read((status, text): &Got) -> Result<Reply, String> {
    serde_json::from_str(text).map_err(|e| format!("{status} {text} {e}"))
}

/// An answer without what tells two states of it apart.
fn uncounted(got: &Got) -> Result<String, String> {
    let read = read(got)?;
    let mut text = got.1.replace(r#""following":true,"#, "");
    for (name, number) in [("version", read.version), ("since", read.since)] {
        let Some(number) = number else { continue };
        text = text.replace(&format!(r#""{name}":{number},"#), "");
    }
    Ok(text)
}

impl Home {
    fn new() -> Result<Self, String> {
        let site = Site::new()?;
        let pinned = entry_of("filed").replace(r#"["staff"]"#, r#"["pinned"]"#);
        let list = listing(&format!(r#"{{"clients":[{pinned}]}}"#))?;
        let (bob, _, _) = joined(&site.rig, site.live.token())?;
        let (mem, core) = (&site.rig.mem, &site.rig.core);
        mem.post.open(&[1]);
        mem.fresh.set(true);
        let browser = BrowserToken::generate(&mut seeded(BROWSER));
        let mut device = Authenticator::named(b"the-members-credential");
        let live = login(mem, core, &browser, &mut device, &bob, 40, T0)?;
        let his = [
            browser_cookie(BROWSER),
            site.rig.session_cookie(live.token()),
        ];
        let home = Self {
            site,
            list,
            bob,
            his,
            secret: String::new(),
        };
        home.holds(&["crew", "family"])?;
        home.send(&userinfo(None)?)?;
        home.site.rig.mem.later.take();
        Ok(home)
    }

    /// With everything that can name a group.
    fn furnished() -> Result<Self, String> {
        let mut home = Self::new()?;
        for (name, groups) in [
            ("Notes", r#"["family"]"#),
            ("Wiki", r#"["family","guests"]"#),
        ] {
            home.service(name, groups)?;
        }
        let bye = r#""client_name":"Photos","backchannel_logout_uri":"https://photos.example/bye""#;
        home.secret = home.application("photos", &format!(r#""groups":["family"],{bye}"#))?;
        let role =
            r#""role_claim":{"name":"app_role","roles":[{"group":"family","value":"Editor"}]}"#;
        home.application("roles", &format!(r#""groups":["guests"],{role}"#))?;
        home.tell("family")?;
        home.tell("guests")?;
        Ok(home)
    }

    fn tell(&self, group: &str) -> Check {
        let body = format!(r#"{{"to":{{"group":"{group}"}},"text":"hello"}}"#);
        assert_eq!(self.ada("POST", "/admin/messages", &body)?.0, 200);
        Ok(())
    }

    fn holds(&self, names: &[&str]) -> Check {
        let (mem, core) = (&self.site.rig.mem, &self.site.rig.core);
        let groups = names.iter().map(|name| ok(Group::parse(name)));
        let groups = ok(Groups::new(groups.collect::<Result<_, _>>()?))?;
        let none = ok(Groups::new(Vec::new()))?;
        let step = core.set_groups(self.site.live.token(), &self.bob, none, groups, mem.clock());
        ok(run(mem, step, &mut seeded(720))?).map(|_| ())
    }

    fn service(&self, name: &str, groups: &str) -> Check {
        let service = format!(
            r#"{{"name":"{name}","address":"https://x.example","description":"","heading":"","groups":{groups},"write_up":"","apps":[]}}"#
        );
        self.adds("/admin/services", "service", &service)
            .map(|_| ())
    }

    fn application(&self, id: &str, more: &str) -> Result<String, String> {
        let entry = format!(r#"{{"client_id":"{id}",{APP},{more}}}"#);
        let made = self.adds("/admin/applications", "application", &entry)?;
        made.secret.ok_or_else(|| "no secret".to_owned())
    }

    fn adds(&self, path: &str, what: &str, entry: &str) -> Result<Reply, String> {
        let version = read(&self.ada("GET", path, "")?)?.version;
        let version = version.map_or(String::new(), |at| format!(r#""version":{at},"#));
        let body = format!(r#"{{{version}"{what}":{entry}}}"#);
        let made = self.ada("POST", path, &body)?;
        assert_eq!(made.0, 200, "{}", made.1);
        read(&made)
    }

    fn send(&self, request: &Request<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
        self.site.send_to(&self.list, request, self.site.seed())
    }

    fn ask(&self, who: &[String], method: &str, path: &str, body: &str) -> Result<Got, String> {
        let url = format!("/api/v1{path}");
        let request = match method {
            "GET" => common::request("GET", &format!("{ID}{url}"), who)?,
            "DELETE" => resume_request(method, &url, &[ID], &[], "", who)?,
            _ => resume_request(method, &url, &[ID], &["application/json"], body, who)?,
        };
        let got = self.send(&request)?;
        let text = ok(String::from_utf8(got.body().clone()))?;
        Ok((got.status().as_u16(), text))
    }

    fn hers(&self) -> [String; 2] {
        let session = self.site.rig.session_cookie(self.site.live.token());
        [browser_cookie(BROWSER), session]
    }

    fn ada(&self, method: &str, path: &str, body: &str) -> Result<Got, String> {
        self.ask(&self.hers(), method, path, body)
    }

    /// What the list says now, without using up what is scripted for the next request.
    fn version(&self) -> Result<String, String> {
        let mem = &self.site.rig.mem;
        let (scripts, later) = (mem.scripts.take(), mem.later.take());
        let got = self.ada("GET", ALL, "")?;
        mem.scripts.replace(scripts);
        mem.later.replace(later);
        let version = read(&got)?.version.ok_or("no version")?;
        ok(serde_json::from_str(version.get()))
    }

    fn rename(&self, from: &str, to: &str) -> Result<Got, String> {
        self.rename_on(&self.version()?, from, to)
    }

    fn rename_on(&self, seen: &str, from: &str, to: &str) -> Result<Got, String> {
        let body = format!(r#"{{"version":"{seen}","name":"{to}"}}"#);
        self.ada("PUT", &format!("{ALL}/{from}"), &body)
    }

    fn remove(&self, name: &str) -> Result<Got, String> {
        self.remove_on(&self.version()?, name)
    }

    fn remove_on(&self, seen: &str, name: &str) -> Result<Got, String> {
        self.ada("DELETE", &format!("{ALL}/{name}?version={seen}"), "")
    }

    fn make(&self, name: &str) -> Result<Got, String> {
        self.make_on(&self.version()?, name)
    }

    fn make_on(&self, seen: &str, name: &str) -> Result<Got, String> {
        let body = format!(r#"{{"version":"{seen}","name":"{name}"}}"#);
        self.ada("POST", ALL, &body)
    }

    fn invite(&self, name: &str, group: &str) -> Result<Got, String> {
        let body = format!(
            r#"{{"username":"{name}","email":"{name}@example.org","name":"Eve","role":"member","groups":["{group}"],"delivery":"copy"}}"#
        );
        self.ada("POST", "/admin/users", &body)
    }

    /// More than one call can change.
    fn crowd(&self) -> Check {
        for n in 0..70 {
            assert_eq!(self.invite(&format!("eve{n}"), "family")?.0, 200);
        }
        Ok(())
    }

    fn sets(&self, from: &str, groups: &str) -> Result<Got, String> {
        let path = format!("/admin/users/{}/groups", self.bob);
        let body = format!(r#"{{"from":{from},"groups":{groups}}}"#);
        self.ada("PUT", &path, &body)
    }

    fn groups(&self, query: &str) -> Result<Vec<Listed>, String> {
        let got = self.ada("GET", &format!("{ALL}{query}"), "")?;
        assert_eq!(got.0, 200, "{}", got.1);
        Ok(read(&got)?.groups)
    }

    fn group(&self, name: &str) -> Result<Option<Listed>, String> {
        Ok(self
            .groups("")?
            .into_iter()
            .find(|group| group.name == name))
    }

    /// The groups that the application hears when Bob enters it.
    fn claimed(&self) -> Result<[Vec<String>; 2], String> {
        let scope = ("scope", "openid groups");
        let got = self.send(&authorize_request(
            &[("client_id", "photos"), scope],
            &self.his,
        )?)?;
        let Ok(code) = code_in(&got) else {
            return Ok([texts(&["kept out"]), Vec::new()]);
        };
        let verifier = vector!("rfc7636/pkce.json").string("b-valid", "verifier");
        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri=https%3A%2F%2Fapp.example%2Fcb&code_verifier={verifier}"
        );
        let redeemed = self.send(&ok(Request::builder()
            .method("POST")
            .uri(format!("{ID}/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, form::basic("photos", &self.secret))
            .body(body.into_bytes()))?)?;
        let token = tokens(&redeemed)?;
        let payload = token.id_token.split('.').nth(1).ok_or("no payload")?;
        let told: Claims = ok(serde_json::from_slice(&ok(b64url_decode(payload))?))?;
        let asked = self.send(&userinfo(Some(&token.access_token))?)?;
        let info: Claims = ok(serde_json::from_slice(asked.body()))?;
        Ok([told.groups, info.groups])
    }

    /// Whatever anybody can read of who is in what, without the versions.
    fn seen(&self) -> Result<Vec<String>, String> {
        let mut seen = Vec::new();
        for path in [
            ALL,
            "/admin/users",
            "/admin/services",
            "/admin/applications",
            "/admin/messages",
        ] {
            let got = self.ada("GET", path, "")?;
            assert_eq!(got.0, 200, "{path} {}", got.1);
            seen.push(uncounted(&got)?);
        }
        for path in ["/services", "/account"] {
            seen.push(self.ask(&self.his, "GET", path, "")?.1);
        }
        seen.extend(self.claimed()?.concat());
        self.site.rig.mem.later.take();
        Ok(seen)
    }

    fn rest(&self) -> Check {
        for work in self.site.rig.mem.later.take() {
            self.site.rig.mem.seed.set(self.site.seed());
            block_on(work.run(&self.site.shell(), &self.list))?;
        }
        Ok(())
    }

    fn sweep(&self) -> Result<Sweep, String> {
        let mem = &self.site.rig.mem;
        mem.seed.set(self.site.seed());
        ok(block_on(run_sweep(
            &self.site.shell(),
            Some(&self.list),
            mem.clock(),
        ))?)
    }

    fn rows(&self) -> std::collections::BTreeMap<ProviderKey, Vec<u8>> {
        self.site.rig.object_contents()
    }

    fn moves(&self) -> bool {
        self.rows().contains_key(&ProviderKey::Regroup)
    }

    fn stored_with_bob(&self, name: &str) -> bool {
        let object = Object::Account(self.bob.clone());
        let rows = self.site.rig.mem.core_contents(&object);
        let held = rows.get(&Key::Identity(self.bob.clone()));
        held.is_some_and(|row| row.windows(name.len()).any(|part| part == name.as_bytes()))
    }

    fn mended(&self) {
        let mem = &self.site.rig.mem;
        mem.stuck.borrow_mut().clear();
        mem.scripts.borrow_mut().clear();
    }
}

fn why(got: &Got) -> Result<(String, Vec<String>), String> {
    let reply = read(got)?;
    assert_eq!(
        (got.0, reply.kind.as_str()),
        (422, "https://ident.rs/problem/group")
    );
    Ok((reply.reason, reply.names))
}

fn for_this(reason: &str, names: &[&str]) -> Result<(String, Vec<String>), String> {
    Ok((reason.to_owned(), texts(names)))
}

fn texts(names: &[&str]) -> Vec<String> {
    names.iter().map(|&name| name.to_owned()).collect()
}

fn refused(got: &Got, status: u16, kind: &str) -> Check {
    let want = format!("https://ident.rs/problem/{kind}");
    assert_eq!((got.0, read(got)?.kind), (status, want));
    Ok(())
}

type Act = fn(&Home) -> Result<Got, String>;

const CHANGES: [(&str, Act); 2] = [
    ("renamed", |home| home.rename("family", "folks")),
    ("removed", |home| home.remove("family")),
];

/// What is removed is no service's only group: `Notes` is gone before.
fn ready(what: &str) -> Result<Home, String> {
    let home = Home::furnished()?;
    if what == "removed" {
        let all = read(&home.ada("GET", "/admin/services", "")?)?;
        let notes = &all.services.first().ok_or("no service")?.id;
        let version = all.version.ok_or("no version")?;
        let path = format!("/admin/services/{notes}?version={version}");
        assert_eq!(home.ada("DELETE", &path, "")?.0, 204);
    }
    Ok(home)
}

#[test]
fn a_group_is_listed_with_its_members_and_all_that_names_it() -> Check {
    let home = Home::furnished()?;
    assert_eq!(home.make("empty")?.0, 204);
    let bob = vec![home.bob.to_string()];
    let service = |name: &str, only| Service {
        id: String::new(),
        name: name.to_owned(),
        only,
        ..Service::default()
    };
    let application = |name: &str, [declared, opens, only, role]: [bool; 4]| Application {
        name: name.to_owned(),
        declared,
        opens,
        only,
        role,
    };
    let want = [
        Listed {
            name: "crew".to_owned(),
            members: bob.clone(),
            ..Listed::default()
        },
        Listed {
            name: "empty".to_owned(),
            defined: true,
            stored: true,
            ..Listed::default()
        },
        Listed {
            name: "family".to_owned(),
            defined: true,
            members: bob,
            services: vec![service("Notes", true), service("Wiki", false)],
            applications: vec![
                application("Photos", [false, true, true, false]),
                application("roles", [false, false, false, true]),
            ],
            messages: 1,
            ..Listed::default()
        },
        Listed {
            name: "guests".to_owned(),
            defined: true,
            services: vec![service("Wiki", false)],
            applications: vec![application("roles", [false, true, true, false])],
            messages: 1,
            ..Listed::default()
        },
        Listed {
            name: "pinned".to_owned(),
            defined: true,
            declared: true,
            applications: vec![application("filed", [true, true, true, false])],
            ..Listed::default()
        },
        Listed {
            name: "staff".to_owned(),
            members: vec![home.site.account.to_string()],
            ..Listed::default()
        },
    ];
    let mut groups = home.groups("")?;
    for group in &mut groups {
        let services = group.services.iter_mut();
        services.for_each(|service| assert_ne!(core::mem::take(&mut service.id), ""));
        group
            .applications
            .sort_by(|one, other| one.name.cmp(&other.name));
    }
    assert_eq!(groups, want);
    assert_eq!(read(&home.ada("GET", ALL, "")?)?.users.len(), 2);
    Ok(())
}

#[test]
fn only_an_administrator_with_a_fresh_login_sees_or_changes_a_group() -> Check {
    let home = Home::furnished()?;
    let before = home.rows();
    for (method, path) in [
        ("GET", ALL),
        ("POST", ALL),
        ("PUT", FAMILY),
        ("DELETE", "/admin/groups/family?version="),
    ] {
        let ask = |who: &[String]| home.ask(who, method, path, r#"{"version":"","name":"folks"}"#);
        refused(&ask(&[])?, 403, "anonymous")?;
        refused(&ask(&home.his)?, 403, "forbidden")?;
        let now = home.site.rig.mem.now.replace(T0 + FRESH_SECS + 1);
        refused(&ask(&home.hers())?, 403, "step-up")?;
        home.site.rig.mem.now.set(now);
    }
    assert_eq!(home.rows(), before);
    Ok(())
}

#[test]
fn a_group_is_made_once_and_a_name_that_accounts_hold_becomes_one_with_them() -> Check {
    let home = Home::new()?;
    for bad in ["", "Family", "1st", "a b", &"x".repeat(33)] {
        refused(&home.make(bad)?, 400, "malformed")?;
    }
    assert_eq!(home.make("crew")?.0, 204);
    let crew = home.group("crew")?.ok_or("no group")?;
    assert!(crew.defined);
    assert_eq!(crew.members, [home.bob.to_string()]);
    refused(&home.make("crew")?, 409, "taken")?;
    assert_eq!(home.rename("crew", "band")?.0, 204);
    assert_eq!(home.remove("band")?.0, 204);
    home.rest()?;
    assert_eq!(home.group("band")?, None);
    let log = common::log::acts(&home.site.rig.mem)?;
    let want = [
        ("group-removed", "band", "done"),
        ("group-renamed", "crew", "done"),
        ("group-made", "crew", "taken"),
        ("group-made", "crew", "done"),
    ];
    let want = want.map(|(act, on, how)| (act.to_owned(), on.to_owned(), how.to_owned()));
    assert_eq!(log.get(..4), Some(&want[..]));
    Ok(())
}

#[test]
fn a_name_that_only_an_account_has_is_kept_and_an_unknown_one_is_not_added() -> Check {
    let home = Home::furnished()?;
    let both = r#"["crew","family"]"#;
    assert_eq!(home.sets(both, r#"["crew","family","guests"]"#)?.0, 204);
    let all = r#"["crew","family","guests"]"#;
    let got = home.sets(all, r#"["crew","guests","gusts","pinned","typo"]"#)?;
    assert_eq!(why(&got)?, for_this("unknown", &["gusts", "typo"])?);
    assert_eq!(home.sets(all, r#"["crew","pinned"]"#)?.0, 204);
    assert_eq!(home.sets(r#"["crew","pinned"]"#, "[]")?.0, 204);
    let got = home.sets("[]", r#"["crew"]"#)?;
    assert_eq!(why(&got)?, for_this("unknown", &["crew"])?);
    let got = home.invite("eve", "typo")?;
    assert_eq!(why(&got)?, for_this("unknown", &["typo"])?);
    assert_eq!(home.invite("eve", "guests")?.0, 200);
    Ok(())
}

#[test]
fn a_group_that_the_file_names_is_changed_there_alone() -> Check {
    let home = Home::furnished()?;
    let before = home.rows();
    for got in [home.rename("pinned", "folks")?, home.remove("pinned")?] {
        assert_eq!(why(&got)?, for_this("declared", &[])?);
    }
    for taken in ["pinned", "guests"] {
        refused(&home.rename("family", taken)?, 409, "taken")?;
    }
    for unknown in ["nobody", "crew"] {
        refused(&home.rename(unknown, "folks")?, 404, "missing")?;
    }
    assert!(home.rows() == before);
    Ok(())
}

#[test]
fn a_service_whose_last_group_is_removed_is_seen_by_nobody() -> Check {
    let home = Home::furnished()?;
    let seen = || -> Result<Vec<String>, String> {
        let got = read(&home.ask(&home.his, "GET", "/services", "")?)?;
        Ok(got.services.into_iter().map(|one| one.name).collect())
    };
    assert_eq!(seen()?, ["Notes", "Wiki"]);
    assert_eq!(home.remove("family")?.0, 204);
    let got = home.sets(r#"["crew"]"#, r#"["crew","guests"]"#)?;
    assert_eq!(got.0, 204, "{}", got.1);
    assert_eq!(seen()?, ["Wiki"]);
    Ok(())
}

#[test]
fn a_change_that_breaks_off_anywhere_is_not_made_or_is_made_everywhere() -> Check {
    for (what, act) in CHANGES {
        let home = ready(what)?;
        let before = home.seen()?;
        assert_eq!(act(&home)?.0, 204, "{what}");
        let calls = home.site.rig.mem.calls().len();
        assert!(home.moves() && home.stored_with_bob("family"));
        let after = home.seen()?;
        assert_ne!(before, after);
        for (had, has) in before.iter().zip(&after) {
            let named = had.contains("family");
            let renamed = has.contains("folks") == named && !has.contains("family");
            assert!(renamed || what == "removed", "{has}");
        }
        let (mut undone, mut done) = (0, 0);
        for nth in 0..calls {
            for script in [Script::Once, Script::Fail, |_| Script::Lose] {
                for gone in [false, true] {
                    let home = ready(what)?;
                    let mem = &home.site.rig.mem;
                    mem.script(nth, script(RpcError::Store));
                    if gone {
                        mem.script(nth + 1, Script::Fail(RpcError::Transport));
                    }
                    let (status, _) = act(&home)?;
                    home.mended();
                    let made = home.moves();
                    assert!([204, 503].contains(&status), "{what} {nth}: {status}");
                    assert!(made || status == 503, "{what} {nth}");
                    let want = if made { &after } else { &before };
                    assert_eq!(&home.seen()?, want, "{what} {nth}");
                    if !made {
                        undone += 1;
                        assert_eq!(act(&home)?.0, 204, "{what} {nth}");
                    } else if status == 503 {
                        done += 1;
                    }
                    assert_eq!(home.sweep()?, Sweep::default());
                    assert!(!home.moves() && !home.stored_with_bob("family"));
                    assert_eq!(home.seen()?, after, "{what} {nth}");
                }
            }
        }
        assert!(undone > 0 && done > 0, "{undone} {done}");
    }
    Ok(())
}

#[test]
fn the_accounts_follow_to_the_end_wherever_it_breaks_off() -> Check {
    for (what, act) in CHANGES {
        let home = ready(what)?;
        assert_eq!(act(&home)?.0, 204);
        let after = home.seen()?;
        let twin = ready(what)?;
        assert_eq!(act(&twin)?.0, 204);
        twin.site.rig.mem.forget();
        twin.rest()?;
        assert!(!twin.moves());
        let calls = twin.site.rig.mem.calls().len();
        for nth in 0..calls {
            for script in [Script::Fail, |_| Script::Lose] {
                let home = ready(what)?;
                assert_eq!(act(&home)?.0, 204);
                home.site.rig.mem.forget();
                home.site.rig.mem.script(nth, script(RpcError::Store));
                home.rest()?;
                home.mended();
                assert_eq!(home.seen()?, after, "{what} {nth}");
                assert_eq!(act_again(&home)?.0, 204, "{what} {nth}");
                assert!(!home.moves() && !home.stored_with_bob("family"));
            }
        }
    }
    Ok(())
}

#[test]
fn a_name_that_only_accounts_hold_is_no_new_name_for_a_group() -> Check {
    let home = Home::furnished()?;
    let before = home.rows();
    let got = home.rename("guests", "crew")?;
    assert_eq!(why(&got)?, for_this("held", &[])?);
    assert!(home.rows().get(&ProviderKey::Groups) == before.get(&ProviderKey::Groups));
    assert!(!home.moves());
    assert_eq!(home.sets(r#"["crew","family"]"#, r#"["family"]"#)?.0, 204);
    assert_eq!(home.rename("guests", "crew")?.0, 204);
    Ok(())
}

/// The walk of a change that another walk ended, while Bob was put in a later group of that name.
#[test]
fn a_walk_that_was_held_up_changes_nobody_once_its_change_is_over() -> Check {
    let over = |store: &mut common::Object0| {
        let key = ProviderKey::Regroup;
        let held = ok(store.load(std::slice::from_ref(&key), at(T0)))?;
        let Some(Slot::Row(row)) = held.get(&key) else {
            return Err("no row".to_owned());
        };
        let effect = Effect::deleted(&mut seeded(731), key, row);
        ok(ok(store.apply(&effect, at(T0)))?).map(|_| ())
    };
    let renamed = || -> Result<Home, String> {
        let home = Home::furnished()?;
        assert_eq!(home.rename("family", "folks")?.0, 204);
        home.site.rig.mem.forget();
        Ok(home)
    };
    let twin = renamed()?;
    twin.rest()?;
    assert!(!twin.stored_with_bob("family"));
    let his = Object::Account(twin.bob.clone());
    let calls = twin.site.rig.mem.calls();
    let first = calls.iter().position(|call| *call == (his.clone(), "load"));
    let first = first.ok_or("no load")?;

    let home = renamed()?;
    let mem = &home.site.rig.mem;
    mem.script(first + 1, Script::Hook(Box::new(over)));
    home.rest()?;
    assert!(!home.moves() && home.stored_with_bob("family"));

    let home = renamed()?;
    let (mem, bob) = (&home.site.rig.mem, home.bob.clone());
    let put = crate::session::change_identity(bob, 732);
    mem.script(first + 2, put);
    mem.script(first + 4, Script::Hook(Box::new(over)));
    home.rest()?;
    assert!(!home.moves() && home.stored_with_bob("family"));
    Ok(())
}

#[test]
fn an_account_that_does_not_read_is_passed_over_and_the_operator_told() -> Check {
    for key in [Key::Identity, Key::AuditHead] {
        let home = Home::furnished()?;
        assert_eq!(home.rename("family", "folks")?.0, 204);
        let (mem, object) = (&home.site.rig.mem, Object::Account(home.bob.clone()));
        let key = key(home.bob.clone());
        mem.with_core(&object, |store| {
            let held = ok(store.load(std::slice::from_ref(&key), at(T0)))?;
            let builder = Effect::builder(&mut seeded(733));
            let spoilt = b"spoilt".to_vec();
            let builder = match held.get(&key) {
                Some(Slot::Row(row)) => builder.update(key.clone(), row, spoilt, None),
                _ => builder.create(key.clone(), spoilt, None),
            };
            ok(ok(store.apply(&ok(builder.build())?, at(T0)))?).map(|_| ())
        })?;
        mem.counted.take();
        home.rest()?;
        assert!(!home.moves(), "{key:?}");
        assert_eq!(mem.counted.take(), [Counter::GroupUnfollowed], "{key:?}");
        assert_eq!(home.rename("folks", "kin")?.0, 204, "{key:?}");
    }
    Ok(())
}

/// Whatever is changed next first has the accounts follow the last change.
fn act_again(home: &Home) -> Result<Got, String> {
    home.make("next")
}

#[test]
fn more_people_than_one_call_can_change_are_renamed_at_once_all_the_same() -> Check {
    let home = Home::furnished()?;
    home.crowd()?;
    assert_eq!(home.rename("family", "folks")?.0, 204);
    let members = || {
        let mut all = BTreeSet::new();
        for page in ["", "?page=1"] {
            let groups = home.groups(page)?;
            assert!(groups.iter().all(|group| group.name != "family"));
            let folks = groups.into_iter().find(|group| group.name == "folks");
            all.extend(folks.into_iter().flat_map(|folks| folks.members));
        }
        home.site.rig.mem.later.take();
        Ok::<_, String>(all.len())
    };
    assert_eq!(members()?, 71);
    home.rest()?;
    refused(&home.rename("folks", "kin")?, 503, "busy")?;
    assert_eq!(members()?, 71);
    for _ in 0..8 {
        home.sweep()?;
    }
    assert!(!home.moves());
    assert_eq!(members()?, 71);
    assert_eq!(home.rename("folks", "kin")?.0, 204);
    Ok(())
}

#[test]
fn nobody_is_put_in_a_group_of_the_old_name_while_the_accounts_follow() -> Check {
    for (what, act) in CHANGES {
        let home = ready(what)?;
        home.crowd()?;
        assert_eq!(act(&home)?.0, 204, "{what}");
        home.rest()?;
        home.service("New", r#"["family"]"#)?;
        let directory = || home.site.rig.mem.core_contents(&Object::Directory);
        let before = directory();
        refused(&home.invite("eve", "family")?, 503, "busy")?;
        refused(&home.sets("[]", r#"["family"]"#)?, 503, "busy")?;
        assert!(home.moves() && directory() == before, "{what}");
        assert!(read(&home.ada("GET", ALL, "")?)?.following, "{what}");
        assert_eq!(home.invite("adam", "guests")?.0, 200, "{what}");
        for _ in 0..8 {
            home.sweep()?;
        }
        assert!(!read(&home.ada("GET", ALL, "")?)?.following, "{what}");
        assert_eq!(home.invite("eve", "family")?.0, 200, "{what}");
        let mut members = 0;
        for page in ["", "?page=1"] {
            let groups = home.groups(page)?.into_iter();
            let family = groups.filter(|group| group.name == "family");
            members += family.map(|family| family.members.len()).sum::<usize>();
        }
        assert_eq!(members, 1, "{what}");
    }
    Ok(())
}

#[test]
fn a_message_to_a_group_that_was_removed_does_not_reach_a_later_one_of_that_name() -> Check {
    let home = ready("removed")?;
    let hears = || Ok::<_, String>(home.ask(&home.his, "GET", "/services", "")?.1);
    assert!(hears()?.contains("hello"));
    assert_eq!(home.remove("family")?.0, 204);
    home.rest()?;
    assert_eq!(home.make("family")?.0, 204);
    assert_eq!(home.sets(r#"["crew"]"#, r#"["crew","family"]"#)?.0, 204);
    assert!(!hears()?.contains("hello"));
    assert_eq!(home.group("guests")?.map(|guests| guests.messages), Some(1));
    Ok(())
}

#[test]
fn a_message_to_several_follows_a_renamed_group_and_loses_a_removed_one() -> Check {
    let home = Home::new()?;
    let bob = home.bob.to_string();
    let several = |groups: &str, people: &str| {
        format!(r#""to":{{"several":{{"groups":[{groups}],"people":[{people}]}}}}"#)
    };
    let him = format!(r#""{bob}""#);
    for group in ["family", "folks", "guests"] {
        assert_eq!(home.make(group)?.0, 204);
    }
    for to in [
        several(r#""family","guests""#, &him),
        several(r#""family","folks""#, ""),
        several(r#""family""#, ""),
    ] {
        let body = format!(r#"{{{to},"text":"hello"}}"#);
        assert_eq!(home.ada("POST", "/admin/messages", &body)?.0, 200);
    }
    assert_eq!(home.remove("folks")?.0, 204);
    home.rest()?;
    assert_eq!(home.group("family")?.map(|one| one.messages), Some(3));
    let holds = |want: &[String]| -> Check {
        let all = home.ada("GET", "/admin/messages", "")?.1;
        assert_eq!(all.matches("hello").count(), want.len(), "{all}");
        assert!(want.iter().all(|one| all.contains(one)), "{all}");
        let rows = home.rows().into_keys();
        let places = rows.filter(|key| matches!(key, ProviderKey::Message(_)));
        assert_eq!(places.count(), want.len());
        Ok(())
    };
    assert_eq!(home.rename("family", "folks")?.0, 204);
    holds(&[
        several(r#""guests","folks""#, &him),
        several(r#""folks""#, ""),
        several(r#""folks""#, ""),
    ])?;
    home.rest()?;
    assert_eq!(home.remove("folks")?.0, 204);
    holds(&[several(r#""guests""#, &him)])
}

#[test]
fn of_two_changes_at_once_the_first_is_made_whole_and_the_other_refused() -> Check {
    let rename: Act = |home| home.rename("family", "folks");
    let make: Act = |home| home.make("folks");
    let other: Act = |home| home.rename("guests", "kin");
    let service: Act = |home| {
        home.service("New", r#"["folks"]"#)
            .map(|()| (204, String::new()))
    };
    let application: Act = |home| {
        let made = home.application("new", r#""groups":["folks"]"#);
        made.map(|_| (204, String::new()))
    };
    for (nth, (second, first, status, kind)) in [
        (rename, other, 503, "busy"),
        (rename, make, 409, "taken"),
        (rename, service, 409, "taken"),
        (rename, application, 409, "taken"),
        (make, other, 409, "changed"),
        (make, rename, 409, "taken"),
    ]
    .into_iter()
    .enumerate()
    {
        let alone = Home::furnished()?;
        alone.site.rig.mem.forget();
        assert_eq!(second(&alone)?.0, 204, "{nth}");
        let mut calls = alone.site.rig.mem.calls();
        calls.truncate(calls.len() - 2);
        let last = calls
            .iter()
            .rposition(|call| *call == (Object::Provider, "apply"));

        let home = Home::furnished()?;
        let before = home.rows();
        assert_eq!(first(&home)?.0, 204, "{nth}");
        let after = home.rows();

        let home = Home::furnished()?;
        assert!(home.rows() == before, "{nth}");
        let want = after.clone();
        let hook = move |rows: &mut common::Object0| turn(rows, &before, &after);
        let mem = &home.site.rig.mem;
        mem.forget();
        mem.script(last.ok_or("no apply")?, Script::Hook(Box::new(hook)));
        refused(&second(&home)?, status, kind)?;
        assert!(home.rows() == want, "{nth}");
    }
    Ok(())
}

type Rows = std::collections::BTreeMap<ProviderKey, Vec<u8>>;

fn turn(store: &mut common::Object0, before: &Rows, after: &Rows) -> Check {
    let keys: BTreeSet<_> = before.keys().chain(after.keys()).cloned().collect();
    let keys = keys
        .into_iter()
        .filter(|key| before.get(key) != after.get(key));
    let keys: Vec<_> = keys.collect();
    let held = ok(store.load(&keys, at(T0)))?;
    let mut builder = Effect::builder(&mut seeded(6));
    for key in keys {
        builder = match (held.get(&key), after.get(&key)) {
            (Some(Slot::Row(row)), Some(next)) => builder.update(key, row, next.clone(), None),
            (Some(Slot::Row(row)), None) => builder.delete(key, row),
            (_, Some(next)) => builder.create(key, next.clone(), None),
            (_, None) => return Err("no row".to_owned()),
        };
    }
    ok(ok(store.apply(&ok(builder.build())?, at(T0)))?).map(|_| ())
}

/// `on` is what the change was made on, if not on what the list says now.
#[derive(Debug, Deserialize, Serialize)]
struct Told {
    ask: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<Box<RawValue>>,
}

/// The tests of the page have a host of their own, which has to answer the same.
#[test]
fn the_host_that_the_page_is_tested_with_answers_as_this_one() -> Check {
    let home = Home::furnished()?;
    let users = read(&home.ada("GET", ALL, "")?)?.users;
    let services = read(&home.ada("GET", "/admin/services", "")?)?.services;
    let ids = users.iter().map(|user| (&user.id, &user.username));
    let ids: Vec<_> = ids
        .chain(services.iter().map(|service| (&service.id, &service.name)))
        .map(|(id, name)| (id.as_str(), name.to_lowercase()))
        .collect();
    let want = include_str!("../groups.json");
    let asked: Vec<Told> = ok(serde_json::from_str(want))?;
    let mut got = Vec::new();
    for told in asked {
        let now = home.version()?;
        let on = told.on.as_deref().unwrap_or(&now);
        let (method, name) = told.ask.split_once(' ').ok_or("no method")?;
        let (status, text) = match (method, &told.name) {
            ("GET", _) => home.ada("GET", ALL, "")?,
            ("POST", Some(name)) => home.make_on(on, name)?,
            ("PUT", Some(to)) => home.rename_on(on, name, to)?,
            ("DELETE", None) => home.remove_on(on, name)?,
            _ => return Err(format!("{told:?}")),
        };
        home.rest()?;
        let text = ids
            .iter()
            .fold(text.replace(&now, "now"), |text, (id, name)| {
                text.replace(id, name)
            });
        let body = match text.as_str() {
            "" => None,
            _ => Some(ok(RawValue::from_string(text))?),
        };
        let told = Told {
            status,
            body,
            ..told
        };
        got.push(ok(serde_json::to_string(&told))?);
    }
    let got = format!("[\n{}\n]\n", got.join(",\n"));
    assert!(got == want, "tests/groups.json has to be:\n{got}");
    Ok(())
}

/// What the page asks about somebody, where a name stands for each account.
#[derive(Debug, Deserialize, Serialize)]
struct Asked {
    ask: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    with: Option<Box<RawValue>>,
    status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<Box<RawValue>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
struct Fresh {
    id: String,
    link: String,
    messages: Vec<Service>,
    sessions: Vec<Service>,
}

#[test]
fn the_host_that_the_page_of_people_is_tested_with_answers_as_this_one() -> Check {
    let home = Home::furnished()?;
    let users = read(&home.ada("GET", ALL, "")?)?.users;
    let ids = users.iter().map(|user| (user.id.clone(), &user.username));
    let mut ids: Vec<_> = ids.map(|(id, name)| (id, name.clone())).collect();
    let want = include_str!("../people.json");
    let asked: Vec<Asked> = ok(serde_json::from_str(want))?;
    let mut got = Vec::new();
    for asked in asked {
        let named = |text: &str| {
            ids.iter().fold(text.to_owned(), |text, (id, name)| {
                text.replace(&format!("@{name}@"), id)
            })
        };
        let (method, path) = asked.ask.split_once(' ').ok_or("no method")?;
        let with = asked.with.as_ref().map_or("", |with| with.get());
        let (status, text) = home.ada(method, &format!("/admin/{}", named(path)), &named(with))?;
        home.rest()?;
        let new: Fresh = serde_json::from_str(&text).unwrap_or_default();
        if path == "users" && !new.id.is_empty() {
            ids.push((new.id, "eve".to_owned()));
        }
        for (kind, all) in [("message", new.messages), ("session", new.sessions)] {
            ids.extend(all.into_iter().map(|one| (one.id, kind.to_owned())));
        }
        if !new.link.is_empty() {
            ids.push((new.link, "link".to_owned()));
        }
        let text = ids.iter().fold(text, |text, (id, name)| {
            text.replace(id, &format!("@{name}@"))
        });
        let body = match text.as_str() {
            "" => None,
            _ => Some(ok(RawValue::from_string(text))?),
        };
        let asked = Asked {
            status,
            body,
            ..asked
        };
        got.push(ok(serde_json::to_string(&asked))?);
    }
    let got = format!("[\n{}\n]\n", got.join(",\n"));
    assert!(got == want, "tests/people.json has to be:\n{got}");
    Ok(())
}

type ActOn = fn(&Home, &str) -> Result<Got, String>;

#[test]
fn a_change_made_on_an_old_list_is_refused() -> Check {
    type Change = fn(&Home) -> Check;
    let others: [(&str, Change); 5] = [
        ("group", |home| made(&home.make("next")?)),
        ("rename", |home| made(&home.rename("guests", "visitors")?)),
        ("service", |home| {
            home.service("New", r#"["family","guests"]"#)
        }),
        ("application", |home| {
            home.application("new", r#""groups":["family"]"#)
                .map(|_| ())
        }),
        ("message", |home| home.tell("family")),
    ];
    let acts: [ActOn; 3] = [
        |home, seen| home.make_on(seen, "brass"),
        |home, seen| home.rename_on(seen, "family", "folks"),
        |home, seen| home.remove_on(seen, "family"),
    ];
    for (what, other) in others {
        for act in acts {
            let home = ready("removed")?;
            let seen = home.version()?;
            other(&home)?;
            home.rest()?;
            let before = home.rows();
            refused(&act(&home, &seen)?, 409, "changed").map_err(|e| format!("{what} {e}"))?;
            assert!(home.rows() == before, "{what}");
            assert_eq!(act(&home, &home.version()?)?.0, 204, "{what}");
        }
    }
    Ok(())
}

fn made(got: &Got) -> Check {
    if got.0 == 204 {
        Ok(())
    } else {
        Err(format!("{got:?}"))
    }
}

#[test]
fn a_change_without_the_version_of_the_list_is_malformed() -> Check {
    let home = Home::furnished()?;
    for (method, path, body) in [
        ("POST", ALL, r#"{"name":"folks"}"#),
        ("PUT", FAMILY, r#"{"name":"folks"}"#),
        ("DELETE", FAMILY, ""),
    ] {
        refused(&home.ada(method, path, body)?, 400, "malformed")?;
    }
    Ok(())
}

/// A second message to the group is on the list, and that somebody put the first away is not.
#[test]
fn what_changed_in_the_meantime_is_refused_if_the_list_shows_it_and_taken_along_if_not() -> Check {
    for (slot, status) in [(2, 409), (0, 204)] {
        let home = Home::furnished()?;
        let twin = Home::furnished()?;
        assert_eq!(twin.rename("family", "folks")?.0, 204);
        let mut calls = twin.site.rig.mem.calls();
        calls.truncate(calls.len() - 2);
        let last = calls.iter().rposition(|call| call.1 == "apply");
        let hook = move |rows: &mut common::Object0| {
            let (first, key) = (ProviderKey::Message(0), ProviderKey::Message(slot));
            let message = rows.contents(at(T0)).remove(&first).ok_or("no message")?;
            let held = ok(rows.load(core::slice::from_ref(&key), at(T0)))?;
            let builder = Effect::builder(&mut seeded(5));
            let builder = match held.get(&key) {
                Some(Slot::Row(row)) => builder.update(key, row, message, None),
                _ => builder.create(key, message, None),
            };
            ok(ok(rows.apply(&ok(builder.build())?, at(T0)))?).map(|_| ())
        };
        let mem = &home.site.rig.mem;
        mem.script(last.ok_or("no apply")?, Script::Hook(Box::new(hook)));
        assert_eq!(home.rename("family", "folks")?.0, status);
        let (name, messages) = if status == 204 {
            ("folks", 1)
        } else {
            ("family", 2)
        };
        assert_eq!(
            home.group(name)?.map(|group| group.messages),
            Some(messages)
        );
    }
    Ok(())
}

#[test]
fn a_group_that_every_service_and_application_names_is_renamed_in_one_effect() -> Check {
    let home = Home::new()?;
    for n in 0..64 {
        home.service(&format!("s{n}"), r#"["family"]"#)?;
        home.application(&format!("a{n}"), r#""groups":["family"]"#)?;
    }
    assert_eq!(home.rename("family", "folks")?.0, 204);
    let folks = home.group("folks")?.ok_or("no group")?;
    assert_eq!((folks.services.len(), folks.applications.len()), (64, 64));
    assert_eq!(home.group("family")?, None);
    Ok(())
}

#[test]
fn an_application_still_takes_a_passkey_only_once_its_group_is_renamed() -> Check {
    let home = Home::new()?;
    home.application("bank", r#""groups":["family"],"passkey_only":true"#)?;
    let listed = || uncounted(&home.ada("GET", "/admin/applications", "")?);
    let before = listed()?;
    assert!(before.contains(r#""passkey_only":true"#), "{before}");
    assert_eq!(home.rename("family", "folks")?.0, 204);
    assert_eq!(listed()?, before.replace("family", "folks"));
    Ok(())
}

#[test]
fn an_application_hears_of_a_group_that_is_lost_and_not_of_one_that_is_renamed() -> Check {
    for (what, act) in CHANGES {
        let home = ready(what)?;
        home.claimed()?;
        assert_eq!(act(&home)?.0, 204);
        home.rest()?;
        home.sweep()?;
        home.rest()?;
        let notices = home.site.rig.mem.post.notices.borrow().len();
        assert_eq!(notices, usize::from(what == "removed"), "{what}");
    }
    Ok(())
}

#[test]
fn a_backup_made_while_the_accounts_follow_restores() -> Check {
    for (what, act) in CHANGES {
        let mut home = ready(what)?;
        assert_eq!(act(&home)?.0, 204);
        assert!(home.moves());
        let lasting = |home: &Home| {
            let mut rows = home.rows();
            rows.retain(|key, _| {
                matches!(
                    key,
                    ProviderKey::Groups | ProviderKey::Regroup | ProviderKey::Application(_)
                )
            });
            rows
        };
        let before = lasting(&home);
        assert_eq!(before.len(), 4, "{what}");
        home.site.rig.mem = restored(&home.site.rig.mem, &home.site.account)?;
        assert_eq!(lasting(&home), before, "{what}");
        assert!(home.stored_with_bob("family"));
        home.sweep()?;
        assert!(!home.moves(), "{what}");
        assert!(!home.stored_with_bob("family"), "{what}");
        assert_eq!(home.stored_with_bob("folks"), what == "renamed");
    }
    Ok(())
}

#[test]
fn the_operators_commands_work_while_the_accounts_follow_and_do_not_stop_them() -> Check {
    for (what, act) in CHANGES {
        let home = ready(what)?;
        assert_eq!(act(&home)?.0, 204);
        assert!(home.moves());
        let (mem, core) = (&home.site.rig.mem, core_turned()?);
        let both = held(&[(1, 7), (2, 8)])?;
        mem.post.hold(&[1, 2]);
        let said = |order, seed| answer((mem, &core), &both, 2, order, seed);
        let names = vec!["ada".to_owned()];
        let admins = said(Order::Administrators, 800)?;
        assert_eq!(admins, Said::Administrators(names), "{what}");
        assert!(matches!(said(link("ada"), 801)?, Said::Link(_)), "{what}");
        assert_eq!(said(link("bob"), 802)?, Said::Forbidden, "{what}");
        let Said::Rewrapped(walked) = said(Order::Rewrap { page: 0 }, 803)? else {
            return Err("not walked".to_owned());
        };
        assert!(walked.keys.moved > 0, "{walked:?}");
        assert_eq!(walked.accounts, Tally::default(), "{what}");
        home.sweep()?;
        assert!(!home.moves(), "{what}");
        assert!(!home.stored_with_bob("family"), "{what}");
        assert_eq!(home.stored_with_bob("folks"), what == "renamed");
    }
    Ok(())
}
