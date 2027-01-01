use crate::common;

use common::member::Member;
use common::passkey::{Authenticator, join, login};
use common::setup::{JSON, OWN, sent};
use common::site::json;
use common::table::TABLE;
use common::{Check, Script, Shape, T0, bare, counted, ok, problem, shape};
use ident_accounts::FRESH_SECS;
use ident_base::{Effect, Store, b64url_encode};
use ident_host::{API_PREFIX, LastBackup, Object, ProviderKey, Route, RpcError};
use ident_testkit::seeded;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest as _, Sha256};

const ANONYMOUS: &str =
    r#"{"type":"https://ident.rs/problem/anonymous","title":"Sign in to continue","status":403}"#;
const FORBIDDEN: &str =
    r#"{"type":"https://ident.rs/problem/forbidden","title":"Not allowed","status":403}"#;
const STEP_UP: &str = r#"{"type":"https://ident.rs/problem/step-up","title":"Confirm your sign-in to continue","status":403}"#;
const MALFORMED: &str = r#"{"type":"https://ident.rs/problem/malformed","title":"The request could not be read","status":400}"#;
const MISSING: &str =
    r#"{"type":"https://ident.rs/problem/missing","title":"Not found","status":404}"#;
const CHANGED: &str =
    r#"{"type":"https://ident.rs/problem/changed","title":"Changed in the meantime","status":409}"#;
const FULL: &str =
    r#"{"type":"https://ident.rs/problem/full","title":"The limit is reached","status":409}"#;
const TOO_LARGE: &str = r#"{"type":"https://ident.rs/problem/too-large","title":"The request is too large","status":413}"#;

const NOTES: &str = concat!(
    r#"{"name":"Notes","address":"https://notes.example.org/","description":"Write things down","heading":"Work","#,
    r#""groups":["staff"],"write_up":"First,\n<b>sign in</b>.","apps":["#,
    r#"{"name":"Notes","devices":["iphone","android"],"link":"https://apps.example.org/notes","recommended":true},"#,
    r#"{"name":"Quill","devices":["mac","windows","linux"],"link":"https://quill.example.org","recommended":false}]}"#
);
pub(crate) const WIKI: &str = r#"{"name":"Wiki","address":"https://wiki.example.org","description":"","heading":"","groups":["readers"],"write_up":"","apps":[]}"#;
const NOBODY: &str = "AAAAAAAAAAAAAAAAAAAAAA";

/// Each person here has one passkey and nothing else.
pub(crate) const LONE: &str = r#","reminders":[{"kind":"one-passkey"}]}"#;

fn reminded(body: &str) -> Shape {
    json([body.strip_suffix('}').unwrap_or(body), LONE].concat())
}

fn administered(path: &str) -> bool {
    path == "/admin/backup" || path.starts_with("/admin/services")
}

pub(crate) struct Home {
    pub(crate) member: Member,
    pub(crate) ada: Vec<String>,
    pub(crate) bob: Vec<String>,
    seed: std::cell::Cell<u64>,
}

#[derive(Deserialize)]
pub(crate) struct Read {
    pub(crate) version: Option<u64>,
    since: u64,
    services: Vec<Entry>,
}

#[derive(Deserialize)]
struct Entry {
    id: String,
}

impl Home {
    pub(crate) fn new() -> Result<Self, String> {
        let member = Member::new()?;
        let mut device = Authenticator::named(b"the-members-credential");
        let (site, now) = (&member.site, member.mem().now.get());
        let (mem, core) = (&site.rig.mem, &site.rig.core);
        let bob = login(
            mem,
            core,
            &site.browser,
            &mut device,
            &member.account,
            9,
            now,
        )?;
        let admin = site.first.token();
        for (account, seed) in [(admin.account(), 10), (&member.account, 11)] {
            join(&site.rig, admin, account, "readers", seed)?;
        }
        let (ada, bob) = (site.cookies(&site.first), site.cookies(&bob));
        Ok(Self {
            member,
            ada,
            bob,
            seed: std::cell::Cell::new(1_000),
        })
    }

    pub(crate) fn ask(
        &self,
        cookies: &[String],
        route: Route,
        rest: &str,
        body: &str,
    ) -> Result<Shape, String> {
        let path = format!("{API_PREFIX}{}", route.path().replace("{id}", rest));
        let (origins, types): (&[&str], &[&str]) = match route.method() {
            "GET" => (&[], &[]),
            "DELETE" => (&[OWN], &[]),
            _ => (&[OWN], &[JSON]),
        };
        let request = sent(
            route.method(),
            &path,
            origins,
            types,
            body.as_bytes(),
            cookies,
        )?;
        self.seed.set(self.seed.get() + 1);
        Ok(shape(&self.member.site.send(request, self.seed.get())?))
    }

    pub(crate) fn admin(&self, route: Route, rest: &str, body: &str) -> Result<Shape, String> {
        self.ask(&self.ada, route, rest, body)
    }

    pub(crate) fn list(&self) -> Result<Read, String> {
        ok(serde_json::from_slice(
            &self.admin(Route::AdminServices, "", "")?.2,
        ))
    }

    pub(crate) fn form(&self, service: &str) -> Result<String, String> {
        Ok(match self.list()?.version {
            Some(version) => format!(r#"{{"version":{version},"service":{service}}}"#),
            None => format!(r#"{{"service":{service}}}"#),
        })
    }

    /// A service as an administrator reads it.
    fn whole(&self, service: &str) -> Result<String, String> {
        let since = format!(r#","since":{},"service""#, self.list()?.since);
        Ok(self.form(service)?.replacen(r#","service""#, &since, 1))
    }

    pub(crate) fn add(&self, service: &str) -> Result<String, String> {
        let got = self.admin(Route::ServiceAdd, "", &self.form(service)?)?;
        let entry: Entry = ok(serde_json::from_slice(&got.2))?;
        assert_eq!(got, json(format!(r#"{{"id":"{}"}}"#, entry.id)));
        Ok(entry.id)
    }

    fn ids(&self) -> Result<Vec<String>, String> {
        Ok(self.list()?.services.into_iter().map(|e| e.id).collect())
    }

    pub(crate) fn rows(&self) -> std::collections::BTreeMap<ProviderKey, Vec<u8>> {
        self.member.site.rig.object_contents()
    }

    pub(crate) fn dress(&self, id: &str, png: &[u8]) -> Result<Shape, String> {
        let version = self.list()?.version.ok_or("no version")?;
        self.admin(Route::LogoReplace, id, &logo_form(version, png))
    }

    fn picture(&self, id: &str, bytes: &[u8]) -> Result<Shape, String> {
        let version = self.list()?.version.ok_or("no version")?;
        self.admin(Route::PictureAdd, id, &picture_form(version, bytes))
    }

    fn image(&self, who: &[String], rest: &str) -> Result<Shape, String> {
        let path = format!("{API_PREFIX}/services/{rest}");
        let request = sent("GET", &path, &[], &[], b"", who)?;
        Ok(shape(&self.member.site.send(request, 79)?))
    }

    pub(crate) fn recorded(&self) -> Result<usize, String> {
        let on = ["service", "services", "message"];
        let log = common::log::log(self.member.mem())?.into_iter();
        Ok(log.filter(|one| on.contains(&one.on.kind.as_str())).count())
    }
}

fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let length = u32::try_from(data.len()).unwrap_or(u32::MAX);
    [&length.to_be_bytes()[..], kind, data, b"crc."].concat()
}

fn png_of(chunks: &[Vec<u8>]) -> Vec<u8> {
    [b"\x89PNG\r\n\x1a\n", chunks.concat().as_slice()].concat()
}

const HEADER: &[u8] = &[0, 0, 0, 192, 0, 0, 0, 192, 8, 6, 0, 0, 0];

pub(crate) fn png(data: &[u8]) -> Vec<u8> {
    let data = if data.is_empty() { b"x" } else { data };
    png_of(&[
        chunk(b"IHDR", HEADER),
        chunk(b"IDAT", data),
        chunk(b"IEND", b""),
    ])
}

pub(crate) fn logo_form(version: u64, png: &[u8]) -> String {
    let logo = b64url_encode(png);
    format!(r#"{{"version":{version},"logo":"{logo}"}}"#)
}

pub(crate) fn picture_form(version: u64, bytes: &[u8]) -> String {
    let pieces: Vec<String> = bytes.chunks(40_000).map(b64url_encode).collect();
    format!(r#"{{"version":{version},"picture":{pieces:?}}}"#)
}

pub(crate) fn sections(version: u64, sections: &[(&str, &[&str])]) -> String {
    let one = |(heading, ids): &(&str, &[&str])| {
        format!(r#"{{"heading":"{heading}","services":{ids:?}}}"#)
    };
    let all = sections.iter().map(one).collect::<Vec<_>>().join(",");
    format!(r#"{{"version":{version},"sections":[{all}]}}"#)
}

fn texts(version: u64, page: &str, sections: &[(&str, &str, &[&str])]) -> String {
    let member = |text: &str| format!(r#","write_up":"{text}""#);
    let one = |(heading, text, ids): &(&str, &str, &[&str])| {
        let text = member(text);
        format!(r#"{{"heading":"{heading}","services":{ids:?}{text}}}"#)
    };
    let all = sections.iter().map(one).collect::<Vec<_>>().join(",");
    let page = member(page);
    format!(r#"{{"version":{version},"sections":[{all}]{page}}}"#)
}

pub(crate) fn illustrated(pictures: &[&[u8]]) -> String {
    let named = |bytes: &&[u8]| format!(r"![A plan](picture:{})\n", mark(bytes));
    let text: String = pictures.iter().map(named).collect();
    let write_up = format!(r#""write_up":"{text}""#);
    WIKI.replace(r#""write_up":"""#, &write_up)
}

fn segment(marker: u8, data: &[u8]) -> Vec<u8> {
    let length = u16::try_from(data.len() + 2).unwrap_or(u16::MAX);
    [&[0xff, marker], &length.to_be_bytes()[..], data].concat()
}

const FRAME: &[u8] = &[8, 0, 200, 1, 44, 3, 1, 0x22, 0, 2, 0x11, 1, 3, 0x11, 1];
const SCAN: &[u8] = &[3, 1, 0, 2, 0x11, 3, 0x11, 0, 63, 0];

fn jpeg_of(segments: &[Vec<u8>], data: &[u8]) -> Vec<u8> {
    let segments = segments.concat();
    [&[0xff, 0xd8], segments.as_slice(), data, &[0xff, 0xd9]].concat()
}

fn segments() -> [Vec<u8>; 4] {
    [
        segment(0xdb, &[0; 65]),
        segment(0xc0, FRAME),
        segment(0xc4, &[0; 20]),
        segment(0xda, SCAN),
    ]
}

pub(crate) fn jpeg(data: &[u8]) -> Vec<u8> {
    jpeg_of(&segments(), data)
}

fn mark(png: &[u8]) -> String {
    let digest = Sha256::digest(png);
    b64url_encode(digest.get(..16).unwrap_or_default())
}

fn tile(id: &str, service: &str, more: &str) -> Result<String, String> {
    let (words, _) = service.split_once(r#","groups""#).ok_or("no groups")?;
    let words = words.strip_prefix('{').ok_or("no object")?;
    let guide = !service.contains(r#""write_up":"","apps":[]"#);
    Ok(format!(r#"{{"id":"{id}",{words},"guide":{guide}{more}}}"#))
}

#[test]
fn only_an_admin_with_a_fresh_login_reaches_the_services_as_one() -> Check {
    let home = Home::new()?;
    let id = home.add(NOTES)?;
    let version = home.list()?.version.ok_or("no version")?;
    let form = home.form(WIKI)?;
    let order = sections(version, &[("Work", &[&id])]);
    let account = Object::Account(home.member.account.clone());
    let own = home.member.site.home();
    let (rows, log) = (home.rows(), home.member.mem().core_contents(&own));
    let mut walked = 0_usize;
    for &(route, _, _) in TABLE.iter().filter(|r| administered(r.2)) {
        let rest = match route {
            Route::ServiceRemove => format!("{id}?version={version}"),
            _ => id.clone(),
        };
        let logo = logo_form(version, &png(&[]));
        let picture = picture_form(version, &png(&[]));
        let body = match route {
            Route::ServiceAdd | Route::ServiceReplace => form.as_str(),
            Route::ServicesOrder => &order,
            Route::LogoReplace => &logo,
            Route::PictureAdd => &picture,
            Route::ServiceHide => "{}",
            _ => "",
        };
        let got = home.ask(&home.bob, route, &rest, body)?;
        assert_eq!(got, problem(403, FORBIDDEN), "{route:?}");
        assert_eq!(home.member.mem().calls(), [(account.clone(), "load")]);
        let got = home.ask(&[], route, &rest, body)?;
        assert_eq!(got, problem(403, ANONYMOUS), "{route:?}");
        assert_eq!(home.member.mem().calls(), []);
        let now = home.member.mem().now.replace(T0 + FRESH_SECS + 1);
        let got = home.admin(route, &rest, body)?;
        home.member.mem().now.set(now);
        assert_eq!(got, problem(403, STEP_UP), "{route:?}");
        assert_eq!(home.member.mem().calls(), [(own.clone(), "load")]);
        walked += 1;
    }
    assert_eq!(walked, 10);
    for route in [
        Route::Services,
        Route::Service,
        Route::ServiceLogo,
        Route::ServicePicture,
    ] {
        let got = home.ask(&[], route, &id, "")?;
        assert_eq!(got, problem(403, ANONYMOUS), "{route:?}");
        assert_eq!(home.member.mem().calls(), []);
    }
    assert!(home.rows() == rows);
    assert!(home.member.mem().core_contents(&own) == log);
    Ok(())
}

#[test]
fn an_administrator_sees_when_the_last_backup_was_made() -> Check {
    let home = Home::new()?;
    let mem = home.member.mem();
    let now = mem.now.get();
    let seen = |last: LastBackup| {
        mem.last_backup.set(last);
        home.admin(Route::LastBackup, "", "")
    };
    let at = |secs: u64| LastBackup::At(Some(ident_base::UnixTime::new(secs)));
    for (last, want) in [
        (
            LastBackup::Off,
            r#"{"nightly":false,"last":null,"overdue":false}"#.to_owned(),
        ),
        (
            LastBackup::At(None),
            r#"{"nightly":true,"last":null,"overdue":true}"#.to_owned(),
        ),
        (
            at(now - 97_200),
            format!(
                r#"{{"nightly":true,"last":{},"overdue":false}}"#,
                now - 97_200
            ),
        ),
        (
            at(now - 97_201),
            format!(
                r#"{{"nightly":true,"last":{},"overdue":true}}"#,
                now - 97_201
            ),
        ),
    ] {
        assert_eq!(seen(last)?, json(want));
    }
    assert_eq!(seen(LastBackup::Unknown)?.0, 503);
    Ok(())
}

#[test]
fn a_person_sees_the_services_of_their_groups_and_no_sign_of_others() -> Check {
    let home = Home::new()?;
    let none = reminded(r#"{"services":[]}"#);
    assert_eq!(home.ask(&home.bob, Route::Services, "", "")?, none);
    let (notes, wiki) = (home.add(NOTES)?, home.add(WIKI)?);
    let unseen = reminded(&format!(r#"{{"services":[{}]}}"#, tile(&wiki, WIKI, "")?));
    for who in [&home.bob, &home.ada] {
        assert_eq!(home.ask(who, Route::Services, "", "")?, unseen);
        for id in [notes.as_str(), NOBODY] {
            let got = home.ask(who, Route::Service, id, "")?;
            assert_eq!(got, problem(404, MISSING), "{id}");
        }
        let got = home.ask(who, Route::Service, &wiki, "")?;
        let want = tile(&wiki, WIKI, r#","write_up":"","apps":[]"#)?;
        assert_eq!(got, json(want));
    }
    home.member.mem().define(&["ops"])?;
    let staff = r#"{"from":["readers"],"groups":["ops","readers","staff"]}"#;
    let bob = home.member.account.to_string();
    assert_eq!(home.admin(Route::SetGroups, &bob, staff)?, bare(204));
    let both = [tile(&notes, NOTES, "")?, tile(&wiki, WIKI, "")?].join(",");
    let got = home.ask(&home.bob, Route::Services, "", "")?;
    assert_eq!(got, reminded(&format!(r#"{{"services":[{both}]}}"#)));
    let (_, guide) = NOTES.split_once(r#"["staff"]"#).ok_or("no groups")?;
    let guide = guide.strip_suffix('}').ok_or("no end")?;
    let got = home.ask(&home.bob, Route::Service, &notes, "")?;
    assert_eq!(got, json(tile(&notes, NOTES, guide)?));
    for id in ["x", &format!("{notes}A")] {
        let got = home.ask(&home.bob, Route::Service, id, "")?;
        assert_eq!(got, problem(400, MALFORMED), "{id}");
        assert_eq!(home.member.mem().calls(), []);
    }
    Ok(())
}

#[test]
fn an_admin_reads_what_somebody_in_some_groups_sees_and_nobody_else_does() -> Check {
    let home = Home::new()?;
    let (notes, wiki) = (home.add(NOTES)?, home.add(WIKI)?);
    let attic = WIKI.replace("Wiki", "Attic");
    let attic = home.add(&attic.replace(r#"["readers"]"#, "[]"))?;
    let body = texts(
        home.list()?.version.ok_or("no version")?,
        "Welcome",
        &[
            ("Work", "Tools", &[&notes]),
            ("", "All else", &[&wiki, &attic]),
        ],
    );
    assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));
    let see = |who: &[String], query: &str| {
        let path = format!("{API_PREFIX}/admin/services?{query}");
        let request = sent("GET", &path, &[], &[], b"", who)?;
        Ok::<_, String>(shape(&home.member.site.send(request, 7)?))
    };
    home.member.mem().define(&["ops"])?;
    let bob = home.member.account.to_string();
    let mut from = r#"["readers"]"#;
    for (query, held, names) in [
        ("groups=", "[]", &[][..]),
        ("groups=ops,staff", r#"["ops","staff"]"#, &["Notes"]),
        (
            "groups=ops,readers,staff",
            r#"["ops","readers","staff"]"#,
            &["Notes", "Wiki"],
        ),
    ] {
        let seen = see(&home.ada, query)?;
        let text = String::from_utf8_lossy(&seen.2);
        let all = ["Notes", "Wiki", "Attic"].into_iter();
        let told: Vec<_> = all
            .filter(|name| text.contains(&format!(r#""name":"{name}""#)))
            .collect();
        assert_eq!(told, names, "{query}");
        let change = format!(r#"{{"from":{from},"groups":{held}}}"#);
        assert_eq!(home.admin(Route::SetGroups, &bob, &change)?, bare(204));
        from = held;
        let own = home.ask(&home.bob, Route::Services, "", "")?;
        assert_eq!(own, reminded(&String::from_utf8_lossy(&seen.2)), "{query}");
        assert_eq!(see(&home.bob, query)?, problem(403, FORBIDDEN));
    }
    for query in [
        "",
        "groups",
        "groups=Staff",
        "group=staff",
        "groups=staff&x",
    ] {
        assert_eq!(see(&home.ada, query)?, problem(400, MALFORMED), "{query}");
    }
    Ok(())
}

#[test]
fn a_tile_says_whether_there_is_a_guide_to_read() -> Check {
    let home = Home::new()?;
    let app = r#"[{"name":"Quill","devices":["mac"],"link":"https://quill.example.org","recommended":false}]"#;
    let with = |write_up: &str, apps: &str| {
        let from = r#""write_up":"","apps":[]"#;
        WIKI.replace(from, &format!(r#""write_up":"{write_up}","apps":{apps}"#))
    };
    home.add(WIKI)?;
    home.add(&with(r" \n\t", "[]"))?;
    home.add(&with("Hello", "[]"))?;
    home.add(&with("", app))?;
    for (who, route) in [
        (&home.bob, Route::Services),
        (&home.ada, Route::AdminServices),
    ] {
        let got = home.ask(who, route, "", "")?;
        let text = String::from_utf8_lossy(&got.2);
        let said = text.split(r#""guide":"#).skip(1);
        let said: Vec<bool> = said.map(|rest| rest.starts_with("true")).collect();
        assert_eq!(said, [false, false, true, true], "{route:?}");
    }
    Ok(())
}

#[test]
fn an_admin_makes_orders_replaces_and_removes_services() -> Check {
    let home = Home::new()?;
    let before = home.rows();
    let empty = home.admin(Route::AdminServices, "", "")?;
    assert_eq!(empty, json(r#"{"since":0,"services":[]}"#.to_owned()));
    let (notes, wiki) = (home.add(NOTES)?, home.add(WIKI)?);
    assert_ne!(notes, wiki);
    let version = home.list()?.version.ok_or("no version")?;
    let tiles = [
        tile(&notes, NOTES, r#","groups":["staff"]"#)?,
        tile(&wiki, WIKI, r#","groups":["readers"]"#)?,
    ];
    let want = format!(
        r#"{{"version":{version},"since":2,"services":[{}]}}"#,
        tiles.join(",")
    );
    assert_eq!(home.admin(Route::AdminServices, "", "")?, json(want));

    let body = sections(version, &[("", &[&wiki]), ("Work", &[&notes])]);
    assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));
    assert_eq!(home.ids()?, [wiki.clone(), notes.clone()]);

    let named = WIKI.replace("Wiki", "Handbook");
    let got = home.admin(Route::ServiceReplace, &wiki, &home.form(&named)?)?;
    assert_eq!(got, bare(204));
    let got = home.admin(Route::AdminService, &wiki, "")?;
    assert_eq!(got, json(home.whole(&named)?));
    let got = home.admin(Route::AdminService, &notes, "")?;
    assert_eq!(got, json(home.whole(NOTES)?));
    assert_eq!(home.ids()?, [wiki.clone(), notes.clone()]);

    for id in [&wiki, &notes] {
        let version = home.list()?.version.ok_or("no version")?;
        let rest = format!("{id}?version={version}");
        assert_eq!(home.admin(Route::ServiceRemove, &rest, "")?, bare(204));
        let got = home.admin(Route::AdminService, id, "")?;
        assert_eq!(got, problem(404, MISSING));
    }
    assert_eq!(home.ids()?, Vec::<String>::new());
    assert_eq!(home.recorded()?, 6);
    let mut after = home.rows();
    assert_eq!(after.remove(&ProviderKey::Services), Some(vec![1, 0]));
    assert!(after == before);
    Ok(())
}

fn under(name: &str, heading: &str) -> String {
    let heading = format!(r#""heading":"{heading}""#);
    WIKI.replace("Wiki", name)
        .replace(r#""heading":"""#, &heading)
}

#[test]
fn sections_are_ordered_named_and_filled_in_one_change() -> Check {
    let home = Home::new()?;
    let notes = home.add(NOTES)?;
    let (wiki, radio) = (home.add(WIKI)?, home.add(&under("Radio", "Fun"))?);
    assert_eq!(home.dress(&notes, &png(b"one"))?, bare(204));
    let first = home.rows();
    let version = home.list()?.version.ok_or("no version")?;
    let to = [("Home", &[&*radio, &*wiki][..]), ("Office", &[&notes])];
    let got = home.admin(Route::ServicesOrder, "", &sections(version, &to))?;
    assert_eq!(got, bare(204));
    let ids = [radio.clone(), wiki.clone(), notes.clone()];
    assert_eq!(home.ids()?, ids);
    let office = NOTES.replace(r#""heading":"Work""#, r#""heading":"Office""#);
    for (id, want) in [
        (&radio, under("Radio", "Home")),
        (&wiki, under("Wiki", "Home")),
        (&notes, office),
    ] {
        let got = home.admin(Route::AdminService, id, "")?;
        assert_eq!(got, json(home.whole(&want)?));
    }
    let version = home.list()?.version.ok_or("no version")?;
    let back = [("Work", &[&*notes][..]), ("", &[&wiki]), ("Fun", &[&radio])];
    let got = home.admin(Route::ServicesOrder, "", &sections(version, &back))?;
    assert_eq!(got, bare(204));
    assert!(home.rows() == first);
    assert_eq!(home.recorded()?, 3 + 1 + 2);
    Ok(())
}

#[test]
fn a_person_sees_the_texts_of_the_page_and_of_the_sections_they_see() -> Check {
    let home = Home::new()?;
    let first = r#"{"sections":[],"write_up":"Welcome"}"#;
    assert_eq!(home.admin(Route::ServicesOrder, "", first)?, bare(204));
    let alone = reminded(r#"{"services":[],"write_up":"Welcome"}"#);
    assert_eq!(home.ask(&home.bob, Route::Services, "", "")?, alone);

    let notes = home.add(NOTES)?;
    let radio = home.add(&under("Radio", "Work"))?;
    let wiki = home.add(WIKI)?;
    let page = r"# Hi\n![A plan](picture:x)";
    let staff = NOTES.replace("Work", "Board");
    let said = |sections: &str| format!(r#","write_up":"{page}","sections":[{sections}]}}"#);
    let of =
        |heading: &str, text: &str| format!(r#"{{"heading":"{heading}","write_up":"{text}"}}"#);
    let body = texts(
        home.list()?.version.ok_or("no version")?,
        page,
        &[
            ("Board", "The secret garden", &[&notes]),
            ("Work", "Tools", &[&radio]),
            ("", "All else", &[&wiki]),
        ],
    );
    assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));

    let open = [of("Work", "Tools"), of("", "All else")];
    let tiles = [
        tile(&radio, &under("Radio", "Work"), "")?,
        tile(&wiki, WIKI, "")?,
    ];
    let want = format!(
        r#"{{"services":[{}]{}"#,
        tiles.join(","),
        said(&open.join(","))
    );
    for who in [&home.bob, &home.ada] {
        assert_eq!(home.ask(who, Route::Services, "", "")?, reminded(&want));
    }
    let got = home.ask(&[], Route::Services, "", "")?;
    assert_eq!(got, problem(403, ANONYMOUS));
    let guide = home.ask(&home.bob, Route::Service, &wiki, "")?;
    let plain = tile(&wiki, WIKI, r#","write_up":"","apps":[]"#)?;
    assert_eq!(guide, json(plain));

    let every = [&[of("Board", "The secret garden")], &open[..]].concat();
    let got = home.admin(Route::AdminServices, "", "")?;
    let text = String::from_utf8_lossy(&got.2);
    assert!(text.ends_with(&said(&every.join(","))), "{text}");

    let bob = home.member.account.to_string();
    let groups = r#"{"from":["readers"],"groups":["readers","staff"]}"#;
    assert_eq!(home.admin(Route::SetGroups, &bob, groups)?, bare(204));
    let all = [&[tile(&notes, &staff, "")?], &tiles[..]].concat();
    let want = format!(
        r#"{{"services":[{}]{}"#,
        all.join(","),
        said(&every.join(","))
    );
    assert_eq!(
        home.ask(&home.bob, Route::Services, "", "")?,
        reminded(&want)
    );
    Ok(())
}

#[test]
fn the_text_of_a_section_stays_while_a_service_stands_in_it() -> Check {
    let home = Home::new()?;
    let one = home.add(&under("One", "Work"))?;
    let two = home.add(&under("Two", "Work"))?;
    let three = home.add(&under("Three", "Fun"))?;
    let plain = home.rows();
    let end = |route| {
        let got = home.admin(route, "", "")?;
        let text = String::from_utf8_lossy(&got.2).into_owned();
        let (_, end) = text.split_once(r#","write_up":"#).ok_or("no text")?;
        Ok::<_, String>(end.to_owned())
    };
    let both =
        r#""Hi","sections":[{"heading":"Work","write_up":"w"},{"heading":"Fun","write_up":"f"}]}"#;
    let fun = r#""Hi","sections":[{"heading":"Fun","write_up":"f"}]}"#;
    let work = r#""Hi","sections":[{"heading":"Work","write_up":"w"}]}"#;
    let put = |page: &str, sections: &[(&str, &str, &[&str])]| {
        let version = home.list()?.version.ok_or("no version")?;
        let body = texts(version, page, sections);
        assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));
        Ok::<_, String>(())
    };
    let replace = |id: &str, service: &str| {
        let form = home.form(service)?;
        assert_eq!(home.admin(Route::ServiceReplace, id, &form)?, bare(204));
        Ok::<_, String>(())
    };
    let remove = |id: &str| {
        let version = home.list()?.version.ok_or("no version")?;
        let rest = format!("{id}?version={version}");
        assert_eq!(home.admin(Route::ServiceRemove, &rest, "")?, bare(204));
        Ok::<_, String>(())
    };
    let all: [&str; 2] = [&one, &two];
    put("Hi", &[("Work", "w", &all), ("Fun", "f", &[&three])])?;
    assert_eq!(end(Route::AdminServices)?, both);
    assert_eq!(home.dress(&one, &png(b"one"))?, bare(204));
    replace(&one, &under("First", "Work"))?;
    let four = home.add(&under("Four", "Fun"))?;
    assert_eq!(end(Route::AdminServices)?, both);
    replace(&one, &under("First", "Fun"))?;
    assert_eq!(end(Route::AdminServices)?, both);
    remove(&two)?;
    assert_eq!(end(Route::AdminServices)?, fun);
    replace(&one, &under("First", "Work"))?;
    remove(&four)?;
    let two = home.add(&under("Two", "Work"))?;
    assert_eq!(end(Route::AdminServices)?, fun);

    let all: [&str; 2] = [&one, &two];
    put("Hi", &[("Fun", "", &all), ("Work", "w", &[&three])])?;
    assert_eq!(end(Route::AdminServices)?, work);
    assert_eq!(end(Route::Services)?, work.replace("]}", "]") + LONE);
    replace(&three, &under("Three", "Play"))?;
    assert_eq!(end(Route::AdminServices)?, r#""Hi"}"#);
    put("", &[("Work", "", &all), ("Fun", "", &[&three])])?;
    let list = |rows: &std::collections::BTreeMap<ProviderKey, Vec<u8>>| {
        rows.get(&ProviderKey::Services).map(Vec::len)
    };
    assert_eq!(list(&home.rows()), list(&plain));
    Ok(())
}

#[test]
fn texts_against_another_version_change_nothing() -> Check {
    let home = Home::new()?;
    let wiki = home.add(WIKI)?;
    let version = home.list()?.version.ok_or("no version")?;
    let body = |text: &str| texts(version, text, &[("", text, &[&wiki])]);
    let got = home.admin(Route::ServicesOrder, "", &body("Mine"))?;
    assert_eq!(got, bare(204));
    let rows = home.rows();
    let form = format!(r#"{{"version":{version},"service":{WIKI}}}"#);
    let remove = format!("{wiki}?version={version}");
    for (route, rest, body) in [
        (Route::ServicesOrder, "", body("Theirs")),
        (Route::ServicesOrder, "", r#"{"sections":[]}"#.to_owned()),
        (Route::ServiceReplace, &wiki, form),
        (Route::ServiceRemove, &remove, String::new()),
    ] {
        let got = home.admin(route, rest, &body)?;
        assert_eq!(got, problem(409, CHANGED), "{route:?}");
    }
    assert!(home.rows() == rows);
    let version = home.list()?.version.ok_or("no version")?;
    let remove = format!("{wiki}?version={version}");
    home.member.mem().script(3, Script::Fail(RpcError::Store));
    assert_eq!(home.admin(Route::ServiceRemove, &remove, "")?, bare(503));
    assert!(home.rows() == rows);
    Ok(())
}

#[test]
fn an_order_that_leaves_out_a_text_changes_nothing_while_there_is_one() -> Check {
    let home = Home::new()?;
    let one = home.add(&under("One", "Work"))?;
    let two = home.add(&under("Two", "Fun"))?;
    let (one, two): ([&str; 1], [&str; 1]) = ([&one], [&two]);
    let version = || home.list()?.version.ok_or_else(|| "no version".to_owned());
    for (page, work) in [("Hi", ""), ("", "w")] {
        let all = [("Work", work, &one[..]), ("Fun", "", &two[..])];
        let body = texts(version()?, page, &all);
        assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));
        let rows = home.rows();
        let whole = texts(version()?, page, &all);
        let last = whole.rfind(r#","write_up""#).ok_or("no text")?;
        for body in [
            sections(version()?, &[("Fun", &two), ("Work", &one)]),
            format!("{}}}", whole.get(..last).ok_or("no body")?),
            whole.replacen(&format!(r#","write_up":"{work}""#), "", 1),
        ] {
            let got = home.admin(Route::ServicesOrder, "", &body)?;
            assert_eq!(got, problem(400, MALFORMED), "{body}");
            assert!(home.rows() == rows, "{body}");
        }
    }
    let both = [one[0], two[0]];
    let body = texts(version()?, "", &[("Fun", "", &both)]);
    assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));
    let body = sections(version()?, &[("Work", &one), ("Fun", &two)]);
    assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));
    let got = home.admin(Route::AdminServices, "", "")?;
    assert!(!String::from_utf8_lossy(&got.2).contains("write_up"));
    Ok(())
}

#[test]
fn texts_outside_their_bounds_reach_no_object_and_those_within_fit_64_services() -> Check {
    let home = Home::new()?;
    let ids = (0..64)
        .map(|_| home.add(WIKI))
        .collect::<Result<Vec<_>, _>>()?;
    let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
    let version = home.list()?.version.ok_or("no version")?;
    let rows = home.rows();
    let whole = texts(version, "Hi", &[("Work", "Ho", &ids)]);
    let refuse = |body: &str, want: Shape| {
        let got = home.admin(Route::ServicesOrder, "", body)?;
        assert_eq!(got, want, "{body}");
        assert_eq!(home.member.mem().calls(), [], "{body}");
        Ok::<_, String>(())
    };
    let (page, section) = ("a".repeat(8_001), "a".repeat(2_001));
    for (from, to) in [
        ("\"Hi\"", format!("\"{page}\"")),
        ("\"Ho\"", format!("\"{section}\"")),
        ("\"Hi\"", r#""\r""#.to_owned()),
        ("\"Ho\"", r#""\u0000""#.to_owned()),
        ("\"Hi\"", "null".to_owned()),
        ("\"Ho\"", "null".to_owned()),
    ] {
        refuse(&whole.replacen(from, &to, 1), problem(400, MALFORMED))?;
    }

    let wide = "\u{1f600}".repeat(2_000);
    let rest = ids.get(4..).ok_or("no rest")?;
    let filled = |last: &str| {
        let headings = ["a", "b", "c", "d"].into_iter().zip(&ids);
        let mut sections: Vec<(&str, &str, &[&str])> = headings
            .map(|(heading, id)| (heading, wide.as_str(), core::slice::from_ref(id)))
            .collect();
        if let Some(one) = sections.last_mut() {
            one.1 = last;
        }
        sections.push(("", "", rest));
        texts(version, "", &sections)
    };
    let around = r#"{"sections":[]}"#.len() + 4 * r#"{"heading":"a","write_up":""}"#.len() + 3;
    let free = 32_768 - 2 - 64 * 16 - around - 3 * 8_000;
    let last = format!("{}{}", "\u{1f600}".repeat(free / 4), "x".repeat(free % 4));
    assert!(last.chars().count() < 2_000);
    refuse(&filled(&format!("{last}x")), problem(413, TOO_LARGE))?;
    assert!(home.rows() == rows);
    let got = home.admin(Route::ServicesOrder, "", &filled(&last))?;
    assert_eq!(got, bare(204));
    let list = home.rows().remove(&ProviderKey::Services);
    assert_eq!(list.map(|row| row.len()), Some(32_768));
    assert_eq!(home.ids()?, ids);
    let form = home.form(&under("Radio", ""))?;
    let first = ids.first().ok_or("no service")?;
    assert_eq!(home.admin(Route::ServiceReplace, first, &form)?, bare(204));
    Ok(())
}

#[test]
fn a_service_that_does_not_read_goes_and_leaves_the_texts_of_the_others() -> Check {
    let home = Home::new()?;
    let (one, two) = (home.add(&under("One", "Work"))?, home.add(WIKI)?);
    let version = home.list()?.version.ok_or("no version")?;
    let body = texts(version, "Hi", &[("Work", "w", &[&one]), ("", "e", &[&two])]);
    assert_eq!(home.admin(Route::ServicesOrder, "", &body)?, bare(204));
    let version = home.list()?.version.ok_or("no version")?;
    let mut spoilt = None;
    for (key, row) in home.rows() {
        if matches!(key, ProviderKey::Service(_)) && String::from_utf8_lossy(&row).contains("Work")
        {
            spoilt = Some(key);
        }
    }
    let key = spoilt.ok_or("no service")?;
    {
        let (mut store, now) = (home.member.mem().store.borrow_mut(), common::at(T0));
        let gone = Effect::builder(&mut seeded(8)).consume(key.clone());
        ok(ok(store.apply(&ok(gone.build())?, now))?)?;
        let effect = Effect::created(&mut seeded(9), key, vec![1, b'{', b'}'], None);
        ok(ok(store.apply(&effect, now))?)?;
    }
    assert_eq!(home.admin(Route::AdminServices, "", "")?.0, 500);
    let form = format!(
        r#"{{"version":{version},"service":{}}}"#,
        under("New", "Work")
    );
    assert_eq!(home.admin(Route::ServiceReplace, &one, &form)?, bare(204));
    let got = home.admin(Route::AdminServices, "", "")?;
    let text = String::from_utf8_lossy(&got.2);
    let end = r#","write_up":"Hi","sections":[{"heading":"","write_up":"e"}]}"#;
    assert!(text.ends_with(end), "{text}");
    Ok(())
}

#[test]
fn a_service_new_in_a_section_is_its_last_and_the_sections_stay_in_order() -> Check {
    let home = Home::new()?;
    let one = home.add(&under("One", "Work"))?;
    let two = home.add(&under("Two", "Fun"))?;
    let three = home.add(&under("Three", "Work"))?;
    assert_eq!(home.ids()?, [one.clone(), three.clone(), two.clone()]);
    let form = home.form(&under("One", "Fun"))?;
    assert_eq!(home.admin(Route::ServiceReplace, &one, &form)?, bare(204));
    assert_eq!(home.ids()?, [three.clone(), two.clone(), one.clone()]);
    let form = home.form(&under("Second", "Fun"))?;
    assert_eq!(home.admin(Route::ServiceReplace, &two, &form)?, bare(204));
    assert_eq!(home.ids()?, [three, two, one]);
    Ok(())
}

#[test]
fn a_change_against_another_version_changes_nothing() -> Check {
    let home = Home::new()?;
    let notes = home.add(NOTES)?;
    let old = home.form(WIKI)?;
    let version = home.list()?.version.ok_or("no version")?;
    home.add(WIKI)?;
    let ids = home.ids()?;
    let rows = home.rows();
    let order = sections(version, &[("Work", &[&notes])]);
    let unnamed = format!(r#"{{"service":{WIKI}}}"#);
    let remove = format!("{notes}?version={version}");
    for (route, rest, body) in [
        (Route::ServiceAdd, "", old.as_str()),
        (Route::ServiceAdd, "", &unnamed),
        (Route::ServiceReplace, &notes, &old),
        (Route::ServiceReplace, NOBODY, &old),
        (Route::ServiceRemove, &remove, ""),
        (Route::ServicesOrder, "", &order),
    ] {
        let got = home.admin(route, rest, body)?;
        assert_eq!(got, problem(409, CHANGED), "{route:?} {body}");
    }

    let form = home.form(WIKI)?;
    let version = home.list()?.version.ok_or("no version")?;
    let got = home.admin(Route::ServiceReplace, NOBODY, &form)?;
    assert_eq!(got, problem(404, MISSING));
    let remove = format!("{NOBODY}?version={version}");
    let got = home.admin(Route::ServiceRemove, &remove, "")?;
    assert_eq!(got, problem(404, MISSING));
    let [one, two] = ids.as_slice() else {
        return Err(format!("{} services", ids.len()));
    };
    let (one, two) = (one.as_str(), two.as_str());
    for order in [
        vec![],
        vec![("", &[one][..])],
        vec![("", &[one, one])],
        vec![("", &[one, NOBODY])],
        vec![("", &[one, two]), ("Work", &[two])],
    ] {
        let body = sections(version, &order);
        let got = home.admin(Route::ServicesOrder, "", &body)?;
        assert_eq!(got, problem(400, MALFORMED), "{body}");
    }
    assert!(home.rows() == rows);
    assert_eq!(home.recorded()?, 2 + 6 + 2 + 5);
    Ok(())
}

#[test]
fn a_change_that_another_overtakes_is_told_so() -> Check {
    let home = Home::new()?;
    let first = |store: &mut common::Object0| {
        let key = ProviderKey::Services;
        let effect = Effect::created(&mut seeded(5), key, vec![1, 0], None);
        ok(ok(store.apply(&effect, common::at(T0)))?).map(|_| ())
    };
    let form = home.form(NOTES)?;
    home.member.mem().script(3, Script::Hook(Box::new(first)));
    let got = home.admin(Route::ServiceAdd, "", &form)?;
    assert_eq!(got, problem(409, CHANGED));
    assert_eq!(home.ids()?, Vec::<String>::new());

    let notes = home.add(NOTES)?;
    let seen = home.list()?.version;
    let rows = home.rows();
    let again = |seed: u64| {
        move |store: &mut common::Object0| {
            let key = ProviderKey::Services;
            let now = common::at(T0);
            let list = store.contents(now).remove(&key).ok_or("no list")?;
            let effect = Effect::builder(&mut seeded(seed)).consume(key.clone());
            ok(ok(store.apply(&ok(effect.build())?, now))?)?;
            let effect = Effect::created(&mut seeded(seed + 1), key, list, None);
            ok(ok(store.apply(&effect, now))?).map(|_| ())
        }
    };
    let form = home.form(WIKI)?;
    home.member
        .mem()
        .script(3, Script::Hook(Box::new(again(10))));
    let got = home.admin(Route::ServiceReplace, &notes, &form)?;
    assert_eq!(got, problem(409, CHANGED));
    assert!(home.rows() == rows);
    assert_ne!(home.list()?.version, seen);

    home.member
        .mem()
        .script(2, Script::Hook(Box::new(again(20))));
    let got = home.ask(&home.bob, Route::Services, "", "")?;
    assert_eq!(got, reminded(r#"{"services":[]}"#));
    let loads = home.member.mem().calls().len();
    assert_eq!(loads, 5);
    Ok(())
}

#[test]
fn a_service_outside_its_bounds_reaches_no_object() -> Check {
    let home = Home::new()?;
    let rows = home.rows();
    let bad = |route, rest: &str, body: &str| {
        let got = home.admin(route, rest, body)?;
        assert_eq!(got, problem(400, MALFORMED), "{route:?} {rest} {body}");
        assert_eq!(home.member.mem().calls(), [], "{route:?} {rest} {body}");
        Ok::<_, String>(())
    };
    let (long, heading, words) = ("n".repeat(65), "h".repeat(65), "d".repeat(301));
    let guide = "\u{1f600}".repeat(8_001);
    let quill = r#"{"name":"Quill","devices":["mac","windows","linux"],"link":"https://quill.example.org","recommended":false}"#;
    let nine = [quill; 9].join(",");
    let many = (0..33).map(|n| format!(r#""g{n}""#)).collect::<Vec<_>>();
    let many = many.join(",");
    for (from, to) in [
        (
            r#""name":"Notes","address""#,
            r#""name":"","address""#.to_owned(),
        ),
        ("\"Notes\",\"address\"", format!("\"{long}\",\"address\"")),
        (r#"Notes","address"#, r#"No\ntes","address"#.to_owned()),
        (
            "https://notes.example.org/",
            "http://notes.example.org/".to_owned(),
        ),
        (
            "https://notes.example.org/",
            "javascript:alert(1)".to_owned(),
        ),
        ("Write things down", words),
        ("Write things down", r"a\nb".to_owned()),
        (r#""Work""#, format!("\"{heading}\"")),
        (r#""staff""#, r#""Staff""#.to_owned()),
        (r#""staff""#, r#""staff","staff""#.to_owned()),
        (r#""staff""#, many),
        ("First", guide),
        ("First", r"\u0000".to_owned()),
        ("First", r"\r".to_owned()),
        (r#""iphone""#, r#""toaster""#.to_owned()),
        (r#""iphone""#, r#""android""#.to_owned()),
        (r#""iphone","android""#, String::new()),
        (
            "https://quill.example.org",
            "http://quill.example.org".to_owned(),
        ),
        (r#""name":"Quill""#, r#""name":"""#.to_owned()),
        (r#","recommended":false"#, String::new()),
        (quill, nine),
        (r#":false}]"#, r#":false,"logo":""}]"#.to_owned()),
        (r#":false}]"#, r#":false,"logo":null}]"#.to_owned()),
        (r#":false}]"#, format!(r#":false,"logo":"{NOBODY}AA"}}]"#)),
        (r#"}]}"#, r#"}],"banner":null}"#.to_owned()),
        (r#"}]}"#, r#"}],"banner":"https://a.example/b"}"#.to_owned()),
        (
            r#"}]}"#,
            r#"}],"banner":"AAAAAAAAAAAAAAAAAAAAAB"}"#.to_owned(),
        ),
        (r#""write_up""#, r#""more":1,"write_up""#.to_owned()),
        (r#""heading":"Work","#, String::new()),
    ] {
        let service = NOTES.replacen(from, &to, 1);
        assert_ne!(service, NOTES, "{from}");
        bad(
            Route::ServiceAdd,
            "",
            &format!(r#"{{"service":{service}}}"#),
        )?;
        let body = format!(r#"{{"version":1,"service":{service}}}"#);
        bad(Route::ServiceReplace, NOBODY, &body)?;
    }
    let whole = format!(r#"{{"service":{NOTES}}}"#);
    for body in [
        "{}",
        NOTES,
        "[]",
        &whole.replacen('{', r#"{"version":null,"#, 1),
    ] {
        bad(Route::ServiceAdd, "", body)?;
    }
    bad(Route::ServiceReplace, "x", &whole)?;
    for rest in [
        "",
        "?",
        "?version=",
        "?version=01",
        "?version=+1",
        "?version=1&a=b",
        "?Version=1",
    ] {
        bad(Route::ServiceRemove, &format!("{NOBODY}{rest}"), "")?;
    }
    bad(Route::ServiceRemove, "x?version=1", "")?;
    let two = NOBODY.replace('A', "B");
    let many = [NOBODY; 65];
    for body in [
        "{}",
        r#"{"version":null,"sections":[]}"#,
        r#"{"version":1,"order":[]}"#,
        &sections(1, &[("", &["x"])]),
        &sections(1, &[("Work", &[])]),
        &sections(1, &[("Work", &[NOBODY]), ("Work", &[&two])]),
        &sections(1, &[(&heading, &[NOBODY])]),
        &sections(1, &[(r"a\nb", &[NOBODY])]),
        &sections(1, &[("", &many)]),
    ] {
        bad(Route::ServicesOrder, "", body)?;
    }
    assert!(home.rows() == rows);
    Ok(())
}

#[test]
fn a_service_at_its_bounds_is_kept_as_written() -> Check {
    let home = Home::new()?;
    let link = format!("https://a.example/{}", "x".repeat(1_006));
    assert_eq!(link.len(), 1_024);
    let app = |n: usize| {
        let name = "a".repeat(64);
        format!(
            r#"{{"name":"{name}","devices":["iphone","android","mac","windows","linux"],"link":"{link}","recommended":{}}}"#,
            n > 5
        )
    };
    let apps = (0..8).map(app).collect::<Vec<_>>().join(",");
    let service = |guide: &str| {
        format!(
            r#"{{"name":"{}","address":"{link}","description":"{}","heading":"{}","groups":[],"write_up":"{guide}","apps":[{apps}]}}"#,
            "\u{e4}".repeat(64),
            "\u{e4}".repeat(300),
            "\u{e4}".repeat(64),
        )
    };
    let widest = service(&"\u{e4}".repeat(8_000));
    let id = home.add(&widest)?;
    let got = home.admin(Route::AdminService, &id, "")?;
    assert_eq!(got, json(home.whole(&widest)?));

    let rows = home.rows();
    let form = home.form(&service(&"\u{1f600}".repeat(8_000)))?;
    let got = home.admin(Route::ServiceAdd, "", &form)?;
    assert_eq!(got, problem(413, TOO_LARGE));
    assert_eq!(home.member.mem().calls(), []);
    assert!(home.rows() == rows);

    let short = |guide: &str| service(guide).replacen(&"\u{e4}".repeat(64), "n", 1);
    let full = |guide: &str| short(guide).replace(&"\u{e4}".repeat(64), "h");
    let most = 32_768 - 17 - 2 - 22 * 12;
    let free = most - full("").len();
    let guide = format!("{}{}", "\u{1f600}".repeat(free / 4), "x".repeat(free % 4));
    assert!(guide.chars().count() <= 8_000);
    let id = home.add(&full(&guide))?;
    let first = home.ids()?.remove(0);
    let rows = home.rows();
    let version = home.list()?.version.ok_or("no version")?;
    let to = [("\u{e4}", &[&*id][..]), ("", &[&first])];
    let got = home.admin(Route::ServicesOrder, "", &sections(version, &to))?;
    assert_eq!(got, problem(413, TOO_LARGE));
    assert!(home.rows() == rows);
    Ok(())
}

#[test]
fn a_deployment_has_64_services() -> Check {
    let home = Home::new()?;
    let mut ids = Vec::new();
    for _ in 0..64 {
        ids.push(home.add(WIKI)?);
    }
    assert_eq!(home.ids()?, ids);
    let rows = home.rows();
    let got = home.admin(Route::ServiceAdd, "", &home.form(WIKI)?)?;
    assert_eq!(got, problem(409, FULL));
    assert!(home.rows() == rows);
    Ok(())
}

#[test]
fn a_failed_round_trip_is_the_bare_503_and_an_unread_row_shows_nothing() -> Check {
    let home = Home::new()?;
    let id = home.add(WIKI)?;
    let form = home.form(WIKI)?;
    for (route, body, trips) in [
        (Route::Services, "", 3),
        (Route::Service, "", 2),
        (Route::AdminServices, "", 3),
        (Route::AdminService, "", 2),
        (Route::ServiceReplace, form.as_str(), 4),
    ] {
        let rows = home.rows();
        for nth in 0..trips {
            let fail = Script::Fail(RpcError::Store);
            home.member.mem().script(nth, fail);
            let got = home.admin(route, &id, body)?;
            assert_eq!(got, bare(503), "{route:?} {nth}");
            home.member.mem().stuck.borrow_mut().clear();
        }
        assert!(home.rows() == rows, "{route:?}");
    }
    let spoil = |store: &mut common::Object0| {
        let now = common::at(T0);
        let keys = store.contents(now).into_keys();
        let services = keys.filter(|key| matches!(key, ProviderKey::Service(_)));
        for key in services.collect::<Vec<_>>() {
            let gone = Effect::builder(&mut seeded(8)).consume(key.clone());
            ok(ok(store.apply(&ok(gone.build())?, now))?)?;
            let effect = Effect::created(&mut seeded(9), key, vec![1, b'{', b'}'], None);
            ok(ok(store.apply(&effect, now))?)?;
        }
        Ok::<_, String>(())
    };
    spoil(&mut home.member.mem().store.borrow_mut())?;
    for route in [
        Route::Services,
        Route::Service,
        Route::AdminServices,
        Route::AdminService,
    ] {
        assert_eq!(home.admin(route, &id, "")?.0, 500, "{route:?}");
    }
    assert_eq!(b64url_encode(&[0; 16]), NOBODY);
    Ok(())
}

#[test]
fn a_logo_is_seen_with_its_service_and_goes_with_it() -> Check {
    let home = Home::new()?;
    let before = home.rows();
    let (notes, wiki) = (home.add(NOTES)?, home.add(WIKI)?);
    let (one, two) = (png(b"one"), png(b"two"));
    for (id, logo) in [(&notes, &one), (&wiki, &one), (&wiki, &two)] {
        assert_eq!(home.dress(id, logo)?, bare(204));
    }
    crate::restore::restorable(home.member.mem())?;
    let marked = |more: &str| format!(r#","logo":"{}"{more}"#, mark(&two));
    let seen = home.ask(&home.bob, Route::Services, "", "")?;
    let want = tile(&wiki, WIKI, &marked(""))?;
    assert_eq!(seen, reminded(&format!(r#"{{"services":[{want}]}}"#)));
    let guide = home.ask(&home.bob, Route::Service, &wiki, "")?;
    let want = tile(&wiki, WIKI, &marked(r#","write_up":"","apps":[]"#))?;
    assert_eq!(guide, json(want));

    let logo = |who: &[String], id: &str, query: &str| {
        let path = format!("{API_PREFIX}/services/{id}/logo{query}");
        let request = sent("GET", &path, &[], &[], b"", who)?;
        Ok::<_, String>(shape(&home.member.site.send(request, 77)?))
    };
    let named = |png: &[u8]| format!("?v={}", mark(png));
    let lines = [
        ("content-type", "image/png"),
        ("cache-control", "private, max-age=604800, immutable"),
        (
            "content-security-policy",
            "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types 'none'",
        ),
    ];
    let lines = lines.map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()));
    let drawn = |png: &[u8]| (200, lines.to_vec(), png.to_vec());
    assert_eq!(logo(&home.bob, &wiki, &named(&two))?, drawn(&two));
    assert_eq!(logo(&home.ada, &notes, &named(&one))?, drawn(&one));
    let missing = problem(404, MISSING);
    assert_eq!(logo(&home.bob, &notes, &named(&one))?, missing);
    assert_eq!(logo(&home.ada, NOBODY, &named(&one))?, missing);
    for query in ["", "?v=", &named(&one), &format!("{}&a=b", named(&two))] {
        assert_eq!(logo(&home.bob, &wiki, query)?, missing, "{query}");
    }

    let form = home.form(&WIKI.replace("Wiki", "Handbook"))?;
    let got = home.admin(Route::ServiceReplace, &wiki, &form)?;
    assert_eq!(got, bare(204));
    assert_eq!(logo(&home.bob, &wiki, &named(&two))?, drawn(&two));
    assert_eq!(home.dress(&wiki, &[])?, bare(204));
    assert_eq!(home.dress(&wiki, &[])?, bare(204));
    assert_eq!(logo(&home.bob, &wiki, &named(&two))?, missing);
    let got = home.admin(Route::AdminService, &wiki, "")?;
    let named_anew = home.whole(&WIKI.replace("Wiki", "Handbook"))?;
    assert_eq!(got, json(named_anew));

    for id in [&wiki, &notes] {
        let version = home.list()?.version.ok_or("no version")?;
        let rest = format!("{id}?version={version}");
        assert_eq!(home.admin(Route::ServiceRemove, &rest, "")?, bare(204));
    }
    assert_eq!(home.recorded()?, 2 + 3 + 1 + 2 + 2);
    let mut after = home.rows();
    assert_eq!(after.remove(&ProviderKey::Services), Some(vec![1, 0]));
    assert!(after == before);
    Ok(())
}

#[test]
fn a_logo_is_a_png_of_192_by_192_and_nothing_else() -> Check {
    let home = Home::new()?;
    let id = home.add(WIKI)?;
    let version = home.list()?.version.ok_or("no version")?;
    let rows = home.rows();
    let (head, data, end) = (
        chunk(b"IHDR", HEADER),
        chunk(b"IDAT", b"x"),
        chunk(b"IEND", b""),
    );
    let headed = |at: usize, byte: u8| {
        let mut header = HEADER.to_vec();
        header.splice(at..=at, [byte]);
        png_of(&[chunk(b"IHDR", &header), data.clone(), end.clone()])
    };
    let mut cut = png(b"x");
    cut.pop();
    let mut endless = png(b"x");
    endless.splice(33..37, [0xff; 4]);
    let bad = [
        (
            "an SVG",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>".to_vec(),
        ),
        ("another signature", png(b"x").split_off(1)),
        ("a width of 193", headed(3, 193)),
        ("a height of 191", headed(7, 191)),
        ("16 bits", headed(8, 16)),
        ("a palette", headed(9, 3)),
        ("interlaced", headed(12, 1)),
        ("no data", png_of(&[head.clone(), end.clone()])),
        (
            "empty data",
            png_of(&[head.clone(), chunk(b"IDAT", b""), end.clone()]),
        ),
        ("no end", png_of(&[head.clone(), data.clone()])),
        ("a cut end", cut),
        ("a chunk past the end of the file", endless),
        ("bytes after the end", [png(b"x"), vec![0]].concat()),
        (
            "an end with data",
            png_of(&[head.clone(), data.clone(), chunk(b"IEND", b"x")]),
        ),
        (
            "camera data",
            png_of(&[
                head.clone(),
                chunk(b"eXIf", b"x"),
                data.clone(),
                end.clone(),
            ]),
        ),
        (
            "a text",
            png_of(&[
                head.clone(),
                data.clone(),
                chunk(b"tEXt", b"x"),
                end.clone(),
            ]),
        ),
    ];
    for (what, png) in &bad {
        let got = home.admin(Route::LogoReplace, &id, &logo_form(version, png))?;
        assert_eq!(got, problem(400, MALFORMED), "{what}");
        assert_eq!(home.member.mem().calls(), [], "{what}");
    }
    let form = logo_form(version, &png(b"x"));
    for body in [
        "{}".to_owned(),
        form.replace(r#""logo":""#, r#""logo":"="#),
        form.replace(r#""version""#, r#""more":1,"version""#),
    ] {
        let got = home.admin(Route::LogoReplace, &id, &body)?;
        assert_eq!(got, problem(400, MALFORMED), "{body}");
    }
    let got = home.admin(Route::LogoReplace, "x", &form)?;
    assert_eq!(got, problem(400, MALFORMED));

    let widest = png(&[7; 32_767 - 57]);
    assert_eq!(widest.len(), 32_767);
    let over = logo_form(version, &png(&[7; 32_768 - 57]));
    let got = home.admin(Route::LogoReplace, &id, &over)?;
    assert_eq!(got, problem(413, TOO_LARGE));
    assert_eq!(home.member.mem().calls(), []);
    assert!(home.rows() == rows);

    let opaque = png_of(&[
        chunk(b"IHDR", &[0, 0, 0, 192, 0, 0, 0, 192, 8, 2, 0, 0, 0]),
        data.clone(),
        data,
        end,
    ]);
    for logo in [widest, opaque] {
        assert_eq!(home.dress(&id, &logo)?, bare(204));
        let query = format!("{API_PREFIX}/services/{id}/logo?v={}", mark(&logo));
        let request = sent("GET", &query, &[], &[], b"", &home.bob)?;
        assert_eq!(shape(&home.member.site.send(request, 78)?).2, logo);
    }

    let rows = home.rows();
    let old = logo_form(version, &png(b"x"));
    let got = home.admin(Route::LogoReplace, &id, &old)?;
    assert_eq!(got, problem(409, CHANGED));
    assert_eq!(home.dress(NOBODY, &png(b"x"))?, problem(404, MISSING));
    assert!(home.rows() == rows);
    Ok(())
}

#[test]
fn a_picture_is_seen_with_its_guide_and_goes_when_it_is_named_no_more() -> Check {
    let home = Home::new()?;
    let before = home.rows();
    let plan = png(&[7; 40_000]);
    let photo = jpeg_of(&segments(), b"a photo\xff\0\xff\xd0");
    let later = png(b"later");
    let service = illustrated(&[&plan, &photo]);
    let id = home.add(&service)?;
    let guide = |pictures: &str| {
        let (_, more) = service
            .split_once(r#""groups":["readers"],"#)
            .ok_or("no groups")?;
        let more = more.strip_suffix('}').ok_or("no end")?;
        tile(&id, &service, &format!(",{more}{pictures}")).map(json)
    };
    let read = || home.ask(&home.bob, Route::Service, &id, "");
    assert_eq!(read()?, guide("")?);
    assert_eq!(home.picture(&id, &later)?, problem(400, MALFORMED));
    for bytes in [&plan, &photo] {
        assert_eq!(home.picture(&id, bytes)?, bare(204));
    }
    let rows = home.rows();
    assert_eq!(rows.len(), before.len() + 2 + 3);
    assert_eq!(home.picture(&id, &plan)?, bare(204));
    assert!(home.rows() == rows);
    crate::restore::restorable(home.member.mem())?;
    let (one, two) = (mark(&plan), mark(&photo));
    let both = format!(
        r#","pictures":[{{"id":"{one}","width":192,"height":192}},{{"id":"{two}","width":300,"height":200}}]"#
    );
    assert_eq!(read()?, guide(&both)?);
    let got = home.admin(Route::AdminService, &id, "")?;
    let form = home.whole(&service)?;
    let form = form.strip_suffix('}').ok_or("no end")?;
    assert_eq!(got, json(format!("{form}{both}}}")));

    let missing = problem(404, MISSING);
    let at = |mark: &str| format!("{id}/picture?v={mark}");
    for (bytes, media) in [(&plan, "image/png"), (&photo, "image/jpeg")] {
        let (status, lines, body) = home.image(&home.bob, &at(&mark(bytes)))?;
        assert_eq!((status, &body), (200, bytes));
        for (name, value) in [
            ("content-type", media),
            ("cache-control", "private, max-age=604800, immutable"),
        ] {
            assert!(lines.contains(&(name.to_owned(), value.as_bytes().to_vec())));
        }
    }
    for rest in [
        format!("{id}/picture"),
        at(&mark(&later)),
        format!("{}&a=b", at(&one)),
        format!("{id}/logo?v={one}"),
        format!("{NOBODY}/picture?v={one}"),
    ] {
        assert_eq!(home.image(&home.bob, &rest)?, missing, "{rest}");
    }

    let staff = service.replace(r#""groups":["readers"]"#, r#""groups":["staff"]"#);
    let got = home.admin(Route::ServiceReplace, &id, &home.form(&staff)?)?;
    assert_eq!(got, bare(204));
    assert_eq!(home.image(&home.bob, &at(&one))?, missing);
    assert_eq!(home.image(&home.ada, &at(&one))?.2, plan);

    assert_eq!(home.dress(&id, &later)?, bare(204));
    let form = home.form(&illustrated(&[&photo]))?;
    let got = home.admin(Route::ServiceReplace, &id, &form)?;
    assert_eq!(got, bare(204));
    assert_eq!(home.image(&home.ada, &at(&one))?, missing);
    assert_eq!(home.image(&home.bob, &at(&two))?.2, photo);
    let logo = format!("{id}/logo?v={}", mark(&later));
    assert_eq!(home.image(&home.bob, &logo)?.2, later);
    assert_eq!(home.rows().len(), before.len() + 2 + 1 + 1);

    let version = home.list()?.version.ok_or("no version")?;
    let rest = format!("{id}?version={version}");
    assert_eq!(home.admin(Route::ServiceRemove, &rest, "")?, bare(204));
    assert_eq!(home.recorded()?, 9);
    let mut after = home.rows();
    assert_eq!(after.remove(&ProviderKey::Services), Some(vec![1, 0]));
    assert!(after == before);
    Ok(())
}

fn dressed(first: &str, second: &str, banner: &str) -> String {
    let member = |name: &str, id: &str| match id {
        "" => String::new(),
        id => format!(r#","{name}":"{id}""#),
    };
    let end = |id: &str| format!("{}}}", member("logo", id));
    NOTES
        .replace(r#"["staff"]"#, r#"["readers"]"#)
        .replace(
            r#""recommended":true}"#,
            &format!(r#""recommended":true{}"#, end(first)),
        )
        .replace(
            r#""recommended":false}]}"#,
            &format!(
                r#""recommended":false{}]{}}}"#,
                end(second),
                member("banner", banner)
            ),
        )
}

#[test]
fn the_logo_of_an_app_and_a_banner_are_pictures_that_go_when_named_no_more() -> Check {
    let home = Home::new()?;
    let (logo, banner) = (png(b"logo"), png(b"banner"));
    let (one, two) = (mark(&logo), mark(&banner));
    let id = home.add(&dressed("", "", ""))?;
    let plain = home.rows();
    assert_eq!(home.picture(&id, &logo)?, problem(400, MALFORMED));
    let replaced = |service: &str| {
        let got = home.admin(Route::ServiceReplace, &id, &home.form(service)?)?;
        assert_eq!(got, bare(204));
        Ok::<_, String>(())
    };
    let told = |service: &str, pictures: &[&str]| {
        let sized = |id: &&str| format!(r#"{{"id":"{id}","width":192,"height":192}}"#);
        let all = pictures.iter().map(sized).collect::<Vec<_>>().join(",");
        let all = match pictures {
            [] => all,
            _ => format!(r#","pictures":[{all}]"#),
        };
        let (_, more) = service
            .split_once(r#""groups":["readers"]"#)
            .ok_or("no groups")?;
        let more = more.strip_suffix('}').ok_or("no end")?;
        let got = home.ask(&home.bob, Route::Service, &id, "")?;
        assert_eq!(got, json(tile(&id, service, &format!("{more}{all}"))?));
        let form = home.whole(service)?;
        let form = form.strip_suffix('}').ok_or("no end")?;
        let got = home.admin(Route::AdminService, &id, "")?;
        assert_eq!(got, json(format!("{form}{all}}}")));
        Ok::<_, String>(())
    };
    let both = dressed("", &one, &two);
    replaced(&both)?;
    told(&both, &[])?;
    for bytes in [&logo, &banner] {
        assert_eq!(home.picture(&id, bytes)?, bare(204));
    }
    told(&both, &[&one, &two])?;
    let at = |mark: &str| format!("{id}/picture?v={mark}");
    assert_eq!(home.image(&home.bob, &at(&one))?.2, logo);
    assert_eq!(home.image(&home.bob, &at(&two))?.2, banner);

    let moved = dressed(&one, &one, "");
    replaced(&moved)?;
    told(&moved, &[&one])?;
    let missing = problem(404, MISSING);
    assert_eq!(home.image(&home.bob, &at(&two))?, missing);
    assert_eq!(home.image(&home.bob, &at(&one))?.2, logo);
    replaced(&dressed("", "", ""))?;
    assert!(home.rows() == plain);
    Ok(())
}

#[test]
fn a_service_with_all_its_pictures_at_their_bounds_goes_in_one_change() -> Check {
    let home = Home::new()?;
    let before = home.rows();
    let widest = |n: u8| png(&vec![n; 5 * 32_767 - 57]);
    let pictures: Vec<Vec<u8>> = (0..12).map(widest).collect();
    let more = widest(12);
    let mut all: Vec<&[u8]> = pictures.iter().map(Vec::as_slice).collect();
    all.push(&more);
    let service = illustrated(&all);
    let id = home.add(&service)?;
    assert_eq!(home.dress(&id, &png(b"x"))?, bare(204));
    for bytes in &pictures {
        assert_eq!(home.picture(&id, bytes)?, bare(204));
    }
    let rows = home.rows();
    assert_eq!(rows.len(), before.len() + 3 + 60);
    assert_eq!(home.picture(&id, &more)?, problem(409, FULL));
    let over = png(&vec![7; 5 * 32_767 - 56]);
    assert_eq!(home.picture(&id, &over)?, problem(413, TOO_LARGE));
    assert!(home.rows() == rows);

    let version = home.list()?.version.ok_or("no version")?;
    let got = home.admin(Route::ServiceReplace, &id, &home.form(WIKI)?)?;
    assert_eq!(got, bare(204));
    let late = picture_form(version, &more);
    let got = home.admin(Route::PictureAdd, &id, &late)?;
    assert_eq!(got, problem(409, CHANGED));
    assert_eq!(home.rows().len(), before.len() + 3);

    let got = home.admin(Route::ServiceReplace, &id, &home.form(&service)?)?;
    assert_eq!(got, bare(204));
    for bytes in &pictures {
        assert_eq!(home.picture(&id, bytes)?, bare(204));
    }
    let version = home.list()?.version.ok_or("no version")?;
    let rest = format!("{id}?version={version}");
    assert_eq!(home.admin(Route::ServiceRemove, &rest, "")?, bare(204));
    let mut after = home.rows();
    assert_eq!(after.remove(&ProviderKey::Services), Some(vec![1, 0]));
    assert!(after == before);
    Ok(())
}

#[test]
fn a_picture_is_a_png_or_a_jpeg_as_a_canvas_writes_one() -> Check {
    let home = Home::new()?;
    let id = home.add(WIKI)?;
    let version = home.list()?.version.ok_or("no version")?;
    let sized = |width: u16, height: u16| {
        let (w, h) = (width.to_be_bytes(), height.to_be_bytes());
        let header = [&[0, 0], &w[..], &[0, 0], &h, &[8, 2, 0, 0, 0]].concat();
        png_of(&[
            chunk(b"IHDR", &header),
            chunk(b"IDAT", b"x"),
            chunk(b"IEND", b""),
        ])
    };
    let with = |at: usize, new: &[Vec<u8>]| {
        let mut all = segments().to_vec();
        all.splice(at..=at, new.to_vec());
        jpeg_of(&all, b"x")
    };
    let framed = |at: usize, byte: u8| {
        let mut frame = FRAME.to_vec();
        frame.splice(at..=at, [byte]);
        with(1, &[segment(0xc0, &frame)])
    };
    let [tables, frame, _, scan] = segments();
    let first = |marker: u8, data: &[u8]| with(0, &[segment(marker, data), tables.clone()]);
    let whole = jpeg_of(&segments(), b"x");
    let mut cut = whole.clone();
    cut.pop();
    let bad = [
        ("nothing", Vec::new()),
        ("an SVG", b"<svg/>".to_vec()),
        ("no width", sized(0, 10)),
        ("a width of 1,601", sized(1_601, 10)),
        ("a height of 4,801", sized(10, 4_801)),
        ("camera data", first(0xe1, b"Exif\0\0")),
        ("a JFIF segment", first(0xe0, b"JFIF\0")),
        ("a comment", first(0xfe, b"x")),
        ("an empty segment", first(0xdb, b"")),
        ("a progressive one", with(1, &[segment(0xc2, FRAME)])),
        ("two frames", with(1, &[frame.clone(), frame])),
        ("no frame", with(1, &[])),
        ("no scan", with(3, &[])),
        ("two scans", with(3, &[scan.clone(), b"x".to_vec(), scan])),
        ("12 bits", framed(0, 12)),
        ("four components", framed(5, 4)),
        ("no height", framed(2, 0)),
        ("a JPEG of 1,836", framed(3, 7)),
        ("no data", jpeg_of(&segments(), b"")),
        ("a marker in the data", jpeg_of(&segments(), b"x\xff\xe1x")),
        ("a second end", jpeg_of(&segments(), b"x\xff\xd9")),
        ("a loose 0xff", jpeg_of(&segments(), b"x\xff")),
        (
            "bytes after the end",
            [whole.as_slice(), b"x".as_slice()].concat(),
        ),
        ("a cut end", cut),
        ("a cut segment", vec![0xff, 0xd8, 0xff, 0xdb, 0xff, 0xff, 0]),
        ("a segment of no length", vec![0xff, 0xd8, 0xff, 0xdb, 0, 1]),
    ];
    for (what, bytes) in &bad {
        let got = home.admin(Route::PictureAdd, &id, &picture_form(version, bytes))?;
        assert_eq!(got, problem(400, MALFORMED), "{what}");
        assert_eq!(home.member.mem().calls(), [], "{what}");
    }
    let form = picture_form(version, &whole);
    for body in [
        "{}".to_owned(),
        form.replace(r#"["_"#, r#"["=_"#),
        form.replace(r#""version""#, r#""more":1,"version""#),
    ] {
        let got = home.admin(Route::PictureAdd, &id, &body)?;
        assert_eq!(got, problem(400, MALFORMED), "{body}");
    }
    let got = home.admin(Route::PictureAdd, "x", &form)?;
    assert_eq!(got, problem(400, MALFORMED));

    for bytes in [&whole, &sized(1_600, 4_800), &sized(1, 1)] {
        let named = home.form(&illustrated(&[bytes]))?;
        assert_eq!(home.admin(Route::ServiceReplace, &id, &named)?, bare(204));
        assert_eq!(home.picture(&id, bytes)?, bare(204));
    }
    assert_eq!(home.picture(NOBODY, &whole)?, problem(404, MISSING));
    Ok(())
}

const HIDDEN: u16 = 204;

fn unseen(named: &[(&str, &str)]) -> String {
    let one = |(id, name): &(&str, &str)| format!(r#"{{"id":"{id}","name":"{name}"}}"#);
    let all: Vec<String> = named.iter().map(one).collect();
    format!(
        r#"{{"kind":"unseen-services","services":[{}]}}"#,
        all.join(",")
    )
}

fn ungrouped(name: &str) -> String {
    WIKI.replace("Wiki", name).replace(r#"["readers"]"#, "[]")
}

impl Home {
    fn reminder(&self, who: &[String]) -> Result<Option<String>, String> {
        let got = self.ask(who, Route::Services, "", "")?;
        assert_eq!(got.0, 200);
        let text = ok(String::from_utf8(got.2))?;
        let from = text.find(r#"{"kind":"unseen-services""#);
        Ok(from.map(|at| text[at..].trim_end_matches("]}").to_owned() + "]}"))
    }

    fn hide(&self, id: &str) -> Result<u16, String> {
        Ok(self.admin(Route::ServiceHide, id, "{}")?.0)
    }
}

#[test]
fn a_service_in_no_group_is_seen_by_nobody() -> Check {
    let home = Home::new()?;
    let (bytes, plan) = (png(b"one"), png(b"two"));
    let guide = illustrated(&[&plan]).replace(r#"["readers"]"#, "[]");
    let id = home.add(&guide)?;
    assert_eq!(home.dress(&id, &bytes)?, bare(204));
    assert_eq!(home.picture(&id, &plan)?, bare(204));
    let missing = problem(404, MISSING);
    for who in [&home.bob, &home.ada] {
        let got = home.ask(who, Route::Services, "", "")?;
        let text = String::from_utf8_lossy(&got.2).into_owned();
        assert!(text.starts_with(r#"{"services":[],"#), "{text}");
        assert_eq!(home.ask(who, Route::Service, &id, "")?, missing);
    }
    let logo = format!("{id}/logo?v={}", mark(&bytes));
    let picture = format!("{id}/picture?v={}", mark(&plan));
    for rest in [&logo, &picture] {
        assert_eq!(home.image(&home.bob, rest)?, missing, "{rest}");
        assert_eq!(home.image(&home.ada, rest)?.0, 200, "{rest}");
    }
    let shown = guide.replace(r#""groups":[]"#, r#""groups":["readers"]"#);
    let form = home.form(&shown)?;
    assert_eq!(home.admin(Route::ServiceReplace, &id, &form)?, bare(204));
    for rest in [&logo, &picture] {
        assert_eq!(home.image(&home.bob, rest)?.0, 200, "{rest}");
    }
    Ok(())
}

#[test]
fn the_administrators_are_reminded_of_what_nobody_sees_until_it_has_a_group_or_they_say_so() -> Check
{
    let home = Home::new()?;
    let one = home.add(&ungrouped("One"))?;
    let two = home.add(&ungrouped("Two"))?;
    home.add(WIKI)?;
    assert_eq!(home.reminder(&home.bob)?, None);
    let both = unseen(&[(&one, "One"), (&two, "Two")]);
    assert_eq!(home.reminder(&home.ada)?, Some(both));

    let form = home.form(&WIKI.replace("Wiki", "One"))?;
    assert_eq!(home.admin(Route::ServiceReplace, &one, &form)?, bare(204));
    let second = Some(unseen(&[(&two, "Two")]));
    assert_eq!(home.reminder(&home.ada)?, second);

    let before = home.recorded()?;
    assert_eq!(home.hide(&two)?, HIDDEN);
    assert_eq!(home.reminder(&home.ada)?, None);
    let rows = home.rows();
    assert_eq!(home.hide(&two)?, HIDDEN);
    assert!(home.rows() == rows);
    assert_eq!(home.recorded()?, before + 2);
    crate::restore::restorable(home.member.mem())?;

    let form = home.form(&ungrouped("Two"))?;
    assert_eq!(home.admin(Route::ServiceReplace, &two, &form)?, bare(204));
    assert_eq!(
        home.reminder(&home.ada)?,
        second,
        "said before it was saved"
    );
    Ok(())
}

#[test]
fn the_word_that_nobody_shall_see_a_service_is_taken_only_while_that_is_so() -> Check {
    let home = Home::new()?;
    let (bare_one, wiki) = (home.add(&ungrouped("One"))?, home.add(WIKI)?);
    let rows = home.rows();
    assert_eq!(
        home.admin(Route::ServiceHide, &wiki, "{}")?,
        problem(409, CHANGED)
    );
    assert_eq!(
        home.admin(Route::ServiceHide, NOBODY, "{}")?,
        problem(404, MISSING)
    );
    for body in ["", r#"{"a":1}"#, "[]"] {
        let got = home.admin(Route::ServiceHide, &bare_one, body)?;
        assert_eq!(got, problem(400, MALFORMED), "{body}");
    }
    assert!(home.rows() == rows);

    let grouped = {
        let key = ProviderKey::Service(
            ok(ident_base::b64url_decode(&wiki))?
                .try_into()
                .map_err(|_| "an id")?,
        );
        home.rows().remove(&key).ok_or("no row")?
    };
    let key = ProviderKey::Service(
        ok(ident_base::b64url_decode(&bare_one))?
            .try_into()
            .map_err(|_| "an id")?,
    );
    let overtake = move |store: &mut common::Object0| {
        let now = common::at(T0);
        let gone = Effect::builder(&mut seeded(8)).consume(key.clone());
        ok(ok(store.apply(&ok(gone.build())?, now))?)?;
        let effect = Effect::created(&mut seeded(9), key, grouped, None);
        ok(ok(store.apply(&effect, now))?).map(|_| ())
    };
    let mem = home.member.mem();
    mem.script(4, Script::Hook(Box::new(overtake)));
    assert_eq!(
        home.admin(Route::ServiceHide, &bare_one, "{}")?,
        problem(409, CHANGED)
    );
    assert!(!home.rows().contains_key(&ProviderKey::Hidden));
    Ok(())
}

#[test]
fn a_service_that_goes_takes_the_word_about_it_along() -> Check {
    let home = Home::new()?;
    let (one, two) = (home.add(&ungrouped("One"))?, home.add(&ungrouped("Two"))?);
    assert_eq!((home.hide(&one)?, home.hide(&two)?), (HIDDEN, HIDDEN));
    for id in [&one, &two] {
        let held = home.rows().remove(&ProviderKey::Hidden).ok_or("no row")?;
        let version = home.list()?.version.ok_or("no version")?;
        let rest = format!("{id}?version={version}");
        assert_eq!(home.admin(Route::ServiceRemove, &rest, "")?, bare(204));
        let left = home.rows().remove(&ProviderKey::Hidden).ok_or("no row")?;
        assert_eq!(left.len(), held.len() - 16);
    }
    Ok(())
}

/// A service is called by its name, `@wiki` for its id, and both numbers of a list read 1. `on` is
/// the version that the change was made on, if not the one of now.
#[derive(Deserialize, Serialize)]
struct Told {
    ask: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    on: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    with: Option<Box<RawValue>>,
    status: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    body: Option<Box<RawValue>>,
}

fn route_of(ask: &str) -> Result<(Route, &str), String> {
    Ok(match ask.split(' ').collect::<Vec<_>>().as_slice() {
        ["GET"] => (Route::AdminServices, ""),
        ["GET", "home"] => (Route::Services, ""),
        ["GET", name] => (Route::AdminService, name),
        ["POST"] => (Route::ServiceAdd, ""),
        ["POST", name, "nobody"] => (Route::ServiceHide, name),
        ["PUT"] => (Route::ServicesOrder, ""),
        ["PUT", name] => (Route::ServiceReplace, name),
        ["PUT", name, "logo"] => (Route::LogoReplace, name),
        ["PUT", name, "picture"] => (Route::PictureAdd, name),
        ["DELETE", name] => (Route::ServiceRemove, name),
        _ => return Err(ask.to_owned()),
    })
}

/// The tests of the page have a host of their own, which has to answer the same.
#[test]
fn the_host_that_the_page_is_tested_with_answers_as_this_one() -> Check {
    #[derive(Deserialize)]
    struct Made {
        id: String,
    }
    #[derive(Deserialize)]
    struct Sent {
        service: Name,
    }
    #[derive(Deserialize)]
    struct Name {
        name: String,
    }
    let home = Home::new()?;
    let want = include_str!("../services.json");
    let asked: Vec<Told> = ok(serde_json::from_str(want))?;
    let (mut got, mut ids) = (Vec::new(), Vec::<(String, String)>::new());
    for told in asked {
        let named = |text: &str| {
            ids.iter().fold(text.to_owned(), |text, (id, name)| {
                text.replace(&format!("@{name}"), id)
            })
        };
        let (route, name) = route_of(&told.ask)?;
        let on = told.on.or(home.list()?.version);
        let with = told.with.as_ref().map_or("{}", |with| with.get());
        let body = match on {
            _ if matches!(route.method(), "GET" | "DELETE") => String::new(),
            Some(on) if route != Route::ServiceHide => {
                with.replacen('{', &format!(r#"{{"version":{on},"#), 1)
            }
            _ => with.to_owned(),
        };
        let rest = match (route, on) {
            (Route::ServiceRemove, Some(on)) => format!("{}?version={on}", named(name)),
            _ => named(name),
        };
        let (status, _, text) = home.admin(route, &rest, &named(&body))?;
        let text = ok(String::from_utf8(text))?;
        if let (Route::ServiceAdd, Ok(made)) = (route, serde_json::from_str::<Made>(&text)) {
            let sent: Sent = ok(serde_json::from_str(with))?;
            ids.push((made.id, sent.service.name.to_lowercase()));
        }
        let text = counted(&counted(&text, "version"), "since");
        let text = ids.iter().fold(text, |text, (id, name)| {
            text.replace(id, &format!("@{name}"))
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
    assert!(got == want, "tests/services.json has to be:\n{got}");
    Ok(())
}
