use crate::common;

use common::enrol::Jar;
use common::member::{BY_EMAIL, Member, REDEEM, email_body, mail_of, run_later, token_body};
use common::pages::{LINK, SETUP as SETUP_PAGE};
use common::ring::{full, with_ring};
use common::setup::{JSON, OWN, dressed, post, sent, served, setup_of};
use common::site::json;
use common::table::{TABLE, path_of};
use common::{Check, Rig, ok, problem, shape};
use http::header::{REFERRER_POLICY, SET_COOKIE};
use http::{HeaderValue, Request};
use ident_accounts::{LinkToken, MailTemplate};
use ident_host::{Object, RESUME_PATH};

const EVIL: &str = "https://evil.example";
const ORIGIN_P: &str = r#"{"type":"https://ident.rs/problem/origin","title":"The request came from another origin","status":403}"#;
const METHOD_P: &str = r#"{"type":"https://ident.rs/problem/method","title":"The method is not allowed","status":405}"#;
#[test]
fn foreign_origin_is_refused() -> Check {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    let mut changing: Vec<(&str, String)> = TABLE
        .iter()
        .filter(|(_, method, row)| *method != "GET" && !row.starts_with("/directory/"))
        .map(|&(_, method, row)| (method, path_of(row)))
        .collect();
    changing.push(("POST", RESUME_PATH.to_owned()));
    for (method, path) in &changing {
        let (types, body): (&[&str], &[u8]) = if *method == "DELETE" {
            (&[], b"")
        } else {
            (&[JSON], b"{}")
        };
        let refused: [&[&str]; 14] = [
            &[],
            &["null"],
            &[EVIL],
            &[OWN, OWN],
            &[OWN, EVIL],
            &[""],
            &["https://example.org.evil.example"],
            &["https://id.example.org"],
            &["https://example.org:443"],
            &["https://example.org:8443"],
            &["http://example.org"],
            &["https://example.org/"],
            &["https://EXAMPLE.org"],
            &["https://example.or"],
        ];
        for origins in refused {
            let request = sent(method, path, origins, types, body, &[])?;
            let got = served(&rig.mem, &rig.core, request)?;
            assert_eq!(
                shape(&got),
                problem(403, ORIGIN_P),
                "{method} {path} {origins:?}"
            );
        }
    }
    assert_eq!(rig.mem.calls(), Vec::new());

    for (method, path) in [("POST", "/token"), ("GET", "/userinfo")] {
        let answer = |origins: &[&str]| {
            let request = sent(method, path, origins, &[], b"", &[])?;
            served(&rig.mem, &rig.core, request).map(|got| shape(&got))
        };
        let without = answer(&[])?;
        assert_eq!(answer(&[EVIL])?, without, "{path}");
        assert!((400..500).contains(&without.0), "{path}: {}", without.0);
        assert_ne!(without.0, 403, "{path}");
    }
    Ok(())
}

#[test]
fn a_link_fetch_redeems_nothing() -> Check {
    let rig = Rig::new()?;
    rig.mem.forget();
    let get = |path: &str| {
        let request = sent("GET", path, &[], &[], b"", &[])?;
        served(&rig.mem, &rig.core, request)
    };
    let query = format!("?token={}", rig.setup.display());
    for page in [LINK, SETUP_PAGE] {
        for query in ["", query.as_str()] {
            let what = format!("{}{query}", page.path);
            let got = get(&what)?;
            assert_eq!(got.status().as_u16(), 200, "{what}");
            assert_eq!(got.body().as_slice(), page.body, "{what}");
            assert!(!got.headers().contains_key(SET_COOKIE), "{what}");
        }
    }
    let mut barred = problem(405, METHOD_P);
    barred.1.push(("allow".to_owned(), b"POST".to_vec()));
    assert_eq!(shape(&get("/api/v1/links/redeem")?), barred);
    assert_eq!(rig.mem.calls(), Vec::new());

    let founded = setup_of(&rig.mem, &rig.core, &rig.setup)?;
    assert_eq!(founded.status().as_u16(), 200);
    assert_eq!(founded.body().as_slice(), br#"{"username":"ada"}"#);
    Ok(())
}

#[test]
fn the_landing_page_sends_no_referrer() -> Check {
    let rig = Rig::new()?;
    for page in [LINK, SETUP_PAGE] {
        let request = sent("GET", page.path, &[], &[], b"", &[])?;
        let got = dressed(&rig.mem, &rig.core, request)?;
        assert_eq!(got.body().as_slice(), page.body, "{}", page.path);
        let lines: Vec<&HeaderValue> = got.headers().get_all(REFERRER_POLICY).iter().collect();
        assert_eq!(lines, ["no-referrer"], "{}", page.path);
    }
    Ok(())
}

#[test]
fn recover_answers_before_steps() -> Check {
    let member = Member::new()?;
    let (mem, core) = (member.mem(), &member.site.rig.core);
    mem.room.set(Some(2));
    let draws = mem.draws.get();
    let body = email_body("bob@example.org");
    let cookies = member.site.cookies(&member.site.first);
    mem.seed.set(710);
    let got = served(mem, core, post(BY_EMAIL, body.as_bytes(), &cookies)?)?;
    let mut want = json("{}".to_owned());
    want.0 = 202;
    assert_eq!(shape(&got), want);
    assert_eq!(mem.calls(), Vec::new());
    assert_eq!(mem.draws.get(), draws);
    assert_eq!(mem.post.sealed(), Vec::<Vec<u8>>::new());

    assert_eq!(run_later(mem)?, 1);
    let home = Object::Account(member.account.clone());
    let steps = [
        (Object::Directory, "load"),
        (home.clone(), "load"),
        (home.clone(), "apply"),
        (Object::Provider, "load"),
        (Object::Provider, "apply"),
        (home.clone(), "load"),
        (home, "apply"),
    ];
    assert_eq!(mem.calls(), steps);
    let sent: Vec<usize> = mem.post.sent.borrow().iter().map(|one| one.1).collect();
    assert_eq!(sent, [steps.len()], "once, after both counts");

    let refused = [
        (&[EVIL][..], JSON, body.as_str(), 403),
        (&[], JSON, &body, 403),
        (&[OWN], "text/plain", &body, 415),
        (&[OWN], JSON, r#"{"email":"bob"}"#, 400),
        (&[OWN], JSON, &body, 429),
    ];
    for (origins, media, body, status) in refused {
        let request = sent_as(origins, media, body)?;
        let got = served(mem, core, request)?;
        assert_eq!(got.status().as_u16(), status, "{origins:?} {media} {body}");
        assert_eq!(mem.later.borrow().len(), 0, "{status}");
    }
    assert_eq!(mem.calls().len(), steps.len());
    Ok(())
}

fn sent_as(origins: &[&str], media: &str, body: &str) -> Result<Request<Vec<u8>>, String> {
    sent("POST", BY_EMAIL, origins, &[media], body.as_bytes(), &[])
}

#[test]
fn a_mailed_link_carries_its_token_in_the_fragment() -> Check {
    let member = Member::new()?;
    let mem = member.mem();
    let got = member.ask("bob@example.org", 720)?;
    assert_eq!(run_later(mem)?, 1);
    let mails = mail_of(mem)?;
    let [(MailTemplate::Recovery, to, account, name, Some(link))] = mails.as_slice() else {
        return Err(format!("{} mails", mails.len()));
    };
    assert_eq!((to.as_str(), name.as_str()), ("bob@example.org", "bob"));
    assert_eq!(*account, member.account.to_string());
    let (page, token) = link.split_once('#').ok_or("no fragment")?;
    assert_eq!(page, "/link");
    let token = ok(LinkToken::parse(token))?;
    assert_eq!(*link, format!("/link#{}", token.display()));
    assert_eq!(got.body().as_slice(), b"{}");
    for event in mem.events.borrow().iter() {
        let line = event.line();
        assert!(!line.contains("bob") && !line.contains('#'), "{line}");
    }

    let mut jar = Jar::default();
    let got = jar.send(&member.site.rig, REDEEM, &token_body(&token), 721)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(jar.enrol()?.account(), &member.account);
    Ok(())
}
