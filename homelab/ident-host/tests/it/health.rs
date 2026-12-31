use crate::common;

use common::ring::{access, es, full, with_ring};
use common::setup::{OWN, served};
use common::{Check, Mem, Rig, Script, Shape, bare, request, shape};
use http::Response;
use ident_base::UnixTime;
use ident_host::{LastBackup, LimitName, Object, RpcError};

const LOAD: &str = "load";

fn ask(rig: &Rig, path: &str) -> Result<Response<Vec<u8>>, String> {
    served(
        &rig.mem,
        &rig.core,
        request("GET", &format!("{OWN}{path}"), &[])?,
    )
}

fn health(rig: &Rig) -> Result<Shape, String> {
    Ok(shape(&ask(rig, "/health")?))
}

fn said(status: u16, body: &str) -> Shape {
    let lines = [
        ("content-type", "text/plain; charset=utf-8"),
        ("cache-control", "no-store"),
    ];
    let lines = lines.map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()));
    (status, lines.to_vec(), body.as_bytes().to_vec())
}

fn rig() -> Result<Rig, String> {
    let rig = with_ring(&full()?)?;
    rig.mem.forget();
    Ok(rig)
}

fn loads(mem: &Mem) -> Vec<Object> {
    let calls = mem.calls();
    assert!(calls.iter().all(|(_, kind)| *kind == LOAD), "{calls:?}");
    calls.into_iter().map(|(object, _)| object).collect()
}

#[test]
fn a_deployment_is_ready_when_each_global_object_answers() -> Check {
    let rig = rig()?;
    for path in ["/health", "/health?verbose=1"] {
        rig.mem.forget();
        assert_eq!(shape(&ask(&rig, path)?), said(200, "ready"), "{path}");
        assert_eq!(
            loads(&rig.mem),
            [
                Object::Provider,
                Object::Provider,
                Object::Passkeys,
                Object::Directory
            ],
            "{path}"
        );
    }
    assert_eq!(rig.mem.draws.get(), 0);
    assert_eq!(rig.mem.minted(), Vec::new());
    Ok(())
}

#[test]
fn a_deployment_that_cannot_serve_is_not_ready() -> Check {
    let none = Rig::new()?;
    none.mem.forget();
    assert_eq!(health(&none)?, said(503, "not ready"));
    assert_eq!(loads(&none.mem), [Object::Provider]);

    let short = with_ring(&[es(1)?, access()?])?;
    short.mem.forget();
    assert_eq!(health(&short)?, said(503, "not ready"));
    assert_eq!(loads(&short.mem), vec![Object::Provider; 2]);

    for (nth, object) in [
        (0, Object::Provider),
        (2, Object::Passkeys),
        (3, Object::Directory),
    ] {
        let rig = rig()?;
        rig.mem.script(nth, Script::Fail(RpcError::Store));
        assert_eq!(health(&rig)?, said(503, "not ready"), "{object:?}");
        let sent = loads(&rig.mem);
        assert_eq!(sent.len(), nth + 3, "{object:?}");
        assert_eq!(sent.last(), Some(&object));
    }
    Ok(())
}

#[test]
fn a_monitor_is_told_whether_a_backup_is_overdue_and_nothing_else() -> Check {
    let rig = rig()?;
    let now = rig.mem.now.get();
    let made = |ago: u64| LastBackup::At(Some(UnixTime::new(now - ago)));
    for (last, want) in [
        (made(0), said(200, "made")),
        (made(97_200), said(200, "made")),
        (made(97_201), said(503, "overdue")),
        (LastBackup::At(None), said(503, "overdue")),
        (LastBackup::Unknown, said(503, "not known")),
        (LastBackup::Off, said(404, "no backups")),
    ] {
        rig.mem.last_backup.set(last);
        assert_eq!(shape(&ask(&rig, "/health/backup")?), want, "{last:?}");
    }
    assert_eq!(rig.mem.calls(), Vec::new());
    let asked = rig.mem.asked.borrow().clone();
    let limit = (LimitName::Health, "127.0.0.1".to_owned(), 0);
    assert_eq!(asked, vec![limit; 6]);
    Ok(())
}

#[test]
fn the_backup_is_not_told_past_the_limit_that_it_shares_with_health() -> Check {
    let rig = rig()?;
    rig.mem.last_backup.set(LastBackup::At(None));
    rig.mem.room.set(Some(1));
    assert_eq!(health(&rig)?, said(200, "ready"));
    assert_eq!(ask(&rig, "/health/backup")?.status(), 429);
    Ok(())
}

#[test]
fn a_health_request_over_its_limit_reaches_no_object() -> Check {
    let rig = rig()?;
    rig.mem.room.set(Some(10));
    for turn in 0..10 {
        assert_eq!(health(&rig)?, said(200, "ready"), "turn {turn}");
    }
    rig.mem.forget();
    let (status, lines, body) = health(&rig)?;
    assert_eq!(status, 429);
    assert!(lines.contains(&("retry-after".to_owned(), b"60".to_vec())));
    assert_eq!(
        body,
        br#"{"type":"https://ident.rs/problem/limited","title":"Too many requests","status":429}"#
    );
    assert_eq!(rig.mem.calls(), Vec::new());
    let asked = rig.mem.asked.borrow().clone();
    assert_eq!(asked.len(), 11);
    assert_eq!(
        asked.last(),
        Some(&(LimitName::Health, "127.0.0.1".to_owned(), 0))
    );
    assert_eq!(shape(&ask(&rig, "/recover")?), bare(501));
    Ok(())
}
