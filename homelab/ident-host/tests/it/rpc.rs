use crate::common;

use common::answer::unanswered;
use common::{
    Check, Mem, Rig, Script, at, authorize_request, block_on, browser_cookie, deployed, ok,
};
use http::StatusCode;
use http::header::LOCATION;
use ident_accounts::{AccountId, Followup};
use ident_base::{
    Codec, Conflict, Effect, Failure, Outcome, PURGE_FRAME, PURGED_FRAME, Page, Rows, Slot, Store,
    StoreKey,
};
use ident_host::{
    Fault, Halt, Object, OutboxError, ProviderKey, QueuedFollowup, RpcError, authorize, rows,
    run_followup,
};
use ident_testkit::seeded;

fn login() -> Result<http::Request<Vec<u8>>, String> {
    authorize_request(&[], &[browser_cookie(7)])
}

fn other_effect() -> Effect<ProviderKey, Vec<u8>> {
    Effect::created(
        &mut seeded(99),
        ProviderKey::Core(ident_accounts::Key::MailDay(1)),
        vec![],
        None,
    )
}

#[test]
fn a_receipt_is_minted_only_for_the_effects_own_id() -> Check {
    let rig = Rig::new()?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        login()?,
    ))?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert_eq!(rig.mem.minted().len(), 1);
    assert_eq!(rig.mem.minted(), rig.mem.named());

    let rig = Rig::new()?;
    let foreign = ok(Outcome::<ProviderKey>::Applied(other_effect().id()).to_frame())?;
    rig.mem.script(1, Script::Reply(foreign));
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        login()?,
    ))?;
    unanswered(&got, "another effect's id");
    assert_eq!(rig.mem.minted(), Vec::new());
    let calls: Vec<_> = rig.mem.calls().iter().map(|(_, kind)| *kind).collect();
    assert_eq!(calls, vec!["load", "apply", "apply", "apply"]);

    let rig = Rig::new()?;
    let client = ProviderKey::Provider(rig.client_key);
    rig.mem.script(
        1,
        Script::Hook(Box::new(move |store| {
            let now = at(common::T0 + 5);
            let rows = ok(store.load(std::slice::from_ref(&client), now))?;
            let Some(Slot::Row(row)) = rows.get(&client) else {
                return Err("no client row".to_owned());
            };
            let bump = Effect::updated(
                &mut seeded(77),
                client.clone(),
                row,
                row.record().clone(),
                None,
            );
            ok(ok(store.apply(&bump, now))?)?;
            Ok(())
        })),
    );
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        login()?,
    ))?;
    assert_eq!(got.status(), StatusCode::FOUND);
    let location = got.headers().get(LOCATION).and_then(|v| v.to_str().ok());
    assert!(
        location.is_some_and(|l| l.starts_with("/login#ticket=")),
        "{location:?}"
    );
    let calls: Vec<_> = rig.mem.calls().iter().map(|(_, kind)| *kind).collect();
    assert_eq!(calls, vec!["load", "apply", "load", "apply"]);
    assert_eq!(rig.mem.named().len(), 1);
    assert_eq!(rig.mem.minted(), rig.mem.named());
    Ok(())
}

#[test]
fn a_failed_round_trip_ends_the_request_unanswered() -> Check {
    let rows = ok(Rows::<ProviderKey, Vec<u8>>::new().to_frame())?;
    let unguarded = ok(Outcome::<ProviderKey>::Conflict(Conflict::new(
        ProviderKey::Core(ident_accounts::Key::MailDay(1)),
        Failure::Present,
    ))
    .to_frame())?;
    let other_provider_key = ProviderKey::Provider(ident_oidc_provider::Key::Client(
        ident_base::Digest::from_bytes([200; 32]),
    ));
    let unguarded_provider = ok(Outcome::<ProviderKey>::Conflict(Conflict::new(
        other_provider_key,
        Failure::Present,
    ))
    .to_frame())?;
    let cases: Vec<(&str, usize, Script, usize)> = vec![
        ("load: Frame", 0, Script::Fail(RpcError::Frame), 1),
        ("load: Store", 0, Script::Fail(RpcError::Store), 3),
        ("load: Transport", 0, Script::Fail(RpcError::Transport), 3),
        (
            "load: rows without the loaded key",
            0,
            Script::Reply(rows),
            3,
        ),
        ("load: three bytes", 0, Script::Reply(vec![1, 2, 3]), 3),
        ("apply: Frame", 1, Script::Fail(RpcError::Frame), 2),
        ("apply: Transport", 1, Script::Fail(RpcError::Transport), 4),
        (
            "apply: conflict on an unguarded key",
            1,
            Script::Reply(unguarded),
            4,
        ),
        (
            "apply: conflict on a provider key the effect did not guard",
            1,
            Script::Reply(unguarded_provider),
            4,
        ),
    ];
    for (why, nth, script, calls) in cases {
        let rig = Rig::new()?;
        rig.mem.script(nth, script);
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            login()?,
        ))?;
        unanswered(&got, why);
        assert_eq!(rig.mem.minted(), Vec::new(), "{why}");
        assert_eq!(rig.object_rows(), 1, "{why}");
        assert_eq!(rig.mem.calls().len(), calls, "{why}");
        assert!(
            rig.mem.calls().iter().all(|(o, _)| *o == Object::Provider),
            "{why}"
        );
    }
    let mut rig = Rig::empty()?;
    let req = login()?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    let want = common::respond(rig.oracle_outcome(&req, common::binding(7), 100)?)?;
    assert_eq!(got.status(), StatusCode::BAD_REQUEST);
    assert!(!got.body().is_empty());
    assert_eq!(got.body(), want.body());
    Ok(())
}

#[test]
fn a_corrupt_row_is_handed_to_the_provider_as_corrupt() -> Check {
    let rig = Rig::new()?;
    let client = ProviderKey::Provider(rig.client_key);
    let mut rows = Rows::<ProviderKey, Vec<u8>>::new();
    rows.corrupt(client);
    rig.mem.script(0, Script::Reply(ok(rows.to_frame())?));
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        login()?,
    ))?;
    assert_eq!(got.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        String::from_utf8_lossy(got.body()),
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>Sign-in cannot go on</title></head><body><main><h1>Sign-in cannot go on</h1><p>The request that came to this service is not complete, or it is over.</p><p>Go back to the application and start again. If this page comes back, tell the person who runs it.</p></main></body></html>"
    );
    let calls: Vec<_> = rig.mem.calls().iter().map(|(_, kind)| *kind).collect();
    assert_eq!(calls, vec!["load"]);
    assert_eq!(rig.mem.minted(), Vec::new());
    Ok(())
}

fn walked<K: StoreKey + Codec>(mem: &Mem, object: &Object) -> Result<Vec<Vec<K>>, String> {
    let (mut pages, mut after) = (Vec::new(), None);
    loop {
        let page: Page<K> = ok(block_on(rows(mem, object, after, mem.clock()))?)?;
        pages.push(page.rows().iter().map(|row| row.key().clone()).collect());
        after = page.next().cloned();
        if after.is_none() {
            return Ok(pages);
        }
    }
}

#[test]
fn a_walk_reads_each_object_under_its_own_keys() -> Check {
    let mem = Mem::new();
    let days: Vec<_> = (0..130).map(ident_accounts::Key::MailDay).collect();
    let pages: Vec<_> = (0..3).map(ident_accounts::Key::Roster).collect();
    let mut e = seeded(5);
    for day in days.iter().cloned() {
        let row = Effect::created(&mut e, ProviderKey::Core(day), vec![1], None);
        ok(ok(mem.store.borrow_mut().apply(&row, mem.clock()))?)?;
    }
    for page in pages.iter().cloned() {
        let row = Effect::created(&mut e, page, vec![1], None);
        ok(ok(mem.with_core(&Object::Directory, |store| {
            store.apply(&row, mem.clock())
        }))?)?;
    }
    let provider = walked::<ProviderKey>(&mem, &Object::Provider)?;
    let sizes: Vec<_> = provider.iter().map(Vec::len).collect();
    assert_eq!(sizes, [128, 2]);
    let want: Vec<_> = days.into_iter().map(ProviderKey::Core).collect();
    assert_eq!(provider.concat(), want);
    assert_eq!(
        walked::<ident_accounts::Key>(&mem, &Object::Directory)?,
        [pages]
    );
    assert_eq!(
        walked::<ident_accounts::Key>(&mem, &Object::Passkeys)?,
        [Vec::new()]
    );
    Ok(())
}

#[test]
fn a_page_that_does_not_come_is_asked_for_again_and_then_an_error() -> Check {
    let foreign = vec![1, 8, 1, 0, 0];
    let cases = [
        (
            "Frame",
            Script::Fail(RpcError::Frame),
            1,
            Some(Fault::Frame),
        ),
        (
            "Transport",
            Script::Fail(RpcError::Transport),
            3,
            Some(Fault::Reply),
        ),
        (
            "another page",
            Script::Reply(foreign),
            3,
            Some(Fault::Reply),
        ),
        ("one lost reply", Script::Lose, 2, None),
        ("one store error", Script::Once(RpcError::Store), 2, None),
    ];
    for (why, script, sends, fault) in cases {
        let mem = Mem::new();
        mem.script(0, script);
        let got = block_on(rows::<_, ProviderKey>(
            &mem,
            &Object::Provider,
            None,
            mem.clock(),
        ))?;
        let want = fault.map_or_else(|| Ok(Page::new()), |fault| Err(Halt::Failed(fault)));
        assert_eq!(got, want, "{why}");
        let frames = mem.frames();
        assert_eq!(frames.len(), sends, "{why}");
        assert!(
            frames.iter().all(|sent| Some(sent) == frames.first()),
            "{why}"
        );
    }
    Ok(())
}

fn kinds(rig: &Rig) -> Vec<&'static str> {
    rig.mem.calls().iter().map(|(_, kind)| *kind).collect()
}

fn same_frames(rig: &Rig, sends: &[usize]) -> Check {
    let frames = rig.mem.frames();
    let mut first: Option<&Vec<u8>> = None;
    for nth in sends {
        let frame = frames.get(*nth).ok_or("no such call")?;
        match first {
            None => first = Some(frame),
            Some(held) if held == frame => {}
            Some(_) => return Err(format!("send {nth} is another frame")),
        }
    }
    Ok(())
}

#[test]
fn each_rpc_error_keeps_its_retry_rule() -> Check {
    for (why, nth, calls) in [
        ("load", 0, vec!["load"]),
        ("apply", 1, vec!["load", "apply"]),
    ] {
        let rig = Rig::new()?;
        rig.mem.script(nth, Script::Once(RpcError::Frame));
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            login()?,
        ))?;
        unanswered(&got, why);
        assert_eq!(kinds(&rig), calls, "{why}");
        assert_eq!(rig.mem.minted(), Vec::new(), "{why}");
        assert_eq!(rig.object_rows(), 1, "{why}");
    }

    for error in [RpcError::Store, RpcError::Transport] {
        let mut rig = Rig::new()?;
        rig.mem.seed.set(5);
        rig.mem.script(0, Script::Once(error));
        let req = login()?;
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            req.clone(),
        ))?;
        let want = match rig.oracle_outcome(&req, common::binding(7), 5)? {
            ident_oidc_provider::Outcome::NeedLogin(need) => need.ticket().as_str().to_owned(),
            _ => return Err("the oracle did not ask for a login".to_owned()),
        };
        assert_eq!(got.status(), StatusCode::FOUND, "{error:?}");
        assert_eq!(
            got.headers().get(LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("/login#ticket={want}").as_str()),
            "{error:?}"
        );
        assert_eq!(kinds(&rig), vec!["load", "load", "apply"], "{error:?}");
        same_frames(&rig, &[0, 1])?;
        assert_eq!(rig.mem.minted().len(), 1, "{error:?}");
        rig.same_rows()?;
    }

    let mut rig = Rig::new()?;
    rig.mem.seed.set(5);
    rig.mem.script(0, Script::Once(RpcError::Store));
    rig.mem.script(1, Script::Once(RpcError::Transport));
    rig.mem.script(3, Script::Lose);
    rig.mem.script(4, Script::Once(RpcError::Store));
    let req = login()?;
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        req.clone(),
    ))?;
    rig.oracle_outcome(&req, common::binding(7), 5)
        .map(|_| ())?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert_eq!(
        kinds(&rig),
        vec!["load", "load", "load", "apply", "apply", "apply"]
    );
    same_frames(&rig, &[0, 1, 2])?;
    same_frames(&rig, &[3, 4, 5])?;
    assert_eq!(rig.mem.minted().len(), 1);
    assert_eq!(rig.mem.named().len(), 2);
    assert!(
        rig.mem
            .named()
            .iter()
            .all(|id| rig.mem.minted().contains(id))
    );
    rig.same_rows()?;

    for (why, nth, error, calls) in [
        ("load: Store", 0_usize, RpcError::Store, 3),
        ("load: Transport", 0, RpcError::Transport, 3),
        ("apply: Store", 1, RpcError::Store, 4),
        ("apply: Transport", 1, RpcError::Transport, 4),
    ] {
        let rig = Rig::new()?;
        for send in 0..3_usize {
            rig.mem
                .script(nth.saturating_add(send), Script::Once(error));
        }
        let got = block_on(authorize(
            &rig.mem,
            &rig.core,
            &deployed()?,
            &rig.provider,
            login()?,
        ))?;
        unanswered(&got, why);
        assert_eq!(rig.mem.calls().len(), calls, "{why}");
        same_frames(&rig, &[nth, nth.saturating_add(1), nth.saturating_add(2)])?;
        assert_eq!(rig.mem.minted(), Vec::new(), "{why}");
        assert_eq!(rig.object_rows(), 1, "{why}");
    }

    let rig = Rig::new()?;
    for send in 1..4_usize {
        rig.mem.script(send, Script::Lose);
    }
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        login()?,
    ))?;
    unanswered(&got, "an apply whose every reply is lost");
    assert_eq!(kinds(&rig), vec!["load", "apply", "apply", "apply"]);
    assert_eq!(rig.mem.minted(), Vec::new());
    assert_eq!(rig.mem.named().len(), 3);
    assert_eq!(rig.object_rows(), 2);
    Ok(())
}

#[test]
fn purge_is_a_frame_in_and_a_frame_out() -> Check {
    let rig = Rig::new()?;
    let mem = &rig.mem;
    mem.post.open(&[1]);
    let deployment = common::deployed()?;
    let account = AccountId::generate(&mut seeded(4));
    let object = Object::Account(account.clone());
    let row = Effect::created(
        &mut seeded(5),
        ident_accounts::Key::Sessions(account.clone()),
        vec![7],
        None,
    );
    ok(ok(mem.with_core(&object, |store| {
        store.apply(&row, mem.clock())
    }))?)?;
    let queued = QueuedFollowup::new(&Followup::Purge(account), mem.clock()).ok_or("no purge")?;
    let sealed = ok(block_on(queued.seal(mem))?)?;
    let run = || {
        mem.forget();
        block_on(run_followup(mem, &deployment, &sealed))
    };
    let last = |script| -> Check {
        assert_eq!(run()?, Ok(()));
        let calls = mem.calls();
        assert_eq!(calls.last(), Some(&(object.clone(), "purge")));
        mem.script(calls.len().saturating_sub(1), script);
        Ok(())
    };
    assert_eq!(mem.core_contents(&object).len(), 1);
    let long = [&PURGED_FRAME[..], &[0]].concat();
    for (what, script) in [
        Script::Once(RpcError::Store),
        Script::Lose,
        Script::Once(RpcError::Frame),
        Script::Reply(Vec::new()),
        Script::Reply(PURGE_FRAME.to_vec()),
        Script::Reply(long),
    ]
    .into_iter()
    .enumerate()
    {
        last(script)?;
        assert_eq!(run()?, Err(OutboxError::Unavailable), "{what}");
        assert_eq!(mem.frames().last(), Some(&PURGE_FRAME.to_vec()), "{what}");
        let sent = mem.calls().iter().filter(|call| call.1 == "purge").count();
        assert_eq!(sent, 1, "{what}");
        mem.stuck.borrow_mut().clear();
    }
    assert_eq!(run()?, Ok(()));
    Ok(())
}

#[test]
fn another_effects_id_once_and_then_the_own_id_settles() -> Check {
    let rig = Rig::new()?;
    let foreign = ok(Outcome::<ProviderKey>::Applied(other_effect().id()).to_frame())?;
    rig.mem.script(1, Script::Reply(foreign));
    rig.mem.script(2, Script::Hook(Box::new(|_| Ok(()))));
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        login()?,
    ))?;
    assert_eq!(got.status(), StatusCode::FOUND);
    assert_eq!(kinds(&rig), vec!["load", "apply", "apply"]);
    same_frames(&rig, &[1, 2])?;
    assert_eq!(rig.mem.named().len(), 1);
    assert_eq!(rig.mem.minted(), rig.mem.named());
    assert_eq!(rig.object_rows(), 2);
    Ok(())
}

#[test]
fn an_apply_reply_that_does_not_decode_mints_nothing() -> Check {
    let rig = Rig::new()?;
    rig.mem.script(1, Script::Reply(vec![1, 4, 9]));
    let got = block_on(authorize(
        &rig.mem,
        &rig.core,
        &deployed()?,
        &rig.provider,
        login()?,
    ))?;
    unanswered(&got, "apply: three bytes");
    assert_eq!(kinds(&rig), vec!["load", "apply", "apply", "apply"]);
    same_frames(&rig, &[1, 2, 3])?;
    assert_eq!(rig.mem.minted(), Vec::new());
    assert_eq!(rig.object_rows(), 1);
    Ok(())
}
