use ident_base::UnixTime;
use ident_host::{
    Asked, Backup, BackupPlace, Rebuilt, Run, StorageError, Sweep, rebuild_applications,
    run_backup, run_schedule, run_sweep,
};
use js_sys::Promise;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::future_to_promise;

use crate::backups::{Backups, backups, commit};
use crate::cron::{BACKUP_CRON, KEYS_CRON, RESTORE_CRON};
use crate::fetch::{addressed, pageless, stated};
use crate::js::{ExecutionContext, console_error, console_log, num};
use crate::restoring;
use crate::shell::WorkerShell;

/// `time` is in milliseconds.
#[cfg_attr(not(feature = "hasher"), wasm_bindgen::prelude::wasm_bindgen(js_name = scheduled))]
pub fn run_event(cron: &str, time: f64, env: JsValue, ctx: ExecutionContext) -> Promise {
    if ![KEYS_CRON, BACKUP_CRON, RESTORE_CRON].contains(&cron) {
        console_error(&format!("nothing runs for the cron expression {cron:?}"));
        return Promise::resolve(&JsValue::UNDEFINED);
    }
    let nightly = cron == BACKUP_CRON;
    let restore_alone = cron == RESTORE_CRON;
    future_to_promise(async move {
        let said = |error: String| {
            console_error(&error);
            JsValue::from(js_sys::Error::new(&error))
        };
        let (now, shell) = opened(time, &env, ctx)
            .await
            .map_err(|error| said(format!("no scheduled run starts: {error}")))?;
        if restoring::run(&shell, &env, restore_alone)
            .await
            .map_err(said)?
            || restore_alone
        {
            return Ok(JsValue::UNDEFINED);
        }
        let bucket = backups(&env);
        if nightly && bucket.is_none() {
            console_log("no backup is made: the deployment has no bucket for it, or no recipient");
            return Ok(JsValue::UNDEFINED);
        }
        if let (true, Some((store, to))) = (nightly, bucket) {
            let made = backup(&shell, &store, &to, &env, now).await;
            return made
                .map(|()| JsValue::UNDEFINED)
                .map_err(|error| said(format!("no backup was made: {error}")));
        }
        let listed = rebuild(&shell, &env, now).await.map_err(|error| {
            said(format!(
                "the list of applications was not made again: {error}"
            ))
        });
        let keys = keys(&shell, &env, now)
            .await
            .map_err(|error| said(format!("the key schedule failed: {error}")));
        let swept = sweep(&shell, &env, now)
            .await
            .map_err(|error| said(format!("the sweep failed: {error}")));
        listed.and(keys).and(swept).map(|()| JsValue::UNDEFINED)
    })
}

async fn backup(
    shell: &WorkerShell,
    store: &Backups,
    to: &str,
    env: &JsValue,
    now: UnixTime,
) -> Result<(), String> {
    let address = addressed(env)?;
    let place = BackupPlace {
        store,
        recipient: to,
        address: &address,
        commit: &commit(env),
    };
    let made = run_backup(shell, place, now)
        .await
        .map_err(|error| format!("{error:?}"))?;
    if let Backup::Made {
        accounts,
        rows,
        bytes,
        tidied,
    } = made
    {
        console_log(&format!(
            "a backup was made: {accounts} accounts, {rows} rows, {bytes} bytes"
        ));
        if tidied == Err(StorageError) {
            console_error("a backup past its days was not deleted");
        }
    }
    Ok(())
}

async fn opened(
    time: f64,
    env: &JsValue,
    ctx: ExecutionContext,
) -> Result<(UnixTime, WorkerShell), String> {
    let now = num::to_i64(time)
        .and_then(|millis| u64::try_from(millis).ok())
        .map(|millis| UnixTime::new(millis / 1_000))
        .ok_or("the event has no time")?;
    let shell = WorkerShell::clientless(env, ctx, now)
        .await
        .map_err(|error| format!("the secrets are refused: {error:?}"))?;
    Ok((now, shell))
}

async fn rebuild(shell: &WorkerShell, env: &JsValue, now: UnixTime) -> Result<(), String> {
    let Ok(settings) = stated(env) else {
        return Ok(());
    };
    let (list, address) = settings.declared();
    let made = rebuild_applications(shell, list, address, now).await;
    match made.map_err(|error| format!("{error:?}"))? {
        Rebuilt::Held => Ok(()),
        Rebuilt::Newer => Err("a newer release wrote it".to_owned()),
        Rebuilt::Made { listed, cleared } => {
            console_error(&format!(
                "the list of applications did not read and was made again: {listed} listed, {cleared} cleared"
            ));
            Ok(())
        }
    }
}

async fn sweep(shell: &WorkerShell, env: &JsValue, now: UnixTime) -> Result<(), String> {
    let deployment = pageless(env);
    let swept = run_sweep(shell, deployment.as_ref().ok(), now).await;
    let Sweep {
        looked,
        told,
        ended,
        purged,
        failed,
    } = swept.map_err(|error| format!("{error:?}"))?;
    if looked > 0 {
        console_log(&format!(
            "the sweep: {looked} looked at, {told} told, {ended} ended"
        ));
    }
    if purged > 0 {
        console_log(&format!("the sweep: {purged} purged"));
    }
    if failed > 0 {
        let refused = deployment
            .err()
            .map(|refused| format!(", with no deployment: {refused}"));
        let refused = refused.unwrap_or_default();
        return Err(format!("{failed} left for a later one{refused}"));
    }
    Ok(())
}

async fn keys(shell: &WorkerShell, env: &JsValue, now: UnixTime) -> Result<(), String> {
    let asked = stated(env)
        .and_then(|settings| settings.asked().map_err(|refused| refused.to_string()))
        .unwrap_or(Asked::UNKNOWN);
    let run = run_schedule(shell, &asked, now)
        .await
        .map_err(|error| format!("{error:?}"))?;
    let change = match &run {
        Run::Started(change) => {
            console_log(&format!(
                "the ring has its first keys: {:?}",
                change.filled()
            ));
            change
        }
        Run::Changed(change) => {
            if !change.is_empty() {
                console_log(&format!(
                    "the ring changed: published {:?}, added {:?}, removed {:?}",
                    change.published(),
                    change.filled(),
                    change.removed()
                ));
            }
            change
        }
    };
    if change.failed().is_empty() {
        return Ok(());
    }
    Err(format!("no key was made for {:?}", change.failed()))
}
