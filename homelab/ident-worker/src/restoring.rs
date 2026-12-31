use std::cell::Cell;

use ident_host::{RestoreError, RestoreId, RestoreStage, is_restored, run_restore};
use wasm_bindgen::JsValue;

use crate::backups::store;
use crate::env::EnvSecrets;
use crate::fetch::{given_restore, pageless};
use crate::js::console_log;
use crate::shell::WorkerShell;

thread_local! {
    static OVER: Cell<Option<RestoreId>> = const { Cell::new(None) };
}

pub(crate) async fn ready(shell: &WorkerShell, env: &JsValue) -> Result<(), String> {
    let Some(id) = given_restore(env)? else {
        return Ok(());
    };
    if OVER.get() == Some(id) {
        return Ok(());
    }
    match is_restored(shell, &id).await {
        Ok(true) => {
            OVER.set(Some(id));
            Ok(())
        }
        Ok(false) => Err("the deployment waits for its restore".to_owned()),
        Err(error) => Err(format!(
            "whether the restore is over is not known: {error:?}"
        )),
    }
}

pub(crate) async fn run(shell: &WorkerShell, env: &JsValue, alone: bool) -> Result<bool, String> {
    let Some(id) = given_restore(env)? else {
        return Ok(false);
    };
    if !alone && ready(shell, env).await.ok().is_some() {
        return Ok(false);
    }
    let store = store(env).ok_or("the deployment has no bucket to restore from")?;
    let deployment = pageless(env)?;
    let keys = EnvSecrets::new(env.clone()).restore_keys();
    let keys = keys.map_err(|error| format!("the keys of the restore are refused: {error:?}"))?;
    match run_restore(shell, &deployment, &store, &id, &keys).await {
        Ok(stage @ (RestoreStage::Under { .. } | RestoreStage::Done { .. })) => {
            console_log(&format!("the restore: {stage:?}"));
            Ok(true)
        }
        Ok(stage) => Err(format!("the restore does not go on: {stage:?}")),
        Err(RestoreError::Busy) => Ok(true),
        Err(error) => Err(format!("the restore broke off: {error:?}")),
    }
}
