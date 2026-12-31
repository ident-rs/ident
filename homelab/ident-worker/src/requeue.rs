use ident_accounts::Followup;
use ident_host::queue_followups;
use wasm_bindgen::JsValue;
use web_sys::Response;

use crate::drive::account;
use crate::fetch::now;
use crate::js::{self, ExecutionContext, Result, rust};
use crate::shell::WorkerShell;

pub(crate) async fn route(path: &str, env: &JsValue, ctx: ExecutionContext) -> Result<Response> {
    let Some(name) = path.strip_prefix("/followups/purge/") else {
        return js::text(404, "not found");
    };
    let shell = WorkerShell::clientless(env, ctx, now())
        .await
        .map_err(rust)?;
    let purge = Followup::Purge(account(name.parse().map_err(rust)?));
    let queued = queue_followups(&shell, &[purge]).await.map(drop);
    js::text(200, &format!("{queued:?}"))
}
