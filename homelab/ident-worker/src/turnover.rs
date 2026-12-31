use ident_base::Outcome;
use ident_host::{KeyCustody, Object, ObjectRpc, ProviderKey, Ring, RingEntry, Shell};
use ident_oidc_provider::{EMERGENCY_LEAD_SECS, KeyLead};
use wasm_bindgen::JsValue;
use web_sys::Response;

use crate::fetch::now;
use crate::js::{self, ExecutionContext, Result, rust};
use crate::shell::WorkerShell;

pub(crate) async fn route(path: &str, env: &JsValue, ctx: ExecutionContext) -> Result<Response> {
    let dated = now().saturating_sub(EMERGENCY_LEAD_SECS);
    let shell = WorkerShell::clientless(env, ctx, dated)
        .await
        .map_err(rust)?;
    let Some(kid) = path.strip_prefix("/turnover/replace/") else {
        return js::text(404, "not found");
    };
    let ring = Ring::read(&shell, now())
        .await
        .map_err(rust)?
        .ok_or_else(|| js::Error::new("no ring"))?;
    let old = ring
        .entries()
        .iter()
        .find(|entry| entry.kid().as_str() == kid)
        .ok_or_else(|| js::Error::new("no such key"))?;
    let mut entropy = shell.entropy();
    let made = shell
        .custody()
        .generate(old.purpose(), old.alg(), &mut entropy)
        .await
        .map_err(rust)?;
    let entry =
        RingEntry::new(made, old.purpose(), old.alg(), KeyLead::Emergency, dated).map_err(rust)?;
    let new = entry.kid().as_str().to_owned();
    let effect = ring
        .change(vec![entry], &[old.kid().clone()], &mut entropy)
        .map_err(rust)?;
    let reply = shell
        .rpc()
        .apply(&Object::Provider, effect.to_frame(now()).map_err(rust)?)
        .await
        .map_err(rust)?;
    match Outcome::<ProviderKey>::from_frame(&reply).map_err(rust)? {
        Outcome::Applied(id) if id == effect.id() => js::text(200, &new),
        other => js::text(409, &format!("{other:?}")),
    }
}
