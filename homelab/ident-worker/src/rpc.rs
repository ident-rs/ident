use ident_base::{
    Codec, Effect, Receipt, ServeError, StoreKey, serve_apply, serve_list, serve_load, serve_purge,
};
use web_sys::{Request, Response, Url};

use crate::js::{self, DurableObjectState};
use crate::store::ObjectStore;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Call {
    Load,
    Apply,
    List,
    Purge,
}

impl Call {
    pub const fn path(self) -> &'static str {
        match self {
            Self::Load => "/load",
            Self::Apply => "/apply",
            Self::List => "/list",
            Self::Purge => "/purge",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Provider,
    Account,
}

pub(crate) async fn send(
    env: &wasm_bindgen::JsValue,
    binding: &str,
    name: &str,
    call: Call,
    frame: &[u8],
) -> js::Result<(u16, Vec<u8>)> {
    let request = js::post(call.path(), frame)?;
    let response = js::call_object(env, binding, name, &request).await?;
    Ok((response.status(), js::reply_body(&response).await?))
}

#[expect(
    clippy::disallowed_methods,
    reason = "the one receipt mint of the Worker's side of the frames, which ident-host asks for the effect it sent"
)]
pub(crate) fn mint<K: StoreKey, R>(effect: &Effect<K, R>) -> Receipt {
    effect.host_applied()
}

pub(crate) async fn answer<K: StoreKey + Codec>(
    state: &DurableObjectState,
    request: &Request,
    class: Class,
) -> js::Result<Response> {
    let url = Url::new(&request.url())?;
    let call = match (request.method().as_str(), url.pathname().as_str()) {
        ("POST", "/load") => Call::Load,
        ("POST", "/apply") => Call::Apply,
        ("POST", "/list") => Call::List,
        ("POST", "/purge") if class == Class::Account => Call::Purge,
        _ => return js::text(404, "not found"),
    };
    let frame = js::body(request).await?;
    let alarmed = call != Call::Apply || js::alarmed(state).await?;
    let mut store = match ObjectStore::open(state, alarmed) {
        Ok(store) => store,
        Err(fault) => return js::text(500, &format!("{fault:?}")),
    };
    let served = match call {
        Call::Load => serve_load::<K, _>(&mut store, &frame),
        Call::Apply => serve_apply::<K, _>(&mut store, &frame),
        Call::List => serve_list::<K, _>(&mut store, &frame),
        Call::Purge => serve_purge::<K, _>(&mut store, &frame),
    };
    match served {
        Ok(reply) => js::respond(200, &reply, &[]),
        Err(ServeError::Frame(e)) => js::text(400, &format!("{:?}", e.kind())),
        Err(ServeError::Reply(e)) => js::text(502, &format!("{:?}", e.kind())),
        Err(ServeError::Store(fault)) => js::text(500, &format!("{fault:?}")),
        Err(_) => js::text(500, "unknown serve error"),
    }
}
