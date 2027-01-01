use std::cell::RefCell;
use std::fmt::Display;
use std::rc::Rc;

use http::{Response, StatusCode};
use ident_accounts::Core;
use ident_base::UnixTime;
use ident_host::{
    Address, Asked, Bundle, Deployment, Event, RequestId, RestoreId, SecretsError, body_bound,
    core_config, serve, unanswered,
};
use js_sys::{Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use web_sys::{Request, Url};

use crate::config::{Met, PREFIX, Settings, Variable, address, meet, restore, settings, variable};
use crate::entropy::source;
use crate::js::{self, ExecutionContext, Sender, console_error, console_log, num};
use crate::outbound::RangeUrl;
use crate::shell::{MAIL, WorkerShell, binding};
use crate::{EnvSecrets, WebCryptoCustody, carry, restoring};

type Bound = Vec<(String, JsValue)>;

struct Made {
    of: Bound,
    mails: bool,
    at: String,
    custody: Rc<WebCryptoCustody>,
    core: Core,
    deployment: Deployment,
    ranges: Option<RangeUrl>,
}

thread_local! {
    static MADE: RefCell<Option<Rc<Made>>> = const { RefCell::new(None) };
}

/// `pages` has a `manifest`, a text, and `files`, each a text or a `Uint8Array`.
/// `told.request` is set before this returns, for an answer that only JavaScript can give.
#[cfg_attr(not(feature = "hasher"), wasm_bindgen::prelude::wasm_bindgen(js_name = serve))]
pub fn serve_request(
    req: Request,
    env: JsValue,
    ctx: ExecutionContext,
    pages: JsValue,
    told: JsValue,
) -> Promise {
    let id = RequestId::draw(&mut source());
    let set = Reflect::set(&told, &"request".into(), &id.to_string().into());
    if !matches!(set, Ok(true)) {
        console_error("the id of a request was not handed out");
    }
    js::rejecting(async move {
        let mut answer = answered(&req, &env, ctx, &pages, id).await;
        id.onto(&mut answer);
        carry::outbound(&answer).or_else(|error| {
            console_error(&format!("the answer to {id} was not sent: {error}"));
            let mut sorry = unanswered();
            id.onto(&mut sorry);
            carry::outbound(&sorry)
        })
    })
}

async fn answered(
    req: &Request,
    env: &JsValue,
    ctx: ExecutionContext,
    pages: &JsValue,
    id: RequestId,
) -> Response<Vec<u8>> {
    let made = match made(env, pages).await {
        Ok(made) => made,
        Err(refused) => {
            console_error(&format!("no request is served: {refused}"));
            return bare(StatusCode::SERVICE_UNAVAILABLE, id);
        }
    };
    let Ok(url) = Url::new(&req.url()) else {
        return bare(StatusCode::BAD_REQUEST, id);
    };
    let address = req.headers().get("cf-connecting-ip").ok().flatten();
    let client = match meet(&made.at, &url.origin(), address.as_deref()) {
        Met::Served(client) => client,
        Met::Misdirected => return bare(StatusCode::MISDIRECTED_REQUEST, id),
        Met::Unaddressed => return bare(StatusCode::SERVICE_UNAVAILABLE, id),
    };
    let Ok(request) = carry::inbound(req, &url, body_bound(&req.method(), &url.pathname())).await
    else {
        return bare(StatusCode::BAD_REQUEST, id);
    };
    let shell = WorkerShell::new(env, ctx, Rc::clone(&made.custody), client, now())
        .with_ranges(made.ranges.clone())
        .with_request(id);
    if let Err(refused) = restoring::ready(&shell, env).await {
        console_error(&format!("no request is served: {refused}"));
        return bare(StatusCode::SERVICE_UNAVAILABLE, id);
    }
    serve(&shell, &made.core, &made.deployment, request).await
}

fn bare(status: StatusCode, id: RequestId) -> Response<Vec<u8>> {
    let mut response = unanswered();
    *response.status_mut() = status;
    console_log(&Event::unserved(status.as_u16()).asked(id).line());
    response
}

pub(crate) fn now() -> UnixTime {
    UnixTime::new(num::millis() / 1_000)
}

async fn made(env: &JsValue, pages: &JsValue) -> Result<Rc<Made>, String> {
    let of = bound(env)?;
    let mails = binding::<Sender>(env, MAIL).is_some();
    let held = MADE.with(|made| made.borrow().clone());
    if let Some(held) = held.filter(|held| held.of == of && held.mails == mails) {
        return Ok(held);
    }
    let made = Rc::new(make(of, mails, env, pages).await?);
    MADE.with(|kept| kept.replace(Some(Rc::clone(&made))));
    Ok(made)
}

fn bound(env: &JsValue) -> Result<Bound, String> {
    let names = Reflect::own_keys(env).map_err(|_| "the bindings are not read")?;
    names
        .iter()
        .filter_map(|name| name.as_string())
        .filter(|name| name.starts_with(PREFIX))
        .map(|name| match Reflect::get(env, &name.as_str().into()) {
            Ok(value) => Ok((name, value)),
            Err(_) => Err(format!("{name} is not read")),
        })
        .collect()
}

pub(crate) fn stated(env: &JsValue) -> Result<Settings, String> {
    read(&bound(env)?, binding::<Sender>(env, MAIL).is_some())
}

pub(crate) fn pageless(env: &JsValue) -> Result<Deployment, String> {
    let pages = Bundle::read(b"[]", |_| None).map_err(|error| format!("{error:?}"))?;
    let mails = binding::<Sender>(env, MAIL).is_some();
    let made = stated(env)?.deployment(pages, mails);
    made.map_err(|refused| refused.to_string())
}

pub(crate) fn addressed(env: &JsValue) -> Result<Address, String> {
    address(&given(&bound(env)?)?).map_err(said)
}

pub(crate) fn given_restore(env: &JsValue) -> Result<Option<RestoreId>, String> {
    let name = Variable::Restore.name();
    let value = Reflect::get(env, &name.into()).map_err(|_| format!("{name} is not read"))?;
    if value.is_undefined() {
        return Ok(None);
    }
    restore(&[(Variable::Restore, value.as_string())]).map_err(said)
}

fn given(of: &Bound) -> Result<Vec<(Variable, Option<String>)>, String> {
    let mut given = Vec::new();
    for (name, value) in of {
        if let Some(variable) = variable(name).map_err(said)? {
            given.push((variable, value.as_string()));
        }
    }
    Ok(given)
}

fn read(of: &Bound, mails: bool) -> Result<Settings, String> {
    let settings = settings(&given(of)?).map_err(said)?;
    settings.sender(mails).map_err(said)?;
    Ok(settings)
}

async fn make(of: Bound, mails: bool, env: &JsValue, pages: &JsValue) -> Result<Made, String> {
    let settings = read(&of, mails)?;
    let deployment = settings.deployment(bundle(pages)?, mails).map_err(said)?;
    let secrets = EnvSecrets::new(env.clone());
    let custody = secrets.custody().await.map_err(unusable)?;
    let core = core(&secrets, &settings).await?;
    Ok(Made {
        of,
        mails,
        at: settings.at,
        ranges: settings.ranges,
        custody: Rc::new(custody),
        core,
        deployment,
    })
}

pub(crate) async fn operated(env: &JsValue) -> Result<(Core, Asked), String> {
    let settings = stated(env)?;
    let core = core(&EnvSecrets::new(env.clone()), &settings).await?;
    Ok((core, settings.asked().unwrap_or(Asked::UNKNOWN)))
}

async fn core(secrets: &EnvSecrets, settings: &Settings) -> Result<Core, String> {
    let config = core_config(secrets, &settings.address, settings.service.clone()).await;
    let config = config.map_err(unusable)?;
    Ok(Core::new(config.session_bounds(settings.sessions)))
}

fn unusable(error: SecretsError) -> String {
    format!("the secrets are refused: {error:?}")
}

fn said(refused: impl Display) -> String {
    refused.to_string()
}

fn bundle(pages: &JsValue) -> Result<Bundle, String> {
    let member = |of: &JsValue, name: &str| Reflect::get(of, &name.into()).ok();
    let manifest = member(pages, "manifest").and_then(|text| text.as_string());
    let files = member(pages, "files").unwrap_or_default();
    Bundle::read(manifest.unwrap_or_default().as_bytes(), |name| {
        let file = member(&files, name)?;
        let text = file.as_string().map(String::into_bytes);
        text.or_else(|| Some(file.dyn_ref::<Uint8Array>()?.to_vec()))
    })
    .map_err(|error| format!("the pages are refused: {error:?}"))
}
