use std::alloc::{Layout, handle_alloc_error};
use std::cell::Cell as Counter;

use ident_base::{
    Codec, Conflict, Effect, List, Page, Receipt, Rows, Scope, Slot, Store, StoreKey, UnixTime,
};
use ident_testkit::Framed;
use js_sys::{Function, Promise};
use wasm_bindgen::JsValue;
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen_futures::JsFuture;
use web_sys::{Request, Response, Url};

use crate::fetch::now;
use crate::js::{self, DurableObjectState, ExecutionContext, Result, SqlStorage, Value, rust};
use crate::{Fault, ObjectStore, os_entropy};
use crate::{corpus, drive, keys, plans, requeue, rpc, turnover};

thread_local! {
    static PINGS: Counter<u32> = const { Counter::new(0) };
}

#[wasm_bindgen]
pub fn fetch(req: Request, env: JsValue, ctx: ExecutionContext) -> Promise {
    js::promise(route(req, env, ctx))
}

#[wasm_bindgen]
pub fn gate_object(_: &str, state: DurableObjectState, req: Request) -> Promise {
    js::promise(async move {
        match Url::new(&req.url())?.pathname().as_str() {
            "/conformance" => conformance(&state),
            "/rollback" => rollback(&state),
            "/tx-seed" => tx_seed(&state),
            "/tx-panic" => tx_panic(&state),
            "/tx-abort" => tx_abort(&state),
            "/tx-stack" => tx_stack(&state),
            "/tx-after" => tx_after(&state),
            "/load" | "/apply" | "/purge" | "/list" => {
                rpc::answer::<Name>(&state, &req, rpc::Class::Account).await
            }
            _ => js::text(404, "not found"),
        }
    })
}

async fn route(req: Request, env: JsValue, ctx: ExecutionContext) -> Result<Response> {
    let url = Url::new(&req.url())?;
    match url.pathname().as_str() {
        "/hang" => hang().await,
        "/keys" => keys::route(&env).await,
        "/restore" => plans::route(&req).await,
        path if path.starts_with("/drive/") => drive::route(path, &req, &env).await,
        path if path.starts_with("/turnover/") => turnover::route(path, &env, ctx).await,
        path if path.starts_with("/followups/") => requeue::route(path, &env, ctx).await,
        path if path.starts_with("/range/") => corpus::route(path, &req).await,
        "/load" | "/apply" | "/purge" | "/list" | "/room" => {
            js::call_object(&env, "CONFORMANCE", "frames", &req).await
        }
        _ => js::call_object(&env, "CONFORMANCE", "conformance", &req).await,
    }
}

fn recurse(depth: u64) -> u64 {
    if depth == u64::MAX {
        return 0;
    }
    recurse(depth.saturating_add(1)).saturating_add(std::hint::black_box(1))
}

async fn sleep(ms: u32) -> Result<()> {
    let wake = Promise::new(&mut |resolve: Function, _| js::set_timeout(&resolve, ms));
    JsFuture::from(wake).await?;
    Ok(())
}

async fn hang() -> Result<Response> {
    sleep(3_000).await?;
    js::text(200, "slept")
}

fn conformance(state: &DurableObjectState) -> Result<Response> {
    ident_testkit::store_conformance(|| fresh(state), Cell, |n| Mark(u16::from(n)));
    ident_testkit::list_conformance(|| Framed::new(fresh(state)), Cell);
    js::text(200, "store_conformance: pass")
}

fn version(sql: &SqlStorage) -> Result<Value> {
    one(sql, "SELECT last FROM ident_version")
}

fn one(sql: &SqlStorage, query: &str) -> Result<Value> {
    js::query(sql, query, &[])?
        .into_iter()
        .flatten()
        .next()
        .ok_or_else(|| js::Error::new("a query returned no value"))
}

fn presence(rows: &Rows<Cell, Mark>, key: u8) -> &'static str {
    match rows.get(&Cell(key)) {
        Some(Slot::Row(_)) => "present",
        Some(Slot::Absent) => "absent",
        _ => "other",
    }
}

fn applied(store: &mut Opened, effect: &Effect<Cell, Mark>, now: UnixTime) -> String {
    match Store::<Cell, Mark>::apply(store, effect, now) {
        Ok(Ok(_)) => "Ok".to_owned(),
        Ok(Err(conflict)) => format!("Conflict({conflict:?})"),
        Err(fault) => format!("Err({fault:?})"),
    }
}

fn ping() -> u32 {
    PINGS.with(|c| {
        c.set(c.get().saturating_add(1));
        c.get()
    })
}

fn tx_seed(state: &DurableObjectState) -> Result<Response> {
    let mut store = fresh(state);
    let sql = js::sql(state);
    let (now, mut entropy) = (now(), os_entropy());
    let seed = Effect::created(&mut entropy, Cell(9), Mark(9), None);
    let seeded = applied(&mut store, &seed, now);
    let ping = ping();
    js::text(
        200,
        &format!("seed={seeded} version={:?} ping={ping}", version(&sql)?),
    )
}

#[expect(
    clippy::panic,
    clippy::disallowed_macros,
    reason = "the seeded route proves a panic inside transactionSync rolls its writes back"
)]
fn tx_panic(state: &DurableObjectState) -> Result<Response> {
    let sql = js::sql(state);
    js::transaction(&state.storage(), || {
        tx_insert(&sql)?;
        panic!("seeded panic inside transactionSync")
    })?;
    js::text(200, "unreachable")
}

fn tx_insert(sql: &SqlStorage) -> Result<()> {
    js::query(
        sql,
        "INSERT INTO ident_row (key, record, version, expiry) VALUES (x'01', x'0001', 77, NULL)",
        &[],
    )
    .map(drop)
}

fn tx_abort(state: &DurableObjectState) -> Result<Response> {
    let sql = js::sql(state);
    js::transaction(&state.storage(), || {
        tx_insert(&sql)?;
        handle_alloc_error(Layout::new::<u64>())
    })?;
    js::text(200, "unreachable")
}

fn tx_stack(state: &DurableObjectState) -> Result<Response> {
    let sql = js::sql(state);
    js::transaction(&state.storage(), || {
        tx_insert(&sql)?;
        std::hint::black_box(recurse(0));
        Ok(())
    })?;
    js::text(200, "unreachable")
}

fn tx_after(state: &DurableObjectState) -> Result<Response> {
    let mut store = Opened(ObjectStore::open(state, false));
    let sql = js::sql(state);
    let rows: Rows<Cell, Mark> = store.load(&[Cell(1), Cell(9)], now()).map_err(rust)?;
    let ping = ping();
    js::text(
        200,
        &format!(
            "key={} seed={} version={:?} raw_rows={:?} ping={ping}",
            presence(&rows, 1),
            presence(&rows, 9),
            version(&sql)?,
            one(&sql, "SELECT count(*) FROM ident_row")?,
        ),
    )
}

fn rollback(state: &DurableObjectState) -> Result<Response> {
    let mut store = fresh(state);
    let sql = js::sql(state);
    let (now, mut entropy) = (now(), os_entropy());
    let last = || version(&sql);
    let seed = Effect::created(&mut entropy, Cell(9), Mark(9), None);
    if let Err(conflict) = Store::<Cell, Mark>::apply(&mut store, &seed, now).map_err(rust)? {
        return js::text(500, &format!("seed conflicted: {conflict:?}"));
    }
    let before = last()?;
    let faulting = Effect::<Cell, Mark>::builder(&mut entropy)
        .create(Cell(1), Mark(1), None)
        .create(Cell(2), Mark(2), Some(UnixTime::new(u64::MAX)))
        .build()
        .map_err(rust)?;
    let result = applied(&mut store, &faulting, now);
    let rows: Rows<Cell, Mark> = store.load(&[Cell(1), Cell(9)], now).map_err(rust)?;
    let report = format!(
        "result={result} first={} seed={} version_before={before:?} version_after={:?}",
        presence(&rows, 1),
        presence(&rows, 9),
        last()?
    );
    js::text(200, &report)
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Cell(u8);

impl StoreKey for Cell {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl Codec for Cell {
    fn encode(&self) -> Vec<u8> {
        vec![self.0]
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        match bytes {
            [b] => Some(Self(*b)),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Name(Vec<u8>);

impl StoreKey for Name {
    fn scope(&self) -> Scope {
        Scope::Global
    }
}

impl Codec for Name {
    fn encode(&self) -> Vec<u8> {
        self.0.clone()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        Some(Self(bytes.to_vec()))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Mark(u16);

impl Codec for Mark {
    fn encode(&self) -> Vec<u8> {
        self.0.to_be_bytes().to_vec()
    }

    fn decode(bytes: &[u8]) -> Option<Self> {
        <[u8; 2]>::try_from(bytes)
            .ok()
            .map(|b| Self(u16::from_be_bytes(b)))
    }
}

struct Opened(core::result::Result<ObjectStore, Fault>);

fn fresh(state: &DurableObjectState) -> Opened {
    let sql = js::sql(state);
    let dropped = ["ident_row", "ident_applied", "ident_version"]
        .iter()
        .try_for_each(|t| js::query(&sql, &format!("DROP TABLE IF EXISTS {t}"), &[]).map(drop))
        .map_err(|e| Fault::Storage(e.to_string()));
    Opened(dropped.and_then(|()| ObjectStore::open(state, false)))
}

impl<K: StoreKey + Codec, R: Codec> Store<K, R> for Opened {
    type Error = Fault;

    fn load(&mut self, keys: &[K], now: UnixTime) -> core::result::Result<Rows<K, R>, Fault> {
        self.0.as_mut().map_err(|f| f.clone())?.load(keys, now)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, R>,
        now: UnixTime,
    ) -> core::result::Result<core::result::Result<Receipt, Conflict<K>>, Fault> {
        self.0.as_mut().map_err(|f| f.clone())?.apply(effect, now)
    }
}

impl<K: StoreKey + Codec> List<K> for Opened {
    fn list(&mut self, after: Option<&K>, now: UnixTime) -> core::result::Result<Page<K>, Fault> {
        self.0.as_mut().map_err(|f| f.clone())?.list(after, now)
    }
}
