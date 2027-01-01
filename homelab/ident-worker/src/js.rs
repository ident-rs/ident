use std::fmt::{self, Debug, Display};
use std::future::Future;

use js_sys::{Array, ArrayBuffer, Iterator, Promise, RangeError, Reflect, Uint8Array, WebAssembly};
use wasm_bindgen::prelude::wasm_bindgen;
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, future_to_promise};
use web_sys::{
    ReadableStream, ReadableStreamDefaultReader, Request, RequestInit, Response, ResponseInit,
};

use crate::config::{Refused, Variable, region};
use crate::webcrypto::object;

#[expect(
    clippy::disallowed_macros,
    reason = "the wasm-bindgen import expansion panics on a re-entrant borrow"
)]
mod ext {
    use js_sys::{Array, Function, Iterator, JsString, Object, Promise, Uint8Array};
    use wasm_bindgen::JsValue;
    use wasm_bindgen::prelude::wasm_bindgen;
    use web_sys::Request;

    #[wasm_bindgen]
    extern "C" {
        #[wasm_bindgen(extends = Object)]
        pub type DurableObjectState;
        #[wasm_bindgen(method, getter)]
        pub(crate) fn storage(this: &DurableObjectState) -> DurableObjectStorage;

        #[wasm_bindgen(extends = Object)]
        #[derive(Clone)]
        pub(crate) type DurableObjectStorage;
        #[wasm_bindgen(method, getter)]
        pub(crate) fn sql(this: &DurableObjectStorage) -> SqlStorage;
        #[wasm_bindgen(method, catch, js_name = transactionSync)]
        pub(crate) fn transaction_sync(
            this: &DurableObjectStorage,
            body: &mut dyn FnMut() -> Result<JsValue, JsValue>,
        ) -> Result<JsValue, JsValue>;
        #[wasm_bindgen(method, catch, js_name = getAlarm)]
        pub(crate) fn get_alarm(this: &DurableObjectStorage) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch, js_name = setAlarm)]
        pub(crate) fn set_alarm(this: &DurableObjectStorage, at: f64) -> Result<Promise, JsValue>;

        #[wasm_bindgen(extends = Object)]
        pub(crate) type SqlStorage;
        #[wasm_bindgen(method, catch, variadic)]
        pub(crate) fn exec(
            this: &SqlStorage,
            query: &str,
            bindings: &[JsValue],
        ) -> Result<SqlStorageCursor, JsValue>;

        #[wasm_bindgen(extends = Object)]
        pub(crate) type SqlStorageCursor;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn raw(this: &SqlStorageCursor) -> Result<Iterator, JsValue>;

        #[wasm_bindgen(extends = Object)]
        #[derive(Clone)]
        pub type ExecutionContext;
        #[wasm_bindgen(method, js_name = waitUntil)]
        pub(crate) fn wait_until(this: &ExecutionContext, work: &Promise);

        #[wasm_bindgen(extends = Object)]
        pub type MessageBatch;
        #[wasm_bindgen(method, getter)]
        pub(crate) fn queue(this: &MessageBatch) -> String;
        #[wasm_bindgen(method, getter)]
        pub(crate) fn messages(this: &MessageBatch) -> Array;
        #[wasm_bindgen(method, js_name = retryAll)]
        pub(crate) fn retry_all(this: &MessageBatch);

        #[wasm_bindgen(extends = Object)]
        pub(crate) type Message;
        #[wasm_bindgen(method, getter)]
        pub(crate) fn body(this: &Message) -> JsValue;
        #[wasm_bindgen(method, getter)]
        pub(crate) fn attempts(this: &Message) -> u32;
        #[wasm_bindgen(method)]
        pub(crate) fn ack(this: &Message);
        #[wasm_bindgen(method)]
        pub(crate) fn retry(this: &Message);
        #[wasm_bindgen(method, js_name = retry, catch)]
        pub(crate) fn retry_in(this: &Message, how: &Object) -> Result<(), JsValue>;

        #[wasm_bindgen(extends = Object)]
        #[derive(Clone)]
        pub(crate) type Sender;
        #[wasm_bindgen(method, catch, js_name = send)]
        pub(crate) fn queue_bytes(
            this: &Sender,
            body: &Uint8Array,
            how: &Object,
        ) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch, js_name = send)]
        pub(crate) fn queue_text(
            this: &Sender,
            body: &str,
            how: &Object,
        ) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch, js_name = sendBatch)]
        pub(crate) fn queue_each(this: &Sender, messages: &Array) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch, js_name = send)]
        pub(crate) fn mail(this: &Sender, mail: &Object) -> Result<Promise, JsValue>;

        #[wasm_bindgen(extends = Object)]
        #[derive(Clone)]
        pub(crate) type HashingWorker;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn hash(this: &HashingWorker, frame: &Uint8Array) -> Result<Promise, JsValue>;

        #[wasm_bindgen(js_namespace = globalThis, js_name = setTimeout)]
        pub(crate) fn set_timeout(handler: &Function, millis: u32);

        #[wasm_bindgen(extends = Object)]
        pub(crate) type RateLimiter;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn limit(this: &RateLimiter, what: &Object) -> Result<Promise, JsValue>;

        #[wasm_bindgen(extends = Object)]
        pub(crate) type DurableObjectNamespace;
        #[wasm_bindgen(method, catch, js_name = idFromName)]
        pub(crate) fn id_from_name(
            this: &DurableObjectNamespace,
            name: &str,
        ) -> Result<JsValue, JsValue>;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn get(
            this: &DurableObjectNamespace,
            id: &JsValue,
            how: &JsValue,
        ) -> Result<DurableObjectStub, JsValue>;

        #[wasm_bindgen(extends = Object)]
        pub(crate) type DurableObjectStub;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn fetch(
            this: &DurableObjectStub,
            request: &Request,
        ) -> Result<Promise, JsValue>;

        #[wasm_bindgen(extends = Object)]
        pub(crate) type Bucket;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn get(this: &Bucket, name: &str) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn put(
            this: &Bucket,
            name: &str,
            bytes: &Uint8Array,
        ) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch, js_name = createMultipartUpload)]
        pub(crate) fn create_multipart_upload(
            this: &Bucket,
            name: &str,
        ) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn list(this: &Bucket, how: &Object) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn delete(this: &Bucket, name: &str) -> Result<Promise, JsValue>;

        #[wasm_bindgen(extends = Object)]
        pub(crate) type Held;
        #[wasm_bindgen(method, catch, js_name = arrayBuffer)]
        pub(crate) fn array_buffer(this: &Held) -> Result<Promise, JsValue>;

        #[wasm_bindgen(extends = Object)]
        pub(crate) type MultipartUpload;
        #[wasm_bindgen(method, catch, js_name = uploadPart)]
        pub(crate) fn upload_part(
            this: &MultipartUpload,
            number: u32,
            bytes: &Uint8Array,
        ) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn complete(this: &MultipartUpload, parts: &Array) -> Result<Promise, JsValue>;
        #[wasm_bindgen(method, catch)]
        pub(crate) fn abort(this: &MultipartUpload) -> Result<Promise, JsValue>;

        #[wasm_bindgen(js_namespace = globalThis, js_name = fetch, catch)]
        pub(crate) fn fetch_from(url: &str, how: &Object) -> Result<Promise, JsValue>;

        #[wasm_bindgen(js_namespace = AbortSignal, js_name = timeout, catch)]
        pub(crate) fn abort_after(millis: u32) -> Result<Object, JsValue>;

        /// js-sys's own takes a `&str`, which would copy a key into wasm memory.
        #[wasm_bindgen(js_namespace = Uint8Array, js_name = fromBase64, catch)]
        pub(crate) fn from_base64(text: &JsString, how: &Object) -> Result<Uint8Array, JsValue>;

        #[wasm_bindgen(js_namespace = globalThis, js_name = identPanic)]
        pub(crate) fn panicked(message: &str);

        #[wasm_bindgen(js_namespace = console, js_name = error)]
        pub(crate) fn console_error(message: &str);

        #[wasm_bindgen(js_namespace = console, js_name = log)]
        pub(crate) fn console_log(message: &str);
    }
}

pub(crate) use ext::{
    Bucket, DurableObjectStorage, HashingWorker, Held, Message, MultipartUpload, RateLimiter,
    Sender, SqlStorage, abort_after, console_error, console_log, fetch_from, from_base64,
    set_timeout,
};
pub use ext::{DurableObjectState, ExecutionContext, MessageBatch};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Error {
    name: String,
    message: String,
}

pub(crate) type Result<T> = core::result::Result<T, Error>;

impl Error {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self::named("Error", message)
    }

    pub(crate) fn named(name: &str, message: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            message: message.into(),
        }
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }
}

impl Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl From<JsValue> for Error {
    fn from(e: JsValue) -> Self {
        let field = |k: &str| Reflect::get(&e, &k.into()).ok().and_then(|v| v.as_string());
        let message = field("message").or_else(|| e.as_string());
        Self {
            name: field("name").unwrap_or_else(|| "Error".into()),
            message: message.unwrap_or_else(|| "a JavaScript value was thrown".into()),
        }
    }
}

pub(crate) fn rust(e: impl Debug) -> Error {
    Error::new(format!("{e:?}"))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Null,
    Integer(i64),
    Blob(Vec<u8>),
}

impl Value {
    fn bind(&self) -> Result<JsValue> {
        match self {
            Self::Null => Ok(JsValue::NULL),
            Self::Integer(i) => num::to_f64(*i)
                .map(JsValue::from_f64)
                .ok_or_else(|| Error::new("an integer binding outside +-(2^53-1)")),
            Self::Blob(b) => Ok(Uint8Array::from(b.as_slice()).into()),
        }
    }

    fn read(v: &JsValue) -> Result<Self> {
        if v.is_null() {
            Ok(Self::Null)
        } else if let Some(buffer) = v.dyn_ref::<ArrayBuffer>() {
            Ok(Self::Blob(Uint8Array::new(buffer).to_vec()))
        } else {
            v.as_f64()
                .and_then(num::to_i64)
                .map(Self::Integer)
                .ok_or_else(|| Error::new("a column is neither NULL, an integer nor a blob"))
        }
    }
}

#[expect(
    clippy::as_conversions,
    reason = "a JavaScript number is an f64; to_f64 and to_i64 cast only inside +-(2^53-1), where every integer is exact, and millis casts a clock reading, which saturates"
)]
pub(crate) mod num {
    pub(crate) const MAX_SAFE: i64 = 9_007_199_254_740_991;

    pub(crate) fn to_f64(i: i64) -> Option<f64> {
        (-MAX_SAFE..=MAX_SAFE).contains(&i).then_some(i as f64)
    }

    pub(crate) fn to_i64(f: f64) -> Option<i64> {
        (f.fract() == 0.0 && f.abs() <= MAX_SAFE as f64).then_some(f as i64)
    }

    pub(crate) fn millis() -> u64 {
        js_sys::Date::now() as u64
    }
}

#[cfg(feature = "workerd-gate")]
pub(crate) fn sql(state: &DurableObjectState) -> SqlStorage {
    state.storage().sql()
}

pub(crate) fn query(sql: &SqlStorage, query: &str, bindings: &[Value]) -> Result<Vec<Vec<Value>>> {
    let bound = bindings
        .iter()
        .map(Value::bind)
        .collect::<Result<Vec<JsValue>>>()?;
    drain(&sql.exec(query, &bound)?.raw()?)?
        .iter()
        .map(|row| {
            Array::from(row)
                .iter()
                .map(|v| Value::read(&v))
                .collect::<Result<Vec<_>>>()
        })
        .collect()
}

fn drain(it: &Iterator) -> Result<Vec<JsValue>> {
    let mut out = Vec::new();
    loop {
        let step = it.next()?;
        if step.done() {
            return Ok(out);
        }
        out.push(step.value());
    }
}

fn is_trap(e: &JsValue) -> bool {
    e.is_instance_of::<WebAssembly::RuntimeError>()
        || e.dyn_ref::<RangeError>().is_some_and(|r| {
            String::from(r.message()).starts_with("Maximum call stack size exceeded")
        })
}

pub(crate) fn transaction(
    storage: &DurableObjectStorage,
    mut body: impl FnMut() -> core::result::Result<(), Error>,
) -> Result<()> {
    match storage.transaction_sync(&mut || {
        body()
            .map(|()| JsValue::UNDEFINED)
            .map_err(|e| JsValue::from_str(&e.message))
    }) {
        Err(e) if is_trap(&e) => wasm_bindgen::throw_val(e),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(()),
    }
}

pub(crate) async fn alarmed(state: &DurableObjectState) -> Result<bool> {
    let at = JsFuture::from(state.storage().get_alarm()?).await?;
    Ok(!at.is_null())
}

pub(crate) fn set_alarm(storage: &DurableObjectStorage, at: i64) -> Result<()> {
    let at = num::to_f64(at).ok_or_else(|| Error::new("an alarm past 2^53-1"))?;
    storage.set_alarm(at).map(drop).map_err(Error::from)
}

fn near(env: &JsValue) -> Result<JsValue> {
    let name = Reflect::get(env, &Variable::Near.name().into())?;
    if name.is_undefined() {
        return Ok(name);
    }
    if name.as_string().is_none_or(|name| region(&name).is_none()) {
        return Err(Error::new(Refused::Malformed(Variable::Near).to_string()));
    }
    Ok(object(&[("locationHint", name)])?.into())
}

/// A stub that failed stays broken, so each call makes its own.
pub(crate) async fn call_object(
    env: &JsValue,
    binding: &str,
    name: &str,
    request: &Request,
) -> Result<Response> {
    let namespace = Reflect::get(env, &binding.into())?;
    if !namespace.is_object() {
        return Err(Error::new(format!("no binding {binding}")));
    }
    let namespace = namespace.unchecked_into::<ext::DurableObjectNamespace>();
    let stub = namespace.get(&namespace.id_from_name(name)?, &near(env)?)?;
    JsFuture::from(stub.fetch(request)?)
        .await?
        .dyn_into::<Response>()
        .map_err(|_| Error::new("an object answered with something but a Response"))
}

pub(crate) fn post(path: &str, body: &[u8]) -> Result<Request> {
    let init = RequestInit::new();
    init.set_method("POST");
    init.set_body(&Uint8Array::from(body));
    Ok(Request::new_with_str_and_init(
        &format!("https://object{path}"),
        &init,
    )?)
}

pub(crate) async fn body(request: &Request) -> Result<Vec<u8>> {
    let buffer = JsFuture::from(request.array_buffer()?).await?;
    Ok(Uint8Array::new(&buffer).to_vec())
}

/// Reads one byte past `most`, so that the caller sees a body that is longer.
pub(crate) async fn body_past(stream: Option<ReadableStream>, most: usize) -> Result<Vec<u8>> {
    let Some(stream) = stream else {
        return Ok(Vec::new());
    };
    let reader = ReadableStreamDefaultReader::new(&stream)?;
    let mut held = Vec::new();
    while held.len() <= most {
        let chunk = JsFuture::from(reader.read()).await?;
        if Reflect::get(&chunk, &"done".into())?.is_truthy() {
            break;
        }
        let bytes = Reflect::get(&chunk, &"value".into())?
            .dyn_into::<Uint8Array>()
            .map_err(|_| Error::new("a body is not read as bytes"))?;
        let room = most.saturating_add(1).saturating_sub(held.len());
        let taken = bytes.subarray(0, u32::try_from(room).unwrap_or(u32::MAX));
        held.extend(taken.to_vec());
    }
    if held.len() > most {
        JsFuture::from(reader.cancel()).await?;
    }
    Ok(held)
}

pub(crate) async fn reply_body(response: &Response) -> Result<Vec<u8>> {
    let buffer = JsFuture::from(response.array_buffer()?).await?;
    Ok(Uint8Array::new(&buffer).to_vec())
}

pub(crate) fn respond(status: u16, body: &[u8], headers: &[(&str, &str)]) -> Result<Response> {
    let init = ResponseInit::new();
    init.set_status(status);
    let mut bytes = body.to_vec();
    let response = Response::new_with_opt_u8_array_and_init(
        if body.is_empty() {
            None
        } else {
            Some(&mut bytes)
        },
        &init,
    )?;
    for (name, value) in headers {
        response.headers().append(name, value)?;
    }
    Ok(response)
}

pub(crate) fn headers(request: &Request) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for entry in drain(&request.headers().entries())? {
        let entry = Array::from(&entry);
        match (entry.get(0).as_string(), entry.get(1).as_string()) {
            (Some(name), Some(value)) => out.push((name, value)),
            _ => return Err(Error::new("a header is not two strings")),
        }
    }
    Ok(out)
}

pub(crate) fn text(status: u16, body: &str) -> Result<Response> {
    respond(status, body.as_bytes(), &[])
}

pub(crate) fn promise(work: impl Future<Output = Result<Response>> + 'static) -> Promise {
    future_to_promise(async move {
        match work.await {
            Ok(response) => Ok(response.into()),
            Err(e) => text(500, &e.message)
                .map(JsValue::from)
                .map_err(|e| JsValue::from_str(&e.message)),
        }
    })
}

/// What fails is for the entry module to answer.
pub(crate) fn rejecting(work: impl Future<Output = Result<Response>> + 'static) -> Promise {
    future_to_promise(async move {
        let response = work.await.map_err(|e| js_sys::Error::new(&e.message))?;
        Ok(response.into())
    })
}

#[wasm_bindgen(start)]
fn start() {
    std::panic::set_hook(Box::new(|info| ext::panicked(&info.to_string())));
}
