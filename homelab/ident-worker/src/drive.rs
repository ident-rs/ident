use ident_accounts::{AccountId, Key};
use ident_base::{
    Codec, Effect, Load, Outcome, Rows, Slot, StoreKey, UnixTime, WIRE_VERSION, b64url_decode,
    b64url_encode,
};
use ident_host::{Object, ObjectRpc, ProviderKey, rows};
use serde::Serialize;
use wasm_bindgen::JsValue;
use web_sys::{Request, Response};

use crate::js::{self, Error, Result, rust};
use crate::place::place;
use crate::{Call, Objects, os_entropy};

fn json(value: &impl Serialize) -> Result<Response> {
    let body = serde_json::to_vec(value).map_err(rust)?;
    js::respond(200, &body, &[("content-type", "application/json")])
}

pub(crate) fn account(seed: u8) -> AccountId {
    AccountId::generate(&mut ident_testkit::seeded(seed.into()))
}

fn ceremony(byte: u8) -> Result<Key> {
    let mut bytes = vec![13, 0];
    bytes.extend_from_slice(&[byte; 32]);
    Key::decode(&bytes).map_err(rust)
}

#[derive(Serialize)]
struct Made {
    at: String,
    id: String,
    key: String,
    frame: String,
}

fn time(text: &str) -> Result<UnixTime> {
    text.parse().map(UnixTime::new).map_err(rust)
}

async fn read<K: StoreKey + Codec>(
    objects: &Objects,
    object: &Object,
    key: &K,
    now: UnixTime,
) -> Result<Rows<K, Vec<u8>>> {
    let load = Load::new(std::slice::from_ref(key), now).map_err(rust)?;
    let reply = objects
        .load(object, load.to_frame().map_err(rust)?)
        .await
        .map_err(rust)?;
    Rows::from_frame(&reply).map_err(rust)
}

fn settled<K: StoreKey + Codec>(reply: &[u8]) -> Result<String> {
    Ok(match Outcome::<K>::from_frame(reply).map_err(rust)? {
        Outcome::Applied(id) => format!("applied {}", b64url_encode(id.as_bytes())),
        Outcome::Conflict(conflict) => {
            let at =
                |(key, failure): &(K, _)| format!("{failure:?} {}", b64url_encode(&key.encode()));
            let failures: Vec<String> = conflict.failures().iter().map(at).collect();
            format!("conflict {}", failures.join(", "))
        }
        _ => "another answer".to_owned(),
    })
}

async fn step<K: StoreKey + Codec>(
    objects: &Objects,
    object: &Object,
    key: impl FnOnce(u8) -> Result<K>,
    call: &[&str],
    body: &[u8],
) -> Result<Response> {
    match call {
        ["frame", at, now, expiry, record] => {
            let (key, now) = (key(at.parse().map_err(rust)?)?, time(now)?);
            let expiry = match *expiry {
                "never" => None,
                secs => Some(time(secs)?),
            };
            let (bytes, mut entropy) = (record.as_bytes().to_vec(), os_entropy());
            let effect = match (*record, read(objects, object, &key, now).await?.get(&key)) {
                ("consume", _) => Effect::consumed(&mut entropy, key.clone()),
                ("delete", Some(Slot::Row(row))) => Effect::deleted(&mut entropy, key.clone(), row),
                (_, Some(Slot::Row(row))) => {
                    Effect::updated(&mut entropy, key.clone(), row, bytes, expiry)
                }
                _ => Effect::created(&mut entropy, key.clone(), bytes, expiry),
            };
            let (kind, name) = place(object, Call::Apply).ok_or_else(|| Error::new("no place"))?;
            json(&Made {
                at: format!("{}/{name}", kind.binding()),
                id: b64url_encode(effect.id().as_bytes()),
                key: b64url_encode(&key.encode()),
                frame: b64url_encode(&effect.to_frame(now).map_err(rust)?),
            })
        }
        ["send"] => {
            let mut said = Vec::new();
            for text in core::str::from_utf8(body).map_err(rust)?.lines() {
                let frame = b64url_decode(text).map_err(rust)?;
                said.push(match objects.apply(object, frame).await {
                    Ok(reply) => settled::<K>(&reply)?,
                    Err(error) => format!("{error:?}"),
                });
            }
            js::text(200, &said.join("\n"))
        }
        ["purge"] => {
            let said = match objects.purge(object, vec![WIRE_VERSION, 5]).await {
                Ok(reply) if reply == [WIRE_VERSION, 6] => "purged".to_owned(),
                Ok(_) => "another answer".to_owned(),
                Err(error) => format!("{error:?}"),
            };
            js::text(200, &said)
        }
        ["walk", now] => {
            let (now, mut after, mut pages) = (time(now)?, None, Vec::new());
            loop {
                let page = match rows::<_, K>(objects, object, after, now).await {
                    Ok(page) => page,
                    Err(halt) => return js::text(200, &format!("{halt:?}")),
                };
                let said = page.rows().iter().map(|listed| {
                    let expiry = listed.expiry().map(UnixTime::secs);
                    let (key, row) = (b64url_encode(&listed.key().encode()), listed.row());
                    let record = String::from_utf8_lossy(row.record());
                    format!("{key} {} {expiry:?} {record}", row.version().get())
                });
                pages.push(said.collect::<Vec<_>>().join(", "));
                after = page.next().cloned();
                if after.is_none() {
                    return js::text(200, &pages.join("\n"));
                }
            }
        }
        ["row", at, now] => {
            let key = key(at.parse().map_err(rust)?)?;
            let said = match read(objects, object, &key, time(now)?).await?.get(&key) {
                Some(Slot::Row(row)) => format!(
                    "{} {}",
                    row.version().get(),
                    String::from_utf8_lossy(row.record())
                ),
                Some(Slot::Absent) => "none".to_owned(),
                _ => "another slot".to_owned(),
            };
            js::text(200, &said)
        }
        _ => js::text(404, "not found"),
    }
}

pub(crate) async fn route(path: &str, request: &Request, env: &JsValue) -> Result<Response> {
    let objects = Objects::new(env.clone());
    let body = js::body(request).await?;
    let mut call: Vec<&str> = path.split('/').skip(2).collect();
    if call.len() < 2 {
        return js::text(404, "not found");
    }
    match call.remove(1) {
        "passkeys" => step(&objects, &Object::Passkeys, ceremony, &call, &body).await,
        "directory" => {
            let key = |at: u8| Ok(Key::Roster(at.into()));
            step(&objects, &Object::Directory, key, &call, &body).await
        }
        "provider" => {
            let key = |at: u8| Ok(ProviderKey::Core(Key::MailDay(at.into())));
            step(&objects, &Object::Provider, key, &call, &body).await
        }
        name => {
            let id = account(name.parse().map_err(rust)?);
            let object = Object::Account(id.clone());
            let key = |at| {
                Ok(match at {
                    1 => Key::Identity(id),
                    2 => Key::Sessions(id),
                    _ => Key::PasskeysOf(id),
                })
            };
            step(&objects, &object, key, &call, &body).await
        }
    }
}
