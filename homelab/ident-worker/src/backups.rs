use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use ident_host::{BackupStore, LATEST_BACKUP, LastBackup, SecretSource, StorageError};
use js_sys::{Array, Function, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::config::Variable;
use crate::js::{Bucket, Held, MultipartUpload, console_error, set_timeout};
use crate::shell::binding;
use crate::webcrypto::object;

pub(crate) const BACKUPS: &str = "BACKUPS";

/// An administrator's Services page waits for the answer.
const LAST_MILLIS: u32 = 2_000;

pub(crate) fn store(env: &JsValue) -> Option<Backups> {
    binding(env, BACKUPS).map(Backups)
}

pub(crate) fn backups(env: &JsValue) -> Option<(Backups, String)> {
    let to = Reflect::get(env, &Variable::ExportTo.name().into()).ok()?;
    Some((store(env)?, to.as_string()?))
}

pub(crate) fn commit(env: &JsValue) -> String {
    let named = Reflect::get(env, &Variable::Commit.name().into()).ok();
    named
        .and_then(|named| named.as_string())
        .unwrap_or_default()
}

pub(crate) async fn last(env: &JsValue, secrets: &impl SecretSource) -> LastBackup {
    let Some((store, to)) = backups(env) else {
        return LastBackup::Off;
    };
    let read = async {
        match store.get(LATEST_BACKUP).await {
            Ok(note) => LastBackup::read(note.as_deref(), &to, secrets).await,
            Err(StorageError) => LastBackup::Unknown,
        }
    };
    let late = Promise::new(&mut |resolve: Function, _| set_timeout(&resolve, LAST_MILLIS));
    before(read, JsFuture::from(late))
        .await
        .unwrap_or(LastBackup::Unknown)
}

async fn before<T, L>(work: impl Future<Output = T>, late: impl Future<Output = L>) -> Option<T> {
    let (mut work, mut late) = (pin!(work), pin!(late));
    poll_fn(|cx| match work.as_mut().poll(cx) {
        Poll::Ready(done) => Poll::Ready(Some(done)),
        Poll::Pending => late.as_mut().poll(cx).map(|_| None),
    })
    .await
}

pub(crate) struct Backups(Bucket);

pub(crate) struct Upload {
    to: MultipartUpload,
    parts: Array,
}

async fn done(
    what: &str,
    called: Result<js_sys::Promise, JsValue>,
) -> Result<JsValue, StorageError> {
    let ended = match called {
        Ok(promise) => JsFuture::from(promise).await,
        Err(error) => Err(error),
    };
    ended.map_err(|error| {
        let said = Reflect::get(&error, &"message".into()).ok();
        let said = said.and_then(|said| said.as_string()).unwrap_or_default();
        console_error(&format!("the bucket failed to {what}: {said}"));
        StorageError
    })
}

impl BackupStore for Backups {
    type Upload = Upload;

    async fn get(&self, name: &str) -> Result<Option<Vec<u8>>, StorageError> {
        let held = done("read", self.0.get(name)).await?;
        if held.is_null() {
            return Ok(None);
        }
        let body = held.unchecked_into::<Held>().array_buffer();
        let bytes = done("read", body).await?;
        Ok(Some(Uint8Array::new(&bytes).to_vec()))
    }

    async fn put(&self, name: &str, bytes: &[u8]) -> Result<(), StorageError> {
        done("write", self.0.put(name, &Uint8Array::from(bytes))).await?;
        Ok(())
    }

    async fn begin(&self, name: &str) -> Result<Upload, StorageError> {
        let to = done("begin an upload", self.0.create_multipart_upload(name)).await?;
        Ok(Upload {
            to: to.unchecked_into(),
            parts: Array::new(),
        })
    }

    async fn part(&self, upload: &mut Upload, bytes: Vec<u8>) -> Result<(), StorageError> {
        let number = upload.parts.length().saturating_add(1);
        let sent = upload
            .to
            .upload_part(number, &Uint8Array::from(bytes.as_slice()));
        drop(bytes);
        upload.parts.push(&done("take a part", sent).await?);
        Ok(())
    }

    async fn complete(&self, upload: &Upload) -> Result<(), StorageError> {
        done("complete an upload", upload.to.complete(&upload.parts)).await?;
        Ok(())
    }

    async fn abort(&self, upload: Upload) {
        let _ = done("abort an upload", upload.to.abort()).await;
    }

    async fn names(&self, prefix: &str) -> Result<Vec<String>, StorageError> {
        let how = object(&[("prefix", prefix.into())]).map_err(|_| StorageError)?;
        let listed = done("list", self.0.list(&how)).await?;
        let objects = Reflect::get(&listed, &"objects".into()).map_err(|_| StorageError)?;
        Array::from(&objects)
            .iter()
            .map(|held| {
                let key = Reflect::get(&held, &"key".into()).map_err(|_| StorageError)?;
                key.as_string().ok_or(StorageError)
            })
            .collect()
    }

    async fn delete(&self, name: &str) -> Result<(), StorageError> {
        done("delete", self.0.delete(name)).await?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::future::{pending, ready};
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::before;

    #[test]
    fn a_read_that_hangs_is_given_up_once_it_is_late() {
        let mut cx = Context::from_waker(Waker::noop());
        let hung = pin!(before(pending::<u8>(), ready(())));
        assert_eq!(hung.poll(&mut cx), Poll::Ready(None));
        let done = pin!(before(ready(7), pending::<()>()));
        assert_eq!(done.poll(&mut cx), Poll::Ready(Some(7)));
    }
}
