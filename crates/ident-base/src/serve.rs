use alloc::vec::Vec;

use crate::store::Stored;
use crate::wire::{KIND_PURGE, KIND_PURGED, header_only, start};
use crate::{
    After, Codec, Effect, Error, List, Load, MAX_RECORD_BYTES, Outcome, Purge, Store, StoreKey,
};

#[non_exhaustive]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ServeError<E> {
    /// The request was refused before the store was called; sending it again cannot succeed.
    Frame(Error),
    /// The store's error; the outcome is unknown, so send the same frame again.
    Store(E),
    /// The reply is unusable; the outcome is unknown, so send the same frame again.
    Reply(Error),
}

pub fn serve_load<K: StoreKey + Codec, S: Store<K, Vec<u8>>>(
    store: &mut S,
    request: &[u8],
) -> Result<Vec<u8>, ServeError<S::Error>> {
    let load = Load::<K>::from_frame(request).map_err(ServeError::Frame)?;
    let mut rows = store
        .load(load.keys(), load.now())
        .map_err(ServeError::Store)?;
    for stored in rows.slots.values_mut() {
        if matches!(stored, Stored::Row(row) if row.record().len() > MAX_RECORD_BYTES) {
            *stored = Stored::Corrupt(None);
        }
    }
    rows.to_frame().map_err(ServeError::Reply)
}

pub fn serve_apply<K: StoreKey + Codec, S: Store<K, Vec<u8>>>(
    store: &mut S,
    request: &[u8],
) -> Result<Vec<u8>, ServeError<S::Error>> {
    let (effect, now) = Effect::<K, Vec<u8>>::from_frame(request).map_err(ServeError::Frame)?;
    let outcome = match store.apply(&effect, now).map_err(ServeError::Store)? {
        Ok(receipt) => Outcome::Applied(receipt.effect_id()),
        Err(conflict) => Outcome::Conflict(conflict),
    };
    outcome.to_frame().map_err(ServeError::Reply)
}

pub fn serve_purge<K: StoreKey, S: Purge<K, Vec<u8>>>(
    store: &mut S,
    request: &[u8],
) -> Result<Vec<u8>, ServeError<S::Error>> {
    header_only(request, KIND_PURGE).map_err(ServeError::Frame)?;
    store.purge().map_err(ServeError::Store)?;
    Ok(start(KIND_PURGED))
}

pub fn serve_list<K: StoreKey + Codec, S: List<K>>(
    store: &mut S,
    request: &[u8],
) -> Result<Vec<u8>, ServeError<S::Error>> {
    let after = After::<K>::from_frame(request).map_err(ServeError::Frame)?;
    let page = store
        .list(after.key(), after.now())
        .map_err(ServeError::Store)?;
    page.to_frame().map_err(ServeError::Reply)
}

#[cfg(test)]
mod tests;
