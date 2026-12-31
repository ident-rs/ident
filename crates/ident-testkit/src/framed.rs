use ident_base::{
    After, Codec, Conflict, Effect, List, Load, PURGE_FRAME, Page, Purge, Receipt, Rows,
    ServeError, Store, StoreKey, UnixTime, outcome_answer, page_answer, purged_answer, rows_answer,
    serve_apply, serve_list, serve_load, serve_purge,
};

#[derive(Debug)]
pub struct Framed<S> {
    host: S,
}

impl<S> Framed<S> {
    pub const fn new(host: S) -> Self {
        Self { host }
    }
}

impl<K: StoreKey + Codec, R: Codec, S: Store<K, Vec<u8>>> Store<K, R> for Framed<S> {
    type Error = ServeError<S::Error>;

    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, R>, Self::Error> {
        let load = Load::new(keys, now).map_err(ServeError::Frame)?;
        let request = load.to_frame().map_err(ServeError::Frame)?;
        let reply = serve_load::<K, S>(&mut self.host, &request)?;
        rows_answer(&load, &reply).map_err(ServeError::Reply)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, R>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, Self::Error> {
        let request = effect.to_frame(now).map_err(ServeError::Frame)?;
        let reply = serve_apply::<K, S>(&mut self.host, &request)?;
        outcome_answer(effect, &reply)
            .map(|answer| answer.map(|()| receipt(effect)))
            .map_err(ServeError::Reply)
    }
}

impl<K: StoreKey + Codec, R: Codec, S: Purge<K, Vec<u8>>> Purge<K, R> for Framed<S> {
    fn purge(&mut self) -> Result<(), Self::Error> {
        let reply = serve_purge::<K, S>(&mut self.host, &PURGE_FRAME)?;
        purged_answer(&reply).map_err(ServeError::Reply)
    }
}

impl<K: StoreKey + Codec, S: List<K>> List<K> for Framed<S> {
    fn list(&mut self, after: Option<&K>, now: UnixTime) -> Result<Page<K>, Self::Error> {
        let after = After::new(after.cloned(), now);
        let request = after.to_frame().map_err(ServeError::Frame)?;
        let reply = serve_list::<K, S>(&mut self.host, &request)?;
        page_answer(&after, &reply).map_err(ServeError::Reply)
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "the caller's one receipt mint, for the id of the effect it sent"
)]
pub fn receipt<K: StoreKey, R>(effect: &Effect<K, R>) -> Receipt {
    effect.host_applied()
}
