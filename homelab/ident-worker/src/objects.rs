use ident_base::{Effect, Receipt, StoreKey};
use ident_host::{Mint, Object, ObjectRpc, RowRpc, RpcError};
use wasm_bindgen::JsValue;

use crate::place::{failure, place};
use crate::rpc::{self, Call};

#[derive(Clone)]
pub struct Objects(JsValue);

impl Objects {
    pub const fn new(env: JsValue) -> Self {
        Self(env)
    }

    async fn send(&self, object: &Object, call: Call, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        let (kind, name) = place(object, call).ok_or(RpcError::Frame)?;
        let (status, body) = rpc::send(&self.0, kind.binding(), &name, call, &frame)
            .await
            .map_err(|_| RpcError::Transport)?;
        failure(status).map_or(Ok(body), Err)
    }
}

impl ObjectRpc for Objects {
    async fn load(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.send(object, Call::Load, frame).await
    }

    async fn apply(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.send(object, Call::Apply, frame).await
    }

    async fn purge(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.send(object, Call::Purge, frame).await
    }
}

impl RowRpc for Objects {
    async fn list(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.send(object, Call::List, frame).await
    }
}

impl Mint for Objects {
    fn receipt<K: StoreKey, R>(&self, effect: &Effect<K, R>) -> Receipt {
        rpc::mint(effect)
    }
}
