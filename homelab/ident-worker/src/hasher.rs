use std::fmt;

use ident_accounts::HashReply;
use ident_base::SecretBytes;
use ident_expose::Expose as _;
use ident_host::Hasher;
use js_sys::{Array, Function, Promise, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;

use crate::js::{HashingWorker, console_error, set_timeout};
use crate::shell::binding;

const HASHER: &str = "HASHER";

const HASH_MILLIS: u32 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Failed {
    Unbound,
    NoAnswer,
    NoReply,
}

impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Unbound => "the deployment has no hashing Worker",
            Self::NoAnswer => "the hashing Worker did not answer in time or at all",
            Self::NoReply => "the hashing Worker computed none",
        })
    }
}

impl From<JsValue> for Failed {
    fn from(_: JsValue) -> Self {
        Self::NoAnswer
    }
}

#[derive(Clone)]
pub(crate) struct WorkerHasher(Option<HashingWorker>);

impl WorkerHasher {
    pub(crate) fn new(env: &JsValue) -> Self {
        Self(binding(env, HASHER))
    }

    async fn asked(&self, frame: &SecretBytes) -> Result<SecretBytes, Failed> {
        let hasher = self.0.as_ref().ok_or(Failed::Unbound)?;
        let answer = hasher.hash(&Uint8Array::from(frame.expose()))?;
        let late = Promise::new(&mut |resolve: Function, _| set_timeout(&resolve, HASH_MILLIS));
        let first = JsFuture::from(Promise::race(&Array::of2(&answer, &late))).await?;
        let reply: Uint8Array = first.dyn_into()?;
        whole(SecretBytes::new(reply.to_vec())).ok_or(Failed::NoReply)
    }
}

fn whole(frame: SecretBytes) -> Option<SecretBytes> {
    match HashReply::decode(frame) {
        HashReply::Unavailable => None,
        reply => Some(reply.encode()),
    }
}

impl Hasher for WorkerHasher {
    async fn hash(&self, frame: SecretBytes) -> Option<SecretBytes> {
        let answer = self.asked(&frame).await;
        answer
            .map_err(|failed| console_error(&format!("a password was not hashed: {failed}")))
            .ok()
    }
}

#[cfg(test)]
mod tests {
    use ident_accounts::HashReply;
    use ident_base::{Secret, SecretBytes};
    use ident_expose::Expose as _;

    use super::whole;

    #[test]
    fn only_a_whole_reply_that_says_something_is_an_answer() {
        let tag = HashReply::Tag(Secret::new([7; 32])).encode();
        let missing = HashReply::PepperMissing.encode();
        for reply in [&tag, &missing] {
            let read = whole(SecretBytes::new(reply.expose().to_vec()));
            assert_eq!(
                read.as_ref().map(|read| read.expose()),
                Some(reply.expose())
            );
        }
        let long = [tag.expose(), &[7]].concat();
        for bytes in [
            vec![],
            vec![7; 32],
            HashReply::Unavailable.encode().expose().to_vec(),
            tag.expose().iter().copied().take(33).collect(),
            long,
        ] {
            let len = bytes.len();
            assert!(whole(SecretBytes::new(bytes)).is_none(), "{len} bytes");
        }
    }
}
