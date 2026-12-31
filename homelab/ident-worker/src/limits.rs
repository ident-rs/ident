use ident_host::{Admit, LimitKey, LimitName, RateGate};
use js_sys::Reflect;
use wasm_bindgen::JsValue;
use wasm_bindgen_futures::JsFuture;

use crate::js::{self, Error, RateLimiter};
use crate::shell::binding;
use crate::webcrypto::object;

#[derive(Clone)]
pub struct BindingGate(JsValue);

impl BindingGate {
    pub(crate) const fn new(env: JsValue) -> Self {
        Self(env)
    }

    async fn success(&self, limit: LimitName, key: &LimitKey) -> js::Result<Option<bool>> {
        let limiter: RateLimiter = binding(&self.0, limit.binding())
            .ok_or_else(|| Error::new("a limit has no binding"))?;
        let counted = limiter.limit(&object(&[("key", key.as_str().into())])?)?;
        let answer = JsFuture::from(counted).await?;
        Ok(Reflect::get(&answer, &"success".into())?.as_bool())
    }
}

impl RateGate for BindingGate {
    async fn admit(&self, limit: LimitName, key: &LimitKey) -> Admit {
        admitted(self.success(limit, key).await.ok().flatten())
    }
}

const fn admitted(success: Option<bool>) -> Admit {
    match success {
        Some(true) => Admit::Pass,
        Some(false) => Admit::Over,
        None => Admit::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use ident_host::Admit;

    use super::admitted;

    #[test]
    fn only_an_answer_of_the_binding_admits_or_refuses() {
        assert_eq!(admitted(Some(true)), Admit::Pass);
        assert_eq!(admitted(Some(false)), Admit::Over);
        assert_eq!(admitted(None), Admit::Unknown);
    }
}
