use ident_webauthn_rp::{Error, ErrorKind, SpecStep};
use serde::Deserialize;

#[derive(Clone, Deserialize)]
pub(crate) struct Refusal {
    kind: Option<String>,
    step: Option<u8>,
}

impl Refusal {
    pub(crate) fn check(
        &self,
        id: &str,
        numbered: Option<fn(u8) -> SpecStep>,
        kind: ErrorKind,
        step: Option<SpecStep>,
    ) {
        assert!(
            self.kind.is_some(),
            "{id}: a refusal states the kind it expects"
        );
        assert_eq!(Some(format!("{kind:?}")), self.kind, "{id}: kind");
        assert!(
            numbered.is_some() || self.step.is_none(),
            "{id}: a step of neither ceremony"
        );
        let want = self.step.zip(numbered).map(|(n, number)| number(n));
        assert_eq!(step, want, "{id}: step");
    }
}

#[derive(Deserialize)]
pub(crate) struct Expect {
    pub(crate) ok: bool,
    #[serde(flatten)]
    refusal: Refusal,
}

impl Expect {
    pub(crate) fn check<T>(
        &self,
        id: &str,
        numbered: Option<fn(u8) -> SpecStep>,
        read: &Result<T, Error>,
    ) {
        match read {
            Ok(_) => assert!(self.ok, "{id}: accepted"),
            Err(err) => {
                assert!(!self.ok, "{id}: refused as {:?}", err.kind());
                self.refusal
                    .check(id, numbered, err.kind(), err.spec_step());
            }
        }
    }
}
