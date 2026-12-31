use serde::ser::{Error as _, Serialize, SerializeMap, Serializer};

use super::layout;
use crate::extensions::AuthenticationExtensions;
use crate::options::{CredentialDescriptor, Hint, RequestOptions, Transport};

pub(super) const REFUSED: &str = "extension inputs are not written yet";

struct Transports<'a>(&'a [Transport]);

pub(super) struct Hints<'a>(pub(super) &'a [Hint]);

pub(super) struct Descriptor<'a>(pub(super) &'a CredentialDescriptor);

struct Allowed<'a>(&'a [CredentialDescriptor]);

impl Serialize for Transports<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(Transport::as_str))
    }
}

impl Serialize for Hints<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|hint| layout::hint(*hint)))
    }
}

impl Serialize for Descriptor<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("type", "public-key")?;
        map.serialize_entry(
            "id",
            ident_base::b64url_encode(self.0.id.as_bytes()).as_str(),
        )?;
        if layout::listed(self.0.transports.len()) {
            map.serialize_entry("transports", &Transports(&self.0.transports))?;
        }
        map.end()
    }
}

impl Serialize for Allowed<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(Descriptor))
    }
}

impl Serialize for RequestOptions {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if self.options.extensions != AuthenticationExtensions::default() {
            return Err(S::Error::custom(REFUSED));
        }
        let mut map = s.serialize_map(None)?;
        map.serialize_entry(
            "challenge",
            ident_base::b64url_encode(&self.challenge).as_str(),
        )?;
        map.serialize_entry("timeout", &layout::millis(self.options.timeout.secs()))?;
        map.serialize_entry("rpId", self.rp_id.as_str())?;
        map.serialize_entry("allowCredentials", &Allowed(&self.allow))?;
        map.serialize_entry(
            "userVerification",
            layout::requirement(self.options.user_verification),
        )?;
        if layout::listed(self.options.hints.len()) {
            map.serialize_entry("hints", &Hints(&self.options.hints))?;
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::{String, ToString};
    use alloc::vec;

    use crate::extensions::{AppId, AuthenticationExtensions, LargeBlobOp, PrfEval};
    use crate::options::{AuthenticationOptions, RequestOptions, Requirement, Timeout};
    use crate::policy::RpId;
    use crate::record::CredentialId;

    const ANYONE: &str = r#"{"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","timeout":60000,"rpId":"example.org","allowCredentials":[],"userVerification":"preferred"}"#;

    fn written(extensions: AuthenticationExtensions) -> Option<Result<String, String>> {
        let rp_id = RpId::parse("example.org").ok()?;
        let timeout = Timeout::from_secs(60).ok()?;
        let mut options = AuthenticationOptions::new(Requirement::Preferred, timeout);
        options.extensions = extensions;
        let request = RequestOptions {
            challenge: [9; 32],
            rp_id,
            allow: vec![],
            options,
        };
        Some(serde_json::to_string(&request).map_err(|e| e.to_string()))
    }

    fn eval() -> PrfEval {
        PrfEval {
            first: vec![1],
            second: None,
        }
    }

    #[test]
    fn an_extension_input_is_never_dropped_from_the_options() {
        let refused = Some(Err("extension inputs are not written yet".to_string()));
        assert_eq!(
            written(AuthenticationExtensions::default()),
            Some(Ok(ANYONE.to_string()))
        );
        assert_eq!(
            written(AuthenticationExtensions {
                app_id: Some(AppId("https://example.org/app-id.json".to_string())),
                ..AuthenticationExtensions::default()
            }),
            refused
        );
        assert_eq!(
            written(AuthenticationExtensions {
                prf: Some(eval()),
                ..AuthenticationExtensions::default()
            }),
            refused
        );
        let by_credential = CredentialId::from_bytes(b"c").ok().and_then(|id| {
            written(AuthenticationExtensions {
                prf_by_credential: vec![(id, eval())],
                ..AuthenticationExtensions::default()
            })
        });
        assert_eq!(by_credential, refused);
        assert_eq!(
            written(AuthenticationExtensions {
                large_blob: Some(LargeBlobOp::Read),
                ..AuthenticationExtensions::default()
            }),
            refused
        );
    }
}
