use serde::ser::{Serialize, SerializeMap, Serializer};

use super::layout;
use crate::extensions::{AuthenticationExtensions, LargeBlobOp, PrfEval};
use crate::options::{CredentialDescriptor, Hint, RequestOptions, Transport};
use crate::record::CredentialId;

struct Transports<'a>(&'a [Transport]);

pub(super) struct Hints<'a>(pub(super) &'a [Hint]);

pub(super) struct Descriptor<'a>(pub(super) &'a CredentialDescriptor);

pub(super) struct PrfValues<'a>(pub(super) &'a PrfEval);

struct Allowed<'a>(&'a [CredentialDescriptor]);

struct PrfByCredential<'a>(&'a [(CredentialId, PrfEval)]);

struct AuthPrf<'a>(&'a Option<PrfEval>, &'a [(CredentialId, PrfEval)]);

struct AuthLargeBlob<'a>(&'a LargeBlobOp);

struct AuthExtensions<'a>(&'a AuthenticationExtensions);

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

impl Serialize for PrfValues<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("first", ident_base::b64url_encode(&self.0.first).as_str())?;
        if let Some(second) = &self.0.second {
            map.serialize_entry("second", ident_base::b64url_encode(second).as_str())?;
        }
        map.end()
    }
}

impl Serialize for PrfByCredential<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(self.0.len()))?;
        for (id, eval) in self.0 {
            map.serialize_entry(
                ident_base::b64url_encode(id.as_bytes()).as_str(),
                &PrfValues(eval),
            )?;
        }
        map.end()
    }
}

impl Serialize for AuthPrf<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let Some(eval) = self.0 {
            map.serialize_entry("eval", &PrfValues(eval))?;
        }
        if !self.1.is_empty() {
            map.serialize_entry("evalByCredential", &PrfByCredential(self.1))?;
        }
        map.end()
    }
}

impl Serialize for AuthLargeBlob<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        match self.0 {
            LargeBlobOp::Read => map.serialize_entry("read", &true)?,
            LargeBlobOp::Write(blob) => {
                map.serialize_entry("write", ident_base::b64url_encode(blob).as_str())?;
            }
        }
        map.end()
    }
}

impl Serialize for AuthExtensions<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let Some(app_id) = &self.0.app_id {
            map.serialize_entry("appid", app_id.as_str())?;
        }
        if self.0.prf.is_some() || !self.0.prf_by_credential.is_empty() {
            map.serialize_entry("prf", &AuthPrf(&self.0.prf, &self.0.prf_by_credential))?;
        }
        if let Some(large_blob) = &self.0.large_blob {
            map.serialize_entry("largeBlob", &AuthLargeBlob(large_blob))?;
        }
        map.end()
    }
}

impl Serialize for RequestOptions {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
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
        if self.options.extensions != AuthenticationExtensions::default() {
            map.serialize_entry("extensions", &AuthExtensions(&self.options.extensions))?;
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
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

    fn with_extensions(ext_json: &str) -> String {
        let prefix = ANYONE.strip_suffix('}').unwrap_or(ANYONE);
        format!(r#"{prefix},"extensions":{ext_json}}}"#)
    }

    fn eval() -> PrfEval {
        PrfEval {
            first: vec![1],
            second: None,
        }
    }

    #[test]
    fn each_extension_input_is_written_in_request_options() {
        assert_eq!(
            written(AuthenticationExtensions::default()),
            Some(Ok(ANYONE.to_string()))
        );
        assert_eq!(
            written(AuthenticationExtensions {
                app_id: Some(AppId("https://example.org/app-id.json".to_string())),
                ..AuthenticationExtensions::default()
            }),
            Some(Ok(with_extensions(
                r#"{"appid":"https://example.org/app-id.json"}"#
            )))
        );
        assert_eq!(
            written(AuthenticationExtensions {
                prf: Some(eval()),
                ..AuthenticationExtensions::default()
            }),
            Some(Ok(with_extensions(r#"{"prf":{"eval":{"first":"AQ"}}}"#)))
        );
        let by_credential = CredentialId::from_bytes(b"c").ok().and_then(|id| {
            written(AuthenticationExtensions {
                prf_by_credential: vec![(id, eval())],
                ..AuthenticationExtensions::default()
            })
        });
        assert_eq!(
            by_credential,
            Some(Ok(with_extensions(
                r#"{"prf":{"evalByCredential":{"Yw":{"first":"AQ"}}}}"#
            )))
        );
        assert_eq!(
            written(AuthenticationExtensions {
                large_blob: Some(LargeBlobOp::Read),
                ..AuthenticationExtensions::default()
            }),
            Some(Ok(with_extensions(r#"{"largeBlob":{"read":true}}"#)))
        );
        assert_eq!(
            written(AuthenticationExtensions {
                large_blob: Some(LargeBlobOp::Write(b"blob".to_vec())),
                ..AuthenticationExtensions::default()
            }),
            Some(Ok(with_extensions(r#"{"largeBlob":{"write":"YmxvYg"}}"#)))
        );
    }
}
