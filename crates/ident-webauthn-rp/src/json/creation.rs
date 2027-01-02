use serde::ser::{Serialize, SerializeMap, Serializer};

use super::layout;
use super::request::{Descriptor, Hints, PrfValues};
use crate::cose::CoseAlgorithm;
use crate::extensions::{LargeBlobRequest, PrfRequest, RegistrationExtensions};
use crate::options::{CreationOptions, CredentialDescriptor, RegistrationOptions, UserEntity};
use crate::trust::Format;

struct Party<'a>(&'a CreationOptions);

struct User<'a>(&'a UserEntity);

struct Parameter(CoseAlgorithm);

struct Parameters<'a>(&'a [CoseAlgorithm]);

struct Excluded<'a>(&'a [CredentialDescriptor]);

struct Selection<'a>(&'a RegistrationOptions);

struct Formats<'a>(&'a [Format]);

struct RegPrf<'a>(&'a PrfRequest);

struct RegLargeBlob(LargeBlobRequest);

struct RegExtensions<'a>(&'a RegistrationExtensions);

impl Serialize for Party<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("id", self.0.rp_id.as_str())?;
        map.serialize_entry("name", self.0.rp_name.as_str())?;
        map.end()
    }
}

impl Serialize for User<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry(
            "id",
            ident_base::b64url_encode(self.0.handle.as_bytes()).as_str(),
        )?;
        map.serialize_entry("name", self.0.name.as_str())?;
        map.serialize_entry("displayName", self.0.display_name.as_str())?;
        map.end()
    }
}

impl Serialize for Parameter {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("type", "public-key")?;
        map.serialize_entry("alg", &layout::algorithm(self.0))?;
        map.end()
    }
}

impl Serialize for Parameters<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().copied().map(Parameter))
    }
}

impl Serialize for Excluded<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(Descriptor))
    }
}

impl Serialize for Selection<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let Some(attachment) = self.0.attachment {
            map.serialize_entry("authenticatorAttachment", layout::attachment(attachment))?;
        }
        map.serialize_entry("residentKey", layout::resident_key(self.0.resident_key))?;
        map.serialize_entry(
            "requireResidentKey",
            &layout::must_reside(self.0.resident_key),
        )?;
        map.serialize_entry(
            "userVerification",
            layout::requirement(self.0.user_verification),
        )?;
        map.end()
    }
}

impl Serialize for Formats<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(|format| layout::format(*format)))
    }
}

impl Serialize for RegPrf<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let PrfRequest::Eval(eval) = self.0 {
            map.serialize_entry("eval", &PrfValues(eval))?;
        }
        map.end()
    }
}

impl Serialize for RegLargeBlob {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        let support = match self.0 {
            LargeBlobRequest::Required => "required",
            LargeBlobRequest::Preferred => "preferred",
        };
        map.serialize_entry("support", support)?;
        map.end()
    }
}

impl Serialize for RegExtensions<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if self.0.cred_props {
            map.serialize_entry("credProps", &true)?;
        }
        if let Some(app_id) = &self.0.app_id_exclude {
            map.serialize_entry("appidExclude", app_id.as_str())?;
        }
        if let Some(prf) = &self.0.prf {
            map.serialize_entry("prf", &RegPrf(prf))?;
        }
        if let Some(large_blob) = self.0.large_blob {
            map.serialize_entry("largeBlob", &RegLargeBlob(large_blob))?;
        }
        map.end()
    }
}

impl Serialize for CreationOptions {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("rp", &Party(self))?;
        map.serialize_entry("user", &User(&self.user))?;
        map.serialize_entry(
            "challenge",
            ident_base::b64url_encode(&self.challenge).as_str(),
        )?;
        map.serialize_entry("pubKeyCredParams", &Parameters(self.options.offered()))?;
        map.serialize_entry("timeout", &layout::millis(self.options.timeout.secs()))?;
        map.serialize_entry("excludeCredentials", &Excluded(&self.exclude))?;
        map.serialize_entry("authenticatorSelection", &Selection(&self.options))?;
        if layout::listed(self.options.hints.len()) {
            map.serialize_entry("hints", &Hints(&self.options.hints))?;
        }
        map.serialize_entry("attestation", layout::conveyance(self.options.conveyance))?;
        if layout::listed(self.options.formats.len()) {
            map.serialize_entry("attestationFormats", &Formats(&self.options.formats))?;
        }
        if self.options.extensions != RegistrationExtensions::default() {
            map.serialize_entry("extensions", &RegExtensions(&self.options.extensions))?;
        }
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::{String, ToString};
    use alloc::vec;

    use crate::error::Error;
    use crate::extensions::{AppId, LargeBlobRequest, PrfEval, PrfRequest, RegistrationExtensions};
    use crate::options::{
        CreationOptions, DisplayName, RegistrationOptions, Requirement, ResidentKey, Timeout,
        UserEntity, UserHandle, UserName,
    };
    use crate::policy::RpId;

    const PLAIN: &str = r#"{"rp":{"id":"example.org","name":"Example"},"user":{"id":"AQ","name":"ada","displayName":"Ada"},"challenge":"CQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQk","pubKeyCredParams":[{"type":"public-key","alg":-7}],"timeout":60000,"excludeCredentials":[],"authenticatorSelection":{"residentKey":"required","requireResidentKey":true,"userVerification":"required"},"attestation":"none"}"#;

    fn written(extensions: RegistrationExtensions) -> Result<Result<String, String>, Error> {
        let mut options = RegistrationOptions::new(
            Requirement::Required,
            ResidentKey::Required,
            Timeout::from_secs(60)?,
        );
        options.extensions = extensions;
        let creation = CreationOptions {
            challenge: [9; 32],
            rp_id: RpId::parse("example.org")?,
            rp_name: DisplayName::parse("Example")?,
            user: UserEntity::new(
                UserHandle::from_stored(&[1])?,
                UserName::parse("ada")?,
                DisplayName::parse("Ada")?,
            ),
            exclude: vec![],
            options,
        };
        Ok(serde_json::to_string(&creation).map_err(|e| e.to_string()))
    }

    fn with_extensions(ext_json: &str) -> String {
        let prefix = PLAIN.strip_suffix('}').unwrap_or(PLAIN);
        format!(r#"{prefix},"extensions":{ext_json}}}"#)
    }

    #[test]
    fn each_extension_input_is_written_in_creation_options() -> Result<(), Error> {
        assert_eq!(
            written(RegistrationExtensions::default())?,
            Ok(PLAIN.to_string())
        );
        let cases = [
            (
                RegistrationExtensions {
                    cred_props: true,
                    ..RegistrationExtensions::default()
                },
                r#"{"credProps":true}"#,
            ),
            (
                RegistrationExtensions {
                    prf: Some(PrfRequest::Enable),
                    ..RegistrationExtensions::default()
                },
                r#"{"prf":{}}"#,
            ),
            (
                RegistrationExtensions {
                    prf: Some(PrfRequest::Eval(
                        PrfEval::new(b"salt one")?.with_second(b"salt two")?,
                    )),
                    ..RegistrationExtensions::default()
                },
                r#"{"prf":{"eval":{"first":"c2FsdCBvbmU","second":"c2FsdCB0d28"}}}"#,
            ),
            (
                RegistrationExtensions {
                    large_blob: Some(LargeBlobRequest::Preferred),
                    ..RegistrationExtensions::default()
                },
                r#"{"largeBlob":{"support":"preferred"}}"#,
            ),
            (
                RegistrationExtensions {
                    large_blob: Some(LargeBlobRequest::Required),
                    ..RegistrationExtensions::default()
                },
                r#"{"largeBlob":{"support":"required"}}"#,
            ),
            (
                RegistrationExtensions {
                    app_id_exclude: Some(AppId::parse("https://example.org/app-id.json")?),
                    ..RegistrationExtensions::default()
                },
                r#"{"appidExclude":"https://example.org/app-id.json"}"#,
            ),
        ];
        for (extensions, expected) in cases {
            assert_eq!(written(extensions)?, Ok(with_extensions(expected)));
        }
        Ok(())
    }
}
