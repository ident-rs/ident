use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use serde::ser::{SerializeMap as _, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;

use crate::json::{object, scan};
use crate::jwk::decode::{Key, parse_filtered};
use crate::jwk::thumbprint::members;
use crate::{Error, ErrorKind, Jwk, Kid, MAX_JWKS_KEYS, SecretJwk};

pub struct JwkSet {
    pub(crate) keys: Vec<Member>,
}

pub(crate) enum Member {
    Public(Jwk),
    Secret(SecretJwk),
}

#[non_exhaustive]
#[derive(Clone, Copy)]
pub enum JwkEntry<'a> {
    Public(&'a Jwk),
    Secret(&'a SecretJwk),
}

impl Member {
    fn kid(&self) -> Option<&Kid> {
        match self {
            Self::Public(key) => key.kid(),
            Self::Secret(key) => key.kid(),
        }
    }

    const fn entry(&self) -> JwkEntry<'_> {
        match self {
            Self::Public(key) => JwkEntry::Public(key),
            Self::Secret(key) => JwkEntry::Secret(key),
        }
    }
}

fn distinct<'a>(kids: impl Iterator<Item = &'a Kid>) -> Result<(), Error> {
    let mut seen = BTreeSet::new();
    if kids.into_iter().all(|kid| seen.insert(kid)) {
        Ok(())
    } else {
        Err(ErrorKind::DuplicateMember.into())
    }
}

#[derive(Deserialize)]
struct Document<'a> {
    #[serde(borrow)]
    keys: Vec<&'a RawValue>,
}

impl JwkSet {
    /// Decodes a set of our own; one that was fetched goes through [`Self::decode_public`].
    pub fn decode(json: &[u8]) -> Result<Self, Error> {
        Self::read(json, false)
    }

    pub fn decode_public(json: &[u8]) -> Result<Self, Error> {
        Self::read(json, true)
    }

    fn read(json: &[u8], public_only: bool) -> Result<Self, Error> {
        scan(json)?;
        let document: Document<'_> = object(json).map_err(|_| ErrorKind::Malformed)?;
        let mut keys = Vec::new();
        for raw in document.keys {
            if !raw.get().starts_with('{') {
                return Err(ErrorKind::Malformed.into());
            }
            match parse_filtered(raw.get().as_bytes(), public_only) {
                Ok(Some((meta, Key::Public(material)))) => {
                    keys.push(Member::Public(Jwk { meta, material }));
                }
                Ok(Some((meta, Key::Private(material)))) => {
                    keys.push(Member::Secret(SecretJwk { meta, material }));
                }
                Ok(None) | Err(_) => {}
            }
            if keys.len() > MAX_JWKS_KEYS {
                return Err(ErrorKind::TooLarge.into());
            }
        }
        let mut seen = BTreeSet::new();
        let shared: BTreeSet<Kid> = keys
            .iter()
            .filter_map(Member::kid)
            .filter(|kid| !seen.insert(*kid))
            .cloned()
            .collect();
        keys.retain(|key| key.kid().is_none_or(|kid| !shared.contains(kid)));
        Ok(Self { keys })
    }

    pub fn new(keys: Vec<Jwk>) -> Result<Self, Error> {
        if keys.len() > MAX_JWKS_KEYS {
            return Err(ErrorKind::TooLarge.into());
        }
        distinct(keys.iter().filter_map(Jwk::kid))?;
        Ok(Self {
            keys: keys.into_iter().map(Member::Public).collect(),
        })
    }

    pub fn find(&self, kid: &Kid) -> Option<JwkEntry<'_>> {
        self.keys
            .iter()
            .find(|key| key.kid() == Some(kid))
            .map(Member::entry)
    }

    pub fn entries(&self) -> impl ExactSizeIterator<Item = JwkEntry<'_>> {
        self.keys.iter().map(Member::entry)
    }
}

impl Serialize for Jwk {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (name, value) in members(&self.material) {
            map.serialize_entry(name, &value)?;
        }
        if let Some(kid) = &self.meta.kid {
            map.serialize_entry("kid", kid)?;
        }
        if let Some(alg) = self.meta.alg {
            map.serialize_entry("alg", alg)?;
        }
        if let Some(usage) = self.meta.use_name {
            map.serialize_entry("use", usage)?;
        }
        if !self.meta.ops.is_empty() {
            map.serialize_entry("key_ops", &self.meta.ops)?;
        }
        map.end()
    }
}

impl Serialize for JwkSet {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(1))?;
        let public = self.keys.iter().filter_map(|key| match key {
            Member::Public(key) => Some(key),
            Member::Secret(_) => None,
        });
        map.serialize_entry("keys", &public.collect::<Vec<_>>())?;
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use alloc::borrow::ToOwned as _;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;

    use super::JwkSet;
    use crate::{ErrorKind, JwkEntry, Kid, MAX_JWKS_KEYS};

    const K: &str = "hJtXIZ2uSN5kbQfbtTNWbpdmhkV8FJG-Onbc6mxCcYg";

    fn kids(text: &str) -> Result<Vec<String>, ErrorKind> {
        JwkSet::decode(text.as_bytes())
            .map(|set| {
                set.entries()
                    .filter_map(|entry| match entry {
                        JwkEntry::Public(key) => key.kid().map(|kid| kid.as_str().to_owned()),
                        JwkEntry::Secret(key) => key.kid().map(|kid| kid.as_str().to_owned()),
                    })
                    .collect()
            })
            .map_err(|e| e.kind())
    }

    fn set_text(text: &str) -> Result<usize, ErrorKind> {
        JwkSet::decode(text.as_bytes())
            .map(|s| s.entries().len())
            .map_err(|e| e.kind())
    }

    fn set(members: &[String]) -> Result<usize, ErrorKind> {
        let text = format!(r#"{{"keys":[{}]}}"#, members.join(","));
        JwkSet::decode(text.as_bytes())
            .map(|s| s.entries().len())
            .map_err(|e| e.kind())
    }

    fn oct(i: usize) -> String {
        format!(r#"{{"kty":"oct","kid":"k{i}","k":"{K}"}}"#)
    }

    #[test]
    fn a_key_with_a_null_member_is_skipped_and_an_array_is_no_object() {
        let nulled = oct_with("bad", r#""use":null"#);
        let text = format!(r#"{{"keys":[{nulled},{}]}}"#, oct(1));
        assert_eq!(kids(&text), Ok(vec!["k1".to_owned()]));
        assert_eq!(
            kids(&format!(r#"{{"keys":[{}]}}"#, oct(1))),
            Ok(vec!["k1".to_owned()])
        );
        let array = format!(r#"[[{}]]"#, oct(1));
        assert_eq!(kids(&array), Err(ErrorKind::Malformed));
    }

    fn oct_with(kid: &str, member: &str) -> String {
        format!(r#"{{"kty":"oct","kid":"{kid}","k":"{K}",{member}}}"#)
    }

    #[test]
    fn members_that_are_not_supported_keys_are_skipped() {
        let x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        let members = [
            oct(0),
            r#"{"kty":"RSA","kid":"weak","n":"AQAB","e":"AQAB"}"#.to_owned(),
            r#"{"kty":"other","kid":"unknown-kty"}"#.to_owned(),
            r#"{"kty":"EC","kid":"no-y","crv":"P-256"}"#.to_owned(),
            r#"{"kty":"EC","kid":"short-coordinates","crv":"P-256","x":"AQ","y":"AQ"}"#.to_owned(),
            format!(r#"{{"kty":"OKP","kid":"x25519","crv":"X25519","x":"{x}"}}"#),
            oct_with("unknown-use", r#""use":"other""#),
            oct_with("unknown-op", r#""key_ops":["other"]"#),
            oct_with("repeated-op", r#""key_ops":["sign","sign"]"#),
            oct_with("disagree", r#""use":"enc","key_ops":["verify"]"#),
            oct_with("bad-alg", r#""alg":"none""#),
            r#"{"kty":"oct","kid":"bad-k","k":"!"}"#.to_owned(),
            format!(r#"{{"kty":"OKP","kid":"okp","crv":"Ed25519","x":"{x}"}}"#),
        ];
        let text = format!(r#"{{"keys":[{}]}}"#, members.join(","));
        assert_eq!(kids(&text), Ok(vec!["k0".to_owned(), "okp".to_owned()]));
        assert_eq!(set(&[]), Ok(0));
    }

    #[test]
    fn encryption_keys_are_members() {
        let enc = [
            oct_with("use-enc", r#""use":"enc""#),
            oct_with("wraps", r#""key_ops":["wrapKey","unwrapKey"]"#),
            oct_with("derives", r#""key_ops":["deriveKey","deriveBits"]"#),
            oct_with("encrypts", r#""key_ops":["encrypt","decrypt"]"#),
            oct_with("kw", r#""alg":"A128KW""#),
            oct_with("oaep", r#""alg":"RSA-OAEP-256","use":"enc""#),
            oct_with("content", r#""alg":"A256GCM""#),
            oct_with("agrees", r#""alg":"ECDH-ES+A256KW""#),
        ];
        let names = [
            "use-enc", "wraps", "derives", "encrypts", "kw", "oaep", "content", "agrees",
        ];
        let mut members = vec![oct(0)];
        members.extend(enc.iter().cloned());
        let text = format!(r#"{{"keys":[{}]}}"#, members.join(","));
        let mut want = vec!["k0".to_owned()];
        want.extend(names.iter().map(|name| (*name).to_owned()));
        assert_eq!(kids(&text), Ok(want));
        let found = JwkSet::decode(text.as_bytes()).ok().and_then(|set| {
            let kid = Kid::new("oaep").ok()?;
            Some(matches!(set.find(&kid), Some(JwkEntry::Secret(_))))
        });
        assert_eq!(found, Some(true));

        let shared = [oct(0), oct_with("k0", r#""use":"enc""#), oct(1)];
        let text = format!(r#"{{"keys":[{}]}}"#, shared.join(","));
        assert_eq!(kids(&text), Ok(vec!["k1".to_owned()]));

        let full: Vec<String> = (0..MAX_JWKS_KEYS)
            .map(|i| oct_with(&format!("e{i}"), r#""use":"enc""#))
            .collect();
        assert_eq!(set(&full), Ok(MAX_JWKS_KEYS));
        let mut over = full;
        over.push(oct(0));
        assert_eq!(set(&over), Err(ErrorKind::TooLarge));

        let x = "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo";
        let public = format!(
            r#"{{"kty":"OKP","crv":"Ed25519","x":"{x}","kid":"p","alg":"ECDH-ES","use":"enc","key_ops":["deriveBits"]}}"#
        );
        let text = format!(r#"{{"keys":[{public}]}}"#);
        let written = JwkSet::decode(text.as_bytes())
            .ok()
            .and_then(|set| serde_json::to_string(&set).ok());
        assert_eq!(written, Some(text));
    }

    #[test]
    fn a_set_malformed_as_a_whole_is_refused() {
        let refused = |text: &str| kids(text).err();
        assert_eq!(refused(r#"{"kids":[]}"#), Some(ErrorKind::Malformed));
        assert_eq!(refused(r#"{"keys":{}}"#), Some(ErrorKind::Malformed));
        assert_eq!(refused(r#"[]"#), Some(ErrorKind::Malformed));
        for member in ["1", "null", r#""oct""#, "[]", "true"] {
            let text = format!(r#"{{"keys":[{},{member}]}}"#, oct(0));
            assert_eq!(refused(&text), Some(ErrorKind::Malformed), "{member}");
        }
        let named_twice = r#"{"keys":[{"kty":"oct","kty":"oct"}]}"#;
        assert_eq!(refused(named_twice), Some(ErrorKind::DuplicateMember));
        let skipped = format!(r#"{{"keys":[{0},{0}]}}"#, r#"{"kty":"other","kid":"k0"}"#);
        assert_eq!(kids(&skipped), Ok(Vec::new()));
    }

    #[test]
    fn members_that_share_a_kid_are_all_skipped() {
        let text = format!(
            r#"{{"keys":[{},{},{},{}]}}"#,
            oct(0),
            oct(1),
            oct(0),
            oct(0)
        );
        assert_eq!(kids(&text), Ok(vec!["k1".to_owned()]));
        let all = format!(r#"{{"keys":[{0},{0}]}}"#, oct(0));
        assert_eq!(kids(&all), Ok(Vec::new()));
        let typed = format!(
            r#"{{"keys":[{},{{"kty":"oct","kid":5,"k":"{K}"}}]}}"#,
            oct(0)
        );
        assert_eq!(set_text(&typed), Ok(1));
        let other = r#"{"kty":"other","kid":"k0"}"#;
        let text = format!(r#"{{"keys":[{other},{},{}]}}"#, oct(0), oct(1));
        assert_eq!(kids(&text), Ok(vec!["k0".to_owned(), "k1".to_owned()]));
        let public = r#"{"kty":"OKP","kid":"k0","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#;
        let text = format!(r#"{{"keys":[{},{public}]}}"#, oct(0));
        let remote = JwkSet::decode_public(text.as_bytes()).map(|s| s.entries().len());
        assert_eq!(remote.map_err(|e| e.kind()), Ok(1));
    }

    #[test]
    fn find_is_some_for_a_kid_the_set_holds_and_none_otherwise() {
        let text = format!(r#"{{"keys":[{},{}]}}"#, oct(0), oct(1));
        let set = JwkSet::decode(text.as_bytes()).ok();
        let find = |kid: &str| {
            let kid = Kid::new(kid).ok()?;
            match set.as_ref()?.find(&kid)? {
                JwkEntry::Secret(key) => key.kid().map(|kid| kid.as_str().to_owned()),
                _ => None,
            }
        };
        assert_eq!(find("k1"), Some("k1".to_owned()));
        assert_eq!(find("k2"), None);
        assert_eq!(find("K1"), None);
    }

    #[test]
    fn remote_sets_keep_asymmetric_public_keys_only() {
        let private = r#"{"kty":"OKP","crv":"Ed25519","kid":"p","d":"nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#.to_owned();
        let public = r#"{"kty":"OKP","crv":"Ed25519","kid":"q","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}"#.to_owned();
        let text = format!(r#"{{"keys":[{},{},{}]}}"#, oct(0), private, public);
        let kept = |decode: fn(&[u8]) -> Result<JwkSet, crate::Error>| {
            decode(text.as_bytes()).map(|s| s.entries().len()).ok()
        };
        assert_eq!(kept(JwkSet::decode), Some(3));
        assert_eq!(kept(JwkSet::decode_public), Some(1));
        let many: Vec<String> = (0..=MAX_JWKS_KEYS).map(oct).collect();
        let text = format!(r#"{{"keys":[{}]}}"#, many.join(","));
        assert_eq!(
            JwkSet::decode_public(text.as_bytes())
                .map(|s| s.entries().len())
                .ok(),
            Some(0)
        );
    }

    #[test]
    fn key_count_is_refused_before_later_members_are_read() {
        let mut keys: Vec<String> = (0..=MAX_JWKS_KEYS).map(oct).collect();
        keys.push("1".to_owned());
        assert_eq!(set(&keys), Err(ErrorKind::TooLarge));
    }
}
