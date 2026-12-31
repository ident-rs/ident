use ident_base::b64url_encode;
use serde::ser::{Serialize, SerializeMap, Serializer};

use super::{RelatedOrigins, Signal, SignalOptions};
use crate::policy::Origin;
use crate::record::CredentialId;

struct Id<'a>(&'a CredentialId);

struct Accepted<'a>(&'a [CredentialId]);

struct Origins<'a>(&'a [Origin]);

impl Serialize for Id<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(b64url_encode(self.0.as_bytes()).as_str())
    }
}

impl Serialize for Accepted<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(Id))
    }
}

impl Serialize for Origins<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(Origin::as_str))
    }
}

impl Serialize for RelatedOrigins {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("origins", &Origins(self.as_slice()))?;
        map.end()
    }
}

impl Serialize for SignalOptions {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("rpId", self.rp_id.as_str())?;
        match &self.signal {
            Signal::UnknownCredential(id) => map.serialize_entry("credentialId", &Id(id))?,
            Signal::AllAcceptedCredentials(user, accepted) => {
                map.serialize_entry("userId", b64url_encode(user.as_bytes()).as_str())?;
                map.serialize_entry("allAcceptedCredentialIds", &Accepted(accepted))?;
            }
            Signal::CurrentUserDetails(user) => {
                map.serialize_entry("userId", b64url_encode(user.handle.as_bytes()).as_str())?;
                map.serialize_entry("name", user.name.as_str())?;
                map.serialize_entry("displayName", user.display_name.as_str())?;
            }
        }
        map.end()
    }
}
