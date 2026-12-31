use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::admission::RoleClaim;
use crate::names::Scopes;
use crate::profile::{Group, Profile};

const PROFILE: &str = "profile";
const EMAIL: &str = "email";
const GROUPS: &str = "groups";

#[cfg_attr(test, derive(Default))]
#[derive(Serialize, Deserialize)]
pub(crate) struct ScopeClaims {
    #[serde(skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    preferred_username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    email_verified: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    groups: Option<Vec<String>>,
    #[serde(flatten)]
    role: BTreeMap<String, String>,
}

impl ScopeClaims {
    pub(crate) fn of(scopes: &Scopes, profile: &Profile, role: Option<&RoleClaim>) -> Self {
        let held = |scope: &str| scopes.has(scope);
        let text = |group: &Group| group.as_str().to_owned();
        Self {
            name: held(PROFILE).then(|| profile.name().as_str().to_owned()),
            preferred_username: held(PROFILE).then(|| profile.username().as_str().to_owned()),
            email: held(EMAIL).then(|| profile.email().as_str().to_owned()),
            email_verified: held(EMAIL).then(|| profile.email_verified()),
            groups: held(GROUPS).then(|| profile.groups().iter().map(text).collect()),
            role: role
                .and_then(|role| Some((role.name(), role.value(profile.groups())?)))
                .map(|(name, value)| (name.to_owned(), value.to_owned()))
                .into_iter()
                .collect(),
        }
    }
}
