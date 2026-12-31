use crate::error::{Error, ErrorKind};
use crate::profile::{self, Group};

pub const MAX_CLIENT_GROUPS: usize = 32;

pub const MAX_ROLES: usize = 8;

pub const MAX_ROLE_CLAIM: usize = 128;

pub const MAX_ROLE: usize = 64;

// A name added to either list makes the row of a client that uses it unreadable,
// and nobody enters that client until it is registered again.

/// RFC 7519 4.1, OpenID Connect Core 2, 5.1 and 5.6.2, Back-Channel Logout 2.4, RFC 7662 2.2, RFC 7800 3.1, RFC 8485 3.1,
/// RFC 8693 4, RFC 9068 2.2, RFC 9493 4 and OpenID Connect for Identity Assurance.
const RESERVED: [&str; 52] = [
    "iss",
    "sub",
    "aud",
    "exp",
    "nbf",
    "iat",
    "jti",
    "auth_time",
    "nonce",
    "acr",
    "amr",
    "azp",
    "at_hash",
    "c_hash",
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "preferred_username",
    "profile",
    "picture",
    "website",
    "email",
    "email_verified",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
    "_claim_names",
    "_claim_sources",
    "sub_jwk",
    "events",
    "sid",
    "cnf",
    "act",
    "may_act",
    "scope",
    "client_id",
    "groups",
    "entitlements",
    "active",
    "username",
    "token_type",
    "vot",
    "vtm",
    "sub_id",
    "verified_claims",
];

/// Where applications look for who a person is: a role there would be read as an account.
const LOOKED_FOR: [&str; 16] = [
    "id",
    "uid",
    "oid",
    "upn",
    "user",
    "user_id",
    "login",
    "unique_name",
    "display_name",
    "full_name",
    "mail",
    "emails",
    "email_address",
    "verified_email",
    "scp",
    "error",
];

fn taken(name: &str) -> bool {
    let plain = |name: &str| -> String {
        name.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_lowercase())
            .collect()
    };
    let name = plain(name);
    name.is_empty()
        || RESERVED
            .iter()
            .chain(&LOOKED_FOR)
            .any(|other| plain(other) == name)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admission(Who);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Who {
    Nobody,
    Groups(Vec<Group>),
    Everybody,
}

impl Admission {
    pub const NOBODY: Self = Self(Who::Nobody);

    pub const EVERYBODY: Self = Self(Who::Everybody);

    pub fn groups(groups: Vec<Group>) -> Result<Self, Error> {
        if groups.is_empty() {
            return Err(Error::new(ErrorKind::Missing));
        }
        profile::sorted(groups, MAX_CLIENT_GROUPS).map(|groups| Self(Who::Groups(groups)))
    }

    /// None for `NOBODY` and for `EVERYBODY` alike.
    pub fn named(&self) -> &[Group] {
        match &self.0 {
            Who::Groups(groups) => groups,
            Who::Nobody | Who::Everybody => &[],
        }
    }

    pub(crate) fn admits(&self, groups: &[Group]) -> bool {
        match &self.0 {
            Who::Nobody => false,
            Who::Groups(named) => named.iter().any(|named| groups.contains(named)),
            Who::Everybody => true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleClaim {
    name: String,
    roles: Vec<(Group, String)>,
}

impl RoleClaim {
    /// A person has the value of the first of `roles` whose group they are in.
    pub fn new(name: &str, roles: Vec<(Group, String)>) -> Result<Self, Error> {
        let name = profile::visible(name, MAX_ROLE_CLAIM)?;
        if taken(&name) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        if roles.is_empty() {
            return Err(Error::new(ErrorKind::Missing));
        }
        if roles.len() > MAX_ROLES || roles.iter().any(|(_, value)| value.len() > MAX_ROLE) {
            return Err(Error::new(ErrorKind::TooLarge));
        }
        if roles
            .iter()
            .any(|(_, value)| value.is_empty() || value.chars().any(char::is_control))
        {
            return Err(Error::new(ErrorKind::Malformed));
        }
        profile::sorted(
            roles.iter().map(|(group, _)| group.clone()).collect(),
            MAX_ROLES,
        )?;
        Ok(Self { name, roles })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn roles(&self) -> &[(Group, String)] {
        &self.roles
    }

    pub(crate) fn value(&self, groups: &[Group]) -> Option<&str> {
        self.roles
            .iter()
            .find(|(group, _)| groups.contains(group))
            .map(|(_, value)| value.as_str())
    }
}
