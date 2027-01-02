use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::marker::PhantomData;

use ident_accounts::{AccountId, Regroup};
use ident_base::{Codec, Digest, Effect, Entropy, Row, SecretBytes, Slot, UnixTime, Version};
use ident_jose::Jwk;
use ident_oidc_provider::{
    Admission, Amr, BackchannelLogout, Client, ClientId, ClientKeys, ConsentPolicy, DeviceGrant,
    Group, Incarnation, IssuerUrl, Key, KeyPurpose, MachineRegistration, Name, Pkce, Provider,
    Record, RedirectUri, Refresh, Registration, Resource, ResourceGrant, ResourceId, RoleClaim,
    Scopes, SecretMethod, TokenAlg, register,
};
use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;

use crate::applications;
use crate::groups::{Use, turned};
use crate::listed::{Held, Mend, held, mend};
use crate::services::{Answer, is_id};
use crate::{Counter, Object, ProviderKey, Ring, Shell, rpc};

pub const MAX_LIST_BYTES: usize = 65_536;

pub const MAX_LISTED: usize = 24;

const ATTEMPTS: u8 = 3;

const ROW_FORMAT: u8 = 0x01;

const KEY: usize = 33;

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClientsError {
    TooLarge,
    Malformed,
    Client(usize, EntryRefusal),
    Machine(usize, EntryRefusal),
    Resource(usize, EntryRefusal),
}

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryError {
    Value,
    Account,
    Duplicate,
    Secret,
    Public,
    Grant,
    Https,
    NotBuilt,
    Everybody,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EntryRefusal {
    pub member: &'static str,
    pub why: EntryError,
}

pub(crate) const fn at(member: &'static str) -> impl Fn(EntryError) -> EntryRefusal {
    move |why| EntryRefusal { member, why }
}

pub(crate) const CLIENT_ID: &str = "client_id";
pub(crate) const SECRET: &str = "client_secret_sha256";
pub(crate) const ALG: &str = "id_token_signed_response_alg";
pub(crate) const METHOD: &str = "token_endpoint_auth_method";
const REDIRECTS: &str = "redirect_uris";
const AFTER: &str = "post_logout_redirect_uris";
const RESOURCES: &str = "resources";
const RESOURCE: &str = "resource";
const JWKS: &str = "jwks";
const LOGOUT: &str = "backchannel_logout_uri";
const ROLES: &str = "role_claim";
pub(crate) const DEVICES: &str = "device_grant";
const SERVICE: &str = "service";

const PASSKEY_ONLY: &str = "passkey_only";

const EVERYBODY: &str = "everybody";

pub(crate) const REQUIRED: [&str; 4] = [CLIENT_ID, REDIRECTS, METHOD, ALG];

pub(crate) const MEMBERS: [&str; 18] = [
    CLIENT_ID,
    REDIRECTS,
    AFTER,
    METHOD,
    SECRET,
    ALG,
    "pkce_optional",
    "preauthorized",
    "refresh",
    "groups",
    RESOURCES,
    "client_name",
    LOGOUT,
    "backchannel_logout_session_required",
    ROLES,
    DEVICES,
    SERVICE,
    PASSKEY_ONLY,
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct List {
    #[serde(deserialize_with = "entries")]
    clients: Vec<Entry>,
    #[serde(default, deserialize_with = "entries")]
    machines: Vec<ListedMachine>,
    #[serde(default, deserialize_with = "entries")]
    resources: Vec<ListedResource>,
}

/// Validates an `apps.json` document against `issuer` using the host's own parser.
pub fn validate_clients(text: &str, issuer: &str) -> Result<(), ClientsError> {
    let issuer = IssuerUrl::parse(issuer).map_err(|_| ClientsError::Malformed)?;
    Clients::read(text, &issuer).map(|_| ())
}

/// What is wrong with the form of a list, without a value of it.
pub fn misread(text: &str) -> Option<String> {
    let error = serde_json::from_str::<Members<List>>(text).err()?;
    let said = error.to_string();
    let named = ["unknown field", "missing field", "duplicate field"]
        .iter()
        .any(|start| said.starts_with(start));
    let what = if named {
        said.split(" at line ").next().unwrap_or_default()
    } else {
        "a value that is not of the kind its member takes"
    };
    let (line, column) = (error.line(), error.column());
    Some(format!("{what}, at line {line} column {column}"))
}

/// An application could once be open to everybody. The word is still read, so that it can be
/// refused by its name, and lets nobody in.
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub(crate) enum Picked {
    Groups(Vec<String>),
    Open(Everybody),
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "String", into = "&'static str")]
pub(crate) struct Everybody;

impl TryFrom<String> for Everybody {
    type Error = &'static str;

    fn try_from(word: String) -> Result<Self, Self::Error> {
        if word == EVERYBODY {
            Ok(Self)
        } else {
            Err("no list of groups")
        }
    }
}

impl From<Everybody> for &'static str {
    fn from(_: Everybody) -> Self {
        EVERYBODY
    }
}

impl Default for Picked {
    fn default() -> Self {
        Self::Groups(Vec::new())
    }
}

impl Picked {
    fn admission(&self) -> Result<Admission, EntryError> {
        match self {
            Self::Groups(names) if names.is_empty() => Ok(Admission::NOBODY),
            Self::Groups(names) => value(Admission::groups(groups(names)?)),
            Self::Open(_) => Err(EntryError::Everybody),
        }
    }

    pub(crate) fn enters(&self) -> &'static str {
        if self.names().is_empty() {
            "nobody"
        } else {
            "groups"
        }
    }

    fn names(&self) -> &[String] {
        match self {
            Self::Groups(names) => names,
            Self::Open(_) => &[],
        }
    }

    pub(crate) const fn is_open(&self) -> bool {
        matches!(self, Self::Open(_))
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Entry {
    pub(crate) client_id: String,
    redirect_uris: Vec<String>,
    #[serde(default)]
    post_logout_redirect_uris: Vec<String>,
    token_endpoint_auth_method: Method,
    #[serde(default, deserialize_with = "given", skip_serializing)]
    pub(crate) client_secret_sha256: Option<String>,
    id_token_signed_response_alg: String,
    #[serde(default)]
    pkce_optional: bool,
    #[serde(default)]
    preauthorized: bool,
    #[serde(default)]
    refresh: bool,
    #[serde(default)]
    pub(crate) groups: Picked,
    #[serde(default, deserialize_with = "entries")]
    resources: Vec<Granted>,
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    client_name: Option<String>,
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    backchannel_logout_uri: Option<String>,
    #[serde(default)]
    backchannel_logout_session_required: bool,
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    role_claim: Option<Members<ListedRoles>>,
    #[serde(default)]
    pub(crate) device_grant: bool,
    #[serde(
        default,
        deserialize_with = "given",
        skip_serializing_if = "Option::is_none"
    )]
    service: Option<String>,
    /// Written only when true, so that the row of any other application reads in 0.1.1 too.
    #[serde(default, deserialize_with = "given", skip_serializing_if = "is_off")]
    passkey_only: Option<bool>,
}

impl Entry {
    pub(crate) fn used(&self) -> Use {
        Use {
            id: id_digest(&self.client_id).to_b64url(),
            name: self.client_name.as_ref().unwrap_or(&self.client_id).clone(),
            groups: self.groups.names().to_vec(),
            roles: self.role_groups(),
        }
    }

    fn role_groups(&self) -> Vec<String> {
        let roles = self.role_claim.iter().flat_map(|claim| &claim.0.roles);
        roles.map(|role| role.group.clone()).collect()
    }

    /// Whether it named the group.
    pub(crate) fn regroup(&mut self, regroup: &Regroup) -> Answer<bool> {
        let groups = turned(self.groups.names(), regroup)?;
        let roles = turned(&self.role_groups(), regroup)?;
        let named = groups.is_some() || roles.is_some();
        if let Some(groups) = groups {
            self.groups = Picked::Groups(groups);
        }
        if roles.is_some()
            && let Some(Members(claim)) = &mut self.role_claim
        {
            let from = regroup.from().as_str();
            match regroup.to() {
                Some(to) => {
                    let held = claim.roles.iter_mut().filter(|role| role.group == from);
                    held.for_each(|role| role.group = to.as_str().to_owned());
                }
                None => claim.roles.retain(|role| role.group != from),
            }
            if claim.roles.is_empty() {
                self.role_claim = None;
            }
        }
        Ok(named)
    }
}

impl fmt::Debug for Entry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Entry").field(&self.client_id).finish()
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ListedRoles {
    name: String,
    #[serde(deserialize_with = "entries")]
    roles: Vec<ListedRole>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ListedRole {
    group: String,
    value: String,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(try_from = "String", into = "&'static str")]
enum Method {
    None,
    Basic,
    Post,
}

impl TryFrom<String> for Method {
    type Error = &'static str;

    fn try_from(name: String) -> Result<Self, Self::Error> {
        match name.as_str() {
            "none" => Ok(Self::None),
            "client_secret_basic" => Ok(Self::Basic),
            "client_secret_post" => Ok(Self::Post),
            _ => Err("no method of the list"),
        }
    }
}

impl Method {
    fn all() -> impl Iterator<Item = Self> {
        core::iter::successors(Some(Self::None), |method| match method {
            Self::None => Some(Self::Basic),
            Self::Basic => Some(Self::Post),
            Self::Post => None,
        })
    }

    const fn secret(self) -> Option<SecretMethod> {
        match self {
            Self::None => None,
            Self::Basic => Some(SecretMethod::Basic),
            Self::Post => Some(SecretMethod::Post),
        }
    }
}

impl From<Method> for &'static str {
    fn from(method: Method) -> Self {
        match method {
            Method::None => "none",
            Method::Basic => "client_secret_basic",
            Method::Post => "client_secret_post",
        }
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Granted {
    resource: String,
    scope: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedMachine {
    client_id: String,
    jwks: Members<ListedKeys>,
    #[serde(deserialize_with = "entries")]
    resources: Vec<Granted>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedKeys {
    keys: Vec<Box<RawValue>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListedResource {
    resource: String,
    scope: String,
    access_token_signed_response_alg: String,
}

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Members<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Members<T> {
    fn deserialize<D: Deserializer<'de>>(from: D) -> Result<Self, D::Error> {
        struct ByName<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ByName<T> {
            type Value = Members<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an object")
            }

            fn visit_map<A: MapAccess<'de>>(self, members: A) -> Result<Members<T>, A::Error> {
                T::deserialize(MapAccessDeserializer::new(members)).map(Members)
            }
        }

        from.deserialize_map(ByName(PhantomData))
    }
}

impl<T: Serialize> Serialize for Members<T> {
    fn serialize<S: Serializer>(&self, to: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(to)
    }
}

fn entries<'de, T: Deserialize<'de>, D: Deserializer<'de>>(from: D) -> Result<Vec<T>, D::Error> {
    let entries = Vec::<Members<T>>::deserialize(from)?;
    Ok(entries.into_iter().map(|Members(entry)| entry).collect())
}

pub(crate) fn given<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    from: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(from).map(Some)
}

#[expect(clippy::ref_option, reason = "serde gives a reference")]
fn is_off(set: &Option<bool>) -> bool {
    *set != Some(true)
}

fn value<T, E>(read: Result<T, E>) -> Result<T, EntryError> {
    read.map_err(|_| EntryError::Value)
}

pub(crate) const ALGS: [TokenAlg; 3] = [TokenAlg::MlDsa65, TokenAlg::Es256, TokenAlg::Rs256];

fn alg(name: &str) -> Result<TokenAlg, EntryError> {
    ALGS.into_iter()
        .find(|alg| alg.name() == name)
        .ok_or(EntryError::Value)
}

fn secret(text: &str) -> Result<Digest, EntryError> {
    let digest = Digest::from_b64url(text).map_err(|_| EntryError::Secret)?;
    if digest.ct_eq(&SecretBytes::new(Vec::new()).digest()) {
        return Err(EntryError::Secret);
    }
    Ok(digest)
}

impl ListedResource {
    fn read(&self) -> Result<(Resource, Scopes, TokenAlg), EntryRefusal> {
        let id = value(ResourceId::parse(&self.resource)).map_err(at(RESOURCE))?;
        let scopes = value(Scopes::parse(&self.scope)).map_err(at("scope"))?;
        let alg = alg(&self.access_token_signed_response_alg)
            .map_err(at("access_token_signed_response_alg"))?;
        Ok((Resource::new(id, scopes.clone(), alg), scopes, alg))
    }
}

impl ListedMachine {
    fn read(&self, resources: &[(Resource, Scopes, TokenAlg)]) -> Result<Client, EntryRefusal> {
        let id = client_id(&self.client_id)?;
        let keys = self.jwks.0.keys.iter();
        let keys = keys.map(|key| value(Jwk::decode(key.get().as_bytes())));
        let keys = keys.collect::<Result<_, _>>().map_err(at(JWKS))?;
        let keys = value(ClientKeys::new(keys)).map_err(at(JWKS))?;
        let grants = granted(&self.resources, resources)?;
        if grants.is_empty() {
            return Err(at(RESOURCES)(EntryError::Value));
        }
        let registration = MachineRegistration::new(id, keys, grants);
        value(registration)
            .map(Client::machine)
            .map_err(at(RESOURCES))
    }
}

fn client_id(text: &str) -> Result<ClientId, EntryRefusal> {
    let id = value(ClientId::parse(text)).map_err(at(CLIENT_ID))?;
    match AccountId::parse(id.as_str()) {
        Ok(_) => Err(at(CLIENT_ID)(EntryError::Account)),
        Err(_) => Ok(id),
    }
}

fn granted(
    grants: &[Granted],
    resources: &[(Resource, Scopes, TokenAlg)],
) -> Result<Vec<ResourceGrant>, EntryRefusal> {
    let grant = |grant: &Granted| {
        let scopes = value(Scopes::parse(&grant.scope))?;
        let (resource, understood, _) = resources
            .iter()
            .find(|(resource, ..)| resource.id().as_str() == grant.resource)
            .ok_or(EntryError::Grant)?;
        if !scopes
            .iter()
            .all(|scope| understood.iter().any(|known| known == scope))
        {
            return Err(EntryError::Grant);
        }
        Ok(ResourceGrant::new(resource.id().clone(), scopes))
    };
    let grants = grants.iter().map(grant).collect::<Result<_, _>>();
    grants.map_err(at(RESOURCES))
}

impl Entry {
    pub(crate) fn client_name(&self) -> Option<&str> {
        self.client_name.as_deref()
    }

    pub(crate) const fn passkey_only(&self) -> Option<bool> {
        self.passkey_only
    }

    pub(crate) fn asks(&self) -> Result<Vec<(ClientId, Option<ResourceId>)>, EntryRefusal> {
        let client = value(ClientId::parse(&self.client_id)).map_err(at(CLIENT_ID))?;
        let mut asks = vec![(client.clone(), None)];
        for grant in &self.resources {
            let resource = value(ResourceId::parse(&grant.resource)).map_err(at(RESOURCES))?;
            asks.push((client.clone(), Some(resource)));
        }
        Ok(asks)
    }

    pub(crate) fn read(
        &self,
        resources: &[(Resource, Scopes, TokenAlg)],
        incarnation: Option<Incarnation>,
    ) -> Result<(Client, TokenAlg), EntryRefusal> {
        let id = client_id(&self.client_id)?;
        let uris = addresses(&self.redirect_uris).map_err(at(REDIRECTS))?;
        let after = addresses(&self.post_logout_redirect_uris).map_err(at(AFTER))?;
        let grants = granted(&self.resources, resources)?;
        let refresh = if self.refresh {
            Refresh::Allowed
        } else {
            Refresh::Denied
        };
        let alg = self.alg().map_err(at(ALG))?;
        let admission = self.groups.admission().map_err(at("groups"))?;
        let registration =
            value(Registration::new(id, uris, refresh, alg, admission)).map_err(at(REDIRECTS))?;
        let registration = match incarnation {
            Some(incarnation) => registration.with_incarnation(incarnation),
            None => registration,
        };
        let registration = value(registration.with_resources(grants)).map_err(at(RESOURCES))?;
        let registration = value(registration.with_logout_uris(after)).map_err(at(AFTER))?;
        let mut registration = self.told(registration)?;
        if self.passkey_only == Some(true) {
            let held = value(Amr::parse(ident_accounts::Amr::Pop.as_str()));
            registration = registration.with_amr(held.map_err(at(PASSKEY_ONLY))?);
        }
        if self.service.as_deref().is_some_and(|id| !is_id(id)) {
            return Err(at(SERVICE)(EntryError::Value));
        }
        let client = match (
            self.token_endpoint_auth_method.secret(),
            &self.client_secret_sha256,
        ) {
            (None, None) if self.pkce_optional => Err(at("pkce_optional")(EntryError::Public)),
            (None, None) if self.preauthorized => Err(at("preauthorized")(EntryError::Public)),
            (None, None) => Ok(Client::public(registration)),
            (Some(method), Some(digest)) => value(
                Client::confidential_from_digest(
                    registration,
                    if self.pkce_optional {
                        Pkce::IfSent
                    } else {
                        Pkce::Required
                    },
                    if self.preauthorized {
                        ConsentPolicy::Preauthorized
                    } else {
                        ConsentPolicy::Ask
                    },
                    secret(digest).map_err(at(SECRET))?,
                )
                .with_secret_method(method),
            )
            .map_err(at(METHOD)),
            _ => Err(at(SECRET)(EntryError::Secret)),
        }?;
        Ok((client, alg))
    }

    pub(crate) fn alg(&self) -> Result<TokenAlg, EntryError> {
        alg(&self.id_token_signed_response_alg)
    }

    pub(crate) fn insecure(&self) -> Option<&'static str> {
        let logout: Vec<String> = self.backchannel_logout_uri.iter().cloned().collect();
        let each = [
            (REDIRECTS, &self.redirect_uris),
            (AFTER, &self.post_logout_redirect_uris),
            (LOGOUT, &logout),
        ];
        let plain = |uri: &String| !uri.starts_with("https://");
        each.into_iter()
            .find(|(_, uris)| uris.iter().any(plain))
            .map(|(member, _)| member)
    }

    pub(crate) const fn is_confidential(&self) -> bool {
        self.token_endpoint_auth_method.secret().is_some()
    }

    fn told(&self, mut registration: Registration) -> Result<Registration, EntryRefusal> {
        if let Some(name) = &self.client_name {
            registration =
                registration.with_name(value(Name::parse(name)).map_err(at("client_name"))?);
        }
        match &self.backchannel_logout_uri {
            Some(uri) => {
                let told = BackchannelLogout::new(uri, self.backchannel_logout_session_required);
                let told = value(told).map_err(at(LOGOUT))?;
                registration =
                    value(registration.with_backchannel_logout(told)).map_err(at(LOGOUT))?;
            }
            None if self.backchannel_logout_session_required => {
                return Err(at("backchannel_logout_session_required")(EntryError::Value));
            }
            None => {}
        }
        if let Some(Members(claim)) = &self.role_claim {
            let names: Vec<String> = claim.roles.iter().map(|role| role.group.clone()).collect();
            let values = claim.roles.iter().map(|role| role.value.clone());
            let roles = groups(&names)
                .map_err(at(ROLES))?
                .into_iter()
                .zip(values)
                .collect();
            registration = registration
                .with_role_claim(value(RoleClaim::new(&claim.name, roles)).map_err(at(ROLES))?);
        }
        Ok(registration.with_device_grant(if self.device_grant {
            DeviceGrant::Allowed
        } else {
            DeviceGrant::Denied
        }))
    }
}

fn groups(texts: &[String]) -> Result<Vec<Group>, EntryError> {
    texts
        .iter()
        .map(|text| {
            value(ident_accounts::Group::parse(text))?;
            value(Group::parse(text))
        })
        .collect()
}

fn addresses(texts: &[String]) -> Result<Vec<RedirectUri>, EntryError> {
    texts
        .iter()
        .map(|text| value(RedirectUri::parse(text)))
        .collect()
}

#[derive(Clone, Debug)]
pub(crate) struct Clients {
    clients: Vec<(Client, TokenAlg)>,
    machines: Vec<(String, Client)>,
    pub(crate) resources: Vec<(Resource, Scopes, TokenAlg)>,
    asks: Vec<(ClientId, Option<ResourceId>)>,
    entries: Vec<Entry>,
}

impl Clients {
    pub(crate) const NONE: Self = Self {
        clients: Vec::new(),
        machines: Vec::new(),
        resources: Vec::new(),
        asks: Vec::new(),
        entries: Vec::new(),
    };

    pub(crate) fn read(text: &str, issuer: &IssuerUrl) -> Result<Self, ClientsError> {
        if text.len() > MAX_LIST_BYTES {
            return Err(ClientsError::TooLarge);
        }
        let list = serde_json::from_str::<Members<List>>(text)
            .map(|Members(list)| list)
            .map_err(|_| ClientsError::Malformed)?;
        let listed = [
            list.clients.len(),
            list.machines.len(),
            list.resources.len(),
        ];
        if listed.into_iter().fold(0, usize::saturating_add) > MAX_LISTED {
            return Err(ClientsError::TooLarge);
        }
        let mut taken = BTreeSet::from([issuer.as_str()]);
        let mut resources = Vec::new();
        for (nth, entry) in list.resources.iter().enumerate() {
            let refused = |refusal| ClientsError::Resource(nth, refusal);
            resources.push(entry.read().map_err(refused)?);
            if !taken.insert(&entry.resource) {
                return Err(refused(at(RESOURCE)(EntryError::Duplicate)));
            }
        }
        let mut clients = Vec::new();
        let mut asks = Vec::new();
        for (nth, entry) in list.clients.iter().enumerate() {
            let refused = |refusal| ClientsError::Client(nth, refusal);
            clients.push(entry.read(&resources, None).map_err(refused)?);
            asks.extend(entry.asks().map_err(refused)?);
            if !taken.insert(&entry.client_id) {
                return Err(refused(at(CLIENT_ID)(EntryError::Duplicate)));
            }
        }
        let mut machines = Vec::new();
        for (nth, entry) in list.machines.iter().enumerate() {
            let refused = |refusal| ClientsError::Machine(nth, refusal);
            let client = entry.read(&resources).map_err(refused)?;
            machines.push((entry.client_id.clone(), client));
            if !taken.insert(&entry.client_id) {
                return Err(refused(at(CLIENT_ID)(EntryError::Duplicate)));
            }
        }
        Ok(Self {
            clients,
            machines,
            resources,
            asks,
            entries: list.clients,
        })
    }

    pub(crate) fn asks(&self) -> impl Iterator<Item = (&ClientId, Option<&ResourceId>)> {
        self.asks
            .iter()
            .map(|(client, resource)| (client, resource.as_ref()))
    }

    pub(crate) fn name_of(&self, client: &ClientId) -> Option<&str> {
        let mut entries = self.entries.iter();
        entries
            .find(|entry| entry.client_id == client.as_str())?
            .client_name()
    }

    pub(crate) fn ids(&self) -> impl Iterator<Item = &str> {
        let clients = self.asks().filter(|(_, resource)| resource.is_none());
        let resources = self.resources.iter().map(|(read, ..)| read.id().as_str());
        let machines = self.machines.iter().map(|(id, _)| id.as_str());
        let clients = clients.map(|(client, _)| client.as_str());
        clients.chain(machines).chain(resources)
    }

    pub(crate) fn entries(&self) -> impl Iterator<Item = (&Entry, TokenAlg)> {
        let algs = self.clients.iter().map(|(_, alg)| *alg);
        self.entries.iter().zip(algs)
    }

    pub(crate) fn named(
        &self,
        ring: &Ring,
        provider: &Provider,
        now: UnixTime,
        e: &mut impl Entropy,
    ) -> Option<Named> {
        self.fit(ring, now).rows(provider, e)
    }

    pub(crate) fn pairs(&self) -> impl Iterator<Item = (KeyPurpose, TokenAlg)> {
        let clients = self
            .clients
            .iter()
            .map(|(_, alg)| (KeyPurpose::IdToken, *alg));
        let resources = self
            .resources
            .iter()
            .map(|(_, _, alg)| (KeyPurpose::AccessToken, *alg));
        clients.chain(resources)
    }

    fn fit(&self, ring: &Ring, now: UnixTime) -> Fit<'_> {
        let holds = |purpose, alg| ring.signs(purpose, alg, now);
        let mut fit = Fit {
            ids: self.ids().map(id_digest).collect(),
            clients: self.machines.iter().map(|(_, client)| client).collect(),
            resources: Vec::new(),
            keyless: Vec::new(),
        };
        for (at, (client, alg)) in self.clients.iter().enumerate() {
            if holds(KeyPurpose::IdToken, *alg) {
                fit.clients.push(client);
            } else {
                fit.keyless.push(Counter::ClientKeyless(at));
            }
        }
        for (at, (resource, _, alg)) in self.resources.iter().enumerate() {
            if holds(KeyPurpose::AccessToken, *alg) {
                fit.resources.push(resource);
            } else {
                fit.keyless.push(Counter::ResourceKeyless(at));
            }
        }
        fit
    }
}

struct Fit<'a> {
    ids: BTreeSet<Digest>,
    clients: Vec<&'a Client>,
    resources: Vec<&'a Resource>,
    keyless: Vec<Counter>,
}

impl Fit<'_> {
    fn rows(&self, provider: &Provider, e: &mut impl Entropy) -> Option<Named> {
        let mut named = Named {
            ids: self.ids.clone(),
            ..Named::default()
        };
        for client in &self.clients {
            named.take(&register((*client).clone(), e));
        }
        for resource in &self.resources {
            named.take(&provider.register_resource((*resource).clone(), e).ok()?);
        }
        Some(named)
    }
}

#[derive(Default)]
pub(crate) struct Named {
    ids: BTreeSet<Digest>,
    records: BTreeMap<Key, Vec<u8>>,
    keys: BTreeSet<Key>,
}

impl Named {
    fn take(&mut self, effect: &Effect<Key, Record>) {
        for (key, record, _) in effect.puts() {
            self.records.insert(*key, Codec::encode(record));
        }
        for guard in effect.guards() {
            self.keys.insert(**guard.key());
        }
    }

    fn is_held(&self, seen: Option<&[u8; 32]>) -> bool {
        held(seen, self.digest().as_bytes(), self.ids.is_empty()) == Held::Kept
    }

    pub(crate) fn is_in(&self, listed: &Slot<Vec<u8>>) -> bool {
        match listed {
            Slot::Absent => self.is_held(None),
            Slot::Row(row) => {
                stored(row.record()).is_some_and(|(digest, _)| self.is_held(Some(&digest)))
            }
            _ => false,
        }
    }

    fn digest(&self) -> Digest {
        let mut rows = self.ids.len().to_be_bytes().to_vec();
        for id in &self.ids {
            rows.extend_from_slice(id.as_bytes());
        }
        for (key, record) in &self.records {
            rows.extend_from_slice(&key.encode());
            rows.extend_from_slice(&record.len().to_be_bytes());
            rows.extend_from_slice(record);
        }
        SecretBytes::new(rows).digest()
    }
}

pub(crate) fn client_row(client: Client) -> Option<Vec<u8>> {
    /// For an effect that is never applied.
    struct Still;
    impl Entropy for Still {
        fn fill(&mut self, out: &mut [u8]) {
            out.fill(0);
        }
    }
    let effect = register(client, &mut Still);
    let (_, record, _) = effect.puts().next()?;
    Some(Codec::encode(record))
}

fn specimens() -> Option<Vec<Vec<u8>>> {
    let api = ListedResource {
        resource: "https://api.example".to_owned(),
        scope: "read write".to_owned(),
        access_token_signed_response_alg: ALGS[0].name().to_owned(),
    };
    let resources = [api.read().ok()?];
    let bare = ALGS.map(|alg| (alg, Method::None, false));
    let whole = Method::all().map(|method| (ALGS[0], method, true));
    let row = |(alg, method, whole)| {
        let incarnation = Some(Incarnation::from_bytes([1; 16]));
        let (client, _) = specimen(alg, method, whole)
            .read(&resources, incarnation)
            .ok()?;
        client_row(client)
    };
    bare.into_iter().chain(whole).map(row).collect()
}

fn specimen(alg: TokenAlg, method: Method, whole: bool) -> Entry {
    let given = |text: &str| whole.then(|| text.to_owned());
    let many = |texts: &[&str]| -> Vec<String> {
        let texts = texts.iter().filter(|_| whole);
        texts.map(|text| (*text).to_owned()).collect()
    };
    let secret = method.secret().is_some();
    let role = |(group, value): (&str, &str)| ListedRole {
        group: group.to_owned(),
        value: value.to_owned(),
    };
    Entry {
        client_id: "specimen".to_owned(),
        redirect_uris: vec!["https://a.example/cb".to_owned()],
        post_logout_redirect_uris: many(&["https://a.example/out"]),
        token_endpoint_auth_method: method,
        client_secret_sha256: secret.then(|| Digest::from_bytes([2; 32]).to_b64url()),
        id_token_signed_response_alg: alg.name().to_owned(),
        pkce_optional: whole && secret,
        preauthorized: whole && secret,
        refresh: whole,
        groups: Picked::Groups(many(&["a", "b"])),
        resources: many(&["read write"])
            .into_iter()
            .map(|scope| Granted {
                resource: "https://api.example".to_owned(),
                scope,
            })
            .collect(),
        client_name: given("Specimen"),
        backchannel_logout_uri: given("https://a.example/bye"),
        backchannel_logout_session_required: whole,
        role_claim: whole.then(|| {
            Members(ListedRoles {
                name: "app_role".to_owned(),
                roles: [("b", "editor"), ("a", "viewer")].map(role).into(),
            })
        }),
        device_grant: whole,
        service: given("AAAAAAAAAAAAAAAAAAAAAA"),
        passkey_only: whole.then_some(true),
    }
}

pub(crate) fn layout(list: &Clients) -> Digest {
    let mut all = Vec::new();
    let mut put = |part: &[u8]| {
        all.extend_from_slice(&part.len().to_be_bytes());
        all.extend_from_slice(part);
    };
    for row in specimens().unwrap_or_default() {
        put(&row);
    }
    for (resource, scopes, _) in &list.resources {
        put(resource.id().as_str().as_bytes());
        for scope in scopes.iter() {
            put(scope.as_str().as_bytes());
        }
        put(&[]);
    }
    SecretBytes::new(all).digest()
}

pub(crate) fn id_digest(id: &str) -> Digest {
    SecretBytes::new(id.as_bytes().to_vec()).digest()
}

pub(crate) fn listed(bytes: &[u8]) -> Option<Vec<Key>> {
    stored(bytes).map(|(_, keys)| keys)
}

pub(crate) fn stored(bytes: &[u8]) -> Option<([u8; 32], Vec<Key>)> {
    let (&format, rest) = bytes.split_first()?;
    let (digest, rest) = rest.split_first_chunk::<32>()?;
    let keys = rest.chunks(KEY).map(Key::decode).collect::<Result<_, _>>();
    (format == ROW_FORMAT).then_some((*digest, keys.ok()?))
}

pub(crate) async fn hold<S: Shell>(
    shell: &S,
    ring: &Ring,
    provider: &Provider,
    list: &Clients,
) -> Option<()> {
    let now = shell.now();
    let clients = list;
    let list = list.fit(ring, now);
    for keyless in &list.keyless {
        shell.count(*keyless);
    }
    let mut e = shell.entropy();
    let named = list.rows(provider, &mut e)?;
    let digest = named.digest();
    for _ in 0..ATTEMPTS {
        let first = [ProviderKey::Listed, ProviderKey::Applications];
        let rows = rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &first, now)
            .await
            .ok()?;
        let (version, stored, old) = match rows.get(&ProviderKey::Listed)? {
            Slot::Absent => (None, None, Vec::new()),
            Slot::Row(row) => {
                let (digest, keys) = stored(row.record())?;
                (Some(row.version()), Some(digest), keys)
            }
            _ => return None,
        };
        let index = applications::Index::of(&rows);
        if named.is_held(stored.as_ref()) {
            applications::renew_rows(shell, clients, index, &named.ids, &mut e).await;
            return Some(());
        }
        let Replaced::By(effect) = replaced(shell, &digest, &named, version, &old, &mut e).await?
        else {
            continue;
        };
        match rpc::apply(shell, &Object::Provider, &effect, now).await {
            Ok(Ok(_)) => {
                applications::renew_rows(shell, clients, index, &named.ids, &mut e).await;
                return Some(());
            }
            Ok(Err(_)) => {}
            Err(_) => return None,
        }
    }
    None
}

enum Replaced {
    By(Effect<ProviderKey, Vec<u8>>),
    Again,
}

async fn replaced<S: Shell>(
    shell: &S,
    digest: &Digest,
    named: &Named,
    version: Option<Version>,
    old: &[Key],
    e: &mut S::Entropy,
) -> Option<Replaced> {
    let mut touched: BTreeSet<Key> = named.keys.iter().chain(old).copied().collect();
    let ids = named.ids.iter().copied();
    touched.extend(ids.flat_map(|id| [Key::Client(id), Key::Resource(id)]));
    let mut keys = vec![ProviderKey::Listed, ProviderKey::Applications];
    keys.extend(touched.iter().copied().map(ProviderKey::Provider));
    let rows = rpc::load::<S, ProviderKey, Vec<u8>>(shell, &Object::Provider, &keys, shell.now())
        .await
        .ok()?;
    let index = applications::Index::of(&rows);
    if let Some(index) = &index
        && index.ids().iter().any(|id| named.ids.contains(id))
    {
        applications::give_way(shell, index, &named.ids).await?;
        return Some(Replaced::Again);
    }
    let mut row = vec![ROW_FORMAT];
    row.extend_from_slice(digest.as_bytes());
    for key in named.records.keys() {
        row.extend_from_slice(&key.encode());
    }
    let builder = Effect::builder(e);
    let mut builder = match version {
        Some(seen) => builder.update(ProviderKey::Listed, &Row::new((), seen), row, None),
        None => builder.create(ProviderKey::Listed, row, None),
    };
    builder = match rows.get(&ProviderKey::Applications)? {
        Slot::Absent => builder.expect_absent(ProviderKey::Applications),
        Slot::Row(seen) => builder.expect(ProviderKey::Applications, seen),
        _ => return None,
    };
    for inner in touched {
        let key = ProviderKey::Provider(inner);
        let seen = match rows.get(&key)? {
            Slot::Absent => None,
            Slot::Row(row) => Some(row),
            _ => return None,
        };
        let record = named.records.get(&inner).cloned();
        builder = match (mend(record.is_some(), seen.is_some()), record, seen) {
            (Mend::Create, Some(record), _) => builder.create(key, record, None),
            (Mend::Replace, Some(record), Some(seen)) => builder.update(key, seen, record, None),
            (Mend::Delete, _, Some(seen)) => builder.delete(key, seen),
            (Mend::Absent, ..) => builder.expect_absent(key),
            _ => return None,
        };
    }
    builder.build().ok().map(Replaced::By)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::{
        ALGS, Clients, Granted, MEMBERS, Members, Method, REQUIRED, SECRET, layout, specimen,
        specimens,
    };

    #[test]
    fn every_member_of_an_entry_is_named() -> Result<(), String> {
        let names = |whole| {
            let entry = specimen(ALGS[0], Method::Basic, whole);
            let value = serde_json::to_value(entry).map_err(|error| error.to_string())?;
            let object = value.as_object().ok_or("no object")?;
            Ok::<BTreeSet<String>, String>(object.keys().cloned().collect())
        };
        let mut whole = names(true)?;
        assert!(whole.insert(SECRET.to_owned()));
        assert_eq!(whole, MEMBERS.map(str::to_owned).into());
        assert!(REQUIRED.iter().all(|name| MEMBERS.contains(name)));
        Ok(())
    }

    #[test]
    fn this_release_takes_the_clients_whose_rows_show_its_layout() {
        let rows = specimens().unwrap_or_default();
        let unlike: BTreeSet<&Vec<u8>> = rows.iter().collect();
        assert_eq!((rows.len(), unlike.len()), (6, 6));
        for text in ["Specimen", "https://a.example/bye", "app_role", "write"] {
            let has = |part: &[u8]| part == text.as_bytes();
            assert!(rows[5].windows(text.len()).any(has), "{text}");
        }
        assert_eq!(layout(&Clients::NONE), layout(&Clients::NONE));
    }

    #[test]
    fn members_are_read_from_an_object_only() {
        let read = |json: &str| {
            serde_json::from_str::<Members<Granted>>(json)
                .map(|Members(grant)| (grant.resource, grant.scope))
                .map_err(|error| error.to_string())
        };
        assert_eq!(
            read(r#"{"resource":"a","scope":"b"}"#),
            Ok(("a".to_owned(), "b".to_owned()))
        );
        assert_eq!(
            read(r#"["a","b"]"#),
            Err("invalid type: sequence, expected an object at line 1 column 0".to_owned())
        );
    }
}
