use ident_base::{Digest, Effect, Entropy, Row, Rows, SecretBytes, Slot, Version};

use crate::alg::{KeyPurpose, TokenAlg};
use crate::error::{Error, ErrorCode, ErrorKind};
use crate::form::Form;
use crate::issuer;
use crate::metadata::SCOPES;
use crate::names::Scopes;
use crate::provider::Provider;
use crate::record::{ClientRecord, Key, Record};
use crate::target;
use crate::uri::RedirectUri;

pub const MAX_RESOURCE_GRANTS: usize = 2;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ResourceId(String);

impl ResourceId {
    /// RFC 8707 2.
    pub fn parse(text: &str) -> Result<Self, Error> {
        let uri = RedirectUri::parse(text)?;
        let (_, path) = issuer::split(uri.as_str()).ok_or(Error::new(ErrorKind::Malformed))?;
        if path.bytes().any(|b| matches!(b, b'?' | b'[' | b']')) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(Self(text.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    fn digest(&self) -> Digest {
        SecretBytes::new(self.0.as_bytes().to_vec()).digest()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resource {
    id: ResourceId,
    record: ResourceRecord,
}

impl Resource {
    pub const fn new(id: ResourceId, scopes: Scopes, alg: TokenAlg) -> Self {
        Self {
            id,
            record: ResourceRecord { alg, scopes },
        }
    }

    pub const fn id(&self) -> &ResourceId {
        &self.id
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceGrant {
    pub(crate) resource: ResourceId,
    pub(crate) scopes: Scopes,
}

impl ResourceGrant {
    pub const fn new(resource: ResourceId, scopes: Scopes) -> Self {
        Self { resource, scopes }
    }
}

pub(crate) fn checked(grants: Vec<ResourceGrant>) -> Result<Vec<ResourceGrant>, Error> {
    if grants.len() > MAX_RESOURCE_GRANTS {
        return Err(Error::new(ErrorKind::TooLarge));
    }
    let twice = |(i, g): (usize, &ResourceGrant)| {
        grants
            .iter()
            .skip(i + 1)
            .any(|other| other.resource == g.resource)
    };
    if grants.iter().enumerate().any(twice) {
        return Err(Error::new(ErrorKind::Duplicate));
    }
    Ok(grants)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResourceRecord {
    pub(crate) alg: TokenAlg,
    pub(crate) scopes: Scopes,
}

pub(crate) fn apart(
    e: &mut impl Entropy,
    own: Key,
    other: Key,
    record: Record,
) -> Effect<Key, Record> {
    Effect::builder(e)
        .create(own, record, None)
        .expect_absent(other)
        .build()
        .unwrap_or_else(|_| Effect::deleted(e, own, &Row::new((), Version::new(u64::MAX))))
}

impl Provider {
    pub fn register_resource(
        &self,
        resource: Resource,
        e: &mut impl Entropy,
    ) -> Result<Effect<Key, Record>, Error> {
        if resource.id.as_str() == self.issuer.as_str() {
            return Err(Error::new(ErrorKind::Duplicate));
        }
        if !self
            .keys
            .holds(KeyPurpose::AccessToken, resource.record.alg)
        {
            return Err(Error::new(ErrorKind::Missing));
        }
        let digest = resource.id.digest();
        Ok(apart(
            e,
            Key::Resource(digest),
            Key::Client(digest),
            Record::Resource(resource.record),
        ))
    }
}

/// OpenID Connect Core 5.4 and 11.
const OWN: [&[u8]; 7] = [
    b"openid",
    b"profile",
    b"email",
    b"address",
    b"phone",
    b"offline_access",
    b"groups",
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Audience {
    pub(crate) id: ResourceId,
    pub(crate) alg: TokenAlg,
    pub(crate) scopes: Scopes,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Admitted<'a> {
    pub(crate) audience: Audience,
    pub(crate) row: (Key, &'a Row<Record>),
}

struct Found<'a, 'c> {
    id: ResourceId,
    row: (Key, &'a Row<Record>),
    record: &'a ResourceRecord,
    granted: &'c Scopes,
}

impl<'a> Found<'a, '_> {
    fn holds(&self, scopes: &Scopes) -> bool {
        let (held, granted) = self.texts();
        scopes
            .iter()
            .all(|s| target::within(s.as_str().as_bytes(), &held, &granted))
    }

    fn carrying(self, scopes: &Scopes) -> Result<Admitted<'a>, ErrorCode> {
        let (held, granted) = self.texts();
        let scopes = scopes
            .only(|s| target::carries(s.as_str().as_bytes(), &OWN, &held, &granted))
            .ok_or(ErrorCode::InvalidScope)?;
        Ok(Admitted {
            audience: Audience {
                id: self.id,
                alg: self.record.alg,
                scopes,
            },
            row: self.row,
        })
    }

    fn texts(&self) -> (Vec<&[u8]>, Vec<&[u8]>) {
        (
            texts(&self.record.scopes).collect(),
            texts(self.granted).collect(),
        )
    }
}

#[derive(Clone)]
pub(crate) struct Named(Vec<String>);

impl Named {
    pub(crate) fn parse(form: &Form) -> Self {
        Self(
            form.values("resource")
                .filter(|value| !value.is_empty())
                .map(str::to_owned)
                .collect(),
        )
    }

    pub(crate) fn any(&self) -> bool {
        !self.0.is_empty()
    }

    pub(crate) fn left_out(&self, held: Option<&ResourceId>) -> Option<Self> {
        held.filter(|_| !self.any())
            .map(|id| Self(vec![id.as_str().to_owned()]))
    }

    pub(crate) fn id(&self) -> Option<ResourceId> {
        match self.0.as_slice() {
            [one] => ResourceId::parse(one).ok(),
            _ => None,
        }
    }

    pub(crate) fn key(&self) -> Option<Key> {
        self.id().map(|id| Key::Resource(id.digest()))
    }

    /// OpenID Connect Core 3.1.2.1.
    pub(crate) fn known(&self, rows: &Rows<Key, Record>, asked: &Scopes) -> Option<Scopes> {
        let declared = match self.key().and_then(|key| rows.get(&key)) {
            Some(Slot::Row(row)) => match row.record() {
                Record::Resource(resource) => Some(&resource.scopes),
                _ => None,
            },
            _ => None,
        };
        asked.only(|scope| {
            let scope = scope.as_str();
            SCOPES.contains(&scope) || declared.is_some_and(|held| held.has(scope))
        })
    }

    fn found<'a, 'c>(
        &self,
        rows: &'a Rows<Key, Record>,
        client: &'c ClientRecord,
    ) -> Result<Option<Found<'a, 'c>>, ErrorCode> {
        let id = self.id();
        let row = match self.key() {
            Some(key) => registered(rows, &key)?.map(|found| (key, found)),
            None => None,
        };
        let names: Vec<&[u8]> = self.0.iter().map(String::as_bytes).collect();
        let grants: Vec<&[u8]> = client
            .resources
            .iter()
            .map(|g| g.resource.as_str().as_bytes())
            .collect();
        if !target::admits(&names, row.is_some(), &grants) {
            return Err(ErrorCode::InvalidTarget);
        }
        let grant = client
            .resources
            .iter()
            .find(|g| Some(&g.resource) == id.as_ref());
        let (Some(id), Some((key, (row, record))), Some(grant)) = (id, row, grant) else {
            return Ok(None);
        };
        Ok(Some(Found {
            id,
            row: (key, row),
            record,
            granted: &grant.scopes,
        }))
    }

    pub(crate) fn admitted<'a>(
        &self,
        rows: &'a Rows<Key, Record>,
        client: &ClientRecord,
        scopes: &Scopes,
    ) -> Result<Option<Admitted<'a>>, ErrorCode> {
        self.found(rows, client)?
            .map(|found| found.carrying(scopes))
            .transpose()
    }

    pub(crate) fn asked<'a>(
        &self,
        rows: &'a Rows<Key, Record>,
        client: &ClientRecord,
        scope: Option<&str>,
    ) -> Result<Admitted<'a>, ErrorCode> {
        let found = self.found(rows, client)?.ok_or(ErrorCode::InvalidTarget)?;
        let Some(text) = scope else {
            let whole = found.granted;
            return found.carrying(whole);
        };
        let asked = Scopes::parse(text).map_err(|_| ErrorCode::InvalidScope)?;
        if found.holds(&asked) {
            found.carrying(&asked)
        } else {
            Err(ErrorCode::InvalidScope)
        }
    }

    pub(crate) fn kept<'a>(
        &self,
        held: Option<&ResourceId>,
        rows: &'a Rows<Key, Record>,
        client: &ClientRecord,
        scopes: &Scopes,
    ) -> Result<Option<Admitted<'a>>, ErrorCode> {
        let names: Vec<&[u8]> = self.0.iter().map(String::as_bytes).collect();
        if target::keeps(held.map(|id| id.as_str().as_bytes()), &names) {
            self.admitted(rows, client, scopes)
        } else {
            Err(ErrorCode::InvalidTarget)
        }
    }
}

fn texts(scopes: &Scopes) -> impl Iterator<Item = &[u8]> {
    scopes.iter().map(|s| s.as_str().as_bytes())
}

fn registered<'a>(
    rows: &'a Rows<Key, Record>,
    key: &Key,
) -> Result<Option<(&'a Row<Record>, &'a ResourceRecord)>, ErrorCode> {
    match rows.get(key) {
        Some(Slot::Absent) => Ok(None),
        Some(Slot::Row(row)) => {
            let Record::Resource(resource) = row.record() else {
                return Err(ErrorCode::ServerError);
            };
            Ok(Some((row, resource)))
        }
        _ => Err(ErrorCode::ServerError),
    }
}

#[cfg(test)]
mod tests {
    use ident_base::{Digest, Failure, Guard, Row, Rows, Slot, UnixTime, Version};
    use ident_testkit::seeded;

    use super::{Named, Resource, ResourceId, apart, registered};
    use crate::alg::TokenAlg;
    use crate::error::ErrorCode;
    use crate::form::Form;
    use crate::names::Scopes;
    use crate::record::{ConsentRecord, Key, Record};

    type Result<T = ()> = core::result::Result<T, Box<dyn core::error::Error>>;

    const KEY: Key = Key::Resource(Digest::from_bytes([1; 32]));

    fn record() -> Result<Record> {
        let id = ResourceId::parse("https://api.example")?;
        let resource = Resource::new(id, Scopes::parse("read")?, TokenAlg::Rs256);
        Ok(Record::Resource(resource.record))
    }

    #[test]
    fn a_row_created_apart_from_itself_is_an_effect_no_store_applies() -> Result {
        let other = Key::Client(Digest::from_bytes([1; 32]));
        let good = apart(&mut seeded(1), KEY, other, record()?);
        assert_eq!(
            good.guards().collect::<Vec<_>>(),
            [Guard::Absent(&other), Guard::Absent(&KEY)]
        );
        let never = apart(&mut seeded(1), KEY, KEY, record()?);
        assert_eq!(never.puts().count(), 0);
        for (live, failure) in [
            (None, Failure::Missing),
            (Some(Version::new(1)), Failure::Changed),
        ] {
            let refused = never.check(|_| live).err().ok_or("it applies")?;
            assert_eq!(refused.failures(), [(KEY, failure)]);
        }
        Ok(())
    }

    #[test]
    fn a_resource_row_is_read_as_absent_only_when_it_is() -> Result {
        let row = |record| Row::new(record, Version::new(1));
        let mut rows = Rows::new();
        rows.insert(KEY, None);
        assert_eq!(registered(&rows, &KEY), Ok(None));
        let stored = row(record()?);
        rows.insert(KEY, Some(stored.clone()));
        let Record::Resource(resource) = stored.record() else {
            return Err("not a resource".into());
        };
        assert_eq!(registered(&rows, &KEY), Ok(Some((&stored, resource))));
        let consent = Record::Consent(ConsentRecord {
            owner: Digest::from_bytes([1; 32]),
            scopes: Scopes::parse("openid")?,
            offline: false,
            expires: UnixTime::new(1),
        });
        rows.insert(KEY, Some(row(consent)));
        assert_eq!(registered(&rows, &KEY), Err(ErrorCode::ServerError));
        rows.corrupt(KEY);
        assert!(matches!(rows.get(&KEY), Some(Slot::Corrupt)));
        assert_eq!(registered(&rows, &KEY), Err(ErrorCode::ServerError));
        let unloaded = Key::Resource(Digest::from_bytes([2; 32]));
        assert_eq!(registered(&rows, &unloaded), Err(ErrorCode::ServerError));
        Ok(())
    }

    #[test]
    fn a_request_is_read_for_one_well_formed_resource() -> Result {
        let key =
            |text: &[u8]| Ok::<_, crate::error::Error>(Named::parse(&Form::parse(text)?).key());
        let id = ResourceId::parse("https://api.example/v1")?;
        let one = Some(Key::Resource(id.digest()));
        assert_eq!(key(b"resource=https://api.example/v1")?, one);
        assert_eq!(key(b"resource=&resource=https://api.example/v1")?, one);
        for none in [
            &b"scope=openid"[..],
            b"resource=",
            b"resource=http://api.example/v1",
            b"resource=https://api.example/v1&resource=https://api.example/v1",
        ] {
            assert_eq!(key(none)?, None);
        }
        Ok(())
    }
}
