use ident_base::{Digest, UnixTime};

use super::{
    Auth, BASIC, BEARER, ClientRecord, ConsentPolicy, EVERYBODY, GROUPS, MAX_URIS, NO_ID_TOKEN,
    NO_SECRET, NOBODY, POST, Pkce, Refresh, Request, SecretMethod, Session,
};
use crate::admission::{Admission, MAX_CLIENT_GROUPS, RoleClaim};
use crate::alg::TokenAlg;
use crate::assertion::{ClientKey, ClientKeys};
use crate::client::Incarnation;
use crate::device::DeviceGrant;
use crate::device_approve::{Approval, FreshLogin};
use crate::device_decide::State;
use crate::device_poll::Pace;
use crate::error::{Error, ErrorKind};
use crate::names::{ClientId, Opaque, Scope, Scopes, Subject};
use crate::profile::{self, Acr, Amr, Email, Group, MAX_GROUPS, Name, Profile, Sid, Username};
use crate::resource::{self, ResourceGrant, ResourceId};
use crate::subject::Generation;
use crate::uri::{self, BackchannelLogout, RedirectUri};

pub(super) struct Writer(pub(super) Vec<u8>);

impl Writer {
    pub(super) fn byte(&mut self, b: u8) {
        self.0.push(b);
    }

    pub(super) fn flag(&mut self, f: bool) {
        self.byte(u8::from(f));
    }

    pub(super) fn u32(&mut self, n: u32) {
        self.0.extend_from_slice(&n.to_be_bytes());
    }

    pub(super) fn u64(&mut self, n: u64) {
        self.0.extend_from_slice(&n.to_be_bytes());
    }

    pub(super) fn time(&mut self, t: UnixTime) {
        self.u64(t.secs());
    }

    pub(super) fn digest(&mut self, d: &Digest) {
        self.0.extend_from_slice(d.as_bytes());
    }

    pub(super) fn text(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    pub(super) fn bytes(&mut self, b: &[u8]) {
        let len = u16::try_from(b.len()).unwrap_or(u16::MAX);
        self.0.extend_from_slice(&len.to_be_bytes());
        self.0.extend_from_slice(b);
    }

    pub(super) fn option<T>(&mut self, value: Option<&T>, put: impl FnOnce(&mut Self, &T)) {
        self.flag(value.is_some());
        if let Some(v) = value {
            put(self, v);
        }
    }

    pub(super) fn list<T>(&mut self, items: &[T], mut put: impl FnMut(&mut Self, &T)) {
        self.byte(u8::try_from(items.len()).unwrap_or(u8::MAX));
        for item in items {
            put(self, item);
        }
    }

    pub(super) fn scopes(&mut self, scopes: &Scopes) {
        let list: Vec<&Scope> = scopes.iter().collect();
        self.list(&list, |w, s| w.text(s.as_str()));
    }

    pub(super) fn resource(&mut self, id: Option<&ResourceId>) {
        self.option(id, |w, id| w.text(id.as_str()));
    }

    pub(super) fn session(&mut self, s: &Session) {
        self.text(s.sid.as_str());
        self.text(s.acr.as_str());
        self.list(&s.amr, |w, a| w.text(a.as_str()));
    }

    pub(super) fn profile(&mut self, p: &Profile) {
        self.text(p.username().as_str());
        self.text(p.email().as_str());
        self.flag(p.email_verified());
        self.text(p.name().as_str());
        self.list(p.groups(), |w, g| w.text(g.as_str()));
    }

    pub(super) fn admission(&mut self, admission: &Admission) {
        if *admission == Admission::EVERYBODY {
            self.byte(EVERYBODY);
        } else if *admission == Admission::NOBODY {
            self.byte(NOBODY);
        } else {
            self.byte(GROUPS);
            self.list(admission.named(), |w, g| w.text(g.as_str()));
        }
    }

    pub(super) fn state(&mut self, state: &State<Approval>) {
        match state {
            State::Pending(pace) => {
                self.byte(0);
                self.u64(pace.interval);
                self.u64(pace.next);
            }
            State::Approved(who) => {
                self.byte(1);
                self.text(who.sub.as_str());
                self.time(who.auth_time);
                self.u64(who.generation.get());
                self.option(who.session.as_ref(), Self::session);
            }
            State::Denied => self.byte(2),
        }
    }

    pub(super) fn request(&mut self, q: &Request) {
        self.text(q.client.as_str());
        self.digest(&q.owner);
        self.text(q.redirect_uri.as_str());
        self.option(q.state.as_ref(), |w, s| w.text(s.as_str()));
        self.scopes(&q.scopes);
        self.resource(q.resource.as_ref());
        self.option(q.nonce.as_ref(), |w, s| w.text(s.as_str()));
        self.option(q.challenge.as_ref(), Self::digest);
        self.option(q.max_age.as_ref(), |w, n| w.u64(*n));
        self.option(q.hint.as_ref(), |w, s| w.text(s.as_str()));
        self.option(q.login_hint.as_ref(), |w, s| w.text(s.as_str()));
        self.flag(q.force_consent);
    }
}

pub(super) struct Reader<'a>(pub(super) &'a [u8]);

impl<'a> Reader<'a> {
    pub(super) fn take<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let (head, rest) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(Error::new(ErrorKind::Malformed))?;
        self.0 = rest;
        Ok(*head)
    }

    pub(super) fn byte(&mut self) -> Result<u8, Error> {
        let [b] = self.take::<1>()?;
        Ok(b)
    }

    pub(super) fn flag(&mut self) -> Result<bool, Error> {
        match self.byte()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(Error::new(ErrorKind::Malformed)),
        }
    }

    fn either<T>(&mut self, zero: T, one: T) -> Result<T, Error> {
        self.flag().map(|set| if set { one } else { zero })
    }

    pub(super) fn u32(&mut self) -> Result<u32, Error> {
        self.take::<4>().map(u32::from_be_bytes)
    }

    pub(super) fn u64(&mut self) -> Result<u64, Error> {
        self.take::<8>().map(u64::from_be_bytes)
    }

    pub(super) fn time(&mut self) -> Result<UnixTime, Error> {
        self.u64().map(UnixTime::new)
    }

    pub(super) fn digest(&mut self) -> Result<Digest, Error> {
        self.take::<32>().map(Digest::from_bytes)
    }

    pub(super) fn text(&mut self) -> Result<&'a str, Error> {
        core::str::from_utf8(self.bytes()?).map_err(|_| Error::new(ErrorKind::Malformed))
    }

    fn bytes(&mut self) -> Result<&'a [u8], Error> {
        let len = usize::from(u16::from_be_bytes(self.take::<2>()?));
        let (head, rest) = self
            .0
            .split_at_checked(len)
            .ok_or(Error::new(ErrorKind::Malformed))?;
        self.0 = rest;
        Ok(head)
    }

    pub(super) fn option<T>(
        &mut self,
        read: impl FnOnce(&mut Self) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        if self.flag()? {
            read(self).map(Some)
        } else {
            Ok(None)
        }
    }

    pub(super) fn list<T>(
        &mut self,
        mut read: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let n = self.byte()?;
        (0..n).map(|_| read(self)).collect()
    }

    pub(super) fn opaque(&mut self) -> Result<Opaque, Error> {
        Opaque::parse(self.text()?)
    }

    fn client_state(&mut self) -> Result<Opaque, Error> {
        Opaque::state(self.text()?)
    }

    pub(super) fn scopes(&mut self) -> Result<Scopes, Error> {
        Scopes::sorted(self.list(|r| Scope::parse(r.text()?))?)
    }

    pub(super) fn resource(&mut self) -> Result<ResourceId, Error> {
        ResourceId::parse(self.text()?)
    }

    pub(super) fn bearer(&mut self) -> Result<(), Error> {
        match self.byte()? {
            BEARER => Ok(()),
            _ => Err(Error::new(ErrorKind::Malformed)),
        }
    }

    pub(super) fn session(&mut self) -> Result<Session, Error> {
        let sid = Sid::parse(self.text()?)?;
        let acr = Acr::parse(self.text()?)?;
        let amr = self.list(|r| Amr::parse(r.text()?))?;
        Session::new(sid, acr, amr).map_err(|_| Error::new(ErrorKind::Malformed))
    }

    pub(super) fn profile(&mut self) -> Result<Profile, Error> {
        let username = Username::parse(self.text()?)?;
        let email = Email::parse(self.text()?)?;
        let verified = self.flag()?;
        let name = Name::parse(self.text()?)?;
        Profile::new(username, email, verified, name, self.groups(MAX_GROUPS)?)
    }

    fn groups(&mut self, most: usize) -> Result<Vec<Group>, Error> {
        let read = self.list(|r| Group::parse(r.text()?))?;
        profile::sorted(read.clone(), most)
            .ok()
            .filter(|sorted| *sorted == read)
            .ok_or(Error::new(ErrorKind::Malformed))
    }

    fn admission(&mut self) -> Result<Admission, Error> {
        match self.byte()? {
            NOBODY => Ok(Admission::NOBODY),
            GROUPS => Admission::groups(self.groups(MAX_CLIENT_GROUPS)?)
                .map_err(|_| Error::new(ErrorKind::Malformed)),
            EVERYBODY => Ok(Admission::EVERYBODY),
            _ => Err(Error::new(ErrorKind::Malformed)),
        }
    }

    fn backchannel(&mut self) -> Result<BackchannelLogout, Error> {
        BackchannelLogout::new(self.text()?, self.flag()?)
            .map_err(|_| Error::new(ErrorKind::Malformed))
    }

    fn role_claim(&mut self) -> Result<RoleClaim, Error> {
        let name = self.text()?;
        let roles = self.list(|r| Ok((Group::parse(r.text()?)?, r.text()?.to_owned())))?;
        RoleClaim::new(name, roles).map_err(|_| Error::new(ErrorKind::Malformed))
    }

    pub(super) fn state(&mut self) -> Result<State<Approval>, Error> {
        match self.byte()? {
            0 => Ok(State::Pending(Pace {
                interval: self.u64()?,
                next: self.u64()?,
            })),
            1 => Ok(State::Approved(Approval {
                sub: Subject::parse(self.text()?)?,
                auth_time: self.time()?,
                generation: Generation::new(self.u64()?),
                session: self.option(Self::session)?,
            })),
            2 => Ok(State::Denied),
            _ => Err(Error::new(ErrorKind::Malformed)),
        }
    }

    pub(super) fn request(&mut self) -> Result<Request, Error> {
        Ok(Request {
            client: ClientId::parse(self.text()?)?,
            owner: self.digest()?,
            redirect_uri: RedirectUri::parse(self.text()?)?,
            state: self.option(Self::client_state)?,
            scopes: self.scopes()?,
            resource: self.option(Self::resource)?,
            nonce: self.option(Self::opaque)?,
            challenge: self.option(Self::digest)?,
            max_age: self.option(Self::u64)?,
            hint: self.option(|r| Subject::parse(r.text()?))?,
            login_hint: self.option(Self::opaque)?,
            force_consent: self.flag()?,
        })
    }

    pub(super) fn client(&mut self) -> Result<ClientRecord, Error> {
        let secret = match self.byte()? {
            NO_SECRET => None,
            BASIC => Some((SecretMethod::Basic, self.digest()?)),
            POST => Some((SecretMethod::Post, self.digest()?)),
            _ => return Err(Error::new(ErrorKind::Malformed)),
        };
        let pkce = self.either(Pkce::Required, Pkce::IfSent)?;
        let refresh = self.either(Refresh::Denied, Refresh::Allowed)?;
        let device = self.either(DeviceGrant::Denied, DeviceGrant::Allowed)?;
        let fresh = self.either(FreshLogin::NotRequired, FreshLogin::Required)?;
        let consent = self.either(ConsentPolicy::Ask, ConsentPolicy::Preauthorized)?;
        let id_token_alg = TokenAlg::from_tag(self.byte()?)?;
        self.bearer()?;
        let keys = self.byte()?;
        if keys > 0 {
            let keys = (0..keys)
                .map(|_| ClientKey::stored(self.byte()?, self.text()?, self.bytes()?))
                .collect::<Result<_, _>>()
                .and_then(ClientKeys::of)
                .map_err(|_| Error::new(ErrorKind::Malformed))?;
            let policies = (pkce, refresh, device, fresh, consent);
            let lists = self.take::<3>()?;
            let unused = (secret, policies, id_token_alg, lists);
            let none = (
                None,
                (
                    Pkce::Required,
                    Refresh::Denied,
                    DeviceGrant::Denied,
                    FreshLogin::NotRequired,
                    ConsentPolicy::Ask,
                ),
                NO_ID_TOKEN,
                [0; 3],
            );
            if unused != none {
                return Err(Error::new(ErrorKind::Malformed));
            }
            let grants = self.grants()?;
            if self.take::<4>()? != [0; 4] {
                return Err(Error::new(ErrorKind::Malformed));
            }
            return Ok(ClientRecord::machine(keys, grants));
        }
        let auth = match secret {
            Some((method, secret)) => Auth::Confidential {
                secret,
                method,
                pkce,
                consent,
            },
            None if pkce == Pkce::Required && consent == ConsentPolicy::Ask => Auth::Public,
            None => return Err(Error::new(ErrorKind::Malformed)),
        };
        let (uris, logout_uris) = (self.uris()?, self.uris()?);
        let admission = self.admission()?;
        let resources = self.grants()?;
        let name =
            self.option(|r| Name::parse(r.text()?).map_err(|_| Error::new(ErrorKind::Malformed)))?;
        let backchannel = self.option(Self::backchannel)?;
        let role_claim = self.option(Self::role_claim)?;
        let incarnation = self.option(|r| r.take().map(Incarnation::from_bytes))?;
        if uris.is_empty() || !uri::fit(&uris, &logout_uris, backchannel.as_ref()) {
            return Err(Error::new(ErrorKind::Malformed));
        }
        Ok(ClientRecord {
            auth,
            uris,
            logout_uris,
            refresh,
            device,
            fresh,
            id_token_alg,
            admission,
            resources,
            name,
            backchannel,
            role_claim,
            incarnation,
            amr: None,
        })
    }

    fn uris(&mut self) -> Result<Vec<RedirectUri>, Error> {
        let n = usize::from(self.byte()?);
        if n > MAX_URIS {
            return Err(Error::new(ErrorKind::Malformed));
        }
        (0..n)
            .map(|_| RedirectUri::parse(self.text()?).and_then(RedirectUri::registrable))
            .collect()
    }

    fn grants(&mut self) -> Result<Vec<ResourceGrant>, Error> {
        let grants = self.list(|r| {
            let resource = r.resource()?;
            r.scopes().map(|s| ResourceGrant::new(resource, s))
        })?;
        resource::checked(grants).map_err(|_| Error::new(ErrorKind::Malformed))
    }

    pub(super) fn end(&self) -> Result<(), Error> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::Malformed))
        }
    }
}
