#![expect(dead_code, reason = "each row file uses some of these")]
use http::{Request, Response};
use ident_base::{BrowserBinding, Secret, UnixTime, b64url_decode};
use ident_oidc_provider::{
    Browser, Client, ClientId, Commit, ConsentPolicy, Decision, DeviceEnd, DeviceGrant, Grant, Key,
    Outcome, Pkce, Record, Refresh, ResourceGrant, ResourceId, Scopes, SubjectState, TokenAlg,
    UserCode, drive,
};
use ident_testkit::seeded;
use serde::Deserialize;

use crate::common::rig::{
    CB, GENERATION, NOW, Rig, active, registration, registration_alg, response, session_claim,
};
use crate::common::{Host, Result};
use crate::jwt_rig::{API, Bound, MCP};
use crate::token_rig::{AUTH_TIME, Fixture, basic, remove, request};

pub(crate) const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub(crate) const BOX: &str = "box";
pub(crate) const OTHER: &str = "other";
pub(crate) const TV: &str = "tv";
pub(crate) const T: u64 = NOW.secs();
pub(crate) const LIFE: u64 = 900;

#[derive(Clone, Deserialize)]
pub(crate) struct Started {
    #[serde(rename = "device_code")]
    pub(crate) device: String,
    pub(crate) user_code: String,
}

impl Started {
    pub(crate) fn bare(device: &str) -> Self {
        Self {
            device: device.to_owned(),
            user_code: String::new(),
        }
    }

    pub(crate) fn key(&self) -> Result<Key> {
        let bytes = b64url_decode(&self.device)?.try_into();
        let bytes: [u8; 32] = bytes.map_err(|_| "32 bytes")?;
        Ok(Key::Device(Secret::new(bytes).digest()))
    }
}

pub(crate) fn start_on(
    rig: &mut Rig,
    authorization: Option<&str>,
    client: &str,
    scope: &str,
) -> Result<Started> {
    let answer = start_with(rig, authorization, client, &[("scope", scope)])?;
    Ok(serde_json::from_slice(answer.body())?)
}

pub(crate) fn start_with(
    rig: &mut Rig,
    authorization: Option<&str>,
    client: &str,
    params: &[(&str, &str)],
) -> Result<Response<Vec<u8>>> {
    let mut params = params.to_vec();
    if authorization.is_none() {
        params.push(("client_id", client));
    }
    let request = request(authorization, &params)?;
    let step = rig.provider.device_authorization(&request, NOW);
    response(rig.run(step, NOW)?)
}

pub(crate) fn ended(outcome: Outcome) -> Result<DeviceEnd> {
    match outcome {
        Outcome::Device(end) => Ok(end),
        other => Err(format!("not the end of a user code: {other:?}").into()),
    }
}

pub(crate) fn bound_box() -> Result<Client> {
    let grants = [(API, "read write"), (MCP, "read")]
        .map(|(id, scopes)| {
            Ok(ResourceGrant::new(
                ResourceId::parse(id)?,
                Scopes::parse(scopes)?,
            ))
        })
        .into_iter()
        .collect::<Result<_>>()?;
    let r = registration_alg(BOX, &[CB], Refresh::Allowed, TokenAlg::Es256)?;
    let r = r.with_resources(grants)?;
    Ok(Client::public(r.with_device_grant(DeviceGrant::Allowed)))
}

pub(crate) fn allowed(id: &str, grant: DeviceGrant) -> Result<Client> {
    let r = registration(id, &[CB], Refresh::Allowed)?;
    Ok(Client::public(r.with_device_grant(grant)))
}

pub(crate) fn allow_for(client: &str, scopes: &str) -> Result<Decision> {
    let grant = Grant::for_device(Scopes::parse(scopes)?, ClientId::parse(client)?);
    Ok(Decision::Consented(grant))
}

pub(crate) fn allow(scopes: &str) -> Result<Decision> {
    allow_for(BOX, scopes)
}

pub(crate) struct DeviceRig {
    pub(crate) f: Fixture,
    pub(crate) secret: String,
}

impl DeviceRig {
    pub(crate) fn new() -> Result<Self> {
        let mut f = Fixture::new()?;
        let tv = registration(TV, &[CB], Refresh::Denied)?.with_device_grant(DeviceGrant::Allowed);
        let consent = ConsentPolicy::Ask;
        let (tv, secret) = Client::confidential(tv, Pkce::IfSent, consent, &mut f.rig.entropy);
        let secret = secret.to_text();
        let mut rig = Self { f, secret };
        rig.add(tv)?;
        for id in [BOX, OTHER] {
            rig.add(allowed(id, DeviceGrant::Allowed)?)?;
        }
        Ok(rig)
    }

    pub(crate) fn bound() -> Result<Self> {
        let Bound { f, secret } = Bound::new(TokenAlg::Rs256, ConsentPolicy::Ask)?;
        let mut rig = Self { f, secret };
        rig.add(bound_box()?)?;
        Ok(rig)
    }

    fn add(&mut self, client: Client) -> Result {
        self.f.rig.add(client)
    }

    pub(crate) fn replace(&mut self, client: Client) -> Result {
        remove(&mut self.f, Key::Client(crate::token_rig::digest_of(BOX)))?;
        self.add(client)
    }

    pub(crate) fn start(&mut self, scope: &str) -> Result<Started> {
        self.start_as(BOX, scope)
    }

    pub(crate) fn start_as(&mut self, client: &str, scope: &str) -> Result<Started> {
        let auth = (client == TV).then(|| basic(TV, &self.secret));
        start_on(&mut self.f.rig, auth.as_deref(), client, scope)
    }

    fn decide(&mut self, code: &Started, decision: Decision) -> Result<DeviceEnd> {
        let binding = BrowserBinding::from(&Secret::new([7; 32]));
        let claim = session_claim("alice", AUTH_TIME, GENERATION)?;
        let browser = Browser::new(binding, Some(claim));
        let user = UserCode::parse(&code.user_code)?;
        let step = self.f.rig.provider.device_verify(&user, &browser, NOW);
        let Outcome::NeedConsent(need) = self.f.rig.run(step, NOW)? else {
            return Err("not asked".into());
        };
        ended(self.f.rig.resume(need.ticket(), &browser, decision, NOW)?)
    }

    pub(crate) fn approve(&mut self, code: &Started, scopes: &str) -> Result {
        self.approve_as(BOX, code, scopes)
    }

    pub(crate) fn approve_as(&mut self, client: &str, code: &Started, scopes: &str) -> Result {
        let end = self.decide(code, allow_for(client, scopes)?)?;
        assert_eq!(end, DeviceEnd::Allowed);
        Ok(())
    }

    pub(crate) fn deny(&mut self, code: &Started) -> Result {
        assert_eq!(self.decide(code, Decision::Denied)?, DeviceEnd::Denied);
        Ok(())
    }

    pub(crate) fn approved(&mut self, scope: &str) -> Result<Started> {
        let code = self.start(scope)?;
        self.approve(&code, scope)?;
        Ok(code)
    }

    pub(crate) fn approved_at(&mut self, scope: &str, resource: &str) -> Result<Started> {
        let asked = [("scope", scope), ("resource", resource)];
        let answer = start_with(&mut self.f.rig, None, BOX, &asked)?;
        let code = serde_json::from_slice(answer.body())?;
        self.approve(&code, scope)?;
        Ok(code)
    }

    pub(crate) fn request_at(
        &self,
        code: &Started,
        resources: &[&str],
    ) -> Result<Request<Vec<u8>>> {
        let mut params = vec![
            ("grant_type", GRANT),
            ("device_code", code.device.as_str()),
            ("client_id", BOX),
        ];
        params.extend(resources.iter().map(|r| ("resource", *r)));
        request(None, &params)
    }

    pub(crate) fn key(&self, code: &Started) -> Result<Key> {
        code.key()
    }

    pub(crate) fn row(&self, code: &Started, now: UnixTime) -> Result<Option<Vec<u8>>> {
        let key = self.key(code)?;
        Ok(self.f.rows(now).get(&key).map(Record::encode))
    }

    pub(crate) fn request(&self, code: &Started) -> Result<Request<Vec<u8>>> {
        self.request_as(None, Some(BOX), code)
    }

    pub(crate) fn request_as(
        &self,
        auth: Option<&str>,
        client_id: Option<&str>,
        code: &Started,
    ) -> Result<Request<Vec<u8>>> {
        let mut params = vec![("grant_type", GRANT), ("device_code", code.device.as_str())];
        params.extend(client_id.map(|id| ("client_id", id)));
        request(auth, &params)
    }

    pub(crate) fn answered(
        &mut self,
        request: &Request<Vec<u8>>,
        now: UnixTime,
        answer: Option<SubjectState>,
    ) -> Result<Response<Vec<u8>>> {
        let step = self.f.rig.provider.token(request, now);
        let rig = &mut self.f.rig;
        let ask = &mut |_: &_| answer.clone();
        let outcome = drive(
            step,
            &mut rig.store,
            &Host::new()?,
            ask,
            now,
            &mut rig.entropy,
        )
        .map_err(|e| format!("{e:?}"))?;
        response(outcome)
    }

    pub(crate) fn send(
        &mut self,
        request: &Request<Vec<u8>>,
        now: UnixTime,
    ) -> Result<Response<Vec<u8>>> {
        self.answered(request, now, Some(active()?))
    }

    pub(crate) fn poll(&mut self, code: &Started, now: UnixTime) -> Result<Response<Vec<u8>>> {
        let request = self.request(code)?;
        self.send(&request, now)
    }

    pub(crate) fn commit(&mut self, request: &Request<Vec<u8>>, now: UnixTime) -> Result<Commit> {
        self.f.commit_of(request, now, &mut seeded(11))
    }
}
