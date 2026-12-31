use http::{Request, Response};
use ident_base::{Effect, SecretBytes, Slot, Store, b64url_decode};
use ident_oidc_provider::{
    Client, ConsentPolicy, Key, KeyLead, KeyPurpose, Pkce, PublishedKey, Record, Refresh, Resource,
    ResourceGrant, ResourceId, Scopes, SigningKeys, Step, TokenAlg, register,
};

use crate::common::rig::{CB, NOW, registration_alg};
use crate::common::{Result, a2_pair, es_pair, mldsa_pair, published, rsa_pair};
use crate::token_rig::{Fixture, basic, redemption_with};

pub(crate) const API: &str = "https://api.example/v1";
pub(crate) const MCP: &str = "https://mcp.example";
pub(crate) const BOUND: &str = "bound";

pub(crate) fn resource_key(id: &str) -> Key {
    Key::Resource(SecretBytes::new(id.as_bytes().to_vec()).digest())
}

pub(crate) fn es_access_published_now() -> Result<SigningKeys> {
    Ok(SigningKeys::new(vec![
        published(&a2_pair()?, KeyPurpose::AccessToken)?,
        published(&rsa_pair()?, KeyPurpose::IdToken)?,
        PublishedKey::new(
            es_pair()?.public,
            KeyPurpose::AccessToken,
            KeyLead::Standard,
            NOW,
        )?,
    ])?)
}

pub(crate) struct Bound {
    pub(crate) f: Fixture,
    pub(crate) secret: String,
}

impl Bound {
    pub(crate) fn new(alg: TokenAlg, consent: ConsentPolicy) -> Result<Self> {
        let (access, id) = (KeyPurpose::AccessToken, KeyPurpose::IdToken);
        let (keys, id_alg) = match alg {
            TokenAlg::Rs256 => (
                vec![
                    published(&rsa_pair()?, access)?,
                    published(&a2_pair()?, id)?,
                    published(&es_pair()?, id)?,
                ],
                TokenAlg::Es256,
            ),
            _ => {
                let own = match alg {
                    TokenAlg::Es256 => es_pair()?,
                    _ => mldsa_pair()?,
                };
                (
                    vec![
                        published(&a2_pair()?, access)?,
                        published(&own, access)?,
                        published(&rsa_pair()?, id)?,
                    ],
                    TokenAlg::Rs256,
                )
            }
        };
        let mut f = Fixture::with_keys(SigningKeys::new(keys)?)?;
        let grant = |id: &str, scopes: &str| -> Result<ResourceGrant> {
            Ok(ResourceGrant::new(
                ResourceId::parse(id)?,
                Scopes::parse(scopes)?,
            ))
        };
        let grants = vec![
            grant(API, "admin groups openid read write")?,
            grant(MCP, "read")?,
        ];
        let (client, secret) = Client::confidential(
            registration_alg(BOUND, &[CB], Refresh::Allowed, id_alg)?.with_resources(grants)?,
            Pkce::IfSent,
            consent,
            &mut f.rig.entropy,
        );
        let client = register(client, &mut f.rig.entropy);
        let mut bound = Self {
            f,
            secret: secret.to_text(),
        };
        bound.apply(&client)?;
        for (id, scopes) in [(API, "groups list openid read write"), (MCP, "read write")] {
            let resource = Resource::new(ResourceId::parse(id)?, Scopes::parse(scopes)?, alg);
            let rig = &mut bound.f.rig;
            let effect = rig.provider.register_resource(resource, &mut rig.entropy)?;
            bound.apply(&effect)?;
        }
        Ok(bound)
    }

    pub(crate) fn apply(&mut self, effect: &Effect<Key, Record>) -> Result {
        self.f.rig.apply(effect)
    }

    pub(crate) fn code(&mut self, scope: &str, resource: &str) -> Result<String> {
        self.f.code(&[
            ("client_id", BOUND),
            ("scope", scope),
            ("resource", resource),
        ])
    }

    pub(crate) fn redemption(&self, code: &str, resources: &[&str]) -> Result<Request<Vec<u8>>> {
        let resources: Vec<_> = resources.iter().map(|r| ("resource", *r)).collect();
        redemption_with(Some(&basic(BOUND, &self.secret)), code, &resources)
    }

    pub(crate) fn redeem(&mut self, code: &str, resources: &[&str]) -> Result<Response<Vec<u8>>> {
        let request = self.redemption(code, resources)?;
        self.f.exchange(&request, NOW)
    }

    pub(crate) fn rescope(&mut self, scopes: &str) -> Result {
        let id = ResourceId::parse(API)?;
        let resource = Resource::new(id, Scopes::parse(scopes)?, TokenAlg::Rs256);
        let rig = &mut self.f.rig;
        let effect = rig.provider.register_resource(resource, &mut rig.entropy)?;
        let (_, record, _) = effect.puts().next().ok_or("no row")?;
        let key = resource_key(API);
        let rows = rig.store.load(&[key], NOW).map_err(|e| format!("{e:?}"))?;
        let Some(Slot::Row(row)) = rows.get(&key) else {
            return Err("no resource row".into());
        };
        let update = Effect::builder(&mut rig.entropy)
            .update(key, row, record.clone(), None)
            .build()
            .map_err(|e| format!("{e:?}"))?;
        self.apply(&update)
    }

    pub(crate) fn keys_when_refused(&mut self, request: &Request<Vec<u8>>) -> Result<Vec<Key>> {
        let rig = &mut self.f.rig;
        let Step::Load(load) = rig.provider.token(request, NOW) else {
            return Err("not a load".into());
        };
        let rows = rig.store.load(load.keys(), NOW);
        let step = load.resume(rows.map_err(|e| format!("{e:?}"))?, &mut rig.entropy);
        let Step::Subject(wait) = step else {
            return Err(format!("not a subject wait: {step:?}").into());
        };
        match wait.resume(None) {
            Step::Load(load) => Ok(load.keys().to_vec()),
            other => Err(format!("not a load: {other:?}").into()),
        }
    }
}

pub(crate) fn parts(token: &str) -> Result<(String, String)> {
    let mut parts = token.split('.').map(b64url_decode);
    let mut next = || -> Result<String> {
        Ok(String::from_utf8(
            parts.next().ok_or("a JWS has three parts")??,
        )?)
    };
    Ok((next()?, next()?))
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct Named {
    pub(crate) aud: String,
    pub(crate) scope: String,
    pub(crate) jti: String,
}

pub(crate) fn named(token: &str) -> Result<Named> {
    Ok(serde_json::from_str(&parts(token)?.1)?)
}
