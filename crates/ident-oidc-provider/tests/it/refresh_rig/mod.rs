#![expect(dead_code, reason = "each row file uses some of these")]
use http::{Request, Response};
use ident_base::{Digest, UnixTime, b64url_encode};
use ident_oidc_provider::{Key, Outcome, Record, Step, SubjectState, SubjectWait, drive};

use crate::common::rig::{GENERATION, NOW, response};
use crate::common::{Host, Result};
use crate::token_rig::{
    AUTH_TIME, Fixture, NONCE, Tokens, Walk, basic, digest_of, request, secret_digest, text, tokens,
};

pub(crate) const RC: &str = "rotor";
pub(crate) const DEADLINE: u64 = 1_700_000_000 + 86_400;
pub(crate) const LATER: UnixTime = UnixTime::new(1_700_000_100);

pub(crate) struct Refreshing {
    pub(crate) f: Fixture,
    pub(crate) secret: String,
}

impl Refreshing {
    pub(crate) fn new() -> Result<Self> {
        let mut f = Fixture::new()?;
        f.session = true;
        let secret = f.refreshing_client(RC)?;
        Ok(Self { f, secret })
    }

    pub(crate) fn public() -> Result<Self> {
        let mut f = Fixture::new()?;
        f.session = true;
        f.public_refreshing(RC)?;
        let secret = String::new();
        Ok(Self { f, secret })
    }

    pub(crate) fn code_for(&mut self, scope: &str) -> Result<String> {
        self.f
            .code(&[("client_id", RC), ("scope", scope), ("nonce", NONCE)])
    }

    pub(crate) fn issue(&mut self) -> Result<Tokens> {
        let code = self.code_for("openid email offline_access")?;
        let secret = self.secret.clone();
        tokens(&self.f.redeem_as(RC, &secret, &code, NOW)?)
    }

    pub(crate) fn rotate(
        &mut self,
        token: &str,
        scope: Option<&str>,
        now: UnixTime,
    ) -> Result<Response<Vec<u8>>> {
        let secret = self.secret.clone();
        self.rotate_as(RC, &secret, token, scope, now)
    }

    pub(crate) fn asking(
        &mut self,
        request: &Request<Vec<u8>>,
        answer: Option<SubjectState>,
        now: UnixTime,
    ) -> Result<(Response<Vec<u8>>, Vec<String>)> {
        let step = self.f.rig.provider.token(request, now);
        let mut asked = Vec::new();
        let outcome = drive(
            step,
            &mut self.f.rig.store,
            &Host::new()?,
            &mut |wait: &SubjectWait| {
                assert_eq!(wait.session(), None);
                asked.push(wait.subject().as_str().to_owned());
                answer.clone()
            },
            now,
            &mut self.f.rig.entropy,
        )
        .map_err(|e| format!("{e:?}"))?;
        match outcome {
            Outcome::Respond(response) => Ok((response, asked)),
            other => Err(format!("not a response: {other:?}").into()),
        }
    }

    pub(crate) fn rotate_as(
        &mut self,
        client: &str,
        secret: &str,
        token: &str,
        scope: Option<&str>,
        now: UnixTime,
    ) -> Result<Response<Vec<u8>>> {
        let request = rotation(client, secret, token, scope)?;
        self.f.exchange(&request, now)
    }

    pub(crate) fn put(&mut self, key: Key, record: Record) -> Result {
        self.f.rig.put(key, record)
    }

    pub(crate) fn bytes(&self, key: &Key, now: UnixTime) -> Option<Vec<u8>> {
        self.f.rows(now).get(key).map(Record::encode)
    }
}

pub(crate) fn rotation(
    client: &str,
    secret: &str,
    token: &str,
    scope: Option<&str>,
) -> Result<Request<Vec<u8>>> {
    let auth = (!secret.is_empty()).then(|| basic(client, secret));
    let mut params = vec![("grant_type", "refresh_token"), ("refresh_token", token)];
    if auth.is_none() {
        params.push(("client_id", client));
    }
    if let Some(scope) = scope {
        params.push(("scope", scope));
    }
    request(auth.as_deref(), &params)
}

pub(crate) fn refresh_key(token: &str) -> Key {
    Key::Refresh(secret_digest(token))
}

pub(crate) fn refresh_bytes(
    scopes: &[&str],
    deadline: u64,
    access: &Digest,
    rotation: u32,
) -> Vec<u8> {
    let mut out = vec![1, 5];
    out.extend_from_slice(digest_of(RC).as_bytes());
    out.extend(text("alice"));
    out.extend_from_slice(&AUTH_TIME.to_be_bytes());
    out.extend_from_slice(&GENERATION.get().to_be_bytes());
    out.push(1);
    out.extend(text("sid-1"));
    out.extend(text("https://ident.rs/acr/pwd"));
    out.push(2);
    out.extend(text("pwd"));
    out.extend(text("mfa"));
    out.push(u8::try_from(scopes.len()).unwrap_or(0));
    for scope in scopes {
        out.extend(text(scope));
    }
    out.push(0);
    out.extend_from_slice(&deadline.to_be_bytes());
    out.extend_from_slice(access.as_bytes());
    out.extend_from_slice(&rotation.to_be_bytes());
    out
}

pub(crate) fn tombstone_bytes(client: &str, successor: &Digest, expires: u64) -> Vec<u8> {
    let mut out = vec![1, 1];
    out.extend_from_slice(digest_of(client).as_bytes());
    out.extend_from_slice(successor.as_bytes());
    out.extend_from_slice(&expires.to_be_bytes());
    out
}

pub(crate) fn spent_naming(
    client: &str,
    access: &Digest,
    successor: &Digest,
    expires: u64,
) -> Vec<u8> {
    let mut out = vec![1, 4];
    out.extend_from_slice(digest_of(client).as_bytes());
    out.push(1);
    out.extend_from_slice(access.as_bytes());
    out.push(1);
    out.extend_from_slice(successor.as_bytes());
    out.extend_from_slice(&expires.to_be_bytes());
    out
}

#[derive(Debug, serde::Deserialize)]
pub(crate) struct IdClaims {
    pub(crate) iss: String,
    pub(crate) sub: String,
    pub(crate) aud: String,
    pub(crate) iat: u64,
    pub(crate) exp: u64,
    pub(crate) auth_time: u64,
    pub(crate) nonce: Option<String>,
    pub(crate) sid: String,
    pub(crate) acr: String,
    pub(crate) amr: Vec<String>,
    pub(crate) email: Option<String>,
    pub(crate) email_verified: Option<bool>,
}

pub(crate) fn claims(id_token: &str) -> Result<IdClaims> {
    Ok(serde_json::from_str(&crate::token_rig::id_payload(
        id_token,
    )?)?)
}

pub(crate) struct Trace {
    pub(crate) loads: Vec<Vec<Key>>,
    pub(crate) commits: usize,
    pub(crate) guards: Vec<Vec<(Key, &'static str)>>,
    pub(crate) response: Response<Vec<u8>>,
}

impl Refreshing {
    pub(crate) fn trace(&mut self, request: &Request<Vec<u8>>, now: UnixTime) -> Result<Trace> {
        let rig = &mut self.f.rig;
        let step = rig.provider.token(request, now);
        let mut walk = Walk::new(now)?;
        let Step::Done(outcome) = walk.until(step, &mut rig.store, &mut rig.entropy, |_| false)?
        else {
            return Err("a request ends".into());
        };
        Ok(Trace {
            loads: walk.loads,
            commits: walk.guards.len(),
            guards: walk.guards,
            response: response(outcome)?,
        })
    }
}

pub(crate) fn text_of(byte: u8) -> String {
    b64url_encode(&[byte; 32])
}
