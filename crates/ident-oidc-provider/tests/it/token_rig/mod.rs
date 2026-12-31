#![expect(dead_code, reason = "each row file uses some of these")]
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request, Response};
use ident_base::{
    BrowserBinding, Effect, Failure, Guard, Secret, SecretBytes, Slot, Store, UnixTime,
    b64url_decode, b64url_encode,
};
use ident_jose::{AnySigner, Kid, SigningAlg};
use ident_oidc_provider::{
    Browser, Client, ClientSecret, Commit, ConsentPolicy, Decision, Generation, Grant, Key, Load,
    Outcome, Pkce, Provider, Record, Refresh, Step, SubjectState, TokenAlg, drive,
};
use ident_testkit::{MemStore, Seeded, form, seeded, vector};
use serde::Deserialize;

use crate::common::rig::{
    CB, CLIENT, GENERATION, NOW, Rig, apply, browser_under, code_of, query, registration,
    registration_alg,
};
use crate::common::rig::{active, session_claim};
use crate::common::{Held, Host, Op, Result};

pub(crate) const PUBLIC: &str = "pub";
pub(crate) const OPEN: &str = "open";
pub(crate) const AUTH_TIME: u64 = 1_699_999_990;
pub(crate) const NONCE: &str = "n-0S6_WzA2Mj";

/// RFC 7636 appendix B.
pub(crate) fn verifier() -> String {
    vector!("rfc7636/pkce.json").string("b-valid", "verifier")
}

pub(crate) fn basic(id: &str, secret: &str) -> String {
    form::basic(&form::percent(id), &form::percent(secret))
}

pub(crate) fn body(params: &[(&str, &str)]) -> String {
    form::query(params)
}

pub(crate) fn request(
    authorization: Option<&str>,
    params: &[(&str, &str)],
) -> Result<Request<Vec<u8>>> {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("https://op.example/token")
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some(value) = authorization {
        builder = builder.header(AUTHORIZATION, value);
    }
    Ok(builder.body(body(params).into_bytes())?)
}

pub(crate) fn redemption(client: &str, secret: &str, code: &str) -> Result<Request<Vec<u8>>> {
    if secret.is_empty() {
        return redemption_with(None, code, &[("client_id", client)]);
    }
    redemption_with(Some(&basic(client, secret)), code, &[])
}

pub(crate) fn redemption_with(
    authorization: Option<&str>,
    code: &str,
    more: &[(&str, &str)],
) -> Result<Request<Vec<u8>>> {
    let verifier = verifier();
    let mut params = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", CB),
        ("code_verifier", verifier.as_str()),
    ];
    params.extend_from_slice(more);
    request(authorization, &params)
}

pub(crate) fn bearer(token: &str) -> Result<Request<Vec<u8>>> {
    Ok(Request::builder()
        .method(Method::GET)
        .uri("https://op.example/userinfo")
        .header(AUTHORIZATION, format!("Bearer {token}"))
        .body(Vec::new())?)
}

pub(crate) struct Fixture {
    pub(crate) rig: Rig,
    pub(crate) secret: String,
    pub(crate) open_secret: String,
    pub(crate) answer: SubjectState,
    pub(crate) session: bool,
}

impl Fixture {
    pub(crate) fn new() -> Result<Self> {
        Self::over(Rig::new()?)
    }

    pub(crate) fn with_keys(keys: ident_oidc_provider::SigningKeys) -> Result<Self> {
        Self::over(Rig::with_keys(keys)?)
    }

    fn over(mut rig: Rig) -> Result<Self> {
        let (client, secret) = Client::confidential(
            registration(CLIENT, &[CB], Refresh::Denied)?,
            Pkce::Required,
            ConsentPolicy::Preauthorized,
            &mut rig.entropy,
        );
        let secret = Self::add(&mut rig, client, secret)?;
        let (client, open_secret) = Client::confidential(
            registration(OPEN, &[CB], Refresh::Denied)?,
            Pkce::IfSent,
            ConsentPolicy::Preauthorized,
            &mut rig.entropy,
        );
        let open_secret = Self::add(&mut rig, client, open_secret)?;
        rig.add(Client::public(registration(
            PUBLIC,
            &[CB],
            Refresh::Denied,
        )?))?;
        Ok(Self {
            rig,
            secret,
            open_secret,
            answer: active()?,
            session: false,
        })
    }

    fn add(rig: &mut Rig, client: Client, secret: ClientSecret) -> Result<String> {
        rig.add(client)?;
        Ok(secret.to_text())
    }

    pub(crate) fn code(&mut self, extra: &[(&str, &str)]) -> Result<String> {
        self.code_without(extra, &[])
    }

    pub(crate) fn code_without(&mut self, extra: &[(&str, &str)], drop: &[&str]) -> Result<String> {
        self.code_under(extra, drop, GENERATION)
    }

    pub(crate) fn code_under(
        &mut self,
        extra: &[(&str, &str)],
        drop: &[&str],
        generation: Generation,
    ) -> Result<String> {
        let b = if self.session {
            Browser::new(
                BrowserBinding::from(&Secret::new([7; 32])),
                Some(session_claim("alice", AUTH_TIME, generation)?),
            )
        } else {
            browser_under(Some(("alice", AUTH_TIME)), generation)?
        };
        let mut outcome = self.rig.get(&query(extra, drop)?, &b, NOW)?;
        if let Outcome::NeedConsent(ask) = outcome {
            let grant = Grant::new(ask.scopes().clone(), None);
            outcome = self
                .rig
                .resume(ask.ticket(), &b, Decision::Consented(grant), NOW)?;
        }
        code_of(outcome)
    }

    pub(crate) fn exchange(
        &mut self,
        request: &Request<Vec<u8>>,
        now: UnixTime,
    ) -> Result<Response<Vec<u8>>> {
        let step = self.rig.provider.token(request, now);
        self.finish(step, &Host::new()?, now)
    }

    pub(crate) fn finish(
        &mut self,
        step: Step,
        signer: &impl AnySigner,
        now: UnixTime,
    ) -> Result<Response<Vec<u8>>> {
        let state = self.answer.clone();
        match drive(
            step,
            &mut self.rig.store,
            signer,
            &mut |_| Some(state.clone()),
            now,
            &mut self.rig.entropy,
        )
        .map_err(|e| format!("{e:?}"))?
        {
            Outcome::Respond(response) => Ok(response),
            other => Err(format!("not a response: {other:?}").into()),
        }
    }

    pub(crate) fn redeem(&mut self, code: &str, now: UnixTime) -> Result<Response<Vec<u8>>> {
        let secret = self.secret.clone();
        self.redeem_as(CLIENT, &secret, code, now)
    }

    pub(crate) fn client_of(&mut self, id: &str, alg: TokenAlg) -> Result<String> {
        let (client, secret) = Client::confidential(
            registration_alg(id, &[CB], Refresh::Denied, alg)?,
            Pkce::Required,
            ConsentPolicy::Preauthorized,
            &mut self.rig.entropy,
        );
        Self::add(&mut self.rig, client, secret)
    }

    pub(crate) fn public_refreshing(&mut self, id: &str) -> Result {
        self.rig
            .add(Client::public(registration(id, &[CB], Refresh::Allowed)?))
    }

    pub(crate) fn refreshing_client(&mut self, id: &str) -> Result<String> {
        let (client, secret) = Client::confidential(
            registration(id, &[CB], Refresh::Allowed)?,
            Pkce::Required,
            ConsentPolicy::Preauthorized,
            &mut self.rig.entropy,
        );
        Self::add(&mut self.rig, client, secret)
    }

    pub(crate) fn redeem_as(
        &mut self,
        client: &str,
        secret: &str,
        code: &str,
        now: UnixTime,
    ) -> Result<Response<Vec<u8>>> {
        let request = redemption(client, secret, code)?;
        self.exchange(&request, now)
    }

    pub(crate) fn issue(&mut self, extra: &[(&str, &str)]) -> Result<Tokens> {
        let code = self.code(extra)?;
        tokens(&self.redeem(&code, NOW)?)
    }

    pub(crate) fn tells_the_same(&mut self, t: &Tokens, now: UnixTime) -> Result<String> {
        let step = self.rig.provider.userinfo(&bearer(&t.access_token)?, now);
        let told = crate::common::rig::response(self.rig.run(step, now)?)?;
        assert_eq!(told.status(), http::StatusCode::OK);
        let told = String::from_utf8(told.into_body())?;
        let account = told
            .strip_prefix(r#"{"sub":"alice""#)
            .ok_or("another subject")?;
        let payload = id_payload(&t.id_token)?;
        let login = payload.strip_suffix(account).ok_or(payload.clone())?;
        for claim in ["name", "preferred_username", "email", "groups"] {
            assert!(!login.contains(&format!("\"{claim}\"")), "{payload}");
        }
        Ok(account.to_owned())
    }

    pub(crate) fn rows(&self, now: UnixTime) -> std::collections::BTreeMap<Key, Record> {
        self.rig.rows(now)
    }

    pub(crate) fn until_signed(
        &mut self,
        client: &str,
        secret: &str,
        code: &str,
        now: UnixTime,
    ) -> Result<Step> {
        let request = redemption(client, secret, code)?;
        let rig = &mut self.rig;
        let step = rig.provider.token(&request, now);
        Walk::new(now)?.until(step, &mut rig.store, &mut rig.entropy, |step| {
            !matches!(step, Step::Load(_) | Step::Subject(_))
        })
    }

    pub(crate) fn commit_of(
        &mut self,
        request: &Request<Vec<u8>>,
        now: UnixTime,
        entropy: &mut Seeded,
    ) -> Result<Commit> {
        let mut snapshot = self.rig.store.clone();
        commit_on(&self.rig.provider, &mut snapshot, request, now, entropy)
    }
}

pub(crate) struct Walk {
    now: UnixTime,
    pub(crate) answer: Option<SubjectState>,
    pub(crate) loads: Vec<Vec<Key>>,
    pub(crate) guards: Vec<Vec<(Key, &'static str)>>,
}

impl Walk {
    pub(crate) fn new(now: UnixTime) -> Result<Self> {
        Ok(Self {
            now,
            answer: Some(active()?),
            loads: Vec::new(),
            guards: Vec::new(),
        })
    }

    pub(crate) fn take(
        &mut self,
        step: Step,
        store: &mut MemStore<Key, Record>,
        entropy: &mut Seeded,
    ) -> Result<Step> {
        Ok(match step {
            Step::Load(load) => {
                self.loads.push(load.keys().to_vec());
                let rows = store.load(load.keys(), self.now);
                load.resume(rows.map_err(|e| format!("{e:?}"))?, entropy)
            }
            Step::Subject(wait) => wait.resume(self.answer.clone()),
            Step::Sign(sign) => {
                let signature = Host::new()?.sign(
                    sign.alg().signing_alg(),
                    Some(sign.kid()),
                    sign.signing_input(),
                    entropy,
                )?;
                sign.resume(&signature)
            }
            Step::Commit(commit) => {
                self.guards.push(guards(&commit));
                let applied = store.apply(commit.effect(), self.now);
                commit.resume(applied.map_err(|e| format!("{e:?}"))?)
            }
            end => end,
        })
    }

    pub(crate) fn until(
        &mut self,
        mut step: Step,
        store: &mut MemStore<Key, Record>,
        entropy: &mut Seeded,
        stop: impl Fn(&Step) -> bool,
    ) -> Result<Step> {
        while !matches!(step, Step::Done(_)) && !stop(&step) {
            step = self.take(step, store, entropy)?;
        }
        Ok(step)
    }
}

pub(crate) fn commit_on(
    provider: &Provider,
    store: &mut MemStore<Key, Record>,
    request: &Request<Vec<u8>>,
    now: UnixTime,
    entropy: &mut Seeded,
) -> Result<Commit> {
    let step = provider.token(request, now);
    let stop = |step: &Step| matches!(step, Step::Commit(_));
    match Walk::new(now)?.until(step, store, entropy, stop)? {
        Step::Commit(commit) => Ok(commit),
        other => Err(format!("not a commit: {other:?}").into()),
    }
}

pub(crate) fn committing<'a>(
    provider: &'a Provider,
    request: &'a Request<Vec<u8>>,
    now: UnixTime,
) -> Op<'a> {
    Box::new(move |store, entropy| {
        commit_on(provider, store, request, now, entropy)
            .ok()
            .map(Held)
    })
}

pub(crate) fn settle_on(
    provider: &Provider,
    store: &mut MemStore<Key, Record>,
    request: &Request<Vec<u8>>,
    now: UnixTime,
    entropy: &mut Seeded,
) -> Result<Load> {
    let mut walk = Walk::new(now)?;
    let asked = |step: &Step| matches!(step, Step::Sign(_) | Step::Commit(_));
    let mut step = walk.until(provider.token(request, now), store, entropy, asked)?;
    while matches!(step, Step::Sign(_)) {
        step = walk.take(step, store, entropy)?;
    }
    match step {
        Step::Load(load) => Ok(load),
        other => Err(format!("not a load: {other:?}").into()),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Tokens {
    pub(crate) access_token: String,
    pub(crate) token_type: String,
    pub(crate) expires_in: u64,
    pub(crate) scope: String,
    #[serde(default)]
    pub(crate) refresh_token: Option<String>,
    pub(crate) id_token: String,
}

pub(crate) fn tokens(response: &Response<Vec<u8>>) -> Result<Tokens> {
    assert_eq!(response.status(), http::StatusCode::OK);
    Ok(serde_json::from_slice(response.body())?)
}

pub(crate) fn headers(response: &Response<Vec<u8>>) -> Vec<(String, String)> {
    let mut headers: Vec<_> = response
        .headers()
        .iter()
        .map(|(k, v)| {
            (
                k.to_string(),
                String::from_utf8_lossy(v.as_bytes()).into_owned(),
            )
        })
        .collect();
    headers.sort();
    headers
}

pub(crate) fn remove(f: &mut Fixture, key: Key) -> Result {
    f.rig.remove(key)
}

pub(crate) type Shape = (u16, Vec<(String, String)>, Vec<u8>);

pub(crate) fn shape(response: &Response<Vec<u8>>) -> Shape {
    (
        response.status().as_u16(),
        headers(response),
        response.body().clone(),
    )
}

pub(crate) fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

pub(crate) fn error_of(response: &Response<Vec<u8>>) -> (u16, String) {
    (
        response.status().as_u16(),
        String::from_utf8_lossy(response.body()).into_owned(),
    )
}

pub(crate) fn refused(status: u16, error: &str) -> (u16, String) {
    (status, format!(r#"{{"error":"{error}"}}"#))
}

pub(crate) fn gone() -> (u16, String) {
    refused(400, "invalid_grant")
}

pub(crate) fn digest_of(text: &str) -> ident_base::Digest {
    ident_base::SecretBytes::new(text.as_bytes().to_vec()).digest()
}

pub(crate) fn secret_digest(text: &str) -> ident_base::Digest {
    ident_base::Secret::<32>::from_b64url(text)
        .map(|s| s.digest())
        .unwrap_or_else(|_| ident_base::Digest::from_bytes([0; 32]))
}

pub(crate) fn text(s: &str) -> Vec<u8> {
    let mut out = u16::try_from(s.len()).unwrap_or(0).to_be_bytes().to_vec();
    out.extend_from_slice(s.as_bytes());
    out
}

/// Written from the layout and not by the encoder.
pub(crate) fn profile_bytes(
    username: &str,
    email: &str,
    verified: bool,
    name: &str,
    groups: &[&str],
) -> Vec<u8> {
    let mut out = text(username);
    out.extend(text(email));
    out.push(u8::from(verified));
    out.extend(text(name));
    out.push(u8::try_from(groups.len()).unwrap_or(0));
    for group in groups {
        out.extend(text(group));
    }
    out
}

pub(crate) fn access_bytes(client: &str, sub: &str, scopes: &[&str], expires: u64) -> Vec<u8> {
    let profile = profile_bytes(
        "alice",
        "a@example.org",
        true,
        "Alice Liddell",
        &["admin", "staff"],
    );
    access_bytes_with(client, sub, scopes, expires, &profile)
}

pub(crate) fn access_bytes_with(
    client: &str,
    sub: &str,
    scopes: &[&str],
    expires: u64,
    profile: &[u8],
) -> Vec<u8> {
    let mut out = vec![1, 8];
    out.extend_from_slice(digest_of(client).as_bytes());
    out.extend_from_slice(digest_of(client).as_bytes());
    out.extend(text(sub));
    out.push(u8::try_from(scopes.len()).unwrap_or(0));
    for scope in scopes {
        out.extend(text(scope));
    }
    out.extend_from_slice(profile);
    out.extend_from_slice(&expires.to_be_bytes());
    out
}

pub(crate) fn id_payload(token: &str) -> Result<String> {
    let part = token.split('.').nth(1).ok_or("no payload")?;
    Ok(String::from_utf8(b64url_decode(part)?)?)
}

pub(crate) fn header_of(token: &str) -> Result<String> {
    let part = token.split('.').next().ok_or("no header")?;
    Ok(String::from_utf8(b64url_decode(part)?)?)
}

pub(crate) fn id_head(at_hash: &str) -> String {
    format!(
        r#"{{"iss":"https://op.example","sub":"alice","aud":"{CLIENT}","exp":1700000600,"iat":1700000000,"auth_time":{AUTH_TIME},"nonce":"{NONCE}","at_hash":"{at_hash}""#
    )
}

/// OpenID Connect Core 3.1.3.6.
pub(crate) fn half_hash(text: &str) -> String {
    let digest = SecretBytes::new(text.as_bytes().to_vec()).digest();
    b64url_encode(digest.as_bytes().get(..16).unwrap_or_default())
}

pub(crate) fn spent_bytes(client: &str, access: &ident_base::Digest, expires: u64) -> Vec<u8> {
    let mut out = vec![1, 4];
    out.extend_from_slice(digest_of(client).as_bytes());
    out.push(1);
    out.extend_from_slice(access.as_bytes());
    out.push(0);
    out.extend_from_slice(&expires.to_be_bytes());
    out
}

pub(crate) struct Flipped;

impl AnySigner for Flipped {
    fn sign(
        &self,
        alg: SigningAlg,
        kid: Option<&Kid>,
        input: &[u8],
        e: &mut dyn ident_base::Entropy,
    ) -> core::result::Result<Vec<u8>, ident_jose::Error> {
        let mut signature = Host::new()
            .map_err(|_| ident_jose::Error::from(ident_jose::ErrorKind::Signer))?
            .sign(alg, kid, input, e)?;
        if let Some(first) = signature.first_mut() {
            *first ^= 1;
        }
        Ok(signature)
    }
}

pub(crate) fn guards(commit: &Commit) -> Vec<(Key, &'static str)> {
    let mut out: Vec<_> = commit
        .effect()
        .guards()
        .map(|guard| {
            let kind = match guard {
                Guard::Consume(_) => "consume",
                Guard::Unchanged(..) => "unchanged",
                Guard::Absent(_) => "absent",
                _ => "unknown",
            };
            (**guard.key(), kind)
        })
        .collect();
    out.sort();
    out
}

pub(crate) fn failures_when_rewritten(
    f: &Fixture,
    commit: &Commit,
    key: &Key,
) -> Result<Vec<(Key, Failure)>> {
    let mut store: MemStore<Key, Record> = f.rig.store.clone();
    let rows = store
        .load(core::slice::from_ref(key), NOW)
        .map_err(|e| format!("{e:?}"))?;
    let Some(Slot::Row(row)) = rows.get(key) else {
        return Err(format!("no row at {key:?}").into());
    };
    let record = row.record().clone();
    let rewrite = Effect::builder(&mut seeded(77))
        .update(*key, row, record.clone(), record.expiry())
        .build()
        .map_err(|e| format!("{e:?}"))?;
    apply(&mut store, &rewrite)?;
    let conflict = store
        .apply(commit.effect(), NOW)
        .map_err(|e| format!("{e:?}"))?
        .err()
        .ok_or("the commit applied over a row that changed")?;
    Ok(conflict.failures().to_vec())
}

pub(crate) fn failures_when_created(
    f: &Fixture,
    commit: &Commit,
    key: Key,
    record: Record,
) -> Result<Vec<(Key, Failure)>> {
    let mut store: MemStore<Key, Record> = f.rig.store.clone();
    let expiry = record.expiry();
    let create = Effect::builder(&mut seeded(77))
        .create(key, record, expiry)
        .build()
        .map_err(|e| format!("{e:?}"))?;
    apply(&mut store, &create)?;
    let conflict = store
        .apply(commit.effect(), NOW)
        .map_err(|e| format!("{e:?}"))?
        .err()
        .ok_or("the commit applied over a row that appeared")?;
    Ok(conflict.failures().to_vec())
}
