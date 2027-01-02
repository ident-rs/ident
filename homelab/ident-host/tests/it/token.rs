use crate::common;

use common::{digest, interop};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

use common::member::joined;
use common::pair;
use common::passkey::{Authenticator, join, login, run, staff_in};
use common::ring::rs;
use common::{
    CB, Check, CoreObject, Keyed, Mem, Object0, Rig, Script, Shape, T0, address, admitted, at,
    authorize_request, bare, binding, block_on, browser_cookie, lent, ok, pages, provider, request,
    respond, resume_request, resumed_to, shape, state, undressed,
};
use http::header::{AUTHORIZATION, CONTENT_TYPE, LOCATION};
use http::{Request, Response};
use ident_accounts::{
    AccountId, BrowserToken, Core, FullName, Group, Groups, LoggedIn, Refusal, SESSION_COOKIE,
    SessionToken, Step, Visit,
};
use ident_base::{
    Conflict, Effect, Receipt, Row, Rows, Slot, Store, UnixTime, b64url_decode, b64url_encode,
};
use ident_host::{
    Asked, Counter, Deployment, Generated, KeyCustody, MAX_LISTED, Object, ProviderKey,
    RESUME_PATH, Ring, RingEntry, RingKey, RpcError, Run, SoftCustody, default_lifetimes,
    run_schedule, serve,
};
use ident_jose::{
    AnySigner as _, AnySigningKey, AnyVerifyKey, JwkEntry, JwkSet, Jws, SecretJwk, SigningAlg,
};
use ident_oidc_provider::{
    AuthnClaim, BackchannelLogout, Browser, Client, ClientId, ConsentPolicy, EMERGENCY_LEAD_SECS,
    Email, Generation, IssuerUrl, Key, KeyLead, KeyPurpose, MAX_TARGET, Name, Pkce, Profile,
    Provider, Record, RedirectUri, Refresh, Registration, Subject, SubjectState, TokenAlg,
    Username, drive, register,
};
use ident_testkit::{MemStore, Seeded, form, seeded, vector};
use serde::Deserialize;

pub(crate) const ID: &str = "https://example.org";
const FORM: &str = "application/x-www-form-urlencoded";
const NONCE: &str = "n-0S6_WzA2Mj";
pub(crate) const BROWSER: u64 = 7;
pub(crate) const SECRET: &str = "dGhlIHNlY3JldCBvZiBvbmUgbGlzdGVkIGNsaWVudCE";
pub(crate) const INVALID_GRANT: &[u8] = br#"{"error":"invalid_grant"}"#;

type Calls = Vec<(Object, &'static str)>;

#[derive(Deserialize)]
pub(crate) struct Tokens {
    pub(crate) access_token: String,
    token_type: String,
    expires_in: u64,
    scope: String,
    pub(crate) refresh_token: Option<String>,
    pub(crate) id_token: String,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct Claims {
    iss: String,
    sub: String,
    aud: String,
    exp: u64,
    iat: u64,
    auth_time: u64,
    nonce: Option<String>,
    acr: String,
    amr: Vec<String>,
    sid: String,
    email: Option<String>,
}

fn entry(generated: Generated, purpose: KeyPurpose, alg: TokenAlg) -> Result<RingEntry, String> {
    ok(RingEntry::new(
        generated,
        purpose,
        alg,
        KeyLead::Standard,
        at(1_000),
    ))
}

pub(crate) struct Registered {
    pub(crate) id: &'static str,
    pub(crate) key: Key,
    pub(crate) secret: String,
}

struct Both<'a> {
    oracle: &'a mut MemStore<Key, Record>,
    object: &'a RefCell<Object0>,
    e: Seeded,
}

impl Store<Key, Record> for Both<'_> {
    type Error = String;

    fn load(&mut self, keys: &[Key], now: UnixTime) -> Result<Rows<Key, Record>, String> {
        ok(self.oracle.load(keys, now))
    }

    fn apply(
        &mut self,
        effect: &Effect<Key, Record>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<Key>>, String> {
        for (key, record, expiry) in effect.puts() {
            let copied = Effect::created(
                &mut self.e,
                ProviderKey::Provider(*key),
                ident_base::Codec::encode(record),
                expiry,
            );
            ok(ok(self.object.borrow_mut().apply(&copied, now))?)?;
        }
        ok(self.oracle.apply(effect, now))
    }
}

pub(crate) struct Site {
    pub(crate) rig: Rig,
    pub(crate) custody: SoftCustody,
    ring: Ring,
    pub(crate) clients: Vec<Registered>,
    pub(crate) live: LoggedIn,
    pub(crate) device: RefCell<Authenticator>,
    pub(crate) account: AccountId,
    home: Object,
    next: Cell<u64>,
}

impl Site {
    pub(crate) fn new() -> Result<Self, String> {
        let mut rig = Rig::new()?;
        let custody = common::custody::held(&[(1, 7)])?;
        let es = ok(block_on(custody.generate(
            KeyPurpose::IdToken,
            TokenAlg::Es256,
            &mut seeded(21),
        ))?)?;
        let entries = vec![
            rs(
                vector!("rfc7638/thumbprint.json"),
                "s31-rsa",
                KeyPurpose::AccessToken,
            )?,
            rs(
                vector!("rfc7515/jws.json"),
                "a2-rs256-valid",
                KeyPurpose::IdToken,
            )?,
            entry(es, KeyPurpose::IdToken, TokenAlg::Es256)?,
        ];
        let start = ok(Ring::start(entries, &mut seeded(9)))?;
        ok(ok(rig.mem.store.borrow_mut().apply(&start, at(T0)))?)?;
        let ring = ok(block_on(Ring::read(&rig.mem, rig.mem.clock()))?)?.ok_or("no ring")?;
        rig.provider = ok(Provider::new(
            ok(IssuerUrl::parse(ID))?,
            provider()?.lifetimes(),
            ok(ring.signing_keys())?,
        ))?;
        let clients = vec![
            enrolled(&mut rig, "web", TokenAlg::Es256, 31)?,
            enrolled(&mut rig, "old", TokenAlg::Rs256, 32)?,
        ];
        let mut device = Authenticator::new();
        let live = staff_in(
            &rig,
            &BrowserToken::generate(&mut seeded(BROWSER)),
            &mut device,
            T0,
        )?;
        let account = live.token().account().clone();
        Ok(Self {
            rig,
            custody,
            ring,
            clients,
            live,
            device: RefCell::new(device),
            home: Object::Account(account.clone()),
            account,
            next: Cell::new(1_000),
        })
    }

    pub(crate) fn shell(&self) -> Keyed<&Mem, &SoftCustody, SoftCustody> {
        lent(&self.rig.mem, &self.custody)
    }

    pub(crate) fn seed(&self) -> u64 {
        let seed = self.next.get();
        self.next.set(seed.saturating_add(1));
        seed
    }

    pub(crate) fn send(
        &self,
        request: &Request<Vec<u8>>,
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        let deployment = Deployment::new(address(ID)?, provider()?.lifetimes(), pages::none()?);
        self.send_to(&deployment, request, seed)
    }

    pub(crate) fn send_to(
        &self,
        deployment: &Deployment,
        request: &Request<Vec<u8>>,
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        self.rig.mem.seed.set(seed);
        self.rig.mem.forget();
        undressed(block_on(serve(
            &self.shell(),
            &self.rig.core,
            deployment,
            request.clone(),
        ))?)
    }

    pub(crate) fn put_in(&self, names: &[&str], seed: u64) -> Check {
        let groups = names.iter().map(|name| ok(Group::parse(name)));
        let groups = ok(Groups::new(groups.collect::<Result<_, _>>()?))?;
        let (mem, core, token) = (&self.rig.mem, &self.rig.core, self.live.token());
        let own = ok(run(
            mem,
            core.overview(token, mem.clock()),
            &mut seeded(seed),
        )?)?;
        let had = own.groups().clone();
        let step = core.set_groups(token, &self.account, had, groups, mem.clock());
        ok(run(mem, step, &mut seeded(seed))?)?;
        Ok(())
    }

    fn listed(&self) -> Vec<Key> {
        self.rows()
            .into_keys()
            .filter_map(|key| match key {
                ProviderKey::Provider(key @ (Key::Client(_) | Key::Resource(_))) => Some(key),
                _ => None,
            })
            .collect()
    }

    fn unserved(&self, request: &Request<Vec<u8>>, want: &Calls, what: &str) -> Check {
        let before = self.rows();
        let got = self.send(request, self.seed())?;
        common::answer::unanswered(&got, what);
        assert_eq!(self.rig.mem.calls(), *want, "{what}");
        assert_eq!(self.rows(), before, "{what}");
        self.rig.mem.stuck.borrow_mut().clear();
        Ok(())
    }

    pub(crate) fn answered(
        &mut self,
        request: &Request<Vec<u8>>,
    ) -> Result<Response<Vec<u8>>, String> {
        let seed = self.seed();
        let got = self.send(request, seed)?;
        let want = self.oracle(request, seed)?;
        assert_eq!(shape(&got), shape(&want));
        assert_eq!(self.rows(), self.rig.wrapped(&self.rig.oracle));
        Ok(got)
    }

    fn oracle(
        &mut self,
        request: &Request<Vec<u8>>,
        seed: u64,
    ) -> Result<Response<Vec<u8>>, String> {
        let now = self.rig.mem.clock();
        let step = if request.uri().path() == "/userinfo" {
            self.rig.provider.userinfo(request, now)
        } else {
            self.rig.provider.token(request, now)
        };
        let (mem, core) = (&self.rig.mem, &self.rig.core);
        let mut failed = None;
        let outcome = ok(drive(
            step,
            &mut self.rig.oracle,
            &self.custody.signer(&self.ring),
            &mut |wait| {
                state(mem, core, wait, now).unwrap_or_else(|error| {
                    failed = Some(error);
                    None
                })
            },
            now,
            &mut seeded(seed),
        ))?;
        match failed {
            Some(error) => Err(error),
            None => respond(outcome),
        }
    }

    fn rows(&self) -> BTreeMap<ProviderKey, Vec<u8>> {
        self.rig
            .object_contents()
            .into_iter()
            .filter(|(key, _)| matches!(key, ProviderKey::Provider(_)))
            .collect()
    }

    fn asked(&self, client: &str) -> Result<Request<Vec<u8>>, String> {
        authorize_request(
            &[
                ("client_id", client),
                ("scope", "openid email profile"),
                ("nonce", NONCE),
            ],
            &[
                browser_cookie(BROWSER),
                self.rig.session_cookie(self.live.token()),
            ],
        )
    }

    pub(crate) fn code(&mut self, client: &str) -> Result<String, String> {
        let request = self.asked(client)?;
        let seed = self.seed();
        let before = self.rig.mem.core_store(&self.home);
        let got = self.send(&request, seed)?;
        let want =
            self.rig
                .oracle_session(&request, binding(BROWSER), seed, self.live.token(), before)?;
        assert_eq!(shape(&got), shape(&respond(want.outcome)?));
        assert_eq!(self.rows(), self.rig.wrapped(&self.rig.oracle));
        assert_eq!(self.rig.mem.core_contents(&self.home), want.account);
        code_in(&got)
    }

    fn code_of(&mut self, subject: &str) -> Result<String, String> {
        let request = self.asked("web")?;
        let (seed, copy) = (self.seed(), seeded(self.seed()));
        let now = self.rig.mem.clock();
        let claim = AuthnClaim::new(ok(Subject::parse(subject))?, at(T0), Generation::new(1));
        let member = ok(Profile::new(
            ok(Username::parse("alice"))?,
            ok(Email::parse("alice@example.org"))?,
            true,
            ok(Name::parse("Alice"))?,
            vec![ok(ident_oidc_provider::Group::parse("staff"))?],
        ))?;
        let step = self.rig.provider.authorize(
            &request,
            &Browser::new(binding(BROWSER), Some(claim)),
            now,
        );
        let outcome = drive(
            step,
            &mut Both {
                oracle: &mut self.rig.oracle,
                object: &self.rig.mem.store,
                e: copy,
            },
            &self.custody.signer(&self.ring),
            &mut |_| Some(SubjectState::new(Generation::new(1), true, member.clone())),
            now,
            &mut seeded(seed),
        )?;
        code_in(&respond(outcome)?)
    }

    fn registered(&self, id: &str) -> Result<&Registered, String> {
        self.clients
            .iter()
            .find(|client| client.id == id)
            .ok_or_else(|| format!("no client {id}"))
    }

    pub(crate) fn redeem(&self, client: &str, code: &str) -> Result<Request<Vec<u8>>, String> {
        let client = self.registered(client)?;
        let redirect = CB.replace(':', "%3A").replace('/', "%2F");
        let body = format!(
            "grant_type=authorization_code&code={code}&redirect_uri={redirect}&code_verifier={}",
            vector!("rfc7636/pkce.json").string("b-valid", "verifier")
        );
        ok(Request::builder()
            .method("POST")
            .uri(format!("{ID}/token"))
            .header(CONTENT_TYPE, FORM)
            .header(AUTHORIZATION, form::basic(client.id, &client.secret))
            .body(body.into_bytes()))
    }

    fn calls(&self, rest: &str) -> Result<Calls, String> {
        let rest = rest.replace('S', "AP");
        "PPP"
            .chars()
            .chain(rest.chars())
            .map(|call| match call {
                'P' => Ok((Object::Provider, "load")),
                'W' => Ok((Object::Provider, "apply")),
                'A' => Ok((self.home.clone(), "load")),
                other => Err(format!("no call {other}")),
            })
            .collect()
    }
}

fn enrolled(
    rig: &mut Rig,
    id: &'static str,
    alg: TokenAlg,
    seed: u64,
) -> Result<Registered, String> {
    registered(rig, id, alg, None, seed)
}

pub(crate) fn registered(
    rig: &mut Rig,
    id: &'static str,
    alg: TokenAlg,
    told: Option<BackchannelLogout>,
    seed: u64,
) -> Result<Registered, String> {
    let mut e = seeded(seed);
    let registration = ok(Registration::new(
        ok(ClientId::parse(id))?,
        vec![ok(RedirectUri::parse(CB))?],
        Refresh::Denied,
        alg,
        admitted("staff")?,
    ))?;
    let registration = match told {
        Some(told) => ok(registration.with_backchannel_logout(told))?,
        None => registration,
    };
    let (client, secret) = Client::confidential(
        registration,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut e,
    );
    let effect = register(client, &mut e);
    let key = effect
        .puts()
        .map(|(key, _, _)| *key)
        .next()
        .ok_or("the registration puts no row")?;
    let lifted = ok(effect.clone().lift(ProviderKey::Provider, |record| {
        ident_base::Codec::encode(&record)
    }))?;
    ok(ok(rig.mem.store.borrow_mut().apply(&lifted, at(T0)))?)?;
    ok(ok(rig.oracle.apply(&effect, at(T0)))?)?;
    Ok(Registered {
        id,
        key,
        secret: secret.to_text(),
    })
}

pub(crate) fn code_in(response: &Response<Vec<u8>>) -> Result<String, String> {
    let location = response
        .headers()
        .get(LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or("no Location")?;
    location
        .split_once('?')
        .map(|(_, query)| query)
        .unwrap_or_default()
        .split('&')
        .find_map(|pair| pair.strip_prefix("code="))
        .map(str::to_owned)
        .ok_or_else(|| format!("no code in {location}"))
}

pub(crate) fn userinfo(token: Option<&str>) -> Result<Request<Vec<u8>>, String> {
    let mut asked = request("GET", &format!("{ID}/userinfo"), &[])?;
    if let Some(token) = token {
        let value = ok(format!("Bearer {token}").parse())?;
        asked.headers_mut().insert(AUTHORIZATION, value);
    }
    Ok(asked)
}

pub(crate) fn json(status: u16, body: &[u8]) -> Shape {
    let headers = lines(&[
        ("content-type", "application/json"),
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
    ]);
    (status, headers, body.to_vec())
}

fn lines(lines: &[(&str, &str)]) -> Vec<(String, Vec<u8>)> {
    lines
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.as_bytes().to_vec()))
        .collect()
}

fn challenged(challenge: &str) -> Shape {
    let headers = lines(&[
        ("www-authenticate", challenge),
        ("cache-control", "no-store"),
        ("pragma", "no-cache"),
    ]);
    (401, headers, Vec::new())
}

pub(crate) fn tokens(response: &Response<Vec<u8>>) -> Result<Tokens, String> {
    assert_eq!(response.status().as_u16(), 200);
    ok(serde_json::from_slice(response.body()))
}

#[test]
fn a_client_completes_its_first_sign_in() -> Check {
    let mut site = Site::new()?;
    let code = site.code("web")?;
    let redeem = site.redeem("web", &code)?;
    let got = site.answered(&redeem)?;
    assert_eq!(shape(&got), json(200, got.body()));
    let issued = tokens(&got)?;
    assert_eq!(issued.token_type, "Bearer");
    assert_eq!(issued.expires_in, 3_600);
    assert_eq!(issued.scope, "email openid profile");
    assert_eq!(issued.refresh_token, None);

    let jwks = site.send(&request("GET", &format!("{ID}/jwks.json"), &[])?, 0)?;
    assert_eq!(jwks.status().as_u16(), 200);
    let set = ok(JwkSet::decode_public(jwks.body()))?;
    let kid = site
        .ring
        .entries()
        .iter()
        .find(|entry| entry.alg() == TokenAlg::Es256)
        .map(|entry| entry.kid().clone())
        .ok_or("no ES256 entry")?;
    let Some(JwkEntry::Public(jwk)) = set.find(&kid) else {
        return Err("the JWKS lacks the ES256 key".to_owned());
    };
    let jws = ok(Jws::parse(&issued.id_token))?;
    assert_eq!(jws.kids(), core::slice::from_ref(&kid));
    let payload = ok(jws.verify_any(&ok(AnyVerifyKey::from_jwk(jwk))?))?;
    let claims: Claims = ok(serde_json::from_slice(payload.bytes()))?;
    let sub = site.account.to_string();
    let want = Claims {
        iss: ID.to_owned(),
        sub: sub.clone(),
        aud: "web".to_owned(),
        exp: T0 + 605,
        iat: T0 + 5,
        auth_time: T0,
        nonce: Some(NONCE.to_owned()),
        acr: "https://ident.rs/acr/mfa".to_owned(),
        amr: ["pop", "user", "mfa"].map(str::to_owned).to_vec(),
        sid: site.live.context().session().to_string(),
        email: Some("ada@example.org".to_owned()),
    };
    assert_eq!(claims, want);

    let ask = userinfo(Some(&issued.access_token))?;
    let told = site.answered(&ask)?;
    let body = format!(
        r#"{{"sub":"{sub}","name":"Ada","preferred_username":"ada","email":"ada@example.org","email_verified":true}}"#
    );
    assert_eq!(shape(&told), json(200, body.as_bytes()));
    assert_eq!(site.rig.mem.calls(), site.calls("PP")?);

    let (mem, core) = (&site.rig.mem, &site.rig.core);
    let name = ok(FullName::parse("Ada, Countess"))?;
    let step = core.rename(site.live.token(), name, mem.clock());
    ok(run(mem, step, &mut seeded(902))?)?;
    assert_eq!(shape(&site.answered(&ask)?), json(200, body.as_bytes()));
    let code = site.code("web")?;
    let got = site.answered(&site.redeem("web", &code)?)?;
    let next = userinfo(Some(&tokens(&got)?.access_token))?;
    let body = body.replace(r#""Ada""#, r#""Ada, Countess""#);
    assert_eq!(shape(&site.answered(&next)?), json(200, body.as_bytes()));

    let none = site.answered(&userinfo(None)?)?;
    assert_eq!(shape(&none), challenged(r#"Bearer realm="userinfo""#));
    assert_eq!(site.rig.mem.calls(), site.calls("")?);

    let again = site.answered(&redeem)?;
    assert_eq!(shape(&again), json(400, INVALID_GRANT));
    let ended = site.answered(&ask)?;
    assert_eq!(shape(&ended), challenged(r#"Bearer error="invalid_token""#));
    Ok(())
}

#[test]
fn the_id_token_of_a_login_by_password_and_code_names_both() -> Check {
    let site = Site::new()?;
    let rig = &site.rig;
    let browser = BrowserToken::generate(&mut seeded(BROWSER));
    let jar = pair::by_password(rig, &site.live, &browser, 140)?;
    let now = rig.mem.now.get();
    let token = ok(SessionToken::parse(jar.value(SESSION_COOKIE)?))?;
    let step = rig.core.visit(&token, rig.mem.clock());
    let Visit::Session(live) = run(&rig.mem, step, &mut seeded(144))? else {
        return Err("no session".to_owned());
    };

    let asked = authorize_request(&[("client_id", "web")], &jar.lines())?;
    let code = code_in(&site.send(&asked, 145)?)?;
    let issued = tokens(&site.send(&site.redeem("web", &code)?, 146)?)?;
    let payload = issued.id_token.split('.').nth(1).ok_or("no payload")?;
    let claims: Claims = ok(serde_json::from_slice(&ok(b64url_decode(payload))?))?;
    assert_eq!(claims.sub, site.account.to_string());
    assert_eq!(claims.auth_time, now);
    assert_eq!(claims.acr, "https://ident.rs/acr/mfa");
    assert_eq!(claims.amr, ["pwd", "otp", "mfa"]);
    assert_eq!(claims.sid, live.context().session().to_string());
    assert_ne!(claims.sid, site.live.context().session().to_string());
    Ok(())
}

#[test]
fn the_id_token_of_the_longest_account_fits_the_sign_out_address() -> Check {
    let site = Site::new()?;
    let (mem, core, token) = (&site.rig.mem, &site.rig.core, site.live.token());
    let name = ok(FullName::parse(&"\u{1f600}".repeat(64)))?;
    ok(run(
        mem,
        core.rename(token, name, mem.clock()),
        &mut seeded(90),
    )?)?;
    let short = 32 + 254 + 1 - "ada".len() - "ada@example.org".len() + 32 - "staff".len();
    let longest = (1..ident_accounts::MAX_GROUPS).map(|i| format!("g{i:0>31}"));
    let groups = longest.chain(["staff".to_owned()]);
    let groups = groups.map(|name| ok(Group::parse(&name)));
    let groups = ok(Groups::new(groups.collect::<Result<_, _>>()?))?;
    let own = ok(run(
        mem,
        core.overview(token, mem.clock()),
        &mut seeded(92),
    )?)?;
    let step = core.set_groups(
        token,
        &site.account,
        own.groups().clone(),
        groups,
        mem.clock(),
    );
    ok(run(mem, step, &mut seeded(93))?)?;

    let cookies = [browser_cookie(BROWSER), site.rig.session_cookie(token)];
    let scope = ("scope", "openid profile email groups");
    let asked = authorize_request(&[("client_id", "web"), scope, ("nonce", NONCE)], &cookies)?;
    let code = code_in(&site.send(&asked, site.seed())?)?;
    let issued = tokens(&site.send(&site.redeem("web", &code)?, site.seed())?)?;
    let [header, part, _] = ok(<[&str; 3]>::try_from(
        issued.id_token.split('.').collect::<Vec<_>>(),
    ))?;
    let payload = ok(String::from_utf8(ok(b64url_decode(part))?))?;
    let told = site.send(&userinfo(Some(&issued.access_token))?, site.seed())?;
    let told = ok(String::from_utf8(told.into_body()))?;
    let account = told
        .strip_prefix(&format!(r#"{{"sub":"{}""#, site.account))
        .ok_or("another subject")?;
    assert!(payload.ends_with(account), "{payload}");
    assert_eq!(account.len() - 1 + short, 3_981);

    let others = ID.len() + "web".len() + NONCE.len();
    let encoded = |bytes: usize| (bytes * 4).div_ceil(3);
    let length = |given: usize, signature: usize| {
        header.len() + encoded(payload.len() + short + given - others) + encoded(signature) + 2
    };
    assert!(length(600, 64) <= 6_640);
    assert!(length(600, 384) <= 7_060);
    let path = "/end_session?id_token_hint=".len();
    assert!(path + length(600, 384) + 1_000 <= MAX_TARGET);
    let fewer = (ident_accounts::MAX_GROUPS - 32) * 35;
    let hint = path + length(100, 3_309) + encoded(4) - encoded(fewer);
    assert!(hint + 800 <= MAX_TARGET, "{hint}");
    Ok(())
}

#[test]
fn the_access_token_of_somebody_in_the_most_groups() -> Check {
    const API: &str = "https://api.example.org";
    let mut site = Site::new()?;
    site.clients.push(Registered {
        id: "app",
        key: Key::Client(digest("app")),
        secret: SECRET.to_owned(),
    });
    let names: Vec<String> = (0..ident_accounts::MAX_GROUPS)
        .map(|i| format!("g{i:0>31}"))
        .collect();
    site.put_in(&names.iter().map(String::as_str).collect::<Vec<_>>(), 90)?;
    let grant = format!(r#"{{"resources":[{{"resource":"{API}","scope":"read"}}],"#);
    let list = list_of(&["app"], &[API], "ES256");
    let list = list.replacen(r#"{"client_id""#, &format!(r#"{grant}"client_id""#), 1);
    let list = list.replace(STAFF, &format!(r#"["{}"]"#, names[0]));
    let with = listing(&list)?;
    let keys = ok(Asked::read(Some(&list), &address(ID)?))?;
    site.rig.mem.seed.set(300);
    ok(block_on(run_schedule(&site.shell(), &keys, at(T0 + 5)))?)?;
    site.rig.mem.now.set(T0 + 5 + EMERGENCY_LEAD_SECS);
    site.rig.mem.fresh.set(true);

    let cookies = [
        browser_cookie(BROWSER),
        site.rig.session_cookie(site.live.token()),
    ];
    let scope = ("scope", "openid groups read");
    let asked = authorize_request(&[("client_id", "app"), scope, ("resource", API)], &cookies)?;
    let code = code_in(&site.send_to(&with, &asked, site.seed())?)?;
    let issued = tokens(&site.send_to(&with, &site.redeem("app", &code)?, site.seed())?)?;
    let [header, payload, signature] = ok(<[&str; 3]>::try_from(
        issued.access_token.split('.').collect::<Vec<_>>(),
    ))?;
    let payload = ok(b64url_decode(payload))?.len();
    assert_eq!(ok(b64url_decode(signature))?.len(), 64);

    let others = ID.len() + "app".len() + API.len() + "read".len();
    let encoded = |bytes: usize| (bytes * 4).div_ceil(3);
    let length =
        |signature: usize| header.len() + encoded(payload + 600 - others) + encoded(signature) + 2;
    assert!(length(64) <= 5_710);
    assert!(length(384) <= 6_130);
    let longest = length(3_309) + encoded(4);
    assert!(longest <= 10_040, "{longest}");
    let fewer = (ident_accounts::MAX_GROUPS - 32) * 35;
    assert!(longest - encoded(fewer) <= 7_060);
    Ok(())
}

#[test]
fn the_subject_wait_is_answered_by_subject_read_in_the_same_request() -> Check {
    let mut site = Site::new()?;
    let code = site.code("web")?;
    let got = site.answered(&site.redeem("web", &code)?)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(site.rig.mem.calls(), site.calls("PSPW")?);

    let fresh = AccountId::generate(&mut seeded(77));
    let mut one = site.calls("P")?;
    one.push((Object::Account(fresh.clone()), "load"));
    one.extend(["load", "load", "apply"].map(|call| (Object::Provider, call)));
    let unknown = [
        ("alice".to_owned(), site.calls("PPW")?),
        (fresh.to_string(), one),
    ];
    for (subject, calls) in unknown {
        let code = site.code_of(&subject)?;
        spent(&mut site, &code, &calls, &subject)?;
    }

    let code = site.code("web")?;
    let key = ident_accounts::Key::Identity(site.account.clone());
    let hook = move |rows: &mut CoreObject| {
        let held = ok(rows.load(core::slice::from_ref(&key), at(T0)))?;
        let Some(Slot::Row(row)) = held.get(&key) else {
            return Err("no identity row".to_owned());
        };
        let gone =
            Effect::<ident_accounts::Key, Vec<u8>>::deleted(&mut seeded(900), key.clone(), row);
        ok(ok(rows.apply(&gone, at(T0)))?)?;
        Ok(())
    };
    site.rig.mem.script(4, Script::CoreHook(Box::new(hook)));
    let calls = site.calls("PSPW")?;
    spent(&mut site, &code, &calls, "a deleted identity")
}

fn spent(site: &mut Site, code: &str, calls: &Calls, what: &str) -> Check {
    let redeem = site.redeem("web", code)?;
    let before = site.rows();
    let got = site.answered(&redeem)?;
    assert_eq!(shape(&got), json(400, INVALID_GRANT), "{what}");
    assert_eq!(site.rig.mem.calls(), *calls, "{what}");
    let after = site.rows();
    assert_ne!(after, before, "{what}");
    let again = site.answered(&redeem)?;
    assert_eq!(shape(&again), json(400, INVALID_GRANT), "{what}");
    assert_eq!(site.rig.mem.calls(), site.calls("P")?, "{what}");
    assert_eq!(site.rows(), after, "{what}");
    Ok(())
}

#[test]
fn a_failed_subject_read_answers_no_wait() -> Check {
    let mut site = Site::new()?;
    let scripts = [
        ("a failed store", Script::Fail(RpcError::Store)),
        ("a lost reply", Script::Fail(RpcError::Transport)),
        ("an unreadable reply", Script::Reply(vec![0xFF])),
    ];
    for (what, script) in scripts {
        let code = site.code("web")?;
        let redeem = site.redeem("web", &code)?;
        site.rig.mem.script(4, script);
        site.unserved(&redeem, &site.calls("PAAA")?, what)?;
        let got = site.answered(&redeem)?;
        assert_eq!(got.status().as_u16(), 200, "{what}");
        assert_eq!(site.rig.mem.calls(), site.calls("PSPW")?, "{what}");
    }
    Ok(())
}

fn cause(site: &Site) -> String {
    let event = site.rig.mem.events.borrow().last().copied();
    let cause = event.and_then(|event| event.cause());
    cause.map_or_else(String::new, |cause| cause.to_string())
}

#[test]
fn a_custody_that_signs_nothing_is_server_error_and_spends_no_code() -> Check {
    let mut site = Site::new()?;
    let code = site.code("old")?;
    let redeem = site.redeem("old", &code)?;
    let before = site.rows();
    for _ in 0..2 {
        let got = site.answered(&redeem)?;
        assert_eq!(shape(&got), json(500, br#"{"error":"server_error"}"#));
        assert!(cause(&site).starts_with("homelab/ident-host/src/token.rs:"));
        assert_eq!(site.rig.mem.calls(), site.calls("PS")?);
        assert_eq!(site.rows(), before);
    }
    let code = site.code("web")?;
    let got = site.answered(&site.redeem("web", &code)?)?;
    assert_eq!(got.status().as_u16(), 200);
    Ok(())
}

#[test]
fn a_failed_round_trip_of_the_grant_ends_the_request_and_a_settled_one_answers() -> Check {
    let mut site = Site::new()?;
    let mut token = String::new();
    for (nth, calls) in [(3, "PPP"), (5, "PAPPP"), (6, "PSPPP"), (7, "PSPWWW")] {
        let code = site.code("web")?;
        let redeem = site.redeem("web", &code)?;
        site.rig.mem.script(nth, Script::Fail(RpcError::Store));
        site.unserved(&redeem, &site.calls(calls)?, calls)?;
        let got = site.answered(&redeem)?;
        assert_eq!(site.rig.mem.calls(), site.calls("PSPW")?, "{calls}");
        token = tokens(&got)?.access_token;
    }

    let code = site.code("web")?;
    let redeem = site.redeem("web", &code)?;
    site.rig.mem.script(7, Script::Lose);
    let got = site.answered(&redeem)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(site.rig.mem.calls(), site.calls("PSPWW")?);
    let minted = site.rig.mem.minted();
    assert_eq!(minted.len(), 1);
    assert_eq!(site.rig.mem.named(), [minted.clone(), minted].concat());

    let code = site.code("web")?;
    let redeem = site.redeem("web", &code)?;
    let key = ProviderKey::Provider(site.registered("web")?.key);
    let hook = move |rows: &mut Object0| {
        let held = ok(rows.load(core::slice::from_ref(&key), at(T0)))?;
        let Some(Slot::Row(row)) = held.get(&key) else {
            return Err("no client row".to_owned());
        };
        let same = row.record().clone();
        let moved = Effect::updated(&mut seeded(901), key, row, same, None);
        ok(ok(rows.apply(&moved, at(T0)))?)?;
        Ok(())
    };
    site.rig.mem.script(7, Script::Hook(Box::new(hook)));
    let got = site.answered(&redeem)?;
    assert_eq!(got.status().as_u16(), 200);
    assert_eq!(site.rig.mem.calls(), site.calls("PSPWPW")?);

    let ask = userinfo(Some(&token))?;
    for (nth, calls) in [(3, "PPP"), (4, "PPPP")] {
        site.rig.mem.script(nth, Script::Fail(RpcError::Store));
        site.unserved(&ask, &site.calls(calls)?, calls)?;
        let got = site.answered(&ask)?;
        assert_eq!(got.status().as_u16(), 200, "{calls}");
    }
    Ok(())
}

pub(crate) fn behead(site: &Site) -> Check {
    let head = ProviderKey::Ring(RingKey::Head);
    let mut store = site.rig.mem.store.borrow_mut();
    let rows = ok(store.load(core::slice::from_ref(&head), at(T0)))?;
    let Some(Slot::Row(row)) = rows.get(&head) else {
        return Err("no head row".to_owned());
    };
    let gone = Effect::<ProviderKey, Vec<u8>>::deleted(&mut seeded(40), head, row);
    ok(ok(store.apply(&gone, at(T0)))?)?;
    Ok(())
}

#[test]
fn a_deployment_without_a_head_is_refused_until_its_first_run() -> Check {
    let site = Site::new()?;
    behead(&site)?;
    let jwks = request("GET", &format!("{ID}/jwks.json"), &[])?;
    let discovery = request(
        "GET",
        &format!("{ID}/.well-known/openid-configuration"),
        &[],
    )?;
    let one = vec![(Object::Provider, "load")];
    for (what, asked) in [
        ("discovery", &discovery),
        ("jwks", &jwks),
        ("authorize", &site.asked("web")?),
        ("token", &site.redeem("web", "x")?),
        ("userinfo", &userinfo(Some("x"))?),
    ] {
        site.unserved(asked, &one, what)?;
    }
    site.rig.mem.seed.set(300);
    let Ok(Run::Started(boot)) = block_on(run_schedule(&site.shell(), &Asked::UNKNOWN, at(T0)))?
    else {
        return Err("no ring was started".to_owned());
    };
    let ring = ok(block_on(Ring::read(&site.shell(), at(T0)))?)?.ok_or("no ring")?;
    assert_eq!(boot.filled().len(), ring.entries().len());
    let got = site.send(&jwks, 0)?;
    assert_eq!(got.status().as_u16(), 200);
    let set = ok(JwkSet::decode_public(got.body()))?;
    for entry in ring.entries() {
        assert!(matches!(set.find(entry.kid()), Some(JwkEntry::Public(_))));
    }
    for entry in site.ring.entries() {
        assert!(set.find(entry.kid()).is_none());
    }
    let early = code_in(&site.send(&site.asked("web")?, site.seed())?)?;
    let got = site.send(&site.redeem("web", &early)?, site.seed())?;
    assert_eq!(shape(&got), json(500, br#"{"error":"server_error"}"#));
    assert_eq!(cause(&site), "ident-oidc-provider");
    site.rig.mem.now.set(T0 + EMERGENCY_LEAD_SECS);
    let code = code_in(&site.send(&site.asked("web")?, site.seed())?)?;
    let issued = tokens(&site.send(&site.redeem("web", &code)?, site.seed())?)?;
    let kid = ring
        .entries()
        .iter()
        .find(|entry| entry.purpose() == KeyPurpose::IdToken && entry.alg() == TokenAlg::Es256)
        .map(|entry| entry.kid().clone())
        .ok_or("no ES256 entry")?;
    let Some(JwkEntry::Public(jwk)) = set.find(&kid) else {
        return Err("the JWKS lacks the ES256 key".to_owned());
    };
    let jws = ok(Jws::parse(&issued.id_token))?;
    assert_eq!(jws.kids(), core::slice::from_ref(&kid));
    ok(jws.verify_any(&ok(AnyVerifyKey::from_jwk(jwk))?))?;
    Ok(())
}

pub(crate) fn listing(list: &str) -> Result<Deployment, String> {
    let deployment = Deployment::new(
        address(ID)?,
        ok(default_lifetimes().build())?,
        pages::none()?,
    );
    ok(deployment.with_clients(list))
}

pub(crate) fn entry_of(id: &str) -> String {
    format!(
        r#"{{"client_id":"{id}","redirect_uris":["{CB}"],"token_endpoint_auth_method":"client_secret_basic",
        "client_secret_sha256":"{}","id_token_signed_response_alg":"ES256","preauthorized":true,"groups":["staff"]}}"#,
        digest(SECRET).to_b64url()
    )
}

pub(crate) fn list_of(clients: &[&str], resources: &[&str], alg: &str) -> String {
    let clients: Vec<String> = clients.iter().map(|id| entry_of(id)).collect();
    let resources: Vec<String> = resources
        .iter()
        .map(|id| {
            format!(
                r#"{{"resource":"{id}","scope":"read","access_token_signed_response_alg":"{alg}"}}"#
            )
        })
        .collect();
    format!(
        r#"{{"clients":[{}],"resources":[{}]}}"#,
        clients.join(","),
        resources.join(",")
    )
}

#[test]
fn a_listed_client_completes_a_code_flow_and_one_off_the_list_is_refused() -> Check {
    let mut site = Site::new()?;
    site.clients.push(Registered {
        id: "app",
        key: Key::Client(digest("app")),
        secret: SECRET.to_owned(),
    });
    let with = listing(&list_of(&["app"], &[], "RS256"))?;
    let code = code_in(&site.send_to(&with, &site.asked("app")?, 60)?)?;
    let spare = code_in(&site.send_to(&with, &site.asked("app")?, 61)?)?;
    let issued = tokens(&site.send_to(&with, &site.redeem("app", &code)?, 62)?)?;
    assert_eq!(issued.expires_in, 600);
    let payload = issued.id_token.split('.').nth(1).ok_or("no payload")?;
    let claims: Claims = ok(serde_json::from_slice(&ok(b64url_decode(payload))?))?;
    assert_eq!((claims.aud.as_str(), claims.iat), ("app", T0 + 5));
    assert_eq!(claims.exp, T0 + 605);
    let ask = userinfo(Some(&issued.access_token))?;
    assert_eq!(site.send_to(&with, &ask, 63)?.status().as_u16(), 200);

    let bare_list = Deployment::new(
        address(ID)?,
        ok(default_lifetimes().build())?,
        pages::none()?,
    );
    for (what, without) in [
        ("another list", listing(&list_of(&["other"], &[], "RS256"))?),
        ("an empty list", listing(r#"{"clients":[]}"#)?),
        ("no list", bare_list),
    ] {
        let got = site.send_to(&with, &ask, site.seed())?;
        assert_eq!(got.status().as_u16(), 200, "{what}");
        let got = site.send_to(&without, &site.asked("app")?, site.seed())?;
        assert_eq!(got.status().as_u16(), 400, "{what}");
        assert_eq!(got.headers().get(LOCATION), None, "{what}");
        let got = site.send_to(&without, &site.redeem("app", &spare)?, site.seed())?;
        assert_eq!(got.status().as_u16(), 401, "{what}");
        assert_eq!(got.body(), br#"{"error":"invalid_client"}"#, "{what}");
        let got = site.send_to(&without, &ask, site.seed())?;
        assert_eq!(
            shape(&got),
            challenged(r#"Bearer error="invalid_token""#),
            "{what}"
        );
        assert!(!site.listed().contains(&Key::Client(digest("app"))));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Granted {
    access_token: String,
    expires_in: u64,
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
struct OfProgram {
    sub: String,
    client_id: String,
    aud: String,
}

fn key_of(alg: SigningAlg, kid: &str) -> Result<(String, AnySigningKey), String> {
    let mut key = interop(alg.name())?;
    let secret = ok(SecretJwk::decode(&ok(serde_json::to_vec(&key))?))?;
    key.remove("d");
    key.insert("kid".to_owned(), kid.to_owned());
    let public = ok(serde_json::to_string(&key))?;
    Ok((public, ok(AnySigningKey::from_jwk(&secret))?))
}

#[test]
fn a_listed_program_gets_a_token_by_each_key_the_list_has_and_none_off_the_list() -> Check {
    let site = Site::new()?;
    let api = "https://notes.example.org";
    let (old, new) = (SigningAlg::EdDsa, SigningAlg::Es256);
    let (old_jwk, old_key) = key_of(old, "2026-12")?;
    let (new_jwk, new_key) = key_of(new, "2027-06")?;
    let with = |keys: &[&str]| {
        let program = format!(
            r#"{{"machines":[{{"client_id":"nightly-notes","jwks":{{"keys":[{}]}},"resources":[{{"resource":"{api}","scope":"read"}}]}}],"#,
            keys.join(",")
        );
        listing(&list_of(&[], &[api], "ES256").replacen('{', &program, 1))
    };
    let without = list_of(&[], &[api], "ES256");
    let asked = ok(Asked::read(Some(&without), &address(ID)?))?;
    site.rig.mem.seed.set(300);
    let run = ok(block_on(run_schedule(&site.shell(), &asked, at(T0 + 5)))?)?;
    assert!(matches!(run, Run::Changed(_)), "{run:?}");
    let now = T0 + 5 + EMERGENCY_LEAD_SECS;
    site.rig.mem.now.set(now);
    site.rig.mem.fresh.set(true);
    let ask = |alg: SigningAlg, key: &AnySigningKey, kid: &str| {
        let seed = site.seed();
        let head = format!(r#"{{"alg":"{}","kid":"{kid}"}}"#, alg.name());
        let body = format!(
            r#"{{"iss":"nightly-notes","sub":"nightly-notes","aud":"{ID}","exp":{},"jti":"{seed}"}}"#,
            now + 30
        );
        let signed = [head, body].map(|part| b64url_encode(part.as_bytes()));
        let signed = signed.join(".");
        let signature = ok(key.sign(alg, None, signed.as_bytes(), &mut seeded(seed)))?;
        let form = format!(
            "grant_type=client_credentials&resource={}&client_assertion_type={}&client_assertion={signed}.{}",
            form::percent(api),
            form::percent("urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
            b64url_encode(&signature)
        );
        let request = Request::builder().method("POST").uri(format!("{ID}/token"));
        ok(request.header(CONTENT_TYPE, FORM).body(form.into_bytes()))
    };
    let by_old = || ask(old, &old_key, "2026-12");
    let by_new = || ask(new, &new_key, "2027-06");
    let given = |deployment: &Deployment, request: Request<Vec<u8>>| -> Check {
        let got = site.send_to(deployment, &request, site.seed())?;
        assert_eq!(got.status().as_u16(), 200);
        let answer: Granted = ok(serde_json::from_slice(got.body()))?;
        assert_eq!(answer.expires_in, 300);
        let payload = answer.access_token.split('.').nth(1).ok_or("no payload")?;
        let claims: OfProgram = ok(serde_json::from_slice(&ok(b64url_decode(payload))?))?;
        let want = OfProgram {
            sub: "nightly-notes".to_owned(),
            client_id: "nightly-notes".to_owned(),
            aud: api.to_owned(),
        };
        assert_eq!(claims, want);
        Ok(())
    };
    let refused = |deployment: &Deployment, request: Request<Vec<u8>>| -> Check {
        let got = site.send_to(deployment, &request, site.seed())?;
        assert_eq!(got.status().as_u16(), 401);
        assert_eq!(got.body(), br#"{"error":"invalid_client"}"#);
        Ok(())
    };

    let first = with(&[&old_jwk])?;
    given(&first, by_old()?)?;
    refused(&first, by_new()?)?;
    let both = with(&[&old_jwk, &new_jwk])?;
    given(&both, by_old()?)?;
    given(&both, by_new()?)?;
    let last = with(&[&new_jwk])?;
    given(&last, by_new()?)?;
    refused(&last, by_old()?)?;
    refused(&listing(&without)?, by_new()?)
}

#[test]
fn a_client_listed_to_post_its_secret_redeems_its_code_so_and_not_by_the_header() -> Check {
    let mut site = Site::new()?;
    site.clients.push(Registered {
        id: "app",
        key: Key::Client(digest("app")),
        secret: SECRET.to_owned(),
    });
    let basic = list_of(&["app"], &[], "RS256");
    let post = basic.replace("client_secret_basic", "client_secret_post");
    let (basic, post) = (listing(&basic)?, listing(&post)?);
    let code = code_in(&site.send_to(&post, &site.asked("app")?, 60)?)?;
    let by_header = site.redeem("app", &code)?;
    let mut by_body = by_header.clone();
    by_body.headers_mut().remove(AUTHORIZATION);
    let secret = form::percent(SECRET);
    by_body
        .body_mut()
        .extend(format!("&client_id=app&client_secret={secret}").into_bytes());
    for (with, wrong) in [(&post, &by_header), (&basic, &by_body)] {
        let got = site.send_to(with, wrong, site.seed())?;
        assert_eq!(got.status().as_u16(), 401);
        assert_eq!(got.body(), br#"{"error":"invalid_client"}"#);
    }
    tokens(&site.send_to(&post, &by_body, site.seed())?)?;
    for bytes in site.rows().values() {
        assert!(!bytes.windows(SECRET.len()).any(|w| w == SECRET.as_bytes()));
    }
    Ok(())
}

#[test]
fn a_list_is_stored_whole_by_one_effect_and_then_only_read() -> Check {
    let site = Site::new()?;
    let ask = userinfo(Some("x"))?;
    let own = site.listed();
    assert_eq!(own.len(), 3);
    let names = |kind: &str| -> Vec<String> {
        (0..MAX_LISTED)
            .map(|n| format!("https://{kind}{n}.example.org"))
            .collect()
    };
    let (first, second) = (names("a"), names("b"));
    let refs = |names: &[String]| -> Result<Deployment, String> {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let (clients, resources) = names.split_at(20);
        listing(&list_of(clients, resources, "RS256"))
    };
    for names in [&first, &second, &first] {
        let deployment = refs(names)?;
        site.send_to(&deployment, &ask, site.seed())?;
        assert_eq!(site.rig.mem.calls(), site.calls("PW")?);
        let mut want = own.clone();
        want.extend(names.iter().enumerate().map(|(at, name)| {
            if at < 20 {
                Key::Client(digest(name))
            } else {
                Key::Resource(digest(name))
            }
        }));
        want.sort();
        assert_eq!(site.listed(), want);
        site.send_to(&deployment, &ask, site.seed())?;
        assert_eq!(site.rig.mem.calls(), site.calls("")?);
    }

    let api = "https://api.example.org";
    for (clients, resources, want) in [
        (&[api][..], &[][..], Key::Client(digest(api))),
        (&[], &[api], Key::Resource(digest(api))),
        (&[api], &[], Key::Client(digest(api))),
    ] {
        let deployment = listing(&list_of(clients, resources, "RS256"))?;
        site.send_to(&deployment, &ask, site.seed())?;
        let mut keys = own.clone();
        keys.push(want);
        keys.sort();
        assert_eq!(site.listed(), keys);
    }
    for path in ["/jwks.json", "/.well-known/openid-configuration"] {
        site.send_to(
            &listing(&list_of(&["app"], &[], "RS256"))?,
            &request("GET", &format!("{ID}{path}"), &[])?,
            site.seed(),
        )?;
        assert_eq!(site.rig.mem.calls(), vec![(Object::Provider, "load"); 2]);
    }
    Ok(())
}

#[test]
fn an_entry_without_a_key_is_refused_alone_until_its_key_signs() -> Check {
    let mut site = Site::new()?;
    for id in ["app", "lattice"] {
        site.clients.push(Registered {
            id,
            key: Key::Client(digest(id)),
            secret: SECRET.to_owned(),
        });
    }
    let api = "https://api.example.org";
    let list = list_of(&["app", "lattice"], &[api], "ML-DSA-65");
    let lattice = entry_of("lattice");
    let list = list.replace(&lattice, &lattice.replace("ES256", "ML-DSA-65"));
    let with = listing(&list)?;
    let keys = |ids: &[&str]| {
        let mut keys = site.listed();
        keys.retain(|key| {
            ids.iter()
                .any(|id| [Key::Client(digest(id)), Key::Resource(digest(id))].contains(key))
        });
        keys.len()
    };
    let refused = [Counter::ClientKeyless(1), Counter::ResourceKeyless(0)];
    let counted = || {
        let mut counted = site.rig.mem.counted.take();
        counted.retain(|counter| *counter != Counter::LimitUnknown);
        counted
    };

    let got = site.send_to(&with, &site.asked("lattice")?, 60)?;
    assert_eq!(got.status().as_u16(), 400);
    assert_eq!(got.headers().get(LOCATION), None);
    assert_eq!(counted(), refused);
    let got = site.send_to(&with, &site.redeem("lattice", "x")?, 61)?;
    assert_eq!(got.status().as_u16(), 401);
    assert_eq!(got.body(), br#"{"error":"invalid_client"}"#);
    let code = code_in(&site.send_to(&with, &site.asked("app")?, 62)?)?;
    tokens(&site.send_to(&with, &site.redeem("app", &code)?, 63)?)?;
    assert_eq!((keys(&["app"]), keys(&["lattice", api])), (1, 0));
    site.send_to(&with, &userinfo(Some("x"))?, 64)?;
    assert_eq!(site.rig.mem.calls(), site.calls("")?);

    site.rig.mem.seed.set(300);
    let now = T0 + 5;
    let asked = ok(Asked::read(Some(&list), &address(ID)?))?;
    let Ok(Run::Changed(change)) = block_on(run_schedule(&site.shell(), &asked, at(now)))? else {
        return Err("the ring gained no key".to_owned());
    };
    for purpose in [KeyPurpose::IdToken, KeyPurpose::AccessToken] {
        assert!(change.filled().contains(&(purpose, TokenAlg::MlDsa65)));
    }
    counted();
    site.rig.mem.now.set(now + EMERGENCY_LEAD_SECS - 1);
    let got = site.send_to(&with, &site.redeem("lattice", "x")?, 67)?;
    assert_eq!(got.status().as_u16(), 401);
    assert_eq!(got.body(), br#"{"error":"invalid_client"}"#);
    assert_eq!(counted(), refused);
    site.rig.mem.now.set(now + EMERGENCY_LEAD_SECS);
    let code = code_in(&site.send_to(&with, &site.asked("lattice")?, 65)?)?;
    let issued = tokens(&site.send_to(&with, &site.redeem("lattice", &code)?, 66)?)?;
    let header = issued.id_token.split('.').next().ok_or("no header")?;
    let header = ok(String::from_utf8(ok(b64url_decode(header))?))?;
    assert!(header.contains(r#""alg":"ML-DSA-65""#), "{header}");
    assert_eq!((keys(&["app"]), keys(&["lattice", api])), (1, 2));
    assert_eq!(counted(), []);
    Ok(())
}

fn overwritten(key: ProviderKey, bytes: Vec<u8>, seed: u64) -> Script {
    Script::Hook(Box::new(move |store| {
        let rows = ok(store.load(core::slice::from_ref(&key), at(T0)))?;
        let e = &mut seeded(seed);
        let effect = match rows.get(&key) {
            Some(Slot::Row(row)) => {
                let seen = Row::new((), row.version());
                Effect::updated(e, key.clone(), &seen, bytes, None)
            }
            _ => Effect::created(e, key.clone(), bytes, None),
        };
        ok(ok(store.apply(&effect, at(T0)))?)?;
        Ok(())
    }))
}

#[test]
fn a_list_is_stored_again_when_its_rows_change_and_not_when_its_text_alone_does() -> Check {
    let site = Site::new()?;
    let ask = userinfo(Some("x"))?;
    let own = site.listed();
    let api = "https://api.example.org";
    let list = list_of(&["one", "two"], &[api], "RS256");
    let asks = list.replacen(r#""preauthorized":true"#, r#""preauthorized":false"#, 1);
    let empty = r#"{"clients":[]}"#;
    for (what, text, calls) in [
        ("a first list", list.clone(), "PW"),
        ("the same", list.clone(), ""),
        ("blanks", list.replace(',', " ,\n "), ""),
        ("order", list_of(&["two", "one"], &[api], "RS256"), ""),
        ("a changed entry", asks, "PW"),
        ("the first again", list, "PW"),
        ("an empty list", empty.to_owned(), "PW"),
        ("an empty list again", empty.to_owned(), ""),
    ] {
        site.send_to(&listing(&text)?, &ask, site.seed())?;
        assert_eq!(site.rig.mem.calls(), site.calls(calls)?, "{what}");
        let more = if text == empty { 0 } else { 3 };
        assert_eq!(site.listed().len(), own.len() + more, "{what}");
    }
    assert_eq!(site.listed(), own);
    Ok(())
}

#[test]
fn rows_another_release_wrote_for_the_same_list_are_written_anew() -> Check {
    let mut site = Site::new()?;
    let app = Key::Client(digest("app"));
    site.clients.push(Registered {
        id: "app",
        key: app,
        secret: SECRET.to_owned(),
    });
    let list = list_of(&["app"], &[], "RS256");
    let with = listing(&list)?;
    let code = code_in(&site.send_to(&with, &site.asked("app")?, 60)?)?;
    let written = site.rows().remove(&ProviderKey::Provider(app));

    let mut row = vec![1];
    row.extend_from_slice(digest(&list).as_bytes());
    row.extend_from_slice(&app.encode());
    let mem = &site.rig.mem;
    mem.script(1, overwritten(ProviderKey::Provider(app), vec![0xff], 800));
    mem.script(2, overwritten(ProviderKey::Listed, row, 801));
    let got = site.send_to(&with, &userinfo(Some("x"))?, 802)?;
    assert_eq!(got.status().as_u16(), 401);
    assert_eq!(mem.calls(), site.calls("PW")?);
    assert_eq!(site.rows().remove(&ProviderKey::Provider(app)), written);
    tokens(&site.send_to(&with, &site.redeem("app", &code)?, 62)?)?;
    Ok(())
}

#[test]
fn no_entry_answers_while_the_list_is_not_stored() -> Check {
    let site = Site::new()?;
    let ask = userinfo(Some("x"))?;
    let with = listing(&list_of(&["app"], &[], "RS256"))?;
    let app = Key::Client(digest("app"));
    let row = |format: u8, tail: &[u8]| {
        let mut bytes = vec![format];
        bytes.extend_from_slice(&[7; 32]);
        bytes.extend_from_slice(tail);
        bytes
    };
    let refused = |deployment: &Deployment, calls: &str, what: &str| -> Check {
        let before = site.rows();
        let got = site.send_to(deployment, &ask, site.seed())?;
        common::answer::unanswered(&got, what);
        assert_eq!(site.rig.mem.calls(), site.calls(calls)?, "{what}");
        assert_eq!(site.rows(), before, "{what}");
        site.rig.mem.stuck.borrow_mut().clear();
        Ok(())
    };
    for (nth, calls) in [(2, "PP"), (3, "PPP"), (4, "PWWW")] {
        site.rig.mem.script(nth, Script::Fail(RpcError::Store));
        refused(&with, calls, &format!("call {nth} fails"))?;
    }
    for nth in [4, 7, 10] {
        let seed = 700_u64.saturating_add(ok(u64::try_from(nth))?);
        site.rig
            .mem
            .script(nth, overwritten(ProviderKey::Listed, row(1, &[]), seed));
    }
    refused(&with, "PWPPWPPW", "three writers were first")?;
    for bytes in [vec![], row(2, &[]), row(1, &[2]), vec![1; 32]] {
        site.rig
            .mem
            .script(2, overwritten(ProviderKey::Listed, bytes, site.seed()));
        refused(&with, "", "a row that is no list's")?;
    }

    site.rig.mem.script(
        2,
        overwritten(ProviderKey::Listed, row(1, &app.encode()), 800),
    );
    site.rig
        .mem
        .script(4, overwritten(ProviderKey::Listed, row(1, &[]), 801));
    let got = site.send_to(&with, &ask, 802)?;
    assert_eq!(got.status().as_u16(), 401);
    assert_eq!(site.rig.mem.calls(), site.calls("PWPPW")?);
    assert!(site.listed().contains(&app));
    Ok(())
}

pub(crate) const STAFF: &str = r#"["staff"]"#;

fn asking(groups: &str) -> Result<Deployment, String> {
    listing(&format!(
        r#"{{"clients":[{{"client_id":"app","redirect_uris":["{CB}"],"token_endpoint_auth_method":"client_secret_basic",
        "client_secret_sha256":"{}","id_token_signed_response_alg":"ES256","refresh":true,"groups":{groups}}}]}}"#,
        digest(SECRET).to_b64url()
    ))
}

fn refreshing(token: &str) -> Result<Request<Vec<u8>>, String> {
    ok(Request::builder()
        .method("POST")
        .uri(format!("{ID}/token"))
        .header(CONTENT_TYPE, FORM)
        .header(AUTHORIZATION, form::basic("app", SECRET))
        .body(format!("grant_type=refresh_token&refresh_token={token}").into_bytes()))
}

#[test]
fn a_code_flow_with_offline_access_passes_with_one_consent_until_it_is_withdrawn() -> Check {
    let mut site = Site::new()?;
    site.clients.push(Registered {
        id: "app",
        key: Key::Client(digest("app")),
        secret: SECRET.to_owned(),
    });
    let with = asking(STAFF)?;
    let cookies = [
        browser_cookie(BROWSER),
        site.rig.session_cookie(site.live.token()),
    ];
    let asked = authorize_request(&[("scope", "openid offline_access")], &cookies)?;
    let page = |path: &str, method: &str, types: &[&str], body: &str| {
        resume_request(method, path, &[ID], types, body, &cookies)
    };
    let list = request("GET", &format!("{ID}/api/v1/account/consents"), &cookies)?;
    let ticket_of = |sent: &Response<Vec<u8>>, seed: u64| -> Result<String, String> {
        assert_eq!(sent.status().as_u16(), 302);
        let to = sent.headers().get(LOCATION).ok_or("no Location")?;
        let ticket = ok(to.to_str())?
            .strip_prefix("/consent#ticket=")
            .filter(|ticket| !ticket.contains('&'))
            .map(str::to_owned)
            .ok_or_else(|| format!("not the consent page: {to:?}"))?;
        let body = format!(r#"{{"ticket":"{ticket}"}}"#);
        let ask = page(
            "/api/v1/consent/question",
            "POST",
            &["application/json"],
            &body,
        )?;
        let got = site.send_to(&with, &ask, seed)?;
        assert_eq!(got.status().as_u16(), 200);
        assert_eq!(
            got.body(),
            br#"{"client_id":"app","scope":"offline_access openid","remember":true}"#
        );
        Ok(ticket)
    };

    let listed = |body: &str| {
        let (status, mut lines, body) = json(200, body.as_bytes());
        lines.retain(|(name, _)| name != "pragma");
        (status, lines, body)
    };

    let ticket = ticket_of(&site.send_to(&with, &asked, 70)?, 80)?;
    let empty = site.send_to(&with, &list, 71)?;
    assert_eq!(shape(&empty), listed(r#"{"consents":[]}"#));
    let body =
        format!(r#"{{"ticket":"{ticket}","scope":"openid offline_access","remember":true}}"#);
    let allow = page("/api/v1/consent", "POST", &["application/json"], &body)?;
    let to = resumed_to(&site.send_to(&with, &allow, 72)?)?;
    let code = to
        .strip_prefix(&format!("{CB}?"))
        .and_then(|query| query.split('&').find_map(|pair| pair.strip_prefix("code=")))
        .ok_or("no code")?;
    let issued = tokens(&site.send_to(&with, &site.redeem("app", code)?, 73)?)?;
    assert_eq!(issued.scope, "offline_access openid");
    let refresh = issued.refresh_token.ok_or("no refresh token")?;

    code_in(&site.send_to(&with, &asked, 74)?)?;
    let id = digest(&format!("{}\0app", site.account)).to_b64url();
    let kept = format!(
        r#"{{"consents":[{{"id":"{id}","client_id":"app","expires":{}}}]}}"#,
        T0 + 5 + 2_592_000
    );
    let held = site.send_to(&with, &list, 75)?;
    assert_eq!(shape(&held), listed(&kept));

    let withdraw = page(&format!("/api/v1/account/consents/{id}"), "DELETE", &[], "")?;
    let gone = site.send_to(&with, &withdraw, 76)?;
    assert_eq!(shape(&gone), bare(204));
    let empty = site.send_to(&with, &list, 77)?;
    assert_eq!(shape(&empty), listed(r#"{"consents":[]}"#));
    let next = ticket_of(&site.send_to(&with, &asked, 78)?, 81)?;
    assert_ne!(next, ticket);

    let renewed = tokens(&site.send_to(&with, &refreshing(&refresh)?, 79)?)?;
    assert_eq!(renewed.scope, "offline_access openid");
    assert_eq!(renewed.refresh_token.ok_or("no refresh token")?, refresh);
    Ok(())
}

#[test]
fn an_ended_account_redeems_no_code_and_refreshes_no_token() -> Check {
    let mut site = Site::new()?;
    site.clients.push(Registered {
        id: "app",
        key: Key::Client(digest("app")),
        secret: SECRET.to_owned(),
    });
    let with = asking(STAFF)?;
    let (mem, core) = (&site.rig.mem, &site.rig.core);
    let (bob, ..) = joined(&site.rig, site.live.token())?;
    join(&site.rig, site.live.token(), &bob, "staff", 109)?;
    let browser = BrowserToken::generate(&mut seeded(BROWSER));
    let mut device = Authenticator::named(b"the-members-credential");
    let now = mem.now.get();
    let live = login(mem, core, &browser, &mut device, &bob, 9, now)?;
    let cookies = [
        browser_cookie(BROWSER),
        site.rig.session_cookie(live.token()),
    ];
    let set_end = |from: Option<u64>, end: Option<u64>, seed: u64| -> Check {
        let (from, end) = (from.map(at), end.map(at));
        let step = core.set_end(site.live.token(), &bob, from, end, mem.clock());
        ok(run(mem, step, &mut seeded(seed))?)?;
        Ok(())
    };
    let code = |seed: u64| -> Result<String, String> {
        let asked = authorize_request(&[("scope", "openid offline_access")], &cookies)?;
        let sent = site.send_to(&with, &asked, seed)?;
        let to = sent.headers().get(LOCATION).ok_or("no Location")?;
        let to = ok(to.to_str())?;
        let ticket = to
            .strip_prefix("/consent#ticket=")
            .and_then(|rest| rest.split('&').next())
            .ok_or_else(|| format!("no consent page: {to}"))?;
        let body = format!(r#"{{"ticket":"{ticket}","scope":"openid offline_access"}}"#);
        let json = &["application/json"];
        let post = resume_request("POST", "/api/v1/consent", &[ID], json, &body, &cookies)?;
        let to = resumed_to(&site.send_to(&with, &post, seed + 1)?)?;
        to.strip_prefix(&format!("{CB}?code="))
            .and_then(|rest| rest.split('&').next())
            .map(str::to_owned)
            .ok_or_else(|| format!("no code: {to}"))
    };

    let end = now + 30;
    set_end(None, Some(end), 110)?;
    let issued = tokens(&site.send_to(&with, &site.redeem("app", &code(111)?)?, 113)?)?;
    let first = issued.refresh_token.ok_or("no refresh token")?;
    let unspent = code(114)?;
    mem.now.set(end - 1);
    let renewed = tokens(&site.send_to(&with, &refreshing(&first)?, 116)?)?;
    let second = renewed.refresh_token.ok_or("no refresh token")?;

    mem.now.set(end);
    let late = site.send_to(&with, &site.redeem("app", &unspent)?, 117)?;
    assert_eq!(shape(&late), json(400, INVALID_GRANT));
    let refused = code(118).err().ok_or("a code after the end")?;
    assert!(refused.starts_with("no consent page: /login#"), "{refused}");
    for seed in [120, 122] {
        let got = site.send_to(&with, &refreshing(&second)?, seed)?;
        assert_eq!(shape(&got), json(400, INVALID_GRANT));
        set_end(Some(end), None, seed + 1)?;
    }

    let live = login(mem, core, &browser, &mut device, &bob, 10, end)?;
    assert_eq!(live.context().epoch().get(), 2);
    Ok(())
}

#[test]
fn a_code_of_a_session_that_was_signed_out_is_spent() -> Check {
    let mut site = Site::new()?;
    let kept = site.code("web")?;
    let ended = site.code("web")?;
    assert_eq!(
        site.answered(&site.redeem("web", &kept)?)?
            .status()
            .as_u16(),
        200
    );
    let (mem, core) = (&site.rig.mem, &site.rig.core);
    let step = core.logout(site.live.token(), mem.clock());
    ok(run(mem, step, &mut seeded(130))?)?;
    let calls = site.calls("PSPW")?;
    spent(&mut site, &ended, &calls, "a session signed out")
}

#[test]
fn a_code_dies_with_every_session_of_its_account_and_when_it_is_disabled() -> Check {
    type End = fn(&Core, &LoggedIn, &LoggedIn, UnixTime) -> Step<Result<(), Refusal>>;
    let ends: [(&str, End); 3] = [
        ("ended by the member", |core, own, _, now| {
            core.sessions_end(own.token(), now)
        }),
        ("ended by an admin", |core, own, admin, now| {
            core.user_sessions_end(admin.token(), own.token().account(), now)
        }),
        ("disabled", |core, own, admin, now| {
            core.disable(admin.token(), own.token().account(), now)
        }),
    ];
    for (what, end) in ends {
        let mut site = Site::new()?;
        let (mem, core) = (&site.rig.mem, &site.rig.core);
        let (bob, ..) = joined(&site.rig, site.live.token())?;
        join(&site.rig, site.live.token(), &bob, "staff", 109)?;
        let browser = BrowserToken::generate(&mut seeded(BROWSER));
        let mut device = Authenticator::named(b"the-members-credential");
        let own = login(mem, core, &browser, &mut device, &bob, 9, mem.now.get())?;
        let admin = core::mem::replace(&mut site.live, own);
        site.home = Object::Account(bob);
        let code = site.code("web")?;
        let (mem, core) = (&site.rig.mem, &site.rig.core);
        let step = end(core, &site.live, &admin, mem.clock());
        ok(run(mem, step, &mut seeded(131))?)?;
        let calls = site.calls("PSPW")?;
        spent(&mut site, &code, &calls, what)?;
    }
    Ok(())
}

#[test]
fn a_client_that_names_groups_is_entered_by_their_members_alone_and_only_while_they_are() -> Check {
    let mut site = Site::new()?;
    site.clients.push(Registered {
        id: "app",
        key: Key::Client(digest("app")),
        secret: SECRET.to_owned(),
    });
    let role = r#"{"group":"ops","value":"Admin"},{"group":"staff","value":"Editor"}"#;
    let with = asking(&format!(
        r#"["ops","staff"],"role_claim":{{"name":"app_role","roles":[{role}]}}"#
    ))?;
    let put_in = |names: &[&str], seed| site.put_in(names, seed);
    let browser = browser_cookie(BROWSER);
    let session = site.rig.session_cookie(site.live.token());
    let cookies = [browser.clone(), session];
    let set = [("scope", "openid offline_access")];
    let asked = authorize_request(&set, &cookies)?;
    let anonymous = authorize_request(&set, &[browser])?;
    let went = |request: &Request<Vec<u8>>, seed: u64| -> Result<String, String> {
        let sent = site.send_to(&with, request, seed)?;
        assert_eq!(sent.status().as_u16(), 302);
        let to = sent.headers().get(LOCATION).ok_or("no Location")?;
        Ok(ok(to.to_str())?.to_owned())
    };
    let answer = |path: &str, body: &str, seed: u64| -> Result<String, String> {
        let post = resume_request("POST", path, &[ID], &["application/json"], body, &cookies)?;
        resumed_to(&site.send_to(&with, &post, seed)?)
    };
    let told = |to: &str, seed: u64| -> Result<String, String> {
        let ticket = to
            .strip_prefix("/consent#ticket=")
            .filter(|ticket| !ticket.contains('&'))
            .ok_or_else(|| format!("not told: {to}"))?;
        let body = format!(r#"{{"ticket":"{ticket}"}}"#);
        let post = resume_request(
            "POST",
            "/api/v1/consent/question",
            &[ID],
            &["application/json"],
            &body,
            &cookies,
        )?;
        let got = site.send_to(&with, &post, seed)?;
        assert_eq!(got.status().as_u16(), 200, "{to}");
        assert_eq!(got.body(), br#"{"client_id":"app"}"#);
        Ok(body)
    };
    let denied = format!(
        "{CB}?error=access_denied&error_description=This%20account%20is%20not%20let%20into%20this%20application.%20Ask%20the%20person%20who%20runs%20the%20sign-in%20service.&"
    );

    put_in(&["guests"], 90)?;
    let back = told(&went(&asked, 91)?, 104)?;
    let to = answer("/api/v1/consent", &back, 102)?;
    assert!(to.starts_with(&denied), "{to}");
    let to = went(&anonymous, 92)?;
    let ticket = to.strip_prefix("/login#ticket=").ok_or("no login")?;
    told(
        &answer(RESUME_PATH, &format!(r#"{{"ticket":"{ticket}"}}"#), 93)?,
        105,
    )?;
    let silent = authorize_request(&[set[0], ("prompt", "none")], &cookies)?;
    let to = went(&silent, 103)?;
    assert!(to.starts_with(&denied), "{to}");

    put_in(&["guests", "staff"], 94)?;
    let to = went(&asked, 95)?;
    let ticket = to
        .strip_prefix("/consent#ticket=")
        .and_then(|rest| rest.split('&').next())
        .ok_or("no consent page")?;
    let body = format!(r#"{{"ticket":"{ticket}","scope":"openid offline_access"}}"#);
    let to = answer("/api/v1/consent", &body, 96)?;
    let code = to
        .strip_prefix(&format!("{CB}?code="))
        .and_then(|rest| rest.split('&').next())
        .ok_or("no code")?;
    let issued = tokens(&site.send_to(&with, &site.redeem("app", code)?, 97)?)?;
    let payload = issued.id_token.split('.').nth(1).ok_or("no payload")?;
    let payload = ok(String::from_utf8(ok(b64url_decode(payload))?))?;
    assert!(payload.ends_with(r#","app_role":"Editor"}"#), "{payload}");
    let told = site.send_to(&with, &userinfo(Some(&issued.access_token))?, 101)?;
    let want = format!(r#"{{"sub":"{}","app_role":"Editor"}}"#, site.account);
    assert_eq!(shape(&told), json(200, want.as_bytes()));
    let first = issued.refresh_token.ok_or("no refresh token")?;
    let renewed = tokens(&site.send_to(&with, &refreshing(&first)?, 98)?)?;
    let second = renewed.refresh_token.ok_or("no refresh token")?;

    put_in(&["guests"], 99)?;
    let got = site.send_to(&with, &refreshing(&second)?, 100)?;
    assert_eq!(shape(&got), json(400, INVALID_GRANT));
    Ok(())
}

#[test]
fn an_account_that_cannot_be_read_leaves_the_ticket_of_a_client_that_names_groups() -> Check {
    let site = Site::new()?;
    let with = asking(r#"["staff"]"#)?;
    let browser = browser_cookie(BROWSER);
    let sent = site.send_to(
        &with,
        &authorize_request(&[], std::slice::from_ref(&browser))?,
        110,
    )?;
    let to = ok(sent.headers().get(LOCATION).ok_or("no Location")?.to_str())?;
    let ticket = to.strip_prefix("/login#ticket=").ok_or("no login")?;
    let cookies = [browser, site.rig.session_cookie(site.live.token())];
    let body = format!(r#"{{"ticket":"{ticket}"}}"#);
    let types = ["application/json"];
    let press = resume_request("POST", RESUME_PATH, &[ID], &types, &body, &cookies)?;
    let asked = authorize_request(&[], &cookies)?;

    let before = site.rows();
    for (what, request, nth, calls) in [
        ("an authorization", &asked, 5, "APAAA"),
        ("a resume", &press, 6, "APPAAA"),
    ] {
        site.rig.mem.script(nth, Script::Fail(RpcError::Store));
        let got = site.send_to(&with, request, site.seed())?;
        common::answer::unanswered(&got, what);
        assert_eq!(site.rig.mem.calls(), site.calls(calls)?, "{what}");
        assert_eq!(site.rows(), before, "{what}");
        site.rig.mem.stuck.borrow_mut().clear();
    }

    let to = resumed_to(&site.send_to(&with, &press, 113)?)?;
    assert!(to.starts_with("/consent#ticket="), "{to}");
    Ok(())
}
