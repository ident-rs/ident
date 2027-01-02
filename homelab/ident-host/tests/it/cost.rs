use std::cell::RefCell;

use crate::common;
use crate::token::{ID, SECRET, STAFF, Site, registered};

use common::login::{Fixture, fixture};
use common::pair::{PASSWORD, form, paired};
use common::passkey::started;
use common::setup::post;
use common::{
    CB, Check, CoreObject, Mem, Object0, T0, address, authorize_request, block_on, browser_cookie,
    digest, ok, pages, provider, request,
};
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Request, StatusCode};
use ident_accounts::BreachRange;
use ident_base::{
    Codec, Conflict, Effect, Receipt, Rows, ServeError, Store, StoreKey, UnixTime, serve_apply,
    serve_list, serve_load, serve_purge,
};
use ident_host::{
    Admit, CustodyError, Deployment, Generated, Hasher, KeyCustody, LOGIN_PASSKEY_PATH, LimitKey,
    LimitName, Mailer, Mint, Object, ObjectRpc, Outbound, OutboundError, Outbox, OutboxError,
    ProviderKey, QueuedMail, RateGate, RingEntry, RowRpc, RpcError, SecretKind, SecretSource,
    SecretsError, Shell, WrappedKey, run_notice, serve, tell_applications,
};
use ident_oidc_provider::{BackchannelLogout, Ended, KeyPurpose, LogoutRequest, Sid, TokenAlg};
use ident_testkit::{Seeded, form as test_form, vector};
use serde::Deserialize;

#[derive(Deserialize)]
struct TokenReply {
    access_token: String,
    refresh_token: Option<String>,
}

const FORM: &str = "application/x-www-form-urlencoded";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Ops {
    /// Durable Object RPC calls (`load` / `apply` / `purge` / `list`).
    rpc_loads: usize,
    rpc_applies: usize,
    rpc_purges: usize,
    rpc_lists: usize,
    /// `Store` trait calls inside Durable Objects.
    store_loads: usize,
    keys_read: usize,
    store_applies: usize,
    guards: usize,
    puts: usize,
    deletes: usize,
    /// Other host trait seams.
    rate_checks: usize,
    hash_calls: usize,
    custody_signs: usize,
    outbox_sends: usize,
    outbox_notices: usize,
    outbound_ranges: usize,
    outbound_logouts: usize,
}

impl Ops {
    /// Analytical PK-probe upper bound for steady-state SQLite rows read by
    /// `homelab/ident-worker/src/rpc.rs` and `homelab/ident-worker/src/store.rs`:
    /// - `ObjectStore::open`: 1 pragma read per DO RPC (`do_requests()`)
    /// - `load`: up to 1 PK lookup per key
    /// - `apply`: up to 1 lookup in `ident_applied` + 1 PK lookup per guarded key
    ///   + 1 row lookup per delete + 1 `ident_version` read per put
    ///
    /// Misses (such as a non-retried `ident_applied` lookup) read 0 rows on Cloudflare DO SQLite.
    const fn sqlite_rows_read(self) -> usize {
        self.do_requests()
            + self.keys_read
            + self.store_applies
            + self.guards
            + self.deletes
            + self.puts
    }

    /// Steady-state SQLite rows written by `homelab/ident-worker/src/store.rs`:
    /// - `apply`: 1 DELETE per deleted key, 2 writes per put (`ident_version` + `ident_row`),
    ///   plus 1 INSERT into `ident_applied`
    const fn sqlite_rows_written(self) -> usize {
        self.deletes + 2 * self.puts + self.store_applies
    }

    const fn do_requests(self) -> usize {
        self.rpc_loads + self.rpc_applies + self.rpc_purges + self.rpc_lists
    }

    const fn queue_ops(self) -> usize {
        // Cloudflare Queues counts 3 ops per message lifecycle: write + read + delete.
        3 * (self.outbox_sends + self.outbox_notices)
    }

    const fn add(self, other: Self) -> Self {
        Self {
            rpc_loads: self.rpc_loads + other.rpc_loads,
            rpc_applies: self.rpc_applies + other.rpc_applies,
            rpc_purges: self.rpc_purges + other.rpc_purges,
            rpc_lists: self.rpc_lists + other.rpc_lists,
            store_loads: self.store_loads + other.store_loads,
            keys_read: self.keys_read + other.keys_read,
            store_applies: self.store_applies + other.store_applies,
            guards: self.guards + other.guards,
            puts: self.puts + other.puts,
            deletes: self.deletes + other.deletes,
            rate_checks: self.rate_checks + other.rate_checks,
            hash_calls: self.hash_calls + other.hash_calls,
            custody_signs: self.custody_signs + other.custody_signs,
            outbox_sends: self.outbox_sends + other.outbox_sends,
            outbox_notices: self.outbox_notices + other.outbox_notices,
            outbound_ranges: self.outbound_ranges + other.outbound_ranges,
            outbound_logouts: self.outbound_logouts + other.outbound_logouts,
        }
    }
}

struct CountingStore<'a, S> {
    inner: &'a mut S,
    ops: &'a RefCell<Ops>,
}

impl<K: StoreKey, R, S: Store<K, R>> Store<K, R> for CountingStore<'_, S> {
    type Error = S::Error;

    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, R>, Self::Error> {
        {
            let mut ops = self.ops.borrow_mut();
            ops.store_loads += 1;
            ops.keys_read += keys.len();
        }
        self.inner.load(keys, now)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, R>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, Self::Error> {
        {
            let mut ops = self.ops.borrow_mut();
            ops.store_applies += 1;
            ops.guards += effect.guards().count();
            ops.puts += effect.puts().count();
            ops.deletes += effect.deletes().count();
        }
        self.inner.apply(effect, now)
    }
}

struct CountingShell<'a, C = ident_host::SoftCustody> {
    mem: &'a Mem,
    custody: Option<&'a C>,
    ops: RefCell<Ops>,
}

impl<'a, C: KeyCustody> CountingShell<'a, C> {
    fn new(mem: &'a Mem, custody: Option<&'a C>) -> Self {
        Self {
            mem,
            custody,
            ops: RefCell::new(Ops::default()),
        }
    }

    fn take(&self) -> Ops {
        self.ops.take()
    }

    fn dispatch<K: StoreKey + Codec>(
        &self,
        store: &mut impl Store<K, Vec<u8>>,
        kind: &str,
        frame: &[u8],
    ) -> Result<Vec<u8>, RpcError> {
        let mut counted = CountingStore {
            inner: store,
            ops: &self.ops,
        };
        let reply = match kind {
            "load" => serve_load::<K, _>(&mut counted, frame),
            _ => serve_apply::<K, _>(&mut counted, frame),
        };
        let reply = reply.map_err(|error| match error {
            ServeError::Frame(_) => RpcError::Frame,
            _ => RpcError::Store,
        })?;
        if kind == "apply"
            && let Ok(ident_base::Outcome::<K>::Applied(id)) =
                ident_base::Outcome::from_frame(&reply)
        {
            self.mem.named.borrow_mut().push(id);
        }
        Ok(reply)
    }

    fn rpc_call(&self, object: &Object, kind: &str, frame: &[u8]) -> Result<Vec<u8>, RpcError> {
        match object {
            Object::Provider => {
                let mut store: std::cell::RefMut<'_, Object0> = self.mem.store.borrow_mut();
                self.dispatch::<ProviderKey>(&mut *store, kind, frame)
            }
            Object::Account(_) | Object::Passkeys | Object::Directory => {
                self.mem.with_core(object, |store: &mut CoreObject| {
                    self.dispatch::<ident_accounts::Key>(store, kind, frame)
                })
            }
            _ => Err(RpcError::Store),
        }
    }
}

impl<C: KeyCustody> ObjectRpc for CountingShell<'_, C> {
    async fn load(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.ops.borrow_mut().rpc_loads += 1;
        self.rpc_call(object, "load", &frame)
    }

    async fn apply(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.ops.borrow_mut().rpc_applies += 1;
        self.rpc_call(object, "apply", &frame)
    }

    async fn purge(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.ops.borrow_mut().rpc_purges += 1;
        match object {
            Object::Provider => {
                serve_purge::<ProviderKey, _>(&mut *self.mem.store.borrow_mut(), &frame)
            }
            Object::Account(_) | Object::Passkeys | Object::Directory => {
                self.mem.with_core(object, |store| {
                    serve_purge::<ident_accounts::Key, _>(store, &frame)
                })
            }
            _ => return Err(RpcError::Store),
        }
        .map_err(|_| RpcError::Store)
    }
}

impl<C: KeyCustody> RowRpc for CountingShell<'_, C> {
    async fn list(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.ops.borrow_mut().rpc_lists += 1;
        match object {
            Object::Provider => {
                serve_list::<ProviderKey, _>(&mut *self.mem.store.borrow_mut(), &frame)
            }
            Object::Account(_) | Object::Passkeys | Object::Directory => {
                self.mem.with_core(object, |store| {
                    serve_list::<ident_accounts::Key, _>(store, &frame)
                })
            }
            _ => return Err(RpcError::Store),
        }
        .map_err(|_| RpcError::Store)
    }
}

impl<C: KeyCustody> KeyCustody for CountingShell<'_, C> {
    async fn generate(
        &self,
        purpose: KeyPurpose,
        alg: TokenAlg,
        entropy: &mut dyn ident_base::Entropy,
    ) -> Result<Generated, CustodyError> {
        match self.custody {
            Some(inner) => inner.generate(purpose, alg, entropy).await,
            None => Err(CustodyError::Unsupported),
        }
    }

    async fn sign(
        &self,
        entry: &RingEntry,
        input: &[u8],
        entropy: &mut dyn ident_base::Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        self.ops.borrow_mut().custody_signs += 1;
        match self.custody {
            Some(inner) => inner.sign(entry, input, entropy).await,
            None => Err(CustodyError::Unsupported),
        }
    }

    async fn rewrap(
        &self,
        entry: &RingEntry,
        entropy: &mut dyn ident_base::Entropy,
    ) -> Result<WrappedKey, CustodyError> {
        match self.custody {
            Some(inner) => inner.rewrap(entry, entropy).await,
            None => Err(CustodyError::Unsupported),
        }
    }
}

impl<C: KeyCustody> RateGate for CountingShell<'_, C> {
    async fn admit(&self, limit: LimitName, key: &LimitKey) -> Admit {
        self.ops.borrow_mut().rate_checks += 1;
        RateGate::admit(self.mem, limit, key).await
    }
}

impl<C: KeyCustody> Outbox for CountingShell<'_, C> {
    async fn send(&self, sealed: Vec<u8>) -> Result<(), OutboxError> {
        self.ops.borrow_mut().outbox_sends += 1;
        Outbox::send(self.mem, sealed).await
    }

    async fn tell(&self, notices: Vec<Vec<u8>>) -> Result<(), OutboxError> {
        self.ops.borrow_mut().outbox_notices += notices.len();
        Outbox::tell(self.mem, notices).await
    }
}

impl<C: KeyCustody> Mailer for CountingShell<'_, C> {
    async fn send(&self, mail: &QueuedMail) -> Result<(), OutboxError> {
        Mailer::send(self.mem, mail).await
    }
}

impl<C: KeyCustody> Mint for CountingShell<'_, C> {
    fn receipt<K: StoreKey, R>(&self, effect: &Effect<K, R>) -> Receipt {
        Mint::receipt(self.mem, effect)
    }
}

impl<C: KeyCustody> Outbound for CountingShell<'_, C> {
    async fn range(&self, range: &BreachRange) -> Result<Vec<u8>, OutboundError> {
        self.ops.borrow_mut().outbound_ranges += 1;
        Outbound::range(self.mem, range).await
    }

    async fn tell(&self, request: &LogoutRequest) -> Option<StatusCode> {
        self.ops.borrow_mut().outbound_logouts += 1;
        Outbound::tell(self.mem, request).await
    }
}

impl<C: KeyCustody> Hasher for CountingShell<'_, C> {
    async fn hash(&self, frame: ident_base::SecretBytes) -> Option<ident_base::SecretBytes> {
        self.ops.borrow_mut().hash_calls += 1;
        Hasher::hash(&self.mem.hasher, frame).await
    }
}

impl<C: KeyCustody> SecretSource for CountingShell<'_, C> {
    fn versions(&self, kind: SecretKind) -> Result<Vec<u32>, SecretsError> {
        self.mem.versions(kind)
    }

    async fn seal(&self, version: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        self.mem.seal(version).await
    }

    async fn queue(&self, version: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        self.mem.queue(version).await
    }

    async fn backup(&self, version: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        self.mem.backup(version).await
    }

    async fn operator(&self, version: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        self.mem.operator(version).await
    }

    fn setup_digest(&self) -> Result<Option<ident_base::Digest>, SecretsError> {
        self.mem.setup_digest()
    }
}

impl<C: KeyCustody> Shell for CountingShell<'_, C> {
    type Rpc = Self;
    type Custody = Self;
    type Gate = Self;
    type Outbox = Self;
    type Mailer = Self;
    type Mint = Self;
    type Outbound = Self;
    type Hasher = Self;
    type Secrets = Self;
    type Entropy = Seeded;

    fn rpc(&self) -> &Self {
        self
    }

    fn custody(&self) -> &Self {
        self
    }

    fn gate(&self) -> &Self {
        self
    }

    fn outbox(&self) -> &Self {
        self
    }

    fn mailer(&self) -> &Self {
        self
    }

    fn mint(&self) -> &Self {
        self
    }

    fn outbound(&self) -> &Self {
        self
    }

    fn hasher(&self) -> &Self {
        self
    }

    fn secrets(&self) -> &Self {
        self
    }

    fn entropy(&self) -> Seeded {
        self.mem.entropy()
    }

    fn now(&self) -> UnixTime {
        self.mem.now()
    }

    fn client(&self) -> core::net::IpAddr {
        self.mem.client()
    }

    fn after(&self, work: ident_host::Later) {
        self.mem.after(work);
    }
}

fn send_counted<C: KeyCustody>(
    shell: &CountingShell<'_, C>,
    core: &ident_accounts::Core,
    deployment: &Deployment,
    req: Request<Vec<u8>>,
    seed: u64,
) -> Result<(http::Response<Vec<u8>>, Ops), String> {
    shell.mem.seed.set(seed);
    shell.take();
    let res = block_on(serve(shell, core, deployment, req))?;
    Ok((res, shell.take()))
}

fn deployment_with(list: &str) -> Result<Deployment, String> {
    let base = Deployment::new(address(ID)?, provider()?.lifetimes(), pages::none()?);
    ok(base.with_clients(list))
}

fn refresh_client_json(extra: &str) -> String {
    format!(
        r#"{{"clients":[{{"client_id":"app","redirect_uris":["{CB}"],"token_endpoint_auth_method":"client_secret_basic","client_secret_sha256":"{}","id_token_signed_response_alg":"ES256","preauthorized":true,"refresh":true,"groups":{STAFF}{extra}}}]}}"#,
        digest(SECRET).to_b64url()
    )
}

fn code_from_location(res: &http::Response<Vec<u8>>) -> Result<String, String> {
    assert_eq!(res.status().as_u16(), 302);
    let loc = res
        .headers()
        .get(http::header::LOCATION)
        .ok_or("no Location")?;
    let loc = ok(loc.to_str())?;
    let (_, query) = loc.split_once('?').ok_or("no query in redirect")?;
    for pair in query.split('&') {
        if let Some(code) = pair.strip_prefix("code=") {
            return Ok(code.to_owned());
        }
    }
    Err(format!("no code in redirect {loc}"))
}

#[test]
fn cost_budget_passkey_sign_in() -> Check {
    let mut f: Fixture = fixture()?;
    let deployment = Deployment::new(address(ID)?, provider()?.lifetimes(), pages::none()?);
    let shell: CountingShell<'_> = CountingShell::new(&f.rig.mem, None);

    let start_req = post("/api/v1/login/passkey/start", b"{}", &[browser_cookie(7)])?;
    let (start_res, start_ops) = send_counted(&shell, &f.rig.core, &deployment, start_req, 8)?;
    assert_eq!(start_res.status().as_u16(), 200);
    assert_eq!(
        start_ops,
        Ops {
            rpc_loads: 1,
            rpc_applies: 1,
            store_loads: 1,
            keys_read: 1,
            store_applies: 1,
            guards: 2,
            puts: 1,
            rate_checks: 1,
            ..Ops::default()
        },
        "passkey start cost"
    );

    let challenge = started(&f.rig.mem, &f.rig.core, &f.browser, 3, f.rig.mem.now.get())?;
    let assertion = f.device.assert(&challenge, &f.account);
    let login_req = post(
        LOGIN_PASSKEY_PATH,
        assertion.body().as_bytes(),
        &[browser_cookie(7)],
    )?;
    let (login_res, login_ops) = send_counted(&shell, &f.rig.core, &deployment, login_req, 9)?;
    assert_eq!(login_res.status().as_u16(), 200);
    assert_eq!(
        login_ops,
        Ops {
            rpc_loads: 2,
            rpc_applies: 2,
            store_loads: 2,
            keys_read: 9,
            store_applies: 2,
            guards: 11,
            puts: 6,
            deletes: 1,
            rate_checks: 1,
            ..Ops::default()
        },
        "passkey finish cost"
    );

    let total = start_ops.add(login_ops);
    assert_eq!(total.do_requests(), 6);
    assert_eq!(total.sqlite_rows_read(), 40);
    assert_eq!(total.sqlite_rows_written(), 18);
    Ok(())
}

#[test]
fn cost_budget_password_totp_sign_in() -> Check {
    let (rig, jar, app) = paired(100)?;
    let deployment = Deployment::new(address(ID)?, provider()?.lifetimes(), pages::none()?);
    let shell: CountingShell<'_> = CountingShell::new(&rig.mem, None);
    let code = app.code(T0 + 30)?;
    let body = form("ada", PASSWORD, &code);
    let req = common::setup::sent(
        "POST",
        "/api/v1/login/pair",
        &[common::setup::OWN],
        &[common::setup::JSON],
        body.as_bytes(),
        &jar.lines(),
    )?;
    let (res, ops) = send_counted(&shell, &rig.core, &deployment, req, 104)?;
    assert_eq!(res.status().as_u16(), 200);
    assert_eq!(
        ops,
        Ops {
            rpc_loads: 3,
            rpc_applies: 2,
            store_loads: 3,
            keys_read: 13,
            store_applies: 2,
            guards: 14,
            puts: 8,
            deletes: 1,
            rate_checks: 1,
            hash_calls: 1,
            ..Ops::default()
        },
        "password + TOTP sign-in cost"
    );
    assert_eq!(ops.do_requests(), 5);
    assert_eq!(ops.sqlite_rows_read(), 43);
    assert_eq!(ops.sqlite_rows_written(), 19);
    Ok(())
}

#[test]
fn cost_budget_oidc_authorize_token_userinfo() -> Check {
    let site = Site::new()?;
    let deployment = deployment_with(&refresh_client_json(""))?;
    let shell = CountingShell::new(&site.rig.mem, Some(&site.custody));

    let auth_req = authorize_request(
        &[
            ("client_id", "app"),
            ("scope", "openid email profile"),
            ("nonce", "n-0S6_WzA2Mj"),
        ],
        &[
            browser_cookie(crate::token::BROWSER),
            site.rig.session_cookie(site.live.token()),
        ],
    )?;
    let (auth_res, auth_ops) = send_counted(&shell, &site.rig.core, &deployment, auth_req, 500)?;
    let code = code_from_location(&auth_res)?;
    assert_eq!(
        auth_ops,
        Ops {
            rpc_loads: 9,
            rpc_applies: 2,
            store_loads: 9,
            keys_read: 20,
            store_applies: 2,
            guards: 7,
            puts: 3,
            rate_checks: 1,
            ..Ops::default()
        },
        "OIDC authorize cost"
    );

    let redirect = CB.replace(':', "%3A").replace('/', "%2F");
    let token_body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={redirect}&code_verifier={}",
        vector!("rfc7636/pkce.json").string("b-valid", "verifier")
    );
    let token_req = ok(Request::builder()
        .method("POST")
        .uri(format!("{ID}/token"))
        .header(CONTENT_TYPE, FORM)
        .header(AUTHORIZATION, test_form::basic("app", SECRET))
        .body(token_body.into_bytes()))?;
    let (token_res, token_ops) = send_counted(&shell, &site.rig.core, &deployment, token_req, 501)?;
    assert_eq!(token_res.status().as_u16(), 200);
    let tokens: TokenReply = ok(serde_json::from_slice(token_res.body()))?;
    let access_token = tokens.access_token;
    assert_eq!(
        token_ops,
        Ops {
            rpc_loads: 7,
            rpc_applies: 1,
            store_loads: 7,
            keys_read: 14,
            store_applies: 1,
            guards: 3,
            puts: 2,
            rate_checks: 1,
            custody_signs: 1,
            ..Ops::default()
        },
        "OIDC token cost"
    );

    let userinfo_req = ok(Request::builder()
        .method("GET")
        .uri(format!("{ID}/userinfo"))
        .header(AUTHORIZATION, format!("Bearer {access_token}"))
        .body(Vec::new()))?;
    let (userinfo_res, userinfo_ops) =
        send_counted(&shell, &site.rig.core, &deployment, userinfo_req, 502)?;
    assert_eq!(userinfo_res.status().as_u16(), 200);
    assert_eq!(
        userinfo_ops,
        Ops {
            rpc_loads: 5,
            store_loads: 5,
            keys_read: 9,
            ..Ops::default()
        },
        "OIDC userinfo cost"
    );

    let total = auth_ops.add(token_ops).add(userinfo_ops);
    assert_eq!(total.do_requests(), 24);
    assert_eq!(total.sqlite_rows_read(), 85);
    assert_eq!(total.sqlite_rows_written(), 13);
    Ok(())
}

#[test]
fn cost_budget_refresh_token_rotation() -> Check {
    let site = Site::new()?;
    let deployment = deployment_with(&refresh_client_json(""))?;
    let shell = CountingShell::new(&site.rig.mem, Some(&site.custody));

    let auth_req = authorize_request(
        &[
            ("client_id", "app"),
            ("scope", "openid offline_access"),
            ("nonce", "n-0S6_WzA2Mj"),
        ],
        &[
            browser_cookie(crate::token::BROWSER),
            site.rig.session_cookie(site.live.token()),
        ],
    )?;
    let (auth_res, _) = send_counted(&shell, &site.rig.core, &deployment, auth_req, 600)?;
    let code = code_from_location(&auth_res)?;

    let redirect = CB.replace(':', "%3A").replace('/', "%2F");
    let token_body = format!(
        "grant_type=authorization_code&code={code}&redirect_uri={redirect}&code_verifier={}",
        vector!("rfc7636/pkce.json").string("b-valid", "verifier")
    );
    let token_req = ok(Request::builder()
        .method("POST")
        .uri(format!("{ID}/token"))
        .header(CONTENT_TYPE, FORM)
        .header(AUTHORIZATION, test_form::basic("app", SECRET))
        .body(token_body.into_bytes()))?;
    let (token_res, _) = send_counted(&shell, &site.rig.core, &deployment, token_req, 601)?;
    assert_eq!(token_res.status().as_u16(), 200);
    let tokens: TokenReply = ok(serde_json::from_slice(token_res.body()))?;
    let refresh_token = tokens.refresh_token.ok_or("no refresh_token")?;

    let refresh_req = ok(Request::builder()
        .method("POST")
        .uri(format!("{ID}/token"))
        .header(CONTENT_TYPE, FORM)
        .header(AUTHORIZATION, test_form::basic("app", SECRET))
        .body(format!("grant_type=refresh_token&refresh_token={refresh_token}").into_bytes()))?;
    let (refresh_res, refresh_ops) =
        send_counted(&shell, &site.rig.core, &deployment, refresh_req, 602)?;
    assert_eq!(refresh_res.status().as_u16(), 200);
    assert_eq!(
        refresh_ops,
        Ops {
            rpc_loads: 7,
            rpc_applies: 1,
            store_loads: 7,
            keys_read: 13,
            store_applies: 1,
            guards: 3,
            puts: 1,
            rate_checks: 1,
            custody_signs: 1,
            ..Ops::default()
        },
        "refresh token rotation cost"
    );
    assert_eq!(refresh_ops.do_requests(), 8);
    assert_eq!(refresh_ops.sqlite_rows_read(), 26);
    assert_eq!(refresh_ops.sqlite_rows_written(), 3);
    Ok(())
}

#[test]
fn cost_budget_discovery_and_jwks() -> Check {
    let site = Site::new()?;
    let deployment = Deployment::new(address(ID)?, provider()?.lifetimes(), pages::none()?);
    let shell = CountingShell::new(&site.rig.mem, Some(&site.custody));

    let disc_req = request(
        "GET",
        &format!("{ID}/.well-known/openid-configuration"),
        &[],
    )?;
    let (disc_res, disc_ops) = send_counted(&shell, &site.rig.core, &deployment, disc_req, 700)?;
    assert_eq!(disc_res.status().as_u16(), 200);
    assert_eq!(
        disc_ops,
        Ops {
            rpc_loads: 2,
            store_loads: 2,
            keys_read: 5,
            ..Ops::default()
        },
        "discovery cost"
    );

    let jwks_req = request("GET", &format!("{ID}/jwks.json"), &[])?;
    let (jwks_res, jwks_ops) = send_counted(&shell, &site.rig.core, &deployment, jwks_req, 701)?;
    assert_eq!(jwks_res.status().as_u16(), 200);
    assert_eq!(
        jwks_ops,
        Ops {
            rpc_loads: 2,
            store_loads: 2,
            keys_read: 5,
            ..Ops::default()
        },
        "JWKS cost"
    );
    assert_eq!(disc_ops.do_requests(), 2);
    assert_eq!(disc_ops.sqlite_rows_read(), 7);
    assert_eq!(jwks_ops.do_requests(), 2);
    assert_eq!(jwks_ops.sqlite_rows_read(), 7);
    Ok(())
}

#[test]
fn cost_budget_backchannel_logout() -> Check {
    let mut site = Site::new()?;
    let told = ok(BackchannelLogout::new("https://files.example/bye", true))?;
    let files = registered(&mut site.rig, "files", TokenAlg::Es256, Some(told), 33)?;
    site.clients.push(files);
    let code = site.code("files")?;
    let redeemed = site.redeem("files", &code)?;
    let got = site.answered(&redeemed)?;
    assert_eq!(got.status().as_u16(), 200);
    site.rig.mem.post.open(&[1]);
    site.rig.mem.post.hears.set(Some(200));

    let deployment = Deployment::new(address(ID)?, provider()?.lifetimes(), pages::none()?);
    let shell = CountingShell::new(&site.rig.mem, Some(&site.custody));

    let sid = site.live.context().session().to_string();
    site.rig.mem.seed.set(800);
    let count = ok(block_on(tell_applications(
        &shell,
        &deployment,
        &site.account,
        Ended::Session(ok(Sid::parse(&sid))?),
        ident_host::SignIn::Open,
    ))?)?;
    let enqueue_ops = shell.take();
    assert_eq!(count, 1);
    assert_eq!(
        enqueue_ops,
        Ops {
            rpc_loads: 5,
            rpc_applies: 1,
            store_loads: 5,
            keys_read: 9,
            store_applies: 1,
            guards: 1,
            puts: 1,
            outbox_notices: 1,
            ..Ops::default()
        },
        "back-channel logout enqueue cost"
    );

    let sealed = site
        .rig
        .mem
        .post
        .notices
        .borrow_mut()
        .pop()
        .ok_or("no queued notice")?;
    site.rig.mem.seed.set(801);
    let tried = block_on(run_notice(&shell, &deployment, &sealed, 1))?;
    let deliver_ops = shell.take();
    assert_eq!(tried, ident_host::Tried::Done);
    assert_eq!(
        deliver_ops,
        Ops {
            rpc_loads: 2,
            store_loads: 2,
            keys_read: 5,
            custody_signs: 1,
            outbound_logouts: 1,
            ..Ops::default()
        },
        "back-channel logout delivery cost"
    );

    let total = enqueue_ops.add(deliver_ops);
    assert_eq!(total.do_requests(), 8);
    assert_eq!(total.sqlite_rows_read(), 25);
    assert_eq!(total.sqlite_rows_written(), 3);
    assert_eq!(total.queue_ops(), 3);
    assert_eq!(total.custody_signs, 1);
    assert_eq!(total.outbound_logouts, 1);
    Ok(())
}
