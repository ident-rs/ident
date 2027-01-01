#![allow(dead_code, reason = "each test file uses part of this")]
pub(crate) mod answer;
pub(crate) mod custody;
pub(crate) mod enrol;
pub(crate) mod hash;
pub(crate) mod log;
pub(crate) mod login;
pub(crate) mod member;
pub(crate) mod pages;
pub(crate) mod pair;
pub(crate) mod passkey;
pub(crate) mod post;
pub(crate) mod ring;
pub(crate) mod setup;
pub(crate) mod site;
pub(crate) mod table;

use std::borrow::Borrow;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::future::Future;
use std::marker::PhantomData;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use http::header::CACHE_CONTROL;
use http::header::CONTENT_TYPE;
use http::header::COOKIE;
use http::header::LOCATION;
use http::header::SET_COOKIE;
use http::{Request, Response, StatusCode};
use ident_accounts::{
    AccountId, BreachRange, BrowserToken, Core, SESSION_COOKIE, SessionId, SessionToken,
    SetupToken, Visit,
};
use ident_base::{
    BrowserBinding, Codec, Conflict, Effect, EffectId, Entropy, List, Purge, Receipt, Rows,
    ServeError, Store, StoreKey, UnixTime, serve_apply, serve_list, serve_load, serve_purge,
};
use ident_host::{
    Address, Admit, Counter, CustodyError, Deployment, Event, Generated, KeyCustody, LastBackup,
    Later, LimitKey, LimitName, Mailer, Mint, Object, ObjectRpc, Outbound, OutboundError, Outbox,
    OutboxError, OwnOrigin, ProviderKey, QueuedMail, RateGate, RingEntry, RowRpc, RpcError,
    SecretKind, SecretSource, SecretsError, Shell, WrappedKey,
};
use ident_jose::{AnySigner, Kid, SigningAlg};
use ident_oidc_provider::{
    Admission, Browser, Client, ClientId, ConsentPolicy, Decision, Group, IssuerUrl, KeyLead,
    KeyPurpose, Lifetimes, LogoutRequest, Outcome, Pkce, Provider, PublishedKey, Record,
    RedirectUri, Refresh, Registration, SigningKeys, Step, SubjectState, SubjectWait, Ticket,
    TokenAlg, drive, register,
};
use ident_testkit::{Framed, MemStore, Seeded, seeded, vector};
use ident_webauthn_rp::RpId;

pub(crate) type Check = Result<(), String>;

pub(crate) const T0: u64 = 1_000_000;
pub(crate) const CB: &str = "https://app.example/cb";
pub(crate) const COOKIE_NAME: &str = "__Host-ident-browser";

pub(crate) fn ok<T, E: Debug>(result: Result<T, E>) -> Result<T, String> {
    result.map_err(|e| format!("{e:?}"))
}

pub(crate) fn deployed() -> Result<Deployment, String> {
    let address = address("https://example.org")?;
    Ok(Deployment::new(
        address,
        provider()?.lifetimes(),
        pages::none()?,
    ))
}

pub(crate) fn address(origin: &str) -> Result<Address, String> {
    ok(Address::new(
        ok(IssuerUrl::parse(origin))?,
        ok(OwnOrigin::parse(origin))?,
        ok(RpId::parse("example.org"))?,
    ))
}

pub(crate) fn at(secs: u64) -> UnixTime {
    UnixTime::new(secs)
}

pub(crate) fn block_on<F: Future>(future: F) -> Result<F::Output, String> {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    match future.as_mut().poll(&mut cx) {
        Poll::Ready(out) => Ok(out),
        Poll::Pending => Err("a seam answered Pending".to_owned()),
    }
}

pub(crate) type Object0 = MemStore<ProviderKey, Vec<u8>>;

pub(crate) type CoreObject = MemStore<ident_accounts::Key, Vec<u8>>;

/// `Fail` and `Reply` last for every send of the frame, `Once` fails one, and `Lose` serves it and
/// loses the reply.
pub(crate) enum Script {
    Fail(RpcError),
    Reply(Vec<u8>),
    Once(RpcError),
    Lose,
    Hook(Box<dyn FnOnce(&mut Object0) -> Check>),
    CoreHook(Box<dyn FnOnce(&mut CoreObject) -> Check>),
}

pub(crate) struct Lent<'a, S>(pub(crate) &'a mut S);

impl<K: StoreKey, R, S: Store<K, R>> Store<K, R> for Lent<'_, S> {
    type Error = S::Error;

    fn load(&mut self, keys: &[K], now: UnixTime) -> Result<Rows<K, R>, Self::Error> {
        self.0.load(keys, now)
    }

    fn apply(
        &mut self,
        effect: &Effect<K, R>,
        now: UnixTime,
    ) -> Result<Result<Receipt, Conflict<K>>, Self::Error> {
        self.0.apply(effect, now)
    }
}

fn serve<K: StoreKey + Codec, S: Purge<K, Vec<u8>> + List<K>>(
    store: &mut S,
    kind: &str,
    frame: &[u8],
    named: &RefCell<Vec<EffectId>>,
) -> Result<Vec<u8>, RpcError> {
    let reply = match kind {
        "load" => serve_load::<K, _>(store, frame),
        "purge" => serve_purge::<K, _>(store, frame),
        "list" => serve_list::<K, _>(store, frame),
        _ => serve_apply::<K, _>(store, frame),
    };
    let reply = reply.map_err(|error| match error {
        ServeError::Frame(_) => RpcError::Frame,
        _ => RpcError::Store,
    })?;
    if kind == "apply"
        && let Ok(ident_base::Outcome::<K>::Applied(id)) = ident_base::Outcome::from_frame(&reply)
    {
        named.borrow_mut().push(id);
    }
    Ok(reply)
}

pub(crate) struct Refuse;

impl KeyCustody for Refuse {
    async fn generate(
        &self,
        _: KeyPurpose,
        _: TokenAlg,
        _: &mut dyn Entropy,
    ) -> Result<Generated, CustodyError> {
        Err(CustodyError::Unsupported)
    }

    async fn sign(
        &self,
        _: &RingEntry,
        _: &[u8],
        _: &mut dyn Entropy,
    ) -> Result<Vec<u8>, CustodyError> {
        Err(CustodyError::Unsupported)
    }

    async fn rewrap(&self, _: &RingEntry, _: &mut dyn Entropy) -> Result<WrappedKey, CustodyError> {
        Err(CustodyError::Unsupported)
    }
}

impl RateGate for Refuse {
    async fn admit(&self, _: LimitName, _: &LimitKey) -> Admit {
        Admit::Unknown
    }
}

impl Outbox for Refuse {
    async fn send(&self, _: Vec<u8>) -> Result<(), OutboxError> {
        Err(OutboxError::Unavailable)
    }

    async fn tell(&self, _: Vec<Vec<u8>>) -> Result<(), OutboxError> {
        Err(OutboxError::Unavailable)
    }
}

impl Mailer for Refuse {
    async fn send(&self, _: &QueuedMail) -> Result<(), OutboxError> {
        Err(OutboxError::Unavailable)
    }
}

impl Outbound for Refuse {
    async fn range(&self, _: &ident_accounts::BreachRange) -> Result<Vec<u8>, OutboundError> {
        Err(OutboundError::Unavailable)
    }

    async fn tell(&self, _: &LogoutRequest) -> Option<StatusCode> {
        None
    }
}

impl SecretSource for Refuse {
    fn versions(&self, _: SecretKind) -> Result<Vec<u32>, SecretsError> {
        Err(SecretsError::Missing)
    }

    async fn seal(&self, _: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        Err(SecretsError::Missing)
    }

    async fn queue(&self, _: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        Err(SecretsError::Missing)
    }

    async fn backup(&self, _: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        Err(SecretsError::Missing)
    }

    async fn operator(&self, _: u32) -> Result<Option<ident_base::Secret<32>>, SecretsError> {
        Err(SecretsError::Missing)
    }

    fn setup_digest(&self) -> Result<Option<ident_base::Digest>, SecretsError> {
        Err(SecretsError::Missing)
    }
}

pub(crate) struct Stuck {
    object: Object,
    kind: &'static str,
    frame: Vec<u8>,
    answer: Result<Vec<u8>, RpcError>,
}

pub(crate) struct Mem {
    pub(crate) store: RefCell<Object0>,
    pub(crate) core_objects: RefCell<Vec<(Object, CoreObject)>>,
    pub(crate) calls: RefCell<Vec<(Object, &'static str)>>,
    pub(crate) frames: RefCell<Vec<Vec<u8>>>,
    pub(crate) stuck: RefCell<Vec<Stuck>>,
    pub(crate) scripts: RefCell<BTreeMap<usize, Script>>,
    pub(crate) minted: RefCell<Vec<EffectId>>,
    pub(crate) named: RefCell<Vec<EffectId>>,
    pub(crate) seed: Cell<u64>,
    /// The seed of a request that writes to the log, and how often it drew since: its effects
    /// must not have one id.
    logging: Cell<Option<(u64, u64)>>,
    pub(crate) draws: Cell<usize>,
    pub(crate) fresh: Cell<bool>,
    pub(crate) now: Cell<u64>,
    pub(crate) room: Cell<Option<usize>>,
    pub(crate) asked: RefCell<Vec<(LimitName, String, usize)>>,
    pub(crate) counted: RefCell<Vec<Counter>>,
    pub(crate) events: RefCell<Vec<Event>>,
    pub(crate) client: Cell<core::net::IpAddr>,
    pub(crate) post: post::Post,
    pub(crate) ranges: RefCell<Vec<String>>,
    pub(crate) corpus: RefCell<Result<Vec<u8>, OutboundError>>,
    pub(crate) hasher: hash::Hashing,
    pub(crate) last_backup: Cell<LastBackup>,
    pub(crate) backup_reads: Cell<usize>,
    pub(crate) later: RefCell<Vec<Later>>,
    refuse: Refuse,
}

impl Mem {
    pub(crate) fn new() -> Self {
        Self {
            store: RefCell::new(MemStore::new()),
            core_objects: RefCell::new(Vec::new()),
            calls: RefCell::new(Vec::new()),
            frames: RefCell::new(Vec::new()),
            stuck: RefCell::new(Vec::new()),
            scripts: RefCell::new(BTreeMap::new()),
            minted: RefCell::new(Vec::new()),
            named: RefCell::new(Vec::new()),
            seed: Cell::new(100),
            logging: Cell::default(),
            draws: Cell::new(0),
            fresh: Cell::new(false),
            now: Cell::new(T0 + 5),
            room: Cell::new(None),
            asked: RefCell::new(Vec::new()),
            counted: RefCell::new(Vec::new()),
            events: RefCell::new(Vec::new()),
            client: Cell::new(core::net::IpAddr::V4(core::net::Ipv4Addr::LOCALHOST)),
            post: post::Post::default(),
            ranges: RefCell::new(Vec::new()),
            corpus: RefCell::new(Err(OutboundError::Unavailable)),
            hasher: hash::Hashing::default(),
            last_backup: Cell::new(LastBackup::Off),
            backup_reads: Cell::new(0),
            later: RefCell::new(Vec::new()),
            refuse: Refuse,
        }
    }

    pub(crate) fn define(&self, groups: &[&str]) -> Check {
        let mut row = vec![1];
        for group in groups {
            row.extend(u8::try_from(group.len()));
            row.extend_from_slice(group.as_bytes());
        }
        let effect = Effect::created(&mut seeded(99), ProviderKey::Groups, row, None);
        ok(ok(self.store.borrow_mut().apply(&effect, at(T0)))?).map(|_| ())
    }

    pub(crate) fn script(&self, nth: usize, script: Script) {
        self.scripts.borrow_mut().insert(nth, script);
    }

    pub(crate) fn calls(&self) -> Vec<(Object, &'static str)> {
        self.calls.borrow().clone()
    }

    pub(crate) fn frames(&self) -> Vec<Vec<u8>> {
        self.frames.borrow().clone()
    }

    pub(crate) fn minted(&self) -> Vec<EffectId> {
        self.minted.borrow().clone()
    }

    pub(crate) fn named(&self) -> Vec<EffectId> {
        self.named.borrow().clone()
    }

    pub(crate) fn clock(&self) -> UnixTime {
        at(self.now.get())
    }

    pub(crate) fn forget(&self) {
        self.calls.borrow_mut().clear();
        self.frames.borrow_mut().clear();
        self.minted.borrow_mut().clear();
        self.named.borrow_mut().clear();
    }

    pub(crate) fn with_core<T>(&self, object: &Object, f: impl FnOnce(&mut CoreObject) -> T) -> T {
        let mut objects = self.core_objects.borrow_mut();
        let at = match objects.iter().position(|(held, _)| held == object) {
            Some(at) => at,
            None => {
                objects.push((object.clone(), MemStore::new()));
                objects.len().saturating_sub(1)
            }
        };
        match objects.get_mut(at) {
            Some((_, store)) => f(store),
            None => f(&mut MemStore::new()),
        }
    }

    pub(crate) fn core_store(&self, object: &Object) -> CoreObject {
        self.with_core(object, |store| store.clone())
    }

    pub(crate) fn core_contents(&self, object: &Object) -> BTreeMap<ident_accounts::Key, Vec<u8>> {
        let now = self.clock();
        self.with_core(object, |store| store.contents(now))
    }

    fn call(&self, object: &Object, kind: &'static str, frame: &[u8]) -> Result<Vec<u8>, RpcError> {
        let nth = {
            let mut calls = self.calls.borrow_mut();
            calls.push((object.clone(), kind));
            calls.len().saturating_sub(1)
        };
        self.frames.borrow_mut().push(frame.to_vec());
        let script = self.scripts.borrow_mut().remove(&nth);
        if script.is_none() {
            let stuck = self
                .stuck
                .borrow()
                .iter()
                .find(|held| held.object == *object && held.kind == kind && held.frame == frame)
                .map(|held| held.answer.clone());
            if let Some(answer) = stuck {
                return answer;
            }
        }
        let provider = *object == Object::Provider;
        let mut lose = false;
        match script {
            Some(Script::Fail(error)) => {
                self.stuck.borrow_mut().push(Stuck {
                    object: object.clone(),
                    kind,
                    frame: frame.to_vec(),
                    answer: Err(error),
                });
                return Err(error);
            }
            Some(Script::Reply(bytes)) => {
                self.stuck.borrow_mut().push(Stuck {
                    object: object.clone(),
                    kind,
                    frame: frame.to_vec(),
                    answer: Ok(bytes.clone()),
                });
                return Ok(bytes);
            }
            Some(Script::Once(error)) => return Err(error),
            Some(Script::Lose) => lose = true,
            Some(Script::Hook(hook)) if provider => {
                hook(&mut self.store.borrow_mut()).map_err(|_| RpcError::Store)?;
            }
            Some(Script::CoreHook(hook)) if !provider => {
                self.with_core(object, hook).map_err(|_| RpcError::Store)?;
            }
            Some(_) => return Err(RpcError::Store),
            None => {}
        }
        let reply = match object {
            Object::Provider => {
                serve::<ProviderKey, _>(&mut *self.store.borrow_mut(), kind, frame, &self.named)
            }
            Object::Account(_) | Object::Passkeys | Object::Directory => self
                .with_core(object, |store| {
                    serve::<ident_accounts::Key, _>(store, kind, frame, &self.named)
                }),
            _ => Err(RpcError::Store),
        };
        if lose {
            reply.and(Err(RpcError::Transport))
        } else {
            reply
        }
    }
}

impl ObjectRpc for Mem {
    async fn load(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        let head = ProviderKey::LogHead.encode();
        if frame.windows(head.len()).any(|bytes| bytes == head) && self.logging.get().is_none() {
            self.logging.set(Some((self.seed.get(), 1)));
        }
        self.call(object, "load", &frame)
    }

    async fn apply(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.call(object, "apply", &frame)
    }

    async fn purge(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.call(object, "purge", &frame)
    }
}

impl RowRpc for Mem {
    async fn list(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.call(object, "list", &frame)
    }
}

impl RateGate for Mem {
    async fn admit(&self, limit: LimitName, key: &LimitKey) -> Admit {
        let mut asked = self.asked.borrow_mut();
        asked.push((limit, key.as_str().to_owned(), self.calls.borrow().len()));
        let count = asked
            .iter()
            .filter(|(name, held, _)| *name == limit && held == key.as_str())
            .count();
        match self.room.get() {
            None => Admit::Unknown,
            Some(room) if count <= room => Admit::Pass,
            Some(_) => Admit::Over,
        }
    }
}

impl Outbound for Mem {
    async fn range(&self, range: &BreachRange) -> Result<Vec<u8>, OutboundError> {
        self.ranges.borrow_mut().push(range.as_str().to_owned());
        self.corpus.borrow().clone()
    }

    async fn tell(&self, request: &LogoutRequest) -> Option<StatusCode> {
        self.post.told.borrow_mut().push((
            request.uri().to_owned(),
            LogoutRequest::CONTENT_TYPE.to_owned(),
            String::from_utf8_lossy(request.body()).into_owned(),
        ));
        StatusCode::from_u16(self.post.hears.get()?).ok()
    }
}

impl Mint for Mem {
    fn receipt<K: StoreKey, R>(&self, effect: &Effect<K, R>) -> Receipt {
        self.minted.borrow_mut().push(effect.id());
        ident_testkit::receipt(effect)
    }
}

impl Shell for Mem {
    type Rpc = Self;
    type Custody = Refuse;
    type Gate = Self;
    type Outbox = Self;
    type Mailer = Self;
    type Mint = Self;
    type Outbound = Self;
    type Hasher = hash::Hashing;
    type Secrets = Self;
    type Entropy = Seeded;

    fn rpc(&self) -> &Self {
        self
    }

    fn custody(&self) -> &Refuse {
        &self.refuse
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

    fn hasher(&self) -> &hash::Hashing {
        &self.hasher
    }

    fn secrets(&self) -> &Self {
        self
    }

    fn entropy(&self) -> Seeded {
        self.draws.set(self.draws.get().saturating_add(1));
        let seed = self.seed.get();
        let logging = self.logging.get().filter(|one| one.0 == seed);
        let (_, drawn) = logging.unwrap_or_default();
        self.logging.set((drawn > 0).then_some((seed, drawn + 1)));
        let more = if self.fresh.get() {
            u64::try_from(self.draws.get()).unwrap_or(0)
        } else {
            drawn.saturating_mul(1_000_000)
        };
        seeded(seed.saturating_add(more))
    }

    fn now(&self) -> UnixTime {
        at(self.now.get())
    }

    fn client(&self) -> core::net::IpAddr {
        self.client.get()
    }

    fn count(&self, counter: Counter) {
        self.counted.borrow_mut().push(counter);
    }

    fn event(&self, event: Event) {
        self.events.borrow_mut().push(event);
    }

    async fn last_backup(&self) -> LastBackup {
        self.backup_reads.set(self.backup_reads.get() + 1);
        self.last_backup.get()
    }

    fn after(&self, work: Later) {
        self.later.borrow_mut().push(work);
    }
}

pub(crate) struct Keyed<M, K, C = K> {
    pub(crate) mem: M,
    custody: K,
    refuse: Refuse,
    kind: PhantomData<C>,
}

pub(crate) fn keyed<C>(mem: Mem, custody: C) -> Keyed<Mem, C> {
    Keyed {
        mem,
        custody,
        refuse: Refuse,
        kind: PhantomData,
    }
}

pub(crate) fn lent<'a, C>(mem: &'a Mem, custody: &'a C) -> Keyed<&'a Mem, &'a C, C> {
    Keyed {
        mem,
        custody,
        refuse: Refuse,
        kind: PhantomData,
    }
}

impl<M: Borrow<Mem>, K: Borrow<C>, C: KeyCustody> Shell for Keyed<M, K, C> {
    type Rpc = Mem;
    type Custody = C;
    type Gate = Refuse;
    type Outbox = Mem;
    type Mailer = Refuse;
    type Mint = Mem;
    type Outbound = Mem;
    type Hasher = hash::Hashing;
    type Secrets = Mem;
    type Entropy = Seeded;

    fn rpc(&self) -> &Mem {
        self.mem.borrow()
    }

    fn custody(&self) -> &C {
        self.custody.borrow()
    }

    fn gate(&self) -> &Refuse {
        &self.refuse
    }

    fn outbox(&self) -> &Mem {
        self.mem.borrow()
    }

    fn mailer(&self) -> &Refuse {
        &self.refuse
    }

    fn mint(&self) -> &Mem {
        self.mem.borrow()
    }

    fn outbound(&self) -> &Mem {
        self.mem.borrow()
    }

    fn hasher(&self) -> &hash::Hashing {
        &self.mem.borrow().hasher
    }

    fn secrets(&self) -> &Mem {
        self.mem.borrow()
    }

    fn entropy(&self) -> Seeded {
        self.mem.borrow().entropy()
    }

    fn now(&self) -> UnixTime {
        self.mem.borrow().now()
    }

    fn client(&self) -> core::net::IpAddr {
        self.mem.borrow().client()
    }

    fn count(&self, counter: Counter) {
        self.mem.borrow().count(counter);
    }

    fn event(&self, event: Event) {
        self.mem.borrow().event(event);
    }

    fn after(&self, work: Later) {
        self.mem.borrow().after(work);
    }
}

fn rsa(n: &str, purpose: KeyPurpose) -> Result<PublishedKey, String> {
    ok(PublishedKey::new(
        ring::rsa_jwk(n)?,
        purpose,
        KeyLead::Standard,
        at(0),
    ))
}

pub(crate) fn provider() -> Result<Provider, String> {
    provider_at("https://example.org")
}

pub(crate) fn provider_at(issuer: &str) -> Result<Provider, String> {
    let id = vector!("rfc7515/jws.json").string("a2-rs256-valid", "jwk.n");
    let access = vector!("rfc7638/thumbprint.json").string("s31-rsa", "jwk.n");
    let keys = ok(SigningKeys::new(vec![
        rsa(&access, KeyPurpose::AccessToken)?,
        rsa(&id, KeyPurpose::IdToken)?,
    ]))?;
    let lifetimes = ok(Lifetimes::builder()
        .code(60)
        .access_token(3_600)
        .id_token(600)
        .ticket(300)
        .refresh(86_400)
        .machine_token(300)
        .device_code(600)
        .build())?;
    ok(Provider::new(
        ok(IssuerUrl::parse(issuer))?,
        lifetimes,
        keys,
    ))
}

pub(crate) fn admitted(group: &str) -> Result<Admission, String> {
    ok(Admission::groups(vec![ok(Group::parse(group))?]))
}

/// The row of a client of `staff` as an older release wrote one that is open to everybody.
fn opened(row: &[u8]) -> Result<Vec<u8>, String> {
    let named = row.windows(5).position(|part| part == b"staff");
    let named = named.ok_or("no staff in the row")?;
    let open = |bytes: &Vec<u8>| matches!(Record::decode(bytes), Ok(Record::Client(client)) if *client.admission() == Admission::EVERYBODY);
    let cuts = (named.saturating_sub(8)..named).flat_map(|from| (0..4).map(move |tag| (from, tag)));
    let (_, after) = row.split_at(named + 5);
    cuts.filter_map(|(from, tag)| Some([row.get(..from)?, &[tag], after].concat()))
        .find(open)
        .ok_or_else(|| "no such row".to_owned())
}

pub(crate) fn open_client(mem: &Mem, id: &str) -> Check {
    let (now, key) = (
        mem.clock(),
        ProviderKey::Provider(ident_oidc_provider::Key::Client(digest(id))),
    );
    let mut store = mem.store.borrow_mut();
    let row = store.contents(now).remove(&key).ok_or("no client")?;
    let gone = ok(Effect::builder(&mut seeded(8_001))
        .consume(key.clone())
        .build())?;
    ok(ok(store.apply(&gone, now))?)?;
    let open = Effect::created(&mut seeded(8_002), key, opened(&row)?, None);
    ok(ok(store.apply(&open, now))?).map(|_| ())
}

pub(crate) fn client_effect() -> Result<Effect<ident_oidc_provider::Key, Record>, String> {
    let mut e = seeded(1);
    let registration = ok(Registration::new(
        ok(ClientId::parse("app"))?,
        vec![ok(RedirectUri::parse(CB))?],
        Refresh::Denied,
        TokenAlg::Rs256,
        admitted("staff")?,
    ))?;
    let client = Client::confidential(
        registration,
        Pkce::Required,
        ConsentPolicy::Preauthorized,
        &mut e,
    )
    .0;
    Ok(register(client, &mut e))
}

struct NoSign;

impl AnySigner for NoSign {
    fn sign(
        &self,
        _: SigningAlg,
        _: Option<&Kid>,
        _: &[u8],
        _: &mut dyn Entropy,
    ) -> Result<Vec<u8>, ident_jose::Error> {
        Err(ident_jose::ErrorKind::Signer.into())
    }
}

pub(crate) fn query(set: &[(&str, &str)]) -> Result<String, String> {
    let challenge = vector!("rfc7636/pkce.json").string("b-valid", "challenge");
    let mut params = vec![
        ("response_type", "code"),
        ("client_id", "app"),
        ("redirect_uri", CB),
        ("scope", "openid"),
        ("state", "xyz"),
        ("code_challenge", challenge.as_str()),
        ("code_challenge_method", "S256"),
    ];
    params.retain(|(name, _)| !set.iter().any(|(given, _)| given == name));
    params.extend_from_slice(set);
    Ok(ident_testkit::form::query(&params))
}

pub(crate) fn token_text(seed: u64) -> String {
    format!("{}", BrowserToken::generate(&mut seeded(seed)).display())
}

pub(crate) fn request(
    method: &str,
    url: &str,
    cookies: &[String],
) -> Result<Request<Vec<u8>>, String> {
    let mut builder = Request::builder().method(method).uri(url);
    for line in cookies {
        builder = builder.header(COOKIE, line.as_str());
    }
    ok(builder.body(Vec::new()))
}

pub(crate) fn authorize_request(
    set: &[(&str, &str)],
    cookies: &[String],
) -> Result<Request<Vec<u8>>, String> {
    request(
        "GET",
        &format!("https://example.org/authorize?{}", query(set)?),
        cookies,
    )
}

pub(crate) fn posted_form(form: &[u8], cookies: &[String]) -> Result<Request<Vec<u8>>, String> {
    let url = "https://example.org/authorize?client_id=query";
    let mut posted = request("POST", url, cookies)?;
    *posted.body_mut() = form.to_vec();
    Ok(posted)
}

pub(crate) fn ticket_body(ticket: &str) -> String {
    format!(r#"{{"ticket":"{ticket}"}}"#)
}

pub(crate) fn padded(body: &str, len: usize) -> Vec<u8> {
    let mut bytes = body.as_bytes().to_vec();
    bytes.resize(len, b' ');
    bytes
}

pub(crate) fn interop(alg: &str) -> Result<BTreeMap<String, String>, String> {
    let text = include_str!("../../../../../vectors/node-interop/keys.json");
    let mut keys: BTreeMap<String, BTreeMap<String, String>> = ok(serde_json::from_str(text))?;
    keys.remove(alg).ok_or_else(|| format!("no key {alg}"))
}

/// An answer whose `name` reads 1, where it has one.
pub(crate) fn counted(text: &str, name: &str) -> String {
    let member = format!(r#""{name}":"#);
    match text.split_once(&member) {
        Some((before, rest)) => {
            let rest = rest.trim_start_matches(|c: char| c.is_ascii_digit());
            format!("{before}{member}1{rest}")
        }
        None => text.to_owned(),
    }
}

pub(crate) fn digest(text: &str) -> ident_base::Digest {
    ident_base::SecretBytes::new(text.as_bytes().to_vec()).digest()
}

pub(crate) fn same_objects(mem: &Mem, twin: &Mem, objects: &[Object]) {
    for object in objects {
        assert_eq!(
            mem.core_contents(object),
            twin.core_contents(object),
            "{object:?}"
        );
    }
}

pub(crate) fn resume_request(
    method: &str,
    path: &str,
    origins: &[&str],
    types: &[&str],
    body: &str,
    cookies: &[String],
) -> Result<Request<Vec<u8>>, String> {
    setup::sent(method, path, origins, types, body.as_bytes(), cookies)
}

pub(crate) fn resumed_to(got: &Response<Vec<u8>>) -> Result<String, String> {
    let body = String::from_utf8_lossy(got.body());
    assert_eq!(got.status().as_u16(), 200, "{body}");
    let line = |name| got.headers().get(name).map(http::HeaderValue::as_bytes);
    assert_eq!(got.headers().len(), 2);
    assert_eq!(line(CONTENT_TYPE), Some(b"application/json".as_slice()));
    assert_eq!(line(CACHE_CONTROL), Some(b"no-store".as_slice()));
    let mut members: BTreeMap<String, String> = ok(serde_json::from_slice(got.body()))?;
    let to = members.remove("location").ok_or("no location")?;
    assert_eq!(members, BTreeMap::new());
    Ok(to)
}

pub(crate) fn redirected_to(want: &Response<Vec<u8>>) -> Result<String, String> {
    assert_eq!(want.status().as_u16(), 303);
    let mut lines = want.headers().get_all(LOCATION).iter();
    let to = ok(lines.next().ok_or("no Location")?.to_str())?.to_owned();
    assert_eq!(lines.next(), None);
    Ok(to)
}

pub(crate) fn browser_cookie(seed: u64) -> String {
    format!("{COOKIE_NAME}={}", token_text(seed))
}

pub(crate) fn binding(seed: u64) -> BrowserBinding {
    BrowserToken::generate(&mut seeded(seed)).binding()
}

pub(crate) struct Rig {
    pub(crate) mem: Mem,
    pub(crate) provider: Provider,
    pub(crate) oracle: MemStore<ident_oidc_provider::Key, Record>,
    pub(crate) client_key: ident_oidc_provider::Key,
    pub(crate) core: Core,
    pub(crate) setup: SetupToken,
}

pub(crate) struct Answered {
    pub(crate) outcome: Outcome,
    pub(crate) account: BTreeMap<ident_accounts::Key, Vec<u8>>,
}

impl Rig {
    pub(crate) fn new() -> Result<Self, String> {
        let mem = Mem::new();
        let effect = client_effect()?;
        let client_key = *effect
            .puts()
            .map(|(key, _, _)| key)
            .next()
            .ok_or("the registration puts no row")?;
        let lifted = ok(effect
            .clone()
            .lift(ProviderKey::Provider, |r| Codec::encode(&r)))?;
        ok(ok(mem.store.borrow_mut().apply(&lifted, at(T0)))?)?;
        let mut oracle = MemStore::new();
        ok(ok(oracle.apply(&effect, at(T0)))?)?;
        let (core, setup) = passkey::core()?;
        Ok(Self {
            mem,
            provider: provider()?,
            oracle,
            client_key,
            core,
            setup,
        })
    }

    pub(crate) fn session_cookie(&self, token: &SessionToken) -> String {
        format!("{SESSION_COOKIE}={}", token.display())
    }

    fn visited(
        &self,
        token: &SessionToken,
        account: &mut CoreObject,
        e: &mut Seeded,
    ) -> Result<Visit, String> {
        let visit = ok(self.core.visit(token, self.mem.clock()).drive(
            &mut Framed::new(Lent(account)),
            &mut |_: &BreachRange| None,
            e,
        ))?;
        let (visit, followups, _) = visit.into_parts();
        if !followups.is_empty() {
            return Err("the oracle's visit named a followup".to_owned());
        }
        Ok(visit)
    }

    pub(crate) fn session_oracle(
        &self,
        provider: &mut MemStore<ident_oidc_provider::Key, Record>,
        mut account: CoreObject,
        request: &Request<Vec<u8>>,
        binding: BrowserBinding,
        seed: u64,
        token: &SessionToken,
    ) -> Result<Answered, String> {
        let now = self.mem.clock();
        let mut e = seeded(seed);
        let visit = self.visited(token, &mut account, &mut e)?;
        let claim = match visit {
            Visit::Session(live) => Some(ok(live.context().claim())?),
            Visit::Anonymous => None,
            other => return Err(format!("the oracle's visit ended in {other:?}")),
        };
        let step = self
            .provider
            .authorize(request, &Browser::new(binding, claim), now);
        Ok(Answered {
            outcome: answered(&self.mem, &self.core, step, provider, now, &mut e)?,
            account: account.contents(now),
        })
    }

    pub(crate) fn resume_oracle(
        &self,
        provider: &mut MemStore<ident_oidc_provider::Key, Record>,
        mut account: CoreObject,
        ticket: &str,
        binding: BrowserBinding,
        seed: u64,
        token: &SessionToken,
    ) -> Result<Answered, String> {
        let now = self.mem.clock();
        let mut e = seeded(seed);
        let visit = self.visited(token, &mut account, &mut e)?;
        let Visit::Session(live) = visit else {
            return Err("the oracle's visit found no session".to_owned());
        };
        let claim = ok(live.context().claim())?;
        let step = self.provider.resume(
            &ok(Ticket::parse(ticket))?,
            &Browser::new(binding, None),
            Decision::LoggedIn(claim),
            now,
        );
        Ok(Answered {
            outcome: answered(&self.mem, &self.core, step, provider, now, &mut e)?,
            account: account.contents(now),
        })
    }

    pub(crate) fn oracle_resume(
        &mut self,
        ticket: &str,
        binding: BrowserBinding,
        seed: u64,
        token: &SessionToken,
        account: CoreObject,
    ) -> Result<Answered, String> {
        let mut store = self.oracle.clone();
        let answered = self.resume_oracle(&mut store, account, ticket, binding, seed, token)?;
        self.oracle = store;
        Ok(answered)
    }

    pub(crate) fn oracle_session(
        &mut self,
        request: &Request<Vec<u8>>,
        binding: BrowserBinding,
        seed: u64,
        token: &SessionToken,
        account: CoreObject,
    ) -> Result<Answered, String> {
        let mut store = self.oracle.clone();
        let answered = self.session_oracle(&mut store, account, request, binding, seed, token)?;
        self.oracle = store;
        Ok(answered)
    }

    pub(crate) fn wrapped(
        &self,
        store: &MemStore<ident_oidc_provider::Key, Record>,
    ) -> BTreeMap<ProviderKey, Vec<u8>> {
        store
            .contents(self.mem.clock())
            .into_iter()
            .map(|(key, record)| (ProviderKey::Provider(key), Codec::encode(&record)))
            .collect()
    }

    /// All but the log, which every act of an administrator writes to.
    pub(crate) fn object_contents(&self) -> BTreeMap<ProviderKey, Vec<u8>> {
        let mut rows = self.mem.store.borrow().contents(self.mem.clock());
        rows.retain(|key, _| !matches!(key, ProviderKey::Log(_) | ProviderKey::LogHead));
        rows
    }

    pub(crate) fn provider_rows(&self) -> BTreeMap<ProviderKey, Vec<u8>> {
        let mut rows = self.object_contents();
        rows.retain(|key, _| matches!(key, ProviderKey::Provider(_)));
        rows
    }

    pub(crate) fn empty() -> Result<Self, String> {
        let mut rig = Self::new()?;
        rig.mem.store.replace(MemStore::new());
        rig.oracle = MemStore::new();
        Ok(rig)
    }

    pub(crate) fn oracle_outcome(
        &mut self,
        request: &Request<Vec<u8>>,
        binding: BrowserBinding,
        seed: u64,
    ) -> Result<Outcome, String> {
        let now = self.mem.clock();
        let step = self
            .provider
            .authorize(request, &Browser::new(binding, None), now);
        answered(
            &self.mem,
            &self.core,
            step,
            &mut self.oracle,
            now,
            &mut seeded(seed),
        )
    }

    pub(crate) fn oracle_fresh(
        &mut self,
        request: &Request<Vec<u8>>,
        seed: u64,
    ) -> Result<(BrowserToken, Outcome), String> {
        let now = self.mem.clock();
        let mut e = seeded(seed);
        let token = BrowserToken::generate(&mut e);
        let step = self
            .provider
            .authorize(request, &Browser::new(token.binding(), None), now);
        Ok((
            token,
            answered(&self.mem, &self.core, step, &mut self.oracle, now, &mut e)?,
        ))
    }

    pub(crate) fn same_rows(&self) -> Check {
        let object = self.provider_rows();
        let oracle = self.wrapped(&self.oracle);
        if object == oracle {
            Ok(())
        } else {
            Err(format!(
                "the object holds {} rows, the oracle {}; or their bytes differ",
                object.len(),
                oracle.len()
            ))
        }
    }

    pub(crate) fn object_rows(&self) -> usize {
        self.provider_rows().len()
    }
}

fn answered(
    mem: &Mem,
    core: &Core,
    step: Step,
    store: &mut MemStore<ident_oidc_provider::Key, Record>,
    now: UnixTime,
    e: &mut Seeded,
) -> Result<Outcome, String> {
    let mut failed = None;
    let outcome = ok(drive(
        step,
        store,
        &NoSign,
        &mut |wait| {
            state(mem, core, wait, now).unwrap_or_else(|error| {
                failed = Some(error);
                None
            })
        },
        now,
        e,
    ))?;
    failed.map_or(Ok(outcome), Err)
}

pub(crate) fn state(
    mem: &Mem,
    core: &Core,
    wait: &SubjectWait,
    now: UnixTime,
) -> Result<Option<SubjectState>, String> {
    let Ok(id) = AccountId::parse(wait.subject().as_str()) else {
        return Ok(None);
    };
    let session = wait.session().map(|sid| SessionId::parse(sid.as_str()));
    let session = ok(session.transpose())?;
    let mut rows = mem.core_store(&Object::Account(id.clone()));
    let outcome = ok(core.subject(&id, session.as_ref(), now).drive(
        &mut Framed::new(Lent(&mut rows)),
        &mut |_: &BreachRange| None,
        &mut seeded(0),
    ))?;
    let (view, followups, _) = outcome.into_parts();
    if !followups.is_empty() {
        return Err("the oracle's subject named a followup".to_owned());
    }
    view.map(|view| ok(view.state())).transpose()
}

pub(crate) fn set_cookie(response: &Response<Vec<u8>>) -> Result<&str, String> {
    let mut lines = response.headers().get_all(SET_COOKIE).iter();
    match (lines.next(), lines.next()) {
        (Some(line), None) => line.to_str().map_err(|e| e.to_string()),
        (None, _) => Err("no Set-Cookie line".to_owned()),
        (Some(_), Some(_)) => Err("more than one Set-Cookie line".to_owned()),
    }
}

pub(crate) fn browser_line(token: &BrowserToken) -> String {
    format!(
        "__Host-ident-browser={}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=34560000",
        token.display()
    )
}

pub(crate) fn respond(outcome: Outcome) -> Result<Response<Vec<u8>>, String> {
    match outcome {
        Outcome::Respond(response) => Ok(response),
        _ => Err("the oracle did not answer".to_owned()),
    }
}

pub(crate) type Shape = (u16, Vec<(String, Vec<u8>)>, Vec<u8>);

pub(crate) fn shape(response: &Response<Vec<u8>>) -> Shape {
    (
        response.status().as_u16(),
        response
            .headers()
            .iter()
            .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
            .collect(),
        response.body().clone(),
    )
}

pub(crate) const DRESS: [(&str, &str); 3] = [
    ("strict-transport-security", "max-age=63072000"),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
];

pub(crate) fn undressed(mut response: Response<Vec<u8>>) -> Result<Response<Vec<u8>>, String> {
    for (name, value) in DRESS {
        let lines: Vec<&http::HeaderValue> = response.headers().get_all(name).iter().collect();
        if lines != [value] {
            return Err(format!("{name} is {lines:?}, not one {value}"));
        }
    }
    let mut rest = http::HeaderMap::new();
    for (name, value) in response.headers() {
        if DRESS.iter().all(|(line, _)| name != line) {
            rest.append(name, value.clone());
        }
    }
    *response.headers_mut() = rest;
    Ok(response)
}

pub(crate) fn bare(status: u16) -> Shape {
    (
        status,
        vec![("cache-control".to_owned(), b"no-store".to_vec())],
        Vec::new(),
    )
}

pub(crate) fn problem(status: u16, body: &str) -> Shape {
    let lines = [
        ("content-type", "application/problem+json"),
        ("cache-control", "no-store"),
    ];
    (
        status,
        lines
            .map(|(name, value)| (name.to_owned(), value.as_bytes().to_vec()))
            .to_vec(),
        body.as_bytes().to_vec(),
    )
}
