use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::future::{Future, ready};
use std::io;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use hkdf::Hkdf;
use http::{Request, Response, StatusCode};
use ident_accounts::{
    BreachRange, Core, HashReply, HashRequest, KeyVersion, ServiceName, SetupToken,
};
use ident_base::{
    Codec, Digest, Effect, Entropy, Receipt, Secret, SecretBytes, ServeError, Store, StoreKey,
    UnixTime, serve_apply, serve_load, serve_purge,
};
use ident_factor::{Cost, Lanes, Memory, Passes, Pepper, PepperId, password_tag};
use ident_host::{
    Address, Admit, Asked, BACKUP_INFO, Bundle, Deployment, Hasher, Later, LimitKey, LimitName,
    Mailer, Mint, OPERATOR_INFO, Object, ObjectRpc, Outbound, OutboundError, Outbox, OutboxError,
    OwnOrigin, ProviderKey, QUEUE_INFO, QueuedMail, RateGate, RpcError, Run, SEAL_INFO, SecretKind,
    SecretSource, SecretsError, Shell, SoftCustody, core_config, run_schedule, serve, unanswered,
};
use ident_oidc_provider::{Client, IssuerUrl, Lifetimes, LogoutRequest, register};
use ident_store_memory::MemStore;
use ident_webauthn_rp::RpId;
use sha2::Sha256;

use crate::entropy::{Source, source};
use crate::server::Answers;

const SECRET_VERSION: u32 = 2;

type CoreStore = MemStore<ident_accounts::Key, Vec<u8>>;

#[derive(Clone, Copy)]
enum Call {
    Load,
    Apply,
    Purge,
}

fn answered<K: StoreKey + Codec>(
    store: &mut MemStore<K, Vec<u8>>,
    call: Call,
    frame: &[u8],
) -> Result<Vec<u8>, RpcError> {
    let reply = match call {
        Call::Load => serve_load::<K, _>(store, frame),
        Call::Apply => serve_apply::<K, _>(store, frame),
        Call::Purge => serve_purge::<K, _>(store, frame),
    };
    reply.map_err(|error| match error {
        ServeError::Frame(_) => RpcError::Frame,
        _ => RpcError::Store,
    })
}

fn at_once<T>(work: impl Future<Output = T>) -> Option<T> {
    match pin!(work).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

struct Native {
    provider: RefCell<MemStore<ProviderKey, Vec<u8>>>,
    accounts: RefCell<HashMap<Object, CoreStore>>,
    custody: SoftCustody,
    kek: [u8; 32],
    pepper: [u8; 32],
    setup: Digest,
    now: Cell<UnixTime>,
    later: RefCell<Vec<Later>>,
    range: &'static str,
}

impl Native {
    fn new(setup: Digest, now: UnixTime, range: &'static str) -> Result<Self, SecretsError> {
        let (mut kek, mut pepper) = ([0; 32], [0; 32]);
        source().fill(&mut kek);
        source().fill(&mut pepper);
        let held = vec![(KeyVersion::new(SECRET_VERSION), Secret::new(kek))];
        Ok(Self {
            provider: RefCell::new(MemStore::new()),
            accounts: RefCell::new(HashMap::new()),
            custody: SoftCustody::new(held)?,
            kek,
            pepper,
            setup,
            now: Cell::new(now),
            later: RefCell::new(Vec::new()),
            range,
        })
    }

    fn derived(&self, version: u32, info: &[u8]) -> Result<Option<Secret<32>>, SecretsError> {
        if version != SECRET_VERSION {
            return Ok(None);
        }
        let mut derived = [0_u8; 32];
        Hkdf::<Sha256>::new(None, &self.kek)
            .expand(info, &mut derived)
            .map_err(|_| SecretsError::Malformed)?;
        Ok(Some(Secret::new(derived)))
    }

    fn call(&self, object: &Object, call: Call, frame: &[u8]) -> Result<Vec<u8>, RpcError> {
        match object {
            Object::Provider => answered(&mut *self.provider.borrow_mut(), call, frame),
            _ => answered(
                self.accounts
                    .borrow_mut()
                    .entry(object.clone())
                    .or_default(),
                call,
                frame,
            ),
        }
    }
}

impl ObjectRpc for Native {
    async fn load(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.call(object, Call::Load, &frame)
    }

    async fn apply(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.call(object, Call::Apply, &frame)
    }

    async fn purge(&self, object: &Object, frame: Vec<u8>) -> Result<Vec<u8>, RpcError> {
        self.call(object, Call::Purge, &frame)
    }
}

impl Mint for Native {
    #[expect(
        clippy::disallowed_methods,
        reason = "the shell's one receipt mint, for the id of the effect it sent"
    )]
    fn receipt<K: StoreKey, R>(&self, effect: &Effect<K, R>) -> Receipt {
        effect.host_applied()
    }
}

impl SecretSource for Native {
    fn versions(&self, _: SecretKind) -> Result<Vec<u32>, SecretsError> {
        Ok(vec![SECRET_VERSION])
    }

    async fn seal(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.derived(version, SEAL_INFO)
    }

    async fn queue(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.derived(version, QUEUE_INFO)
    }

    async fn backup(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.derived(version, BACKUP_INFO)
    }

    async fn operator(&self, version: u32) -> Result<Option<Secret<32>>, SecretsError> {
        self.derived(version, OPERATOR_INFO)
    }

    fn setup_digest(&self) -> Result<Option<Digest>, SecretsError> {
        Ok(Some(self.setup))
    }
}

impl RateGate for Native {
    async fn admit(&self, _: LimitName, _: &LimitKey) -> Admit {
        Admit::Unknown
    }
}

impl Outbox for Native {
    async fn send(&self, _: Vec<u8>) -> Result<(), OutboxError> {
        Err(OutboxError::Unavailable)
    }

    async fn tell(&self, _: Vec<Vec<u8>>) -> Result<(), OutboxError> {
        Err(OutboxError::Unavailable)
    }
}

impl Mailer for Native {
    fn send(&self, _: &QueuedMail) -> impl Future<Output = Result<(), OutboxError>> {
        ready(Err(OutboxError::Unavailable))
    }
}

impl Outbound for Native {
    fn range(&self, _: &BreachRange) -> impl Future<Output = Result<Vec<u8>, OutboundError>> {
        ready(Ok(self.range.as_bytes().to_vec()))
    }

    fn tell(&self, _: &LogoutRequest) -> impl Future<Output = Option<StatusCode>> {
        ready(None)
    }
}

impl Hasher for Native {
    async fn hash(&self, frame: SecretBytes) -> Option<SecretBytes> {
        let request = HashRequest::decode(frame).ok()?;
        if request.pepper().get() != SECRET_VERSION {
            return Some(HashReply::PepperMissing.encode());
        }
        let id = PepperId::new(u8::try_from(SECRET_VERSION).ok()?);
        let pepper = Pepper::new(id, self.pepper.to_vec()).ok()?;
        let cost = Cost::new(
            Memory::kib(request.memory_kib()),
            Passes::new(request.passes()),
            Lanes::new(request.lanes()),
        );
        let tag = password_tag(request.password(), request.salt(), cost.ok()?, &pepper);
        Some(HashReply::Tag(tag.ok()?).encode())
    }
}

impl Shell for Native {
    type Rpc = Self;
    type Custody = SoftCustody;
    type Gate = Self;
    type Outbox = Self;
    type Mailer = Self;
    type Mint = Self;
    type Outbound = Self;
    type Hasher = Self;
    type Secrets = Self;
    type Entropy = Source;

    fn rpc(&self) -> &Self {
        self
    }

    fn custody(&self) -> &SoftCustody {
        &self.custody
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

    fn entropy(&self) -> Source {
        source()
    }

    fn now(&self) -> UnixTime {
        self.now.get()
    }

    fn client(&self) -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn after(&self, work: Later) {
        self.later.borrow_mut().push(work);
    }
}

pub(crate) fn bundle(built: Option<&Path>) -> Result<Bundle, Box<dyn Error>> {
    let read = |name: &str| built.and_then(|built| read(built, name).ok());
    let manifest = match built {
        None => b"[]".to_vec(),
        Some(built) => {
            read("manifest.json").ok_or_else(|| format!("{}: no manifest.json", built.display()))?
        }
    };
    Ok(Bundle::read(&manifest, read).map_err(|e| format!("the pages: {e:?}"))?)
}

#[expect(
    clippy::disallowed_methods,
    reason = "the demo is a shell: it is where files are read"
)]
fn read(built: &Path, name: &str) -> io::Result<Vec<u8>> {
    fs::read(built.join(name))
}

pub(crate) fn address(issuer: &str, rp: &str) -> Result<Address, Box<dyn Error>> {
    let own = OwnOrigin::parse(issuer).map_err(|e| format!("{e:?}"))?;
    Ok(
        Address::new(IssuerUrl::parse(issuer)?, own, RpId::parse(rp)?)
            .map_err(|e| format!("the deployment does not agree on its {e:?}"))?,
    )
}

pub(crate) struct Deployed {
    shell: Native,
    core: Core,
    deployment: Deployment,
}

impl Deployed {
    pub(crate) fn new(
        address: Address,
        now: UnixTime,
        pages: Bundle,
        range: &'static str,
    ) -> Result<(Self, SetupToken), Box<dyn Error>> {
        let token = SetupToken::generate(&mut source());
        let shell = Native::new(token.digest(), now, range).map_err(|e| format!("{e:?}"))?;
        let service = ServiceName::parse("Ident demo")?;
        let pages = pages.named(&service, true, false);
        let config = at_once(core_config(&shell, &address, service))
            .ok_or("the secrets were not read")?
            .map_err(|e| format!("the secrets were not read: {e:?}"))?;
        let lifetimes = Lifetimes::builder()
            .code(60)
            .access_token(3_600)
            .id_token(600)
            .ticket(300)
            .refresh(86_400)
            .machine_token(300)
            .device_code(600)
            .build()?;
        let asked = Asked::read(None, &address).map_err(|e| format!("the clients: {e:?}"))?;
        let deployment = Deployment::new(address, lifetimes, pages)
            .without_mail()
            .with_passwords();
        match at_once(run_schedule(&shell, &asked, now)) {
            Some(Ok(Run::Started(_))) => {}
            other => return Err(format!("no signing keys were made: {other:?}").into()),
        }
        let deployed = Self {
            shell,
            core: Core::new(config),
            deployment,
        };
        Ok((deployed, token))
    }

    pub(crate) fn register(&self, client: Client) -> Result<(), Box<dyn Error>> {
        let effect = register(client, &mut source())
            .lift(ProviderKey::Provider, |record| Codec::encode(&record))?;
        self.shell
            .provider
            .borrow_mut()
            .apply(&effect, self.shell.now())
            .map_err(|e| format!("the store failed: {e:?}"))?
            .map_err(|e| format!("the client is registered already: {e:?}"))?;
        Ok(())
    }
}

impl Answers for Deployed {
    fn rest(&mut self) {
        for work in self.shell.later.take() {
            let _ = at_once(work.run(&self.shell, &self.deployment));
        }
    }

    fn handle(&mut self, request: &Request<Vec<u8>>, now: UnixTime) -> Response<Vec<u8>> {
        self.shell.now.set(now);
        at_once(serve(
            &self.shell,
            &self.core,
            &self.deployment,
            request.clone(),
        ))
        .unwrap_or_else(unanswered)
    }
}
