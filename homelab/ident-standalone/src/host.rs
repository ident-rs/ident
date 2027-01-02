use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::future::{Future, ready};
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::task::{Context, Poll, Waker};

use hkdf::Hkdf;
use http::{Request, Response, StatusCode};
use ident_accounts::{
    BreachRange, Core, HashReply, HashRequest, KeyVersion, ServiceName, SetupToken,
};
use ident_base::{
    Codec, Digest, Effect, Entropy, Receipt, Secret, SecretBytes, ServeError, Store, StoreKey,
    UnixTime, b64url_decode, b64url_encode, serve_apply, serve_load, serve_purge,
};
use ident_factor::{Cost, Lanes, Memory, Passes, Pepper, PepperId, password_tag};
use ident_host::{
    Address, Admit, Asked, BACKUP_INFO, Bundle, Deployment, Hasher, Later, LimitKey, LimitName,
    Mailer, Mint, OPERATOR_INFO, Object, ObjectRpc, Outbound, OutboundError, Outbox, OutboxError,
    ProviderKey, QUEUE_INFO, QueuedMail, RateGate, RpcError, Run, SEAL_INFO, SecretKind,
    SecretSource, SecretsError, Shell, SoftCustody, core_config, run_schedule, serve, unanswered,
};
use ident_oidc_provider::{Client, EMERGENCY_LEAD_SECS, Lifetimes, LogoutRequest, register};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::entropy::{Source, source};
use crate::server::Answers;
use crate::store::{FileStore, write_atomic};

const SECRET_VERSION: u32 = 2;
const KEYS_FILE: &str = "keys.json";
const STORES_DIR: &str = "stores";
const PROVIDER_FILE: &str = "provider.json";
const PASSKEYS_FILE: &str = "passkeys.json";
const DIRECTORY_FILE: &str = "directory.json";

#[derive(Clone, Debug)]
pub struct Config {
    pub data_dir: PathBuf,
    pub address: Address,
    pub service_name: ServiceName,
    pub pages: Bundle,
    /// When creating fresh state, date the initial signing keys back by
    /// `EMERGENCY_LEAD_SECS` so they can sign immediately.
    pub backdate_initial_keys: bool,
}

#[derive(Serialize, Deserialize)]
struct PersistedKeys {
    version: u32,
    kek: String,
    pepper: String,
    setup_digest: String,
}

struct KeyMaterial {
    version: u32,
    kek: [u8; 32],
    pepper: [u8; 32],
    setup_digest: Digest,
}

fn decode_key_32(text: &str, name: &str) -> Result<[u8; 32], Box<dyn Error>> {
    let bytes = b64url_decode(text).map_err(|_| format!("{KEYS_FILE}: bad {name}"))?;
    bytes
        .try_into()
        .map_err(|_| format!("{KEYS_FILE}: {name} must be 32 bytes").into())
}

#[expect(
    clippy::disallowed_methods,
    reason = "this host is a shell: it is where deployment keys are persisted"
)]
fn load_or_create_keys(
    data_dir: &Path,
) -> Result<(KeyMaterial, Option<SetupToken>), Box<dyn Error>> {
    let keys_path = data_dir.join(KEYS_FILE);
    let provider_path = data_dir.join(STORES_DIR).join(PROVIDER_FILE);
    match fs::read(&keys_path) {
        Ok(bytes) => {
            let disk: PersistedKeys = serde_json::from_slice(&bytes)?;
            if disk.version != SECRET_VERSION {
                return Err(format!("{KEYS_FILE}: unsupported version {}", disk.version).into());
            }
            let kek = decode_key_32(&disk.kek, "kek")?;
            let pepper = decode_key_32(&disk.pepper, "pepper")?;
            let setup_digest = Digest::from_b64url(&disk.setup_digest)
                .map_err(|_| format!("{KEYS_FILE}: bad setup_digest"))?;
            Ok((
                KeyMaterial {
                    version: disk.version,
                    kek,
                    pepper,
                    setup_digest,
                },
                None,
            ))
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if provider_path.exists() {
                return Err(format!(
                    "{KEYS_FILE} is missing while {} exists; refusing to regenerate keys",
                    provider_path.display()
                )
                .into());
            }
            fs::create_dir_all(data_dir.join(STORES_DIR))?;
            let mut rng = source();
            let (mut kek, mut pepper) = ([0u8; 32], [0u8; 32]);
            rng.fill(&mut kek);
            rng.fill(&mut pepper);
            let token = SetupToken::generate(&mut rng);
            let setup_digest = token.digest();
            let disk = PersistedKeys {
                version: SECRET_VERSION,
                kek: b64url_encode(&kek),
                pepper: b64url_encode(&pepper),
                setup_digest: setup_digest.to_b64url(),
            };
            let bytes = serde_json::to_vec(&disk)?;
            let (_, written) = write_atomic(&keys_path, &bytes);
            written?;
            Ok((
                KeyMaterial {
                    version: SECRET_VERSION,
                    kek,
                    pepper,
                    setup_digest,
                },
                Some(token),
            ))
        }
        Err(e) => Err(e.into()),
    }
}

type CoreStore = FileStore<ident_accounts::Key, Vec<u8>>;

#[derive(Clone, Copy)]
enum Call {
    Load,
    Apply,
    Purge,
}

fn answered<K: StoreKey + Codec>(
    store: &mut FileStore<K, Vec<u8>>,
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

fn object_filename(object: &Object) -> Result<&'static str, ()> {
    match object {
        Object::Provider => Ok(PROVIDER_FILE),
        Object::Passkeys => Ok(PASSKEYS_FILE),
        Object::Directory => Ok(DIRECTORY_FILE),
        _ => Err(()),
    }
}

fn core_path(stores_dir: &Path, object: &Object) -> PathBuf {
    match object {
        Object::Account(id) => stores_dir.join(format!("account-{id}.json")),
        Object::Passkeys => stores_dir.join(PASSKEYS_FILE),
        Object::Directory => stores_dir.join(DIRECTORY_FILE),
        Object::Provider => stores_dir.join(PROVIDER_FILE),
        _ => stores_dir.join("unknown.json"),
    }
}

struct Native {
    stores_dir: PathBuf,
    provider: RefCell<FileStore<ProviderKey, Vec<u8>>>,
    accounts: RefCell<HashMap<Object, CoreStore>>,
    custody: SoftCustody,
    version: u32,
    kek: [u8; 32],
    pepper: [u8; 32],
    setup: Digest,
    now: Cell<UnixTime>,
    later: RefCell<Vec<Later>>,
}

impl Native {
    fn open(stores_dir: PathBuf, keys: KeyMaterial, now: UnixTime) -> Result<Self, Box<dyn Error>> {
        let provider = FileStore::open(stores_dir.join(PROVIDER_FILE))?;
        let mut accounts = HashMap::new();
        for object in [Object::Passkeys, Object::Directory] {
            let file = object_filename(&object).map_err(|()| "unexpected object kind")?;
            let store = FileStore::open(stores_dir.join(file))?;
            accounts.insert(object, store);
        }
        let held = vec![(KeyVersion::new(keys.version), Secret::new(keys.kek))];
        let custody = SoftCustody::new(held).map_err(|e| format!("{e:?}"))?;
        Ok(Self {
            stores_dir,
            provider: RefCell::new(provider),
            accounts: RefCell::new(accounts),
            custody,
            version: keys.version,
            kek: keys.kek,
            pepper: keys.pepper,
            setup: keys.setup_digest,
            now: Cell::new(now),
            later: RefCell::new(Vec::new()),
        })
    }

    fn derived(&self, version: u32, info: &[u8]) -> Result<Option<Secret<32>>, SecretsError> {
        if version != self.version {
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
            Object::Provider => answered(&mut self.provider.borrow_mut(), call, frame),
            _ => {
                let mut accounts = self.accounts.borrow_mut();
                if !accounts.contains_key(object) {
                    let path = core_path(&self.stores_dir, object);
                    let store = FileStore::open(path).map_err(|_| RpcError::Store)?;
                    accounts.insert(object.clone(), store);
                }
                let store = accounts.get_mut(object).ok_or(RpcError::Store)?;
                answered(store, call, frame)
            }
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
        Ok(vec![self.version])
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
        ready(Err(OutboundError::Unavailable))
    }

    fn tell(&self, _: &LogoutRequest) -> impl Future<Output = Option<StatusCode>> {
        ready(None)
    }
}

impl Hasher for Native {
    async fn hash(&self, frame: SecretBytes) -> Option<SecretBytes> {
        let request = HashRequest::decode(frame).ok()?;
        if request.pepper().get() != self.version {
            return Some(HashReply::PepperMissing.encode());
        }
        let id = PepperId::new(u8::try_from(self.version).ok()?);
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

pub struct Standalone {
    shell: Native,
    core: Core,
    deployment: Deployment,
}

impl Standalone {
    /// Opens an existing standalone state directory or creates a new one.
    ///
    /// Returns `Some(SetupToken)` only when a brand-new `keys.json` was generated.
    pub fn open(
        config: Config,
        now: UnixTime,
    ) -> Result<(Self, Option<SetupToken>), Box<dyn Error>> {
        let stores_dir = config.data_dir.join(STORES_DIR);
        let (keys, setup_token) = load_or_create_keys(&config.data_dir)?;
        let schedule_at = if setup_token.is_some() && config.backdate_initial_keys {
            now.saturating_sub(EMERGENCY_LEAD_SECS)
        } else {
            now
        };
        let shell = Native::open(stores_dir, keys, schedule_at)?;
        let pages = config.pages.named(&config.service_name, true, false);
        let core_cfg = at_once(core_config(&shell, &config.address, config.service_name))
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
        let asked =
            Asked::read(None, &config.address).map_err(|e| format!("the clients: {e:?}"))?;
        let deployment = Deployment::new(config.address, lifetimes, pages)
            .without_mail()
            .with_passwords();
        match at_once(run_schedule(&shell, &asked, schedule_at)) {
            Some(Ok(Run::Started(_) | Run::Changed(_))) => {}
            other => return Err(format!("key schedule failed: {other:?}").into()),
        }
        shell.now.set(now);
        Ok((
            Self {
                shell,
                core: Core::new(core_cfg),
                deployment,
            },
            setup_token,
        ))
    }

    /// Registers an OIDC client persistently in `stores/provider.json`.
    pub fn register(&self, client: Client) -> Result<(), Box<dyn Error>> {
        let effect = register(client, &mut source())
            .lift(ProviderKey::Provider, |record| Codec::encode(&record))?;
        self.shell
            .provider
            .borrow_mut()
            .apply(&effect, self.shell.now())
            .map_err(|e| format!("the store failed: {e}"))?
            .map_err(|e| format!("the client is registered already: {e:?}"))?;
        Ok(())
    }

    pub fn flush_later(&mut self) {
        for work in self.shell.later.take() {
            let _ = at_once(work.run(&self.shell, &self.deployment));
        }
    }
}

impl Answers for Standalone {
    fn rest(&mut self) {
        self.flush_later();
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
