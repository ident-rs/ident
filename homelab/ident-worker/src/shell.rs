use std::net::{IpAddr, Ipv4Addr};
use std::rc::Rc;

use ident_accounts::{Email, ServiceName};
use ident_base::UnixTime;
use ident_host::{
    Counter, Event, LastBackup, Later, Mailer, Outbox, OutboxError, QueuedMail, RequestId,
    SecretsError, Shell,
};
use js_sys::{Array, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::{JsFuture, future_to_promise};

use crate::entropy::{Source, source};
use crate::fetch::pageless;
use crate::followups::line;
use crate::hasher::WorkerHasher;
use crate::js::{self, ExecutionContext, Sender, console_error, console_log};
use crate::logouts::LOGOUT_SENT;
use crate::mail::{code, failure, shown, text, words};
use crate::outbound::{RangeUrl, WorkerOutbound};
use crate::webcrypto::object;
use crate::{BindingGate, EnvSecrets, Objects, WebCryptoCustody, backups};

const FOLLOWUPS: &str = "FOLLOWUPS";
const LOGOUTS: &str = "LOGOUTS";
pub(crate) const ANSWERS: &str = "OPERATOR_ANSWERS";
pub(crate) const MAIL: &str = "MAIL";

pub(crate) fn binding<T: JsCast>(env: &JsValue, name: &str) -> Option<T> {
    let bound = Reflect::get(env, &name.into()).ok()?;
    bound.is_object().then(|| bound.unchecked_into())
}

#[derive(Clone)]
pub(crate) struct WorkerOutbox {
    followups: Option<Sender>,
    logouts: Option<Sender>,
}

impl WorkerOutbox {
    async fn queue(queue: &Sender, sealed: &[u8]) -> js::Result<()> {
        let how = object(&[("contentType", "bytes".into())])?;
        JsFuture::from(queue.queue_bytes(&Uint8Array::from(sealed), &how)?).await?;
        Ok(())
    }

    async fn queue_each(queue: &Sender, notices: &[Vec<u8>]) -> js::Result<()> {
        let messages = Array::new();
        for sealed in notices {
            let message = object(&[
                ("body", Uint8Array::from(sealed.as_slice()).into()),
                ("contentType", "bytes".into()),
            ])?;
            messages.push(&message);
        }
        JsFuture::from(queue.queue_each(&messages)?).await?;
        Ok(())
    }
}

impl Outbox for WorkerOutbox {
    async fn send(&self, sealed: Vec<u8>) -> Result<(), OutboxError> {
        let queue = self.followups.as_ref();
        let queue = queue.ok_or(OutboxError::Unavailable)?;
        Self::queue(queue, &sealed).await.map_err(|_| {
            console_error("a followup was not queued");
            OutboxError::Unavailable
        })
    }

    async fn tell(&self, notices: Vec<Vec<u8>>) -> Result<(), OutboxError> {
        let queue = self.logouts.as_ref();
        let queue = queue.ok_or(OutboxError::Unavailable)?;
        for some in notices.chunks(LOGOUT_SENT) {
            Self::queue_each(queue, some).await.map_err(|_| {
                console_error("logout notices were not queued");
                OutboxError::Unavailable
            })?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct WorkerMailer(Result<(Sender, Email, ServiceName, String), OutboxError>);

impl WorkerMailer {
    pub(crate) const fn none() -> Self {
        Self(Err(OutboxError::Unavailable))
    }

    pub(crate) fn new(
        env: &JsValue,
        from: Option<Email>,
        service: ServiceName,
        at: String,
    ) -> Self {
        Self(
            binding(env, MAIL)
                .zip(from)
                .map(|(to, from)| (to, from, service, at))
                .ok_or(OutboxError::Refused),
        )
    }

    async fn give(binding: &Sender, fields: &[(&str, JsValue)]) -> Result<(), JsValue> {
        let mail = object(fields).map_err(|_| JsValue::UNDEFINED)?;
        JsFuture::from(binding.mail(&mail)?).await?;
        Ok(())
    }
}

impl Mailer for WorkerMailer {
    async fn send(&self, mail: &QueuedMail) -> Result<(), OutboxError> {
        let (binding, from, service, at) = match &self.0 {
            Ok(settings) => settings,
            Err(OutboxError::Refused) if mail.template().is_notice() => {
                return Err(OutboxError::Refused);
            }
            Err(_) => {
                console_error("a mail was not sent: the deployment has no mailer");
                return Err(OutboxError::Unavailable);
            }
        };
        let (template, name) = (mail.template(), mail.username().as_str());
        let (subject, body) = words(
            template,
            service.as_str(),
            name,
            at,
            mail.end().unwrap_or(mail.queued()),
        )
        .ok_or(OutboxError::Unavailable)?;
        let sender = match shown(service.as_str()) {
            Some(shown) => object(&[
                ("email", from.as_str().into()),
                ("name", shown.as_str().into()),
            ])
            .map_err(|_| OutboxError::Unavailable)?
            .into(),
            None => from.as_str().into(),
        };
        let fields = [
            ("to", mail.to().as_str().into()),
            ("from", sender),
            ("subject", subject.into()),
            ("text", text(&body, at, mail.link()).into()),
        ];
        Self::give(binding, &fields).await.map_err(|error| {
            let told = Reflect::get(&error, &"code".into()).ok();
            let told = told.and_then(|code| code.as_string());
            let told = told.as_deref();
            console_error(&format!("a mail was not sent: {}", code(told)));
            failure(told)
        })
    }
}

#[derive(Clone)]
pub(crate) struct WorkerShell {
    env: JsValue,
    objects: Objects,
    secrets: EnvSecrets,
    custody: Rc<WebCryptoCustody>,
    outbox: WorkerOutbox,
    mailer: WorkerMailer,
    gate: BindingGate,
    outbound: WorkerOutbound,
    hasher: WorkerHasher,
    context: ExecutionContext,
    client: IpAddr,
    now: UnixTime,
    request: Option<RequestId>,
}

impl WorkerShell {
    pub(crate) fn new(
        env: &JsValue,
        context: ExecutionContext,
        custody: Rc<WebCryptoCustody>,
        client: IpAddr,
        now: UnixTime,
    ) -> Self {
        Self {
            env: env.clone(),
            objects: Objects::new(env.clone()),
            secrets: EnvSecrets::new(env.clone()),
            custody,
            outbox: WorkerOutbox {
                followups: binding(env, FOLLOWUPS),
                logouts: binding(env, LOGOUTS),
            },
            mailer: WorkerMailer::none(),
            gate: BindingGate::new(env.clone()),
            outbound: WorkerOutbound::new(None),
            hasher: WorkerHasher::new(env),
            context,
            client,
            now,
            request: None,
        }
    }

    pub(crate) async fn clientless(
        env: &JsValue,
        context: ExecutionContext,
        now: UnixTime,
    ) -> Result<Self, SecretsError> {
        let custody = EnvSecrets::new(env.clone()).custody().await?;
        let nobody = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        Ok(Self::new(env, context, Rc::new(custody), nobody, now))
    }

    pub(crate) fn with_mailer(self, mailer: WorkerMailer) -> Self {
        Self { mailer, ..self }
    }

    pub(crate) fn with_request(self, request: RequestId) -> Self {
        Self {
            request: Some(request),
            ..self
        }
    }

    pub(crate) fn with_ranges(self, ranges: Option<RangeUrl>) -> Self {
        Self {
            outbound: WorkerOutbound::new(ranges),
            ..self
        }
    }
}

impl Shell for WorkerShell {
    type Rpc = Objects;
    type Custody = WebCryptoCustody;
    type Gate = BindingGate;
    type Outbox = WorkerOutbox;
    type Mailer = WorkerMailer;
    type Mint = Objects;
    type Outbound = WorkerOutbound;
    type Hasher = WorkerHasher;
    type Secrets = EnvSecrets;
    type Entropy = Source;

    fn rpc(&self) -> &Objects {
        &self.objects
    }

    fn custody(&self) -> &WebCryptoCustody {
        &self.custody
    }

    fn gate(&self) -> &BindingGate {
        &self.gate
    }

    fn outbox(&self) -> &WorkerOutbox {
        &self.outbox
    }

    fn mailer(&self) -> &WorkerMailer {
        &self.mailer
    }

    fn mint(&self) -> &Objects {
        &self.objects
    }

    fn outbound(&self) -> &WorkerOutbound {
        &self.outbound
    }

    fn hasher(&self) -> &WorkerHasher {
        &self.hasher
    }

    fn secrets(&self) -> &EnvSecrets {
        &self.secrets
    }

    fn entropy(&self) -> Source {
        source()
    }

    fn now(&self) -> UnixTime {
        self.now
    }

    fn client(&self) -> IpAddr {
        self.client
    }

    fn count(&self, counter: Counter) {
        console_error(&line(counter));
    }

    fn request(&self) -> Option<RequestId> {
        self.request
    }

    fn event(&self, event: Event) {
        let event = self.request.map_or(event, |id| event.asked(id));
        console_log(&event.line());
    }

    async fn last_backup(&self) -> LastBackup {
        backups::last(&self.env, &self.secrets).await
    }

    fn after(&self, work: Later) {
        let shell = self.clone();
        self.context.wait_until(&future_to_promise(async move {
            match pageless(&shell.env) {
                Ok(deployment) => work.run(&shell, &deployment).await,
                Err(refused) => {
                    console_error(&format!("work after an answer was not done: {refused}"))
                }
            }
            Ok(JsValue::UNDEFINED)
        }));
    }
}
