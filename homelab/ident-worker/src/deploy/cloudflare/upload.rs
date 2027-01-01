use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::super::{AGAIN, BUCKET, Claim, MAIN, Variables, step};
use super::api::{Body, Failed, Method, Module};
use super::{Account, Queue, json};
use crate::backups::BACKUPS;
use crate::config::Variable;
use crate::cron::RESTORE_CRON;
use crate::machine::Machine;

#[expect(
    clippy::disallowed_types,
    reason = "what `just worker` wrote passes through as it is"
)]
pub(in crate::deploy) type Members = BTreeMap<String, serde_json::Value>;

/// The `wrangler.json` of a Worker. A member that is not here is refused, or it would be left out in silence.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Built {
    name: Option<String>,
    main: String,
    compatibility_date: String,
    #[serde(default)]
    compatibility_flags: Vec<String>,
    no_bundle: bool,
    rules: Vec<Rule>,
    workers_dev: bool,
    preview_urls: bool,
    observability: Members,
    #[serde(default)]
    services: Vec<Service>,
    #[serde(default)]
    triggers: Triggers,
    #[serde(default)]
    queues: Queues,
    #[serde(default)]
    ratelimits: Vec<Limit>,
    #[serde(default)]
    durable_objects: Objects,
    exports: Option<Members>,
}

#[derive(Deserialize)]
struct Rule {
    #[serde(rename = "type")]
    kind: Kind,
    globs: Vec<String>,
}

#[derive(Clone, Copy, Deserialize)]
enum Kind {
    #[serde(rename = "ESModule")]
    Script,
    CompiledWasm,
}

impl Kind {
    const fn media_type(self) -> &'static str {
        match self {
            Self::Script => "application/javascript+module",
            Self::CompiledWasm => "application/wasm",
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Service {
    binding: String,
    service: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Triggers {
    crons: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Queues {
    producers: Vec<Producer>,
    consumers: Vec<Consumer>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Producer {
    binding: String,
    queue: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Consumer {
    queue: String,
    max_batch_size: u32,
    /// In seconds.
    max_batch_timeout: u32,
    max_concurrency: Option<u32>,
    max_retries: u32,
    retry_delay: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    name: String,
    namespace_id: String,
    simple: Simple,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Simple {
    limit: u32,
    period: u32,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Objects {
    bindings: Vec<Object>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    name: String,
    class_name: String,
}

#[derive(Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub(super) enum Binding<'a> {
    PlainText {
        name: &'a str,
        text: &'a str,
    },
    SecretText {
        name: &'a str,
        text: &'a str,
    },
    SendEmail {
        name: &'a str,
    },
    DurableObjectNamespace {
        name: &'a str,
        class_name: &'a str,
    },
    Queue {
        name: &'a str,
        queue_name: &'a str,
    },
    R2Bucket {
        name: &'a str,
        bucket_name: &'a str,
    },
    Ratelimit {
        name: &'a str,
        namespace_id: &'a str,
        simple: &'a Simple,
    },
    Service {
        name: &'a str,
        service: &'a str,
    },
}

#[derive(Serialize)]
struct Metadata<'a> {
    main_module: &'a str,
    bindings: Vec<Binding<'a>>,
    compatibility_date: &'a str,
    compatibility_flags: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    code_update_strategy: Option<Strategy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    exports: Option<&'a Members>,
    /// The secrets that the Worker has stay.
    keep_bindings: [&'static str; 2],
    observability: &'a Members,
}

/// An object that is at work gets the new code when it rests, at the latest after this many seconds.
#[derive(Serialize)]
struct Strategy {
    mode: &'static str,
    max_delay: u32,
}

#[derive(Serialize)]
struct Subdomain {
    enabled: bool,
    previews_enabled: bool,
}

#[derive(Serialize)]
struct Cron<'a> {
    cron: &'a str,
}

#[derive(Serialize)]
struct Reader<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    script_name: &'a str,
    settings: Delivery,
}

#[derive(Serialize)]
struct Delivery {
    batch_size: u32,
    max_wait_time_ms: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    max_concurrency: Option<u32>,
    max_retries: u32,
    retry_delay: u32,
}

/// What the deployment has beyond what was built.
#[derive(Default)]
pub(in crate::deploy) struct Own {
    pub(in crate::deploy) variables: Variables,
    pub(in crate::deploy) backs: bool,
    pub(in crate::deploy) restoring: bool,
}

/// A Worker as it is sent, without its secrets.
pub(in crate::deploy) struct Upload {
    pub(in crate::deploy) worker: &'static str,
    built: Built,
    pub(in crate::deploy) own: Own,
    modules: Vec<Module>,
}

impl Upload {
    pub(in crate::deploy) fn read(
        machine: &mut impl Machine,
        folder: &str,
        worker: &'static str,
        own: Own,
    ) -> Result<Self, String> {
        let from = format!("{folder}/wrangler.json");
        let wrong = |why: String| format!("{from}: {why}");
        let text = machine.read(&from).map_err(|e| wrong(e.to_string()))?;
        let built: Built = serde_json::from_str(&text).map_err(|e| wrong(e.to_string()))?;
        if !built.no_bundle || built.name.as_ref().is_some_and(|name| name != worker) {
            return Err(wrong(format!(
                "it is not that of the built Worker {worker}"
            )));
        }
        let mut names = machine
            .names(folder)
            .map_err(|e| format!("{folder}: {e}"))?;
        names.sort_unstable();
        let modules: Vec<_> = names
            .into_iter()
            .filter_map(|name| {
                let kind = built.kind(&name)?;
                Some(Module {
                    path: format!("{folder}/{name}"),
                    name,
                    media_type: kind.media_type(),
                })
            })
            .collect();
        if !modules.iter().any(|one| one.name == built.main) {
            return Err(wrong(format!("{} is not there", built.main)));
        }
        Ok(Self {
            worker,
            built,
            own,
            modules,
        })
    }

    fn metadata<'a>(&'a self, secrets: &'a Variables) -> Metadata<'a> {
        let Self { built, own, .. } = self;
        let texts = own.variables.iter();
        let texts = texts.map(|(name, text)| Binding::PlainText { name, text });
        let sends = own.variables.contains_key(Variable::MailFrom.name());
        let mail = sends.then_some(Binding::SendEmail { name: "MAIL" });
        let objects = built.durable_objects.bindings.iter();
        let objects = objects.map(|one| Binding::DurableObjectNamespace {
            name: &one.name,
            class_name: &one.class_name,
        });
        let queues = built.queues.producers.iter().map(|one| Binding::Queue {
            name: &one.binding,
            queue_name: &one.queue,
        });
        let bucket = own.backs.then_some(Binding::R2Bucket {
            name: BACKUPS,
            bucket_name: BUCKET,
        });
        let limits = built.ratelimits.iter().map(|one| Binding::Ratelimit {
            name: &one.name,
            namespace_id: &one.namespace_id,
            simple: &one.simple,
        });
        let services = built.services.iter().map(|one| Binding::Service {
            name: &one.binding,
            service: &one.service,
        });
        let secrets = secrets.iter();
        let secrets = secrets.map(|(name, text)| Binding::SecretText { name, text });
        Metadata {
            main_module: &built.main,
            bindings: texts
                .chain(mail)
                .chain(objects)
                .chain(queues)
                .chain(bucket)
                .chain(limits)
                .chain(services)
                .chain(secrets)
                .collect(),
            compatibility_date: &built.compatibility_date,
            compatibility_flags: &built.compatibility_flags,
            code_update_strategy: built.exports.as_ref().map(|_| Strategy {
                mode: "deferred",
                max_delay: 300,
            }),
            exports: built.exports.as_ref(),
            keep_bindings: ["secret_text", "secret_key"],
            observability: &built.observability,
        }
    }

    fn crons(&self) -> Vec<Cron<'_>> {
        let restore = self.own.restoring.then_some(RESTORE_CRON);
        let all = self.built.triggers.crons.iter().map(String::as_str);
        all.chain(restore).map(|cron| Cron { cron }).collect()
    }

    /// What is sent, for a person to read.
    pub(in crate::deploy) fn shown(&self) -> Result<String, String> {
        let none = Variables::new();
        let metadata = serde_json::to_string_pretty(&self.metadata(&none));
        let metadata = metadata.map_err(|e| e.to_string())?;
        let modules = self.modules.iter().map(|one| one.path.as_str());
        let mut lines = vec![
            format!("\nThe Worker {} would be sent with this:", self.worker),
            metadata,
            format!("Files      {}", modules.collect::<Vec<_>>().join(", ")),
        ];
        let crons: Vec<_> = self.crons().iter().map(|one| one.cron).collect();
        if !crons.is_empty() {
            lines.push(format!("Schedules  {}", crons.join("; ")));
        }
        let queues = self.built.queues.consumers.iter();
        let queues: Vec<_> = queues.map(|one| one.queue.as_str()).collect();
        if !queues.is_empty() {
            lines.push(format!("Reads      {}", queues.join(", ")));
        }
        Ok(lines.join("\n"))
    }

    /// Code, bindings, variables and secrets in one request, so they make one version: until it is whole, the one before serves.
    pub(in crate::deploy) fn send(
        &self,
        machine: &mut impl Machine,
        account: &Account,
        secrets: &Variables,
    ) -> Result<(), String> {
        let worker = self.worker;
        step(machine, &format!("Deploying {worker}"), |machine| {
            let metadata = json(&self.metadata(secrets))?;
            let body = Body::Form {
                metadata: &metadata,
                modules: &self.modules,
            };
            let path = format!("workers/scripts/{worker}?bindings_inherit=strict");
            account.send(machine, Method::Put, &path, &body)
        })?;
        let what = format!("Setting whether {worker} has an address at workers.dev");
        step(machine, &what, |machine| {
            let subdomain = json(&Subdomain {
                enabled: self.built.workers_dev,
                previews_enabled: self.built.preview_urls,
            })?;
            let path = format!("workers/scripts/{worker}/subdomain");
            account.send(machine, Method::Post, &path, &Body::Json(&subdomain))
        })
    }

    pub(in crate::deploy) fn schedule(
        &self,
        machine: &mut impl Machine,
        account: &Account,
    ) -> Result<(), String> {
        let what = format!("Setting the schedules of {}", self.worker);
        step(machine, &what, |machine| {
            let path = format!("workers/scripts/{}/schedules", self.worker);
            let crons = json(&self.crons())?;
            account.send(machine, Method::Put, &path, &Body::Json(&crons))
        })
    }

    pub(in crate::deploy) fn consume(
        &self,
        machine: &mut impl Machine,
        account: &Account,
    ) -> Result<(), String> {
        let wanted = &self.built.queues.consumers;
        let names: Vec<_> = wanted.iter().map(|one| one.queue.as_str()).collect();
        let queues = account.queues(machine, &names, AGAIN)?;
        for one in wanted {
            let queue = queues.iter().find(|queue| queue.name == one.queue);
            let queue = queue.ok_or_else(|| {
                format!("The account has no queue {} any more. {AGAIN}", one.queue)
            })?;
            let what = format!("Letting {} read the queue {}", self.worker, one.queue);
            step(machine, &what, |machine| {
                one.set(machine, account, queue, self.worker)
            })?;
        }
        Ok(())
    }
}

impl Built {
    fn kind(&self, file: &str) -> Option<Kind> {
        let takes = |glob: &String| {
            let end = glob.strip_prefix('*');
            end.is_some_and(|end| file.ends_with(end))
        };
        let rule = self.rules.iter().find(|one| one.globs.iter().any(takes));
        rule.map(|one| one.kind)
    }
}

impl Consumer {
    fn set(
        &self,
        machine: &mut impl Machine,
        account: &Account,
        queue: &Queue,
        worker: &str,
    ) -> Result<(), Failed> {
        let reader = json(&Reader {
            kind: "worker",
            script_name: worker,
            settings: Delivery {
                batch_size: self.max_batch_size,
                max_wait_time_ms: self.max_batch_timeout.saturating_mul(1_000),
                max_concurrency: self.max_concurrency,
                max_retries: self.max_retries,
                retry_delay: self.retry_delay,
            },
        })?;
        let all = format!("queues/{}/consumers", queue.id);
        let (method, path) = match queue.read_by(worker) {
            Some(id) => (Method::Put, format!("{all}/{id}")),
            None => (Method::Post, all),
        };
        account.send(machine, method, &path, &Body::Json(&reader))
    }
}

#[derive(Deserialize)]
pub(in crate::deploy) struct Domain {
    pub(in crate::deploy) id: String,
    hostname: String,
    pub(in crate::deploy) service: String,
}

impl Account {
    /// The Worker that this domain leads to.
    pub(in crate::deploy) fn domain(
        &self,
        machine: &mut impl Machine,
        host: &str,
    ) -> Result<Option<Domain>, Failed> {
        let all: Vec<Domain> = self.get(machine, &format!("workers/domains?hostname={host}"))?;
        Ok(all.into_iter().find(|one| one.hostname == host))
    }

    pub(in crate::deploy) fn lead(
        &self,
        machine: &mut impl Machine,
        Claim { host, replace, way }: &Claim<'_>,
    ) -> Result<(), String> {
        #[derive(Serialize)]
        struct Wanted<'a> {
            hostname: &'a str,
            service: &'a str,
            override_existing_origin: bool,
            override_existing_dns_record: bool,
        }
        let held = self.domain(machine, host).map_err(|why| {
            format!(
                "Where {host} leads could not be read. {}\n\n{AGAIN}",
                String::from(why)
            )
        })?;
        if held.is_some_and(|one| one.service == MAIN) {
            return Ok(());
        }
        step(machine, &format!("Leading {host} to {MAIN}"), |machine| {
            let wanted = json(&Wanted {
                hostname: host,
                service: MAIN,
                override_existing_origin: *replace,
                override_existing_dns_record: *replace,
            })?;
            let body = Body::Json(&wanted);
            self.send(machine, Method::Put, "workers/domains", &body).map_err(|why| why.and(&format!(" The domain has to be one of this account, and the token needs the right Workers Routes: Edit for it. If something else has the address already, and nothing you need is there, {way}.")))
        })
    }
}
