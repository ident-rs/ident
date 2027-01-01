pub(crate) mod api;
pub(in crate::deploy) mod mail;
pub(super) mod objects;
pub(super) mod status;
pub(super) mod take_away;
pub(super) mod upload;

use std::collections::BTreeMap;
use std::fmt;

use ident_base::b64url_encode;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use self::api::{Body, Failed, Method, Page, Token, call, page, send};
use self::upload::Binding;
use super::{BUCKET, MAIN, QUEUES, Variables};
use crate::machine::Machine;
use crate::operator::ANSWER_QUEUE;

/// Its name in the command and in the settings file.
pub(super) const PLATFORM: &str = "cloudflare";

/// As many as Cloudflare gives on one page.
const ACCOUNTS: &str = "accounts?per_page=50";

const NO_WORKER: [u64; 2] = [10_007, 10_090];
const NO_BUCKET: [u64; 1] = [10_006];
const NO_R2: [u64; 1] = [10_042];

/// An account, with the token that this run reaches it by.
#[derive(Clone)]
pub(crate) struct Account {
    id: String,
    /// Not known when the operator names the id.
    name: Option<String>,
    token: Token,
}

impl fmt::Display for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.name {
            Some(name) => write!(f, "{name} ({})", self.id),
            None => f.write_str(&self.id),
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) enum Storage {
    There,
    #[default]
    Missing,
    Off,
}

#[derive(Deserialize)]
struct Listed {
    id: String,
    name: String,
}

#[derive(Deserialize)]
struct Named {
    name: String,
}

#[derive(Deserialize)]
struct Deployments {
    deployments: Vec<Deployment>,
}

#[derive(Deserialize)]
struct Deployment {
    versions: Vec<Share>,
}

#[derive(Deserialize)]
struct Share {
    version_id: String,
}

#[derive(Deserialize)]
struct Version {
    resources: Resources,
}

#[derive(Deserialize)]
struct Resources {
    bindings: Vec<Held>,
}

#[derive(Deserialize)]
struct Held {
    name: String,
    #[serde(rename = "type")]
    kind: String,
    text: Option<String>,
}

#[derive(Deserialize)]
pub(super) struct Queue {
    #[serde(rename = "queue_id")]
    pub(super) id: String,
    #[serde(rename = "queue_name")]
    pub(super) name: String,
    #[serde(default)]
    consumers: Vec<Consumer>,
}

impl Queue {
    pub(super) fn is_pulled(&self) -> bool {
        self.consumers.iter().any(|one| one.kind == "http_pull")
    }

    /// The ids of all that read it.
    fn readers(&self) -> impl Iterator<Item = &str> {
        let ids = self.consumers.iter().map(|one| one.consumer_id.as_str());
        ids.filter(|id| !id.is_empty())
    }

    /// The id of this Worker's consumer.
    fn read_by(&self, worker: &str) -> Option<&str> {
        let own = self.consumers.iter().find(|one| one.is(worker))?;
        Some(&own.consumer_id)
    }

    /// What reads it and is not of this deployment. The account itself reads the answers.
    fn other_reader(&self) -> Option<String> {
        let own =
            |one: &Consumer| one.is(MAIN) || (one.kind == "http_pull" && self.name == ANSWER_QUEUE);
        let other = self.consumers.iter().find(|one| !own(one))?;
        Some(match (other.kind.as_str(), other.names().next()) {
            ("worker", Some(name)) => format!("the Worker {name}"),
            ("worker", None) => "a Worker without a name".to_owned(),
            (kind, _) => format!("a consumer of the type {kind}"),
        })
    }
}

#[derive(Deserialize)]
struct Consumer {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    consumer_id: String,
    script_name: Option<String>,
    /// Cloudflare's own client reads the name of the Worker in one of these two.
    script: Option<String>,
    service: Option<String>,
}

impl Consumer {
    fn names(&self) -> impl Iterator<Item = &String> {
        let names = [&self.script_name, &self.script, &self.service];
        names.into_iter().flatten()
    }

    fn is(&self, worker: &str) -> bool {
        self.kind == "worker" && self.names().any(|name| name == worker)
    }
}

#[derive(Deserialize)]
struct Pulled {
    messages: Vec<Message>,
}

#[derive(Deserialize)]
pub(super) struct Message {
    pub(super) body: String,
    pub(super) lease_id: String,
    pub(super) timestamp_ms: u64,
}

#[derive(Deserialize)]
struct Any {}

fn json(of: &impl Serialize) -> Result<String, Failed> {
    serde_json::to_string(of).map_err(|e| Failed::Unknown(format!("It could not be written: {e}.")))
}

fn unread(what: &str, why: Failed) -> String {
    format!("{what}\n\n{}", String::from(why))
}

impl Account {
    pub(super) fn of(machine: &mut impl Machine, asked: Option<&str>) -> Result<Self, String> {
        // it becomes a part of each address
        let plain = |id: &str| !id.is_empty() && id.bytes().all(|one| one.is_ascii_alphanumeric());
        if asked.is_some_and(|id| !plain(id)) {
            return Err("What --account or the settings file gives is not the id of an account. Nothing was changed.".to_owned());
        }
        let token = Token::given(machine)?;
        if let Some(id) = asked {
            return Ok(Self {
                id: id.to_owned(),
                name: None,
                token,
            });
        }
        let accounts: Vec<Listed> = call(machine, &token, Method::Get, ACCOUNTS, &Body::None)
            .map_err(|why| {
                unread("The accounts of this token could not be read. It needs the right Account Settings: Read, or name the account with --account. Nothing was changed.", why)
            })?;
        match accounts.as_slice() {
            [Listed { id, name }] => Ok(Self {
                id: id.clone(),
                name: Some(name.clone()),
                token,
            }),
            [] => Err("This token sees no account. It needs the right Account Settings: Read, or name the account with --account. Nothing was changed.".to_owned()),
            several => {
                let list = several.iter();
                let list: Vec<_> = list
                    .map(|one| format!("  --account {}  {}", one.id, one.name))
                    .collect();
                Err(format!(
                    "You have several accounts. Name one:\n{}",
                    list.join("\n")
                ))
            }
        }
    }

    fn get<T: DeserializeOwned>(
        &self,
        machine: &mut impl Machine,
        path: &str,
    ) -> Result<T, Failed> {
        let path = format!("accounts/{}/{path}", self.id);
        call(machine, &self.token, Method::Get, &path, &Body::None)
    }

    fn post<T: DeserializeOwned>(
        &self,
        machine: &mut impl Machine,
        path: &str,
        json: &str,
    ) -> Result<T, Failed> {
        let path = format!("accounts/{}/{path}", self.id);
        call(machine, &self.token, Method::Post, &path, &Body::Json(json))
    }

    fn send(
        &self,
        machine: &mut impl Machine,
        method: Method,
        path: &str,
        body: &Body<'_>,
    ) -> Result<(), Failed> {
        let path = format!("accounts/{}/{path}", self.id);
        send(machine, &self.token, method, &path, body)
    }

    fn delete(&self, machine: &mut impl Machine, path: &str) -> Result<(), Failed> {
        self.send(machine, Method::Delete, path, &Body::None)
    }

    fn id(&self) -> &str {
        &self.id
    }

    fn zone_get<T: DeserializeOwned>(
        &self,
        machine: &mut impl Machine,
        path: &str,
    ) -> Result<T, Failed> {
        call(machine, &self.token, Method::Get, path, &Body::None)
    }

    fn zone_page<T: DeserializeOwned>(
        &self,
        machine: &mut impl Machine,
        path: &str,
    ) -> Result<Page<T>, Failed> {
        page(machine, &self.token, path)
    }

    fn zone_post<T: DeserializeOwned>(
        &self,
        machine: &mut impl Machine,
        path: &str,
        body: &Body<'_>,
    ) -> Result<T, Failed> {
        call(machine, &self.token, Method::Post, path, body)
    }

    fn zone_send(
        &self,
        machine: &mut impl Machine,
        method: Method,
        path: &str,
        body: &Body<'_>,
    ) -> Result<(), Failed> {
        send(machine, &self.token, method, path, body)
    }

    pub(super) fn put_secret(
        &self,
        machine: &mut impl Machine,
        worker: &str,
        name: &str,
        text: &str,
    ) -> Result<(), Failed> {
        let secret = json(&Binding::SecretText { name, text })?;
        let path = format!("workers/scripts/{worker}/secrets");
        self.send(machine, Method::Put, &path, &Body::Json(&secret))
    }

    pub(super) fn delete_secret(
        &self,
        machine: &mut impl Machine,
        worker: &str,
        name: &str,
    ) -> Result<(), Failed> {
        let path = format!("workers/scripts/{worker}/secrets/{name}");
        self.delete(machine, &path)
    }

    /// All of these in one version. One without a text is deleted.
    pub(super) fn change_secrets<'a>(
        &self,
        machine: &mut impl Machine,
        worker: &str,
        all: impl Iterator<Item = (&'a String, Option<&'a String>)>,
    ) -> Result<(), Failed> {
        #[derive(Serialize)]
        struct Patch<'a> {
            secrets: BTreeMap<&'a str, Option<Binding<'a>>>,
        }
        let secrets = all.map(|(name, text)| {
            let secret = text.map(|text| Binding::SecretText { name, text });
            (name.as_str(), secret)
        });
        let secrets = secrets.collect();
        let patch = json(&Patch { secrets })?;
        let path = format!("workers/scripts/{worker}/secrets-bulk");
        self.send(machine, Method::Patch, &path, &Body::Json(&patch))
    }

    pub(super) fn create_queue(
        &self,
        machine: &mut impl Machine,
        name: &str,
    ) -> Result<(), Failed> {
        let queue = format!(r#"{{"queue_name":"{name}"}}"#);
        self.send(machine, Method::Post, "queues", &Body::Json(&queue))
    }

    pub(super) fn empty_queue(&self, machine: &mut impl Machine, id: &str) -> Result<(), Failed> {
        let all = Body::Json(r#"{"delete_messages_permanently":true}"#);
        self.send(machine, Method::Post, &format!("queues/{id}/purge"), &all)
    }

    /// Lets the account itself read a queue.
    pub(super) fn let_pull(&self, machine: &mut impl Machine, id: &str) -> Result<(), Failed> {
        let pulls = Body::Json(r#"{"type":"http_pull"}"#);
        let path = format!("queues/{id}/consumers");
        self.send(machine, Method::Post, &path, &pulls)
    }

    pub(super) fn create_bucket(&self, machine: &mut impl Machine) -> Result<(), Failed> {
        let bucket = format!(r#"{{"name":"{BUCKET}"}}"#);
        self.send(machine, Method::Post, "r2/buckets", &Body::Json(&bucket))
    }

    /// The names of the secrets of a Worker, or `None` without the Worker.
    pub(super) fn secrets(
        &self,
        machine: &mut impl Machine,
        worker: &str,
        so: &str,
    ) -> Result<Option<Vec<String>>, String> {
        match self.get::<Vec<Named>>(machine, &format!("workers/scripts/{worker}/secrets")) {
            Ok(all) => Ok(Some(all.into_iter().map(|one| one.name).collect())),
            Err(why) if why.is(&NO_WORKER) => Ok(None),
            Err(why) => Err(unread(
                &format!(
                    "The Worker {worker} could not be read. The token needs the right Workers Scripts: Edit. {so}"
                ),
                why,
            )),
        }
    }

    /// The variables of the version that serves.
    pub(super) fn deployed(&self, machine: &mut impl Machine) -> Result<Variables, String> {
        let wrong = |why| {
            unread(
                "What is deployed could not be read. Nothing was changed.",
                why,
            )
        };
        let script = format!("workers/scripts/{MAIN}");
        let all: Deployments = self
            .get(machine, &format!("{script}/deployments"))
            .map_err(wrong)?;
        let serving = all.deployments.into_iter().next();
        let serving = serving.ok_or("The Worker ident has no deployment, so nothing of it serves. Look in the dashboard under Workers, ident, Deployments. Nothing was changed.")?;
        let [Share { version_id }] = serving.versions.as_slice() else {
            return Err("Two versions of the Worker ident share its requests. Finish that in the dashboard under Workers, ident, Deployments, then run this again. Nothing was changed.".to_owned());
        };
        let version: Version = self
            .get(machine, &format!("{script}/versions/{version_id}"))
            .map_err(wrong)?;
        let texts = version.resources.bindings.into_iter();
        Ok(texts
            .filter(|one| one.kind == "plain_text")
            .filter_map(|one| Some((one.name, one.text?)))
            .collect())
    }

    /// Those of these queues that are there.
    pub(super) fn queues(
        &self,
        machine: &mut impl Machine,
        names: &[&str],
        so: &str,
    ) -> Result<Vec<Queue>, String> {
        let named: Vec<_> = names.iter().map(|name| format!("name={name}")).collect();
        let all: Result<Vec<Queue>, _> = self.get(machine, &format!("queues?{}", named.join("&")));
        let mut all = all.map_err(|why| {
            let what = "The queues could not be read. The token needs the right Queues: Edit.";
            unread(&format!("{what} {so}"), why)
        })?;
        all.retain(|one| names.contains(&one.name.as_str()));
        Ok(all)
    }

    /// The queues of a deployment that are there. One that something else reads is perhaps another project's.
    pub(super) fn own_queues(&self, machine: &mut impl Machine) -> Result<Vec<Queue>, String> {
        let all = self.queues(machine, &QUEUES, "Nothing was changed.")?;
        for queue in &all {
            if let Some(other) = queue.other_reader() {
                return Err(format!(
                    "The queue {} of your account is read by {other}, which is not part of ident. If it is another project's, use another account. If nobody needs that reader, take it off in the dashboard under Queues and run this again. Nothing was changed.",
                    queue.name
                ));
            }
        }
        Ok(all)
    }

    pub(super) fn bucket(&self, machine: &mut impl Machine) -> Result<Storage, String> {
        match self.get::<Any>(machine, &format!("r2/buckets/{BUCKET}")) {
            Ok(Any {}) => Ok(Storage::There),
            Err(why) if why.is(&NO_BUCKET) => Ok(Storage::Missing),
            Err(why) if why.is(&NO_R2) => Ok(Storage::Off),
            Err(why) => Err(unread(
                "The R2 buckets could not be read. The token needs the right Workers R2 Storage: Edit. Nothing was changed.",
                why,
            )),
        }
    }

    pub(super) fn push(
        &self,
        machine: &mut impl Machine,
        queue: &str,
        sealed: &[u8],
    ) -> Result<(), Failed> {
        let body = b64url_encode(sealed);
        let json = format!(r#"{{"body":"{body}","content_type":"text"}}"#);
        self.post(machine, &format!("queues/{queue}/messages"), &json)
            .map(|Any {}| ())
    }

    pub(super) fn pull(
        &self,
        machine: &mut impl Machine,
        queue: &str,
    ) -> Result<Vec<Message>, Failed> {
        let json = r#"{"batch_size":10,"visibility_timeout_ms":5000}"#;
        self.post(machine, &format!("queues/{queue}/messages/pull"), json)
            .map(|Pulled { messages }| messages)
    }

    pub(super) fn acknowledge(
        &self,
        machine: &mut impl Machine,
        queue: &str,
        leases: &[String],
    ) -> Result<(), Failed> {
        let acks: Vec<_> = leases
            .iter()
            .map(|lease| format!(r#"{{"lease_id":{lease:?}}}"#))
            .collect();
        let json = format!(r#"{{"acks":[{}],"retries":[]}}"#, acks.join(","));
        self.post(machine, &format!("queues/{queue}/messages/ack"), &json)
            .map(|Any {}| ())
    }
}
