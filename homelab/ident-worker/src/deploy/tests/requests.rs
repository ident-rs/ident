//! Cloudflare's API answers here as its published description has it (github.com/cloudflare/api-schemas at 490dda2e). The codes for what is missing are not in that.

use std::collections::BTreeMap;
use std::ffi::OsStr;

use serde::de::IgnoredAny;
use serde_json::from_str;

use super::{Answer, Fake, HASHER, MAIN, answer, asked, founded, listed, refused, run};
use crate::deploy::deploy;
use crate::machine::child;

type Check = Result<(), String>;

pub(super) const TOKEN: &str = "cloudflare-token";

/// What `just worker` wrote, with fewer objects and limits.
pub(super) const BUILT: &str = include_str!("../../../tests/golden/worker.wrangler.json");
pub(super) const BUILT_HASHER: &str =
    include_str!("../../../tests/golden/worker-hasher.wrangler.json");
const VERSION: &str = "023e105f-2a42-4f8b-a1c1-73f6a2a30c0f";

pub(super) fn good(result: &str) -> Answer {
    answer(
        true,
        &format!(
            r#"{{"success":true,"errors":[],"messages":[],"result":{result}}}{}"#,
            "\n200"
        ),
    )
}

pub(super) fn missing(code: u32, message: &str) -> Answer {
    refusal(404, code, message)
}

pub(super) fn refusal(status: u32, code: u32, message: &str) -> Answer {
    let error = format!(r#"{{"code":{code},"message":"{message}"}}"#);
    answer(
        true,
        &format!(
            r#"{{"success":false,"errors":[{error}],"messages":[],"result":null}}{}{status}"#,
            "\n"
        ),
    )
}

pub(super) const NO_RIGHT: &str = "{\"success\":false,\"errors\":[{\"code\":10000,\"message\":\"Authentication error\"}],\"messages\":[],\"result\":null}\n403";

#[derive(Default)]
pub(super) struct Request {
    options: BTreeMap<String, String>,
    headers: Vec<String>,
    /// The metadata of an upload, and then its files.
    pub(super) parts: Vec<(String, String)>,
}

impl Request {
    /// As curl's manual says under `--config`.
    pub(super) fn read(config: &str) -> Result<Self, String> {
        let mut read = Self::default();
        for line in config.lines() {
            let (name, value) = line.split_once(" = ").unwrap_or((line, ""));
            let value = match value.strip_prefix('"') {
                Some(rest) => unquoted(rest).ok_or_else(|| format!("the quotes of {line}"))?,
                None => value.to_owned(),
            };
            let form = match name {
                "silent" | "show-error" | "globoff" => value.is_empty(),
                "proto" => value == "=https",
                "max-time" => value.parse::<u32>().is_ok_and(|secs| secs > 0),
                "write-out" => value == "\n%{http_code}",
                "request" | "url" | "header" | "data-raw" | "form-string" | "form" | "output"
                | "upload-file" => !value.is_empty(),
                _ => false,
            };
            if !form {
                return Err(format!("the option {line}"));
            }
            if name == "header" {
                read.headers.push(value);
            } else if name.starts_with("form") {
                let (part, value) = value.split_once('=').ok_or("a part without a name")?;
                let first = read.parts.is_empty();
                if first != (name == "form-string") || first != (part == "metadata") {
                    return Err(format!("the part {part}"));
                }
                read.parts.push((part.to_owned(), value.to_owned()));
            } else if read.options.insert(name.to_owned(), value).is_some() {
                return Err(format!("{name} twice"));
            }
        }
        Ok(read)
    }

    pub(super) fn option(&self, name: &str) -> &str {
        self.options.get(name).map_or("", String::as_str)
    }

    /// The method and the path, and the JSON of one that has it.
    fn of_the_api(&self) -> Result<(&str, &str, Option<&str>), String> {
        let needed = [
            "silent",
            "show-error",
            "globoff",
            "proto",
            "max-time",
            "write-out",
        ];
        if let Some(name) = needed
            .iter()
            .find(|name| !self.options.contains_key(**name))
        {
            return Err(format!("no {name}"));
        }
        // an upload has megabytes, which a slow line needs its time for
        let secs = self.option("max-time");
        let sends = self.options.contains_key("upload-file");
        let long = sends || self.options.contains_key("output") || !self.parts.is_empty();
        if (secs == "900") != long {
            return Err(format!("{secs} seconds"));
        }
        let url = self.option("url");
        let path = url.strip_prefix("https://api.cloudflare.com/client/v4/");
        let path = path.ok_or_else(|| format!("the address {url}"))?;
        let data = self.options.get("data-raw").map(String::as_str);
        let mut headers = vec![format!("Authorization: Bearer {TOKEN}")];
        if data.is_some() {
            headers.push("Content-Type: application/json".to_owned());
        }
        if sends {
            headers.push("Content-Type: application/octet-stream".to_owned());
        }
        if self.headers != headers || (data.is_some() && !self.parts.is_empty()) {
            return Err(format!("the headers {:?}", self.headers));
        }
        let metadata = self.parts.first().map(|(_, text)| text.as_str());
        let body = data.or(metadata);
        if let Some(body) = body {
            from_str::<IgnoredAny>(body).map_err(|e| format!("the body: {e}"))?;
        }
        Ok((self.option("request"), path, body))
    }
}

fn unquoted(rest: &str) -> Option<String> {
    let (mut out, mut all) = (String::new(), rest.chars());
    loop {
        match all.next()? {
            '"' => return all.next().is_none().then_some(out),
            '\\' => out.push(match all.next()? {
                'n' => '\n',
                'r' => '\r',
                same @ ('"' | '\\') => same,
                _ => return None,
            }),
            c => out.push(c),
        }
    }
}

impl Fake {
    pub(super) fn requested(&mut self, config: &str) -> Result<Answer, String> {
        // a secret may be in the body alone, and the token in its header
        for line in config.lines() {
            let hidden = ["data-raw", "form-string", "header = \"Authorization"];
            if !hidden.iter().any(|one| line.starts_with(one)) {
                self.arguments.push_str(line);
            }
        }
        let request = Request::read(config)?;
        if request.option("url") == "https://id.example.org/health" {
            let (headers, options) = (&request.headers, &request.options);
            let plain = headers.is_empty() && !options.contains_key("data-raw");
            let health = if self.healths.is_empty() {
                self.health.unwrap_or("ready")
            } else {
                self.healths.remove(0)
            };
            let health = answer(!health.starts_with("curl: "), health);
            return plain.then_some(health).ok_or_else(|| "more".to_owned());
        }
        let (method, path, body) = request.of_the_api()?;
        self.requests.push(format!("{method} {path}"));
        let unknown = || format!("the request {method} {path} {body:?}");
        let (left, part, instead) = &mut self.broken;
        let instead = (*left > 0 && path.contains(*part)).then_some(*instead);
        *left -= usize::from(instead.is_some());
        let said = match (method, body) {
            ("GET", None) => self.got(path),
            ("POST", Some(body)) if path.ends_with("/email/sending/subdomains/preview") => {
                self.mail_preview(path, body)
            }
            ("POST", Some(body)) if path.contains("/messages") => self.posted(path, body),
            _ if instead.is_some() => None,
            _ => self.changed(method, path, body.unwrap_or("{}"), &request),
        };
        let said = instead.map(|instead| answer(true, instead)).or(said);
        let said = said.ok_or_else(unknown)?;
        match request.options.get("output") {
            Some(file) => self.stored(said, file),
            None => Ok(said),
        }
    }

    /// curl writes the body to a file that is there, and says the status alone.
    fn stored(&mut self, mut said: Answer, file: &str) -> Result<Answer, String> {
        let end = said.out.iter().rposition(|byte| *byte == b'\n');
        let status = said.out.split_off(end.ok_or("no status")?);
        if let Some(held) = self.passing.get_mut(file) {
            *held = said.out;
        } else {
            let text = String::from_utf8(said.out).map_err(|e| e.to_string())?;
            let before = self.files.insert(file.to_owned(), text);
            assert_eq!(before.as_deref(), Some(""), "{file}");
        }
        Ok(Answer {
            out: status,
            ..said
        })
    }

    fn object(&self, name: &str) -> Answer {
        let Some(held) = self.objects.get(name) else {
            return missing(10007, "The specified key does not exist.");
        };
        let arrived = self.breaks_at.and_then(|at| held.get(..at));
        Answer {
            ok: arrived.is_none(),
            out: [arrived.unwrap_or(held), b"\n200"].concat(),
            err: arrived
                .map_or("", |_| "curl: (18) end of response with bytes missing")
                .to_owned(),
        }
    }

    fn objects(&self, prefix: &str) -> Answer {
        let held = self
            .objects
            .iter()
            .filter(|(key, _)| key.starts_with(prefix));
        let held = held.map(|(key, held)| {
            format!(r#"{{"key":"{key}","size":{},"etag":"e","last_modified":"2026-12-27T07:41:00Z","storage_class":"Standard"}}"#, held.len())
        });
        good(&listed(held))
    }

    fn got(&self, path: &str) -> Option<Answer> {
        if path == "accounts?per_page=50" {
            let one = r#"[{"id":"a1","name":"Ada","type":"standard"}]"#;
            return Some(good(self.accounts.unwrap_or(one)));
        }
        if let Some(said) = self.mail_got(path) {
            return Some(said);
        }
        let path = path.strip_prefix("accounts/a1/")?;
        if let Some(host) = path.strip_prefix("workers/domains?hostname=") {
            let held = self.domains.get(host).map(|worker| {
                format!(r#"{{"id":"of-{host}","cert_id":"c","environment":"production","zone_id":"z","zone_name":"example.org","hostname":"{host}","service":"{worker}","enabled":true,"previews_enabled":false}}"#)
            });
            return Some(good(&listed(held.into_iter())));
        }
        if let Some(names) = path.strip_prefix("queues?") {
            // more than was asked for, as from a filter that is not understood
            let named = names.split('&').all(|one| one.starts_with("name="));
            let held = self.queues.iter().map(|name| self.queue(name));
            return named.then(|| good(&listed(held)));
        }
        if let Some(path) = path.strip_prefix("r2/buckets/sign-in-backups") {
            return Some(match (self.no_r2, self.bucket) {
                (true, _) => refusal(
                    403,
                    10042,
                    "Please enable R2 through the Cloudflare Dashboard.",
                ),
                (_, false) => missing(10006, "The specified bucket does not exist."),
                _ if path.is_empty() => good(r#"{"name":"sign-in-backups","location":"enam"}"#),
                _ => match path.strip_prefix("/objects?per_page=1000&prefix=") {
                    Some(prefix) => self.objects(prefix),
                    None => self.object(path.strip_prefix("/objects/")?),
                },
            });
        }
        let (name, what) = path.strip_prefix("workers/scripts/")?.split_once('/')?;
        let Some(worker) = self.workers.get(name) else {
            // either code says it
            let code = if name == HASHER { 10007 } else { 10090 };
            return Some(missing(code, "This Worker does not exist on your account."));
        };
        let secrets = worker.secrets.keys().chain(&worker.marks);
        let secrets = secrets.map(|name| format!(r#"{{"name":"{name}","type":"secret_text"}}"#));
        if what == "secrets" {
            return Some(good(&listed(secrets)));
        }
        if name != MAIN {
            return None;
        }
        if what == "deployments" {
            let of = |id: &str, percentage| {
                format!(r#"{{"version_id":"{id}","percentage":{percentage}}}"#)
            };
            let one = |versions: &str| {
                format!(
                    r#"{{"id":"d","source":"api","strategy":"percentage","created_on":"2026-12-31T00:00:00Z","versions":[{versions}]}}"#
                )
            };
            let serves = if self.shared {
                one(&[of(VERSION, 10), of("before", 90)].join(","))
            } else {
                one(&of(VERSION, 100))
            };
            let all = [serves, one(&of("before", 100))].join(",");
            return Some(good(&format!(r#"{{"deployments":[{all}]}}"#)));
        }
        if what.strip_prefix("versions/")? != VERSION {
            return None;
        }
        let texts = worker.variables.iter().map(|(name, text)| {
            format!(r#"{{"name":"{name}","type":"plain_text","text":{text:?}}}"#)
        });
        let bindings = listed(secrets.chain(texts));
        Some(good(&format!(
            r#"{{"id":"{VERSION}","number":7,"metadata":{{}},"resources":{{"bindings":{bindings},"script":{{}},"script_runtime":{{}}}}}}"#
        )))
    }
}

#[test]
fn what_is_deployed_is_read_by_the_published_calls() -> Check {
    let mut machine = founded()?;
    let read = [
        "GET accounts?per_page=50",
        "GET accounts/a1/workers/scripts/ident-hasher/secrets",
        "GET accounts/a1/workers/scripts/ident/secrets",
        "GET accounts/a1/workers/scripts/ident/deployments",
        "GET accounts/a1/workers/scripts/ident/versions/023e105f-2a42-4f8b-a1c1-73f6a2a30c0f",
        "GET accounts/a1/queues?name=ident-followups&name=logout-notices&name=operator-commands&name=operator-answers",
        "GET accounts/a1/r2/buckets/sign-in-backups",
        "GET accounts/a1/workers/domains?hostname=id.example.org",
    ];
    machine.requests.clear();
    run(&mut machine, "--yes")?;
    assert_eq!(machine.requests[..read.len()], read);
    machine.requests.clear();
    run(&mut machine, "--yes --account a1")?;
    assert_eq!(machine.requests[..read.len() - 1], read[1..]);
    assert!(machine.said.contains("Account       a1\n"));
    Ok(())
}

#[test]
fn an_answer_that_does_not_say_it_is_missing_is_never_taken_for_that() -> Check {
    const BROKEN: &str = "{\"success\":false,\"errors\":[{\"code\":10007,\"message\":\"no\"},{\"code\":10006,\"message\":\"no\"}],\"messages\":[],\"result\":null}\n500";
    for (part, right) in [
        ("accounts?", "Account Settings: Read"),
        ("/ident-hasher/secrets", "Workers Scripts: Edit"),
        ("/ident/secrets", "Workers Scripts: Edit"),
        ("/deployments", ""),
        ("/versions/", ""),
        ("/queues?", "Queues: Edit"),
        ("/r2/buckets/", "Workers R2 Storage: Edit"),
        ("/workers/domains?", "Workers Scripts: Edit"),
    ] {
        for (instead, word) in [
            (NO_RIGHT, "(code 10000). The token is not valid or"),
            ("{\"success\":false}\n429", "Wait five minutes"),
            (BROKEN, "no good answer (status 500)"),
            ("\n000", "no good answer (status 000)"),
            ("<html>\n403", "The token is not valid or lacks a right"),
            ("{\"success\":true}\n200", "does not read"),
        ] {
            let mut machine = founded()?;
            machine.built = 0;
            machine.broken = (1, part, instead);
            let why = refused(&mut machine, "--yes");
            for word in [word, right, "could not be read"] {
                assert!(why.contains(word), "{part} {word}: {why}");
            }
            assert!(!why.contains(TOKEN), "{part}: {why}");
        }
    }
    Ok(())
}

#[test]
fn a_deployment_that_two_versions_share_is_left_alone() -> Check {
    let mut machine = founded()?;
    machine.built = 0;
    machine.shared = true;
    assert!(refused(&mut machine, "--yes").contains("Two versions"));
    Ok(())
}

#[test]
fn a_token_that_is_not_in_the_environment_is_asked_for_once_and_shown_nowhere() -> Check {
    let mut machine = Fake::new();
    machine.token = None;
    machine.answers = vec![TOKEN];
    run(&mut machine, super::FIRST)?;
    for word in ["no longer used", "Queues: Edit", "profile/api-tokens"] {
        assert_eq!(machine.said.matches(word).count(), 1, "{word}");
    }
    let files: String = machine.files.values().map(String::as_str).collect();
    for text in [&machine.said, &machine.arguments, &files] {
        assert!(!text.contains(TOKEN), "{text}");
    }
    for typed in [vec![], vec![""], vec!["cloudflare- token"], vec!["clé"]] {
        let mut machine = Fake::new();
        machine.token = None;
        machine.answers = typed.clone();
        let why = refused(&mut machine, super::FIRST);
        assert!(why.contains("no API token"), "{why}");
        assert!(typed.iter().all(|one| one.is_empty() || !why.contains(one)));
        assert!(machine.requests.is_empty());
    }
    Ok(())
}

#[test]
fn a_dry_run_asks_for_no_token_and_sends_no_request() -> Check {
    let mut machine = Fake::new();
    machine.token = None;
    deploy(
        &mut machine,
        "t",
        &asked("--address id.example.org --dry-run"),
    )?;
    assert!(machine.requests.is_empty(), "{:?}", machine.requests);
    assert!(!machine.said.contains("The token"), "{}", machine.said);
    Ok(())
}

#[test]
fn an_account_id_that_would_change_the_address_is_refused() {
    for id in ["a1/../b2", "a1?x", "-", "é"] {
        let mut machine = Fake::new();
        let why = refused(&mut machine, &format!("{} --account {id}", super::FIRST));
        assert!(why.contains("not the id of an account"), "{why}");
        assert!(machine.requests.is_empty());
    }
}

#[test]
fn a_program_that_is_started_does_not_get_the_token() {
    let started = child("curl");
    let changed: Vec<_> = started.get_envs().collect();
    assert_eq!(changed, [(OsStr::new("CLOUDFLARE_API_TOKEN"), None)]);
}
