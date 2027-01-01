use serde::Deserialize;
use serde::de::DeserializeOwned;

use crate::machine::Machine;

const BASE: &str = "https://api.cloudflare.com/client/v4";

const SECS: u32 = 30;
/// The Workers have about 9 MB, and a file of the bucket can have more.
const FILE_SECS: u32 = 900;

/// A request without a right, and some with a token that is none.
const NO_RIGHT: u64 = 10_000;
/// The account has no name at workers.dev.
const NO_SUBDOMAIN: u64 = 10_063;

const ASK: &str = "This needs an API token of your Cloudflare account. The log-in of Wrangler is no longer used. Make a token at https://dash.cloudflare.com/profile/api-tokens with these permissions:
  Account, Account Settings: Read
  Account, Workers Scripts: Edit
  Account, Queues: Edit
  Account, Workers R2 Storage: Edit
  Account, Email Sending: Edit, only if you want it to set up the mail domain
  Zone, Workers Routes: Edit, for the domain of the address
It is not stored. The variable CLOUDFLARE_API_TOKEN gives it beforehand, and then nothing is asked.
The token, which this window shows:";

#[derive(Clone)]
pub(crate) struct Token(String);

impl Token {
    pub(super) fn given(machine: &mut impl Machine) -> Result<Self, String> {
        let text = machine.token().or_else(|| machine.ask(ASK));
        Self::parse(text.unwrap_or_default().trim())
            .ok_or_else(|| "That is no API token of Cloudflare: one is needed, in CLOUDFLARE_API_TOKEN or typed in, without spaces. Nothing was changed.".to_owned())
    }

    fn parse(text: &str) -> Option<Self> {
        let plain = text.bytes().all(|byte| byte.is_ascii_graphic());
        (plain && !text.is_empty()).then(|| Self(text.to_owned()))
    }

    fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Clone, Copy)]
pub(super) enum Method {
    Get,
    Post,
    Put,
    Patch,
    Delete,
}

impl Method {
    const fn name(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
            Self::Put => "PUT",
            Self::Patch => "PATCH",
            Self::Delete => "DELETE",
        }
    }
}

/// A file of a Worker. curl reads it from its path.
pub(super) struct Module {
    pub(super) name: String,
    pub(super) path: String,
    pub(super) media_type: &'static str,
}

pub(super) enum Body<'a> {
    None,
    Json(&'a str),
    Form {
        metadata: &'a str,
        modules: &'a [Module],
    },
    /// The bytes of the file at this path.
    File(&'a str),
}

/// Where curl puts the body of an answer.
#[derive(Clone, Copy)]
pub(super) enum To<'a> {
    Here,
    File(&'a str),
}

pub(crate) enum Failed {
    /// Nothing came of it.
    Refused {
        status: u16,
        codes: Vec<u64>,
        why: String,
    },
    Unknown(String),
}

impl Failed {
    /// Whether Cloudflare refused it with one of these codes.
    pub(super) fn is(&self, any: &[u64]) -> bool {
        matches!(self, Self::Refused { codes, .. } if codes.iter().any(|code| any.contains(code)))
    }

    /// Whether Cloudflare refused it because the token is invalid or lacks a right.
    pub(super) fn denied(&self) -> bool {
        match self {
            Self::Refused { status, codes, .. } => {
                codes.contains(&NO_RIGHT)
                    || (matches!(*status, 401 | 403)
                        && !codes.iter().any(|code| matches!(code, 2043 | 2067)))
            }
            Self::Unknown(_) => false,
        }
    }

    /// Whether Cloudflare answered 404 or one of these codes.
    pub(super) fn missing(&self, any: &[u64]) -> bool {
        matches!(self, Self::Refused { status: 404, .. }) || self.is(any)
    }

    /// With a word on what helps where Cloudflare refused it.
    pub(super) fn and(mut self, more: &str) -> Self {
        if let Self::Refused { why, .. } = &mut self {
            why.push_str(more);
        }
        self
    }
}

impl From<Failed> for String {
    fn from(failed: Failed) -> Self {
        match failed {
            Failed::Refused { why, .. } | Failed::Unknown(why) => why,
        }
    }
}

#[derive(Deserialize)]
struct Envelope {
    success: bool,
    errors: Option<Vec<Wrong>>,
}

#[derive(Deserialize)]
struct Wrong {
    code: u64,
    message: String,
}

#[derive(Deserialize)]
struct Holds<T> {
    result: T,
}

#[derive(Deserialize)]
pub(super) struct Page<T> {
    pub(super) result: Vec<T>,
    pub(super) result_info: Option<PageInfo>,
}

#[derive(Deserialize)]
pub(super) struct PageInfo {
    pub(super) page: Option<u32>,
    pub(super) total_pages: Option<u32>,
    pub(super) total_count: Option<u64>,
}

pub(in crate::deploy) fn quoted(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '"' | '\\' => out.extend(['\\', c]),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A path in the value of curl's `form`, which would end at a `;` or a `,`.
fn in_form(path: &str) -> String {
    format!("\"{}\"", path.replace('\\', "\\\\").replace('"', "\\\""))
}

/// What curl reads on its standard input, so that nothing of it is in the list of processes.
fn configuration(method: Method, url: &str, token: &Token, body: &Body<'_>, to: To<'_>) -> String {
    let secs = match (body, to) {
        (Body::Form { .. } | Body::File(_), _) | (_, To::File(_)) => FILE_SECS,
        _ => SECS,
    };
    let mut lines = vec![
        "silent".to_owned(),
        "show-error".to_owned(),
        "globoff".to_owned(),
        "proto = \"=https\"".to_owned(),
        format!("max-time = {secs}"),
        "write-out = \"\\n%{http_code}\"".to_owned(),
        format!("request = {}", quoted(method.name())),
        format!("url = {}", quoted(url)),
        format!(
            "header = {}",
            quoted(&format!("Authorization: Bearer {}", token.as_str()))
        ),
    ];
    match body {
        Body::None => {}
        Body::Json(json) => {
            lines.push("header = \"Content-Type: application/json\"".to_owned());
            lines.push(format!("data-raw = {}", quoted(json)));
        }
        Body::Form { metadata, modules } => {
            let metadata = quoted(&format!("metadata={metadata}"));
            lines.push(format!("form-string = {metadata}"));
            for one in *modules {
                let (name, path) = (&one.name, in_form(&one.path));
                let file = format!("{name}=@{path};type={};filename={name}", one.media_type);
                lines.push(format!("form = {}", quoted(&file)));
            }
        }
        Body::File(path) => {
            lines.push("header = \"Content-Type: application/octet-stream\"".to_owned());
            lines.push(format!("upload-file = {}", quoted(path)));
        }
    }
    if let To::File(path) = to {
        lines.push(format!("output = {}", quoted(path)));
    }
    lines.push(String::new());
    lines.join("\n")
}

struct Said {
    /// Whether the whole answer arrived.
    ok: bool,
    status: String,
    body: Vec<u8>,
    err: String,
}

impl Said {
    fn refused(self) -> Failed {
        let Self { status, body, .. } = &self;
        let envelope = serde_json::from_slice::<Envelope>(body).ok();
        let errors = envelope.and_then(|all| all.errors).unwrap_or_default();
        let codes: Vec<_> = errors.iter().map(|one| one.code).collect();
        let said = errors
            .iter()
            .map(|one| format!("{} (code {})", one.message, one.code));
        let said: Vec<_> = said
            .chain(Some(self.err.trim().to_owned()).filter(|err| !err.is_empty()))
            .collect();
        let said = said.join("; ");
        if !status.starts_with('4') {
            return Failed::Unknown(format!(
                "Cloudflare gave no good answer (status {status}): {said}."
            ));
        }
        let more = if status == "429" {
            " That is too many requests in a short time. Wait five minutes, then run this again."
        } else if codes.contains(&NO_SUBDOMAIN) {
            " Open Workers & Pages once in the dashboard, then run this again."
        } else if matches!(status.as_str(), "401" | "403") || codes.contains(&NO_RIGHT) {
            " The token is not valid or lacks a right."
        } else {
            ""
        };
        let why = format!("Cloudflare refused this with {status}: {said}.{more}");
        let status = status.parse().unwrap_or(0);
        Failed::Refused { status, codes, why }
    }
}

fn asked(
    machine: &mut impl Machine,
    token: &Token,
    method: Method,
    path: &str,
    body: &Body<'_>,
    to: To<'_>,
) -> Result<Said, Failed> {
    let how = configuration(method, &format!("{BASE}/{path}"), token, body, to);
    let answer = machine.curl(&how).map_err(|e| Failed::Refused {
        status: 0,
        codes: Vec::new(),
        why: format!("curl does not start ({e}). Install it, then run this again."),
    })?;
    let mut body = answer.out;
    let Some(end) = body.iter().rposition(|byte| *byte == b'\n') else {
        // the status is written after every request
        return Err(Failed::Unknown(format!(
            "curl gave no answer: {}. One before 8.5.0 does not take a long list of applications. Then use a newer one.",
            answer.err.trim()
        )));
    };
    let status = body.split_off(end);
    Ok(Said {
        ok: answer.ok,
        status: String::from_utf8_lossy(&status).trim().to_owned(),
        body,
        err: answer.err,
    })
}

/// What Cloudflare answered with success.
fn answered(
    machine: &mut impl Machine,
    token: &Token,
    method: Method,
    path: &str,
    body: &Body<'_>,
) -> Result<Vec<u8>, Failed> {
    let said = asked(machine, token, method, path, body, To::Here)?;
    let envelope = serde_json::from_slice::<Envelope>(&said.body);
    // nothing comes back for a Worker that is deleted (200) and for a domain (204)
    let done = matches!(said.status.as_str(), "200" | "204");
    let bare = matches!(method, Method::Delete) && done && said.body.is_empty();
    if said.ok && (bare || envelope.is_ok_and(|all| all.success)) {
        return Ok(said.body);
    }
    Err(said.refused())
}

/// The bytes of an object, which come without an envelope. With a file they go there and none come back.
pub(super) fn fetch(
    machine: &mut impl Machine,
    token: &Token,
    path: &str,
    to: To<'_>,
) -> Result<Vec<u8>, Failed> {
    let mut said = asked(machine, token, Method::Get, path, &Body::None, to)?;
    if said.ok && said.status == "200" {
        return Ok(said.body);
    }
    // a refusal went to the file too, and the part of an object is none
    if let (To::File(path), true) = (to, said.status.starts_with('4')) {
        said.body = machine.bytes(path).unwrap_or_default();
    }
    Err(said.refused())
}

pub(super) fn call<T: DeserializeOwned>(
    machine: &mut impl Machine,
    token: &Token,
    method: Method,
    path: &str,
    body: &Body<'_>,
) -> Result<T, Failed> {
    let text = answered(machine, token, method, path, body)?;
    serde_json::from_slice(&text)
        .map(|Holds { result }| result)
        .map_err(|e| {
            Failed::Unknown(format!(
                "Cloudflare answered in a form that this command does not read: {e}."
            ))
        })
}

pub(super) fn page<T: DeserializeOwned>(
    machine: &mut impl Machine,
    token: &Token,
    path: &str,
) -> Result<Page<T>, Failed> {
    let text = answered(machine, token, Method::Get, path, &Body::None)?;
    serde_json::from_slice(&text).map_err(|e| {
        Failed::Unknown(format!(
            "Cloudflare answered in a form that this command does not read: {e}."
        ))
    })
}

/// A change whose success alone counts.
pub(super) fn send(
    machine: &mut impl Machine,
    token: &Token,
    method: Method,
    path: &str,
    body: &Body<'_>,
) -> Result<(), Failed> {
    answered(machine, token, method, path, body).map(drop)
}

#[cfg(test)]
mod tests {
    use std::io::{self, BufRead as _, BufReader, Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::{env, fs, process, thread};

    use super::{Body, Method, Module, To, Token, configuration};
    use crate::machine::{Answer, Machine as _, Own};

    const ODD: &str =
        "@f \"quoted\" \\ \\n \\\" a\\\r\n\t; type=b, {1,2}[3-4] %{http_code} # é \u{1f511}\n\n";

    /// The head and the body that a server gets from curl, and what curl makes of its answer.
    #[expect(clippy::disallowed_methods, reason = "curl needs a server")]
    fn exchanged(
        method: Method,
        path: &str,
        (body, to): (&Body<'_>, To<'_>),
        says: &[u8],
    ) -> io::Result<(Vec<String>, Vec<u8>, Answer)> {
        let token = Token::parse("a\"b\\n;c").ok_or_else(|| io::Error::other("no token"))?;
        let server = TcpListener::bind("127.0.0.1:0")?;
        let at = server.local_addr()?;
        let url = format!("http://{at}{path}");
        let says = says.to_vec();
        let served = thread::spawn(move || {
            let (mut stream, _) = server.accept()?;
            let mut read = BufReader::new(stream.try_clone()?);
            let (mut head, mut line) = (Vec::new(), String::new());
            while read.read_line(&mut line)? > 2 {
                head.push(line.trim_end().to_owned());
                line.clear();
            }
            let mut lengths = head
                .iter()
                .filter_map(|one| one.strip_prefix("Content-Length: "));
            let length = lengths.next().and_then(|text| text.parse().ok());
            let mut body = vec![0; length.unwrap_or_default()];
            read.read_exact(&mut body)?;
            stream.write_all(&says)?;
            Ok::<_, io::Error>((head, body))
        });
        let how = configuration(method, &url, &token, body, to);
        let answer = Own.curl(&how.replace("\"=https\"", "\"=http\""))?;
        // or the server waits without end for a curl that sent nothing
        drop(TcpStream::connect(at));
        let (head, body) = served.join().map_err(|_| io::Error::other("no server"))??;
        let token = "Authorization: Bearer a\"b\\n;c";
        let tokens = head.iter().filter(|one| *one == token).count();
        assert_eq!(tokens, 1, "{head:?}");
        Ok((head, body, answer))
    }

    fn arrived(method: Method, path: &str, body: &Body<'_>) -> io::Result<(Vec<String>, Vec<u8>)> {
        let says = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 3\r\n\r\nno\n";
        let (head, body, answer) = exchanged(method, path, (body, To::Here), says)?;
        assert_eq!(
            (answer.out.as_slice(), answer.err.as_str()),
            (&b"no\n\n403"[..], "")
        );
        Ok((head, body))
    }

    #[test]
    fn curl_sends_what_was_given_byte_for_byte() -> io::Result<()> {
        let path = "/v4/a?name={b}[1-2]&name=\"";
        let (head, body) = arrived(Method::Post, path, &Body::Json(ODD))?;
        assert_eq!(head.first(), Some(&format!("POST {path} HTTP/1.1")));
        let kind = "Content-Type: application/json";
        let kinds = head.iter().filter(|one| *one == kind).count();
        assert_eq!(kinds, 1, "{head:?}");
        assert_eq!(String::from_utf8_lossy(&body), ODD);
        Ok(())
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "curl reads the files itself")]
    fn curl_sends_an_upload_byte_for_byte_from_any_folder() -> io::Result<()> {
        let name = format!("ident \"upload\";type=a,b\\ {{é}} {}", process::id());
        let folder = env::temp_dir().join(name);
        fs::create_dir(&folder)?;
        let script = ODD.repeat(3).into_bytes();
        let wasm: Vec<u8> = (0..=u8::MAX).cycle().take(300_000).collect();
        let mut modules = Vec::new();
        for (name, media_type, bytes) in [
            ("entry.mjs", "application/javascript+module", &script),
            ("index_bg.wasm", "application/wasm", &wasm),
        ] {
            fs::write(folder.join(name), bytes)?;
            modules.push(Module {
                name: name.to_owned(),
                path: format!("{}/{name}", folder.display()),
                media_type,
            });
        }
        let form = Body::Form {
            metadata: ODD,
            modules: &modules,
        };
        let sent = arrived(Method::Put, "/v4/a", &form);
        fs::remove_dir_all(&folder)?;
        let (head, body) = sent?;
        assert_eq!(head.first().map(String::as_str), Some("PUT /v4/a HTTP/1.1"));
        let boundary = head
            .iter()
            .find_map(|one| one.strip_prefix("Content-Type: multipart/form-data; boundary="))
            .ok_or_else(|| io::Error::other(format!("{head:?}")))?;
        let mut want = Vec::new();
        let file = |name: &str, kind: &str| {
            format!("; name=\"{name}\"; filename=\"{name}\"\r\nContent-Type: {kind}")
        };
        for (head, bytes) in [
            ("; name=\"metadata\"".to_owned(), ODD.as_bytes()),
            (
                file("entry.mjs", "application/javascript+module"),
                script.as_slice(),
            ),
            (file("index_bg.wasm", "application/wasm"), &wasm),
        ] {
            let head = format!("--{boundary}\r\nContent-Disposition: form-data{head}\r\n\r\n");
            want.extend([head.as_bytes(), bytes, b"\r\n"].concat());
        }
        want.extend(format!("--{boundary}--\r\n").into_bytes());
        assert_eq!(body.len(), want.len());
        assert!(body == want, "{}", String::from_utf8_lossy(&body));
        Ok(())
    }

    #[test]
    #[expect(clippy::disallowed_methods, reason = "curl has the files itself")]
    fn an_object_goes_from_a_file_and_into_one_byte_for_byte() -> io::Result<()> {
        let name = format!("ident object \";#1 {{a,b}}[1-2] é {}", process::id());
        let folder = env::temp_dir().join(name);
        fs::create_dir(&folder)?;
        let object: Vec<u8> = (0..=u8::MAX).cycle().take(3_000_000).collect();
        let path = format!("{}/object", folder.display());
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
            object.len()
        );
        let whole = [head.as_bytes(), &object].concat();
        let cut = &whole[..whole.len() - 1];
        let all = || {
            fs::write(&path, &object)?;
            let body = (&Body::File(&path), To::Here);
            let sent = exchanged(Method::Put, "/v4/a/b.age", body, head.as_bytes())?;
            let mut got = Vec::new();
            for says in [whole.as_slice(), cut] {
                fs::write(&path, "")?;
                let to = (&Body::None, To::File(&path));
                let (_, _, answer) = exchanged(Method::Get, "/v4/a", to, says)?;
                got.push((answer, fs::read(&path)?));
            }
            Ok::<_, io::Error>((sent, got))
        };
        let done = all();
        fs::remove_dir_all(&folder)?;
        let ((head, body, _), got) = done?;
        let first = head.first().map(String::as_str);
        assert_eq!(first, Some("PUT /v4/a/b.age HTTP/1.1"));
        let kind = "Content-Type: application/octet-stream";
        assert!(head.iter().any(|one| one == kind), "{head:?}");
        assert!(body == object, "{} bytes", body.len());
        let [(answer, held), (short, _)] = got.as_slice() else {
            return Err(io::Error::other("not two"));
        };
        assert!(answer.ok && answer.out == b"\n200");
        assert!(*held == object, "{} bytes", held.len());
        assert!(!short.ok && short.out == b"\n200");
        Ok(())
    }
}
