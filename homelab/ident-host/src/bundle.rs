use std::collections::BTreeMap;
use std::fmt;

use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use ident_accounts::ServiceName;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

use crate::client::Members;
use crate::{Page, Target};

const HASH: usize = 16;

const RELOAD: &[u8] =
    b"if(performance.getEntriesByType('navigation')[0]?.type!=='reload')location.reload();";

const ROOT: &str = r#"<html lang="en">"#;
const SERVICE: &str = "<strong data-service>this service</strong>";
const HERE: &str = "this service";

#[non_exhaustive]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BundleError {
    Manifest,
    Path,
    Type,
    File,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Page,
    Style,
    Script,
    Font,
    Icon,
}

impl Kind {
    const fn media(self) -> &'static str {
        match self {
            Self::Page => "text/html; charset=utf-8",
            Self::Style => "text/css; charset=utf-8",
            Self::Script => "text/javascript; charset=utf-8",
            Self::Font => "font/woff2",
            Self::Icon => "image/svg+xml",
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    let digit = |nibble: u8| char::from_digit(u32::from(nibble), 16);
    bytes
        .iter()
        .flat_map(|byte| [digit(byte >> 4), digit(byte & 0x0f)])
        .flatten()
        .collect()
}

fn is_hash(text: &str) -> bool {
    text.len() == HASH
        && text
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_name(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_lowercase())
        && text
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

fn kind(path: &str) -> Option<Kind> {
    match Target::resolve(&Method::GET, path) {
        Target::Page(Page::Health | Page::Backup) => return None,
        Target::Page(_) => return Some(Kind::Page),
        _ => {}
    }
    let (hash, file) = path.strip_prefix("/ui/")?.split_once('/')?;
    let (name, ending) = file.split_once('.')?;
    let kind = match ending {
        "css" => Kind::Style,
        "js" => Kind::Script,
        "woff2" => Kind::Font,
        "svg" => Kind::Icon,
        _ => return None,
    };
    (is_hash(hash) && is_name(name)).then_some(kind)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    path: String,
    file: String,
    #[serde(rename = "type")]
    media: String,
    sha256: String,
}

#[derive(Clone)]
pub(crate) struct File {
    kind: Kind,
    bytes: Vec<u8>,
}

impl File {
    pub(crate) fn answer(&self) -> Response<Vec<u8>> {
        let mut response = Response::new(self.bytes.clone());
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(self.kind.media()));
        response
    }
}

#[derive(Clone)]
pub struct Bundle {
    files: BTreeMap<String, File>,
    service: String,
}

impl Bundle {
    pub fn read(
        manifest: &[u8],
        mut file: impl FnMut(&str) -> Option<Vec<u8>>,
    ) -> Result<Self, BundleError> {
        let entries: Vec<Members<Entry>> =
            serde_json::from_slice(manifest).map_err(|_| BundleError::Manifest)?;
        let mut files = BTreeMap::new();
        for Members(entry) in entries {
            let kind = kind(&entry.path).ok_or(BundleError::Path)?;
            if files.contains_key(&entry.path) {
                return Err(BundleError::Path);
            }
            if entry.media != kind.media() {
                return Err(BundleError::Type);
            }
            let bytes = file(&entry.file).ok_or(BundleError::File)?;
            if hex(&Sha256::digest(&bytes)) != entry.sha256 {
                return Err(BundleError::File);
            }
            files.insert(entry.path, File { kind, bytes });
        }
        Ok(Self {
            files,
            service: HERE.to_owned(),
        })
    }

    pub fn named(mut self, service: &ServiceName, passwords: bool, mails: bool) -> Self {
        let mut name = String::new();
        for letter in service.as_str().chars() {
            match letter {
                '&' => name.push_str("&amp;"),
                '<' => name.push_str("&lt;"),
                '>' => name.push_str("&gt;"),
                _ => name.push(letter),
            }
        }
        self.service = format!("<strong>{name}</strong>");
        let name = format!("<strong data-service>{name}</strong>");
        let root = format!(
            r#"<html lang="en"{}{}>"#,
            if passwords { " data-passwords" } else { "" },
            if mails { " data-mails" } else { "" }
        );
        for file in self.files.values_mut() {
            if let (Kind::Page, Ok(text)) = (file.kind, str::from_utf8(&file.bytes)) {
                let text = text.replacen(ROOT, &root, 1).replace(SERVICE, &name);
                file.bytes = text.into_bytes();
            }
        }
        self
    }

    pub(crate) fn file(&self, path: &str) -> Option<&File> {
        self.files.get(path)
    }

    pub(crate) fn saying(&self, title: &str, words: &[&str]) -> Vec<u8> {
        let link = |rel: &str, name: &str| {
            let found = self.files.keys().find(|path| path.ends_with(name));
            found.map_or_else(String::new, |path| {
                format!(r#"<link rel="{rel}" href="{path}">"#)
            })
        };
        let (icon, style) = (link("icon", "/icon.svg"), link("stylesheet", "/base.css"));
        let words: Vec<String> = words
            .iter()
            .map(|word| format!("<p>{}</p>", word.replace(HERE, &self.service)))
            .collect();
        let words = words.concat();
        format!(
            r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="color-scheme" content="light dark"><title>{title}</title>{icon}{style}</head><body><main><h1>{title}</h1>{words}<p><a href="/">Go to your services</a></p></main></body></html>"#
        )
        .into_bytes()
    }

    pub(crate) fn nowhere(&self, request: &Request<Vec<u8>>) -> Option<Response<Vec<u8>>> {
        let accept = request.headers().get(ACCEPT)?.to_str().ok()?;
        (request.method() == Method::GET && accept.contains("text/html")).then(|| {
            let bytes = self.saying("No such page", &["There is no such page at this service."]);
            let kind = Kind::Page;
            let mut response = File { kind, bytes }.answer();
            *response.status_mut() = StatusCode::NOT_FOUND;
            response
        })
    }
}

pub(crate) fn stale(method: &Method, path: &str) -> Option<Response<Vec<u8>>> {
    (method == Method::GET && kind(path) == Some(Kind::Script)).then(|| {
        let bytes = RELOAD.to_vec();
        let kind = Kind::Script;
        File { kind, bytes }.answer()
    })
}

impl fmt::Debug for Bundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.files.keys()).finish()
    }
}

#[cfg(test)]
mod tests {
    use super::{Kind, kind};

    #[test]
    fn only_a_page_or_a_hashed_asset_has_a_kind() {
        for page in [
            "/",
            "/setup",
            "/link",
            "/login",
            "/consent",
            "/recover",
            "/device",
            "/account",
            "/admin",
            "/groups",
            "/services",
            "/applications",
            "/history",
        ] {
            assert_eq!(kind(page), Some(Kind::Page), "{page}");
        }
        for (path, want) in [
            ("/ui/0123456789abcdef/base.css", Kind::Style),
            ("/ui/0123456789abcdef/login.js", Kind::Script),
            ("/ui/ffffffffffffffff/a-1.js", Kind::Script),
            ("/ui/0123456789abcdef/a-1.woff2", Kind::Font),
            ("/ui/0123456789abcdef/icon.svg", Kind::Icon),
        ] {
            assert_eq!(kind(path), Some(want), "{path}");
        }
        for path in [
            "",
            "//",
            "/health",
            "/health/backup",
            "/nope",
            "/login/",
            "/login/resume",
            "/api/v1/account",
            "/ui/",
            "/ui/x.css",
            "/ui/0123456789abcdef",
            "/ui/0123456789abcdef/",
            "/ui/0123456789abcde/base.css",
            "/ui/0123456789abcdef0/base.css",
            "/ui/0123456789ABCDEF/base.css",
            "/ui/0123456789abcdeg/base.css",
            "/ui/0123456789abcdef/A.css",
            "/ui/0123456789abcdef/bAse.css",
            "/ui/0123456789abcdef/0a.css",
            "/ui/0123456789abcdef/-a.css",
            "/ui/0123456789abcdef/.css",
            "/ui/0123456789abcdef/../base.css",
            "/ui/0123456789abcdef/a..css",
            "/ui/0123456789abcdef/a/b.css",
            "/ui/0123456789abcdef/base.txt",
            "/ui/0123456789abcdef/a.woff",
            "/ui/0123456789abcdef/base.CSS",
            "/ui/0123456789abcdef/base.css.js",
            "/ui/0123456789abcdef/base",
            "ui/0123456789abcdef/base.css",
        ] {
            assert_eq!(kind(path), None, "{path}");
        }
    }
}
