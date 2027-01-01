use ident_host::{Bundle, BundleError};

use super::ok;

#[derive(Clone, Copy)]
pub(crate) struct Built {
    pub(crate) path: &'static str,
    pub(crate) file: &'static str,
    pub(crate) media: &'static str,
    pub(crate) sha256: &'static str,
    pub(crate) body: &'static [u8],
}

pub(crate) const HTML: &str = "text/html; charset=utf-8";
pub(crate) const CSS: &str = "text/css; charset=utf-8";
pub(crate) const JS: &str = "text/javascript; charset=utf-8";
pub(crate) const WOFF2: &str = "font/woff2";
pub(crate) const SVG: &str = "image/svg+xml";

pub(crate) const SETUP: Built = Built {
    path: "/setup",
    file: "pages/setup.html",
    media: HTML,
    sha256: "905db6c21273ff01dacb7044d6fb149e62a78a8f9581550b3ddfc3f06f107a87",
    body: b"<!doctype html><title>Set up</title>",
};
pub(crate) const LINK: Built = Built {
    path: "/link",
    file: "pages/link.html",
    media: HTML,
    sha256: "b4b4e4a16e1a60dd375670e17ef0e7557c568472672a032679dae586842b09ef",
    body: b"<!doctype html><title>Open the link</title>",
};
pub(crate) const LOGIN: Built = Built {
    path: "/login",
    file: "pages/login.html",
    media: HTML,
    sha256: "4850b4dac8814d2461f2ec3ce16a146b6b37b085e4b1b4bfa2c329671c84ca9c",
    body: b"<!doctype html><title>Sign in</title>",
};
pub(crate) const STYLE: Built = Built {
    path: "/ui/0123456789abcdef/base.css",
    file: "ui/0123456789abcdef/base.css",
    media: CSS,
    sha256: "a746c5fae9f9c946fd3013bac516fc90f1e563605da4756d2e21640eb64f17ae",
    body: b"p{color:red}",
};
pub(crate) const SCRIPT: Built = Built {
    path: "/ui/0123456789abcdef/login.js",
    file: "ui/0123456789abcdef/login.js",
    media: JS,
    sha256: "683314ed22112e8dea8095c8c6173afa2c61279f5fe07968ebe0e21fff16871d",
    body: b"export const a = 1;",
};
pub(crate) const FONT: Built = Built {
    path: "/ui/0123456789abcdef/geist.woff2",
    file: "ui/0123456789abcdef/geist.woff2",
    media: WOFF2,
    sha256: "933f5ba6074d08b0845fdd40c7db75309a9145d6f8c021a88d72428040ce64bd",
    body: b"wOF2\0\x01\0\0\xff\xfe",
};

pub(crate) const ICON: Built = Built {
    path: "/ui/0123456789abcdef/icon.svg",
    file: "ui/0123456789abcdef/icon.svg",
    media: SVG,
    sha256: "900fbe934249ad120004bd24adf66aad8817d89586273c0cc50e187bddebb601",
    body: b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>",
};

pub(crate) const PAGES: [Built; 3] = [SETUP, LINK, LOGIN];
pub(crate) const ASSETS: [Built; 4] = [STYLE, SCRIPT, FONT, ICON];

pub(crate) fn files() -> Vec<Built> {
    PAGES.into_iter().chain(ASSETS).collect()
}

pub(crate) fn manifest(files: &[Built]) -> String {
    let entries: Vec<String> = files
        .iter()
        .map(|built| {
            format!(
                r#"{{"path":"{}","file":"{}","type":"{}","sha256":"{}"}}"#,
                built.path, built.file, built.media, built.sha256
            )
        })
        .collect();
    format!("[{}]", entries.join(","))
}

pub(crate) fn bytes(name: &str) -> Option<Vec<u8>> {
    files()
        .into_iter()
        .find(|built| built.file == name)
        .map(|built| built.body.to_vec())
}

pub(crate) fn read(manifest: &str) -> Result<Bundle, BundleError> {
    Bundle::read(manifest.as_bytes(), bytes)
}

pub(crate) fn bundle() -> Result<Bundle, String> {
    ok(read(&manifest(&files())))
}

/// With a stylesheet of some pages only, which comes before that of all.
pub(crate) fn two_styles() -> Result<Bundle, String> {
    let other = Built {
        path: "/ui/0000000000000000/screens.css",
        file: "ui/0000000000000000/screens.css",
        ..STYLE
    };
    let read = |name: &str| bytes(if name == other.file { STYLE.file } else { name });
    let all: Vec<Built> = files().into_iter().chain([other]).collect();
    ok(Bundle::read(manifest(&all).as_bytes(), read))
}

pub(crate) fn none() -> Result<Bundle, String> {
    ok(read("[]"))
}

pub(crate) fn device() -> Result<Bundle, String> {
    let page = Built {
        path: "/device",
        file: "pages/device.html",
        media: HTML,
        sha256: "75b8ef6a15c5883cb17f4e3ed69ee6a3e2fd626ea5ad442d2ae72a79e0d0a067",
        body: b"<!doctype html><title>Add a device</title>",
    };
    let bytes = |_: &str| Some(page.body.to_vec());
    ok(Bundle::read(manifest(&[page]).as_bytes(), bytes))
}
