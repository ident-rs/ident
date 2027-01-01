use http::header::{CONTENT_TYPE, COOKIE, ORIGIN};
use http::{Request, Response};
use ident_accounts::{Core, SetupToken};
use ident_host::{Deployment, Shell, serve};

use super::{Mem, address, block_on, ok, pages, provider, undressed};

pub(crate) const OWN: &str = "https://example.org";
pub(crate) const JSON: &str = "application/json";
pub(crate) const SETUP: &str = "/api/v1/setup";

pub(crate) fn body_of(token: &SetupToken, name: &str) -> String {
    format!(
        r#"{{"token":"{}","username":"{name}","email":"{name}@example.org","name":"Ada"}}"#,
        token.display()
    )
}

pub(crate) fn post(
    path: &str,
    body: &[u8],
    cookies: &[String],
) -> Result<Request<Vec<u8>>, String> {
    sent("POST", path, &[OWN], &[JSON], body, cookies)
}

pub(crate) fn sent(
    method: &str,
    path: &str,
    origins: &[&str],
    types: &[&str],
    body: &[u8],
    cookies: &[String],
) -> Result<Request<Vec<u8>>, String> {
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("{OWN}{path}"));
    for line in origins {
        builder = builder.header(ORIGIN, *line);
    }
    for line in types {
        builder = builder.header(CONTENT_TYPE, *line);
    }
    for line in cookies {
        builder = builder.header(COOKIE, line.as_str());
    }
    ok(builder.body(body.to_vec()))
}

pub(crate) fn dressed(
    mem: &impl Shell,
    core: &Core,
    request: Request<Vec<u8>>,
) -> Result<Response<Vec<u8>>, String> {
    let deployment = Deployment::new(address(OWN)?, provider()?.lifetimes(), pages::bundle()?);
    block_on(serve(mem, core, &deployment, request))
}

pub(crate) fn served(
    mem: &Mem,
    core: &Core,
    request: Request<Vec<u8>>,
) -> Result<Response<Vec<u8>>, String> {
    undressed(dressed(mem, core, request)?)
}

pub(crate) fn setup_of(
    mem: &Mem,
    core: &Core,
    token: &SetupToken,
) -> Result<Response<Vec<u8>>, String> {
    served(
        mem,
        core,
        post(SETUP, body_of(token, "ada").as_bytes(), &[])?,
    )
}
