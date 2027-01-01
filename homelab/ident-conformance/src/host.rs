use std::error::Error;
use std::net::SocketAddr;

use http::{Request, Response, StatusCode, Uri};
use ident_base::UnixTime;
use ident_host::{API_PREFIX, Route};
use serde::Deserialize;

use crate::cli::Args;
use crate::client::Browser;
use crate::demo::{enrol, founder, join};
use crate::device::Authenticator;
use crate::entropy::source;
use crate::server::{Answers, bare};

const PASSKEY: &str = "/driver/passkey";

#[derive(Deserialize)]
struct Asked {
    username: String,
    challenge: String,
}

pub(crate) struct Driver {
    username: String,
    device: Authenticator,
}

impl Driver {
    fn assertion(&mut self, body: &[u8]) -> Response<Vec<u8>> {
        match serde_json::from_slice::<Asked>(body) {
            Err(_) => bare(StatusCode::BAD_REQUEST),
            Ok(asked) if asked.username != self.username => bare(StatusCode::UNAUTHORIZED),
            Ok(asked) => match self.device.get(&asked.challenge) {
                Ok(response) => Response::new(response.into_bytes()),
                Err(_) => bare(StatusCode::BAD_REQUEST),
            },
        }
    }
}

impl Answers for Driver {
    fn handle(&mut self, request: &Request<Vec<u8>>, _: UnixTime) -> Response<Vec<u8>> {
        if request.uri().path() == PASSKEY {
            self.assertion(request.body())
        } else {
            bare(StatusCode::NOT_FOUND)
        }
    }
}

fn domain(issuer: &str) -> Result<String, Box<dyn Error>> {
    let issuer: Uri = issuer.parse()?;
    Ok(issuer.host().ok_or("the issuer has no host")?.to_owned())
}

fn found(
    at: SocketAddr,
    issuer: &str,
    setup: &str,
    username: &str,
    device: &mut Authenticator,
) -> Result<(), Box<dyn Error>> {
    let mut browser = Browser::new(at, issuer);
    browser.post(
        &format!("{API_PREFIX}{}", Route::Setup.path()),
        &founder(setup, username, &domain(issuer)?),
    )?;
    let enrolled = enrol(&mut browser, device)?;
    join(&mut browser, device, &enrolled.account)
}

#[expect(
    clippy::disallowed_methods,
    reason = "this binary is a shell: it is where files are read"
)]
pub(crate) fn driver(args: &Args) -> Result<Driver, Box<dyn Error>> {
    let setup = std::fs::read_to_string(&args.setup)?;
    let mut device = Authenticator::new(&domain(&args.issuer)?, &args.issuer, &mut source());
    let (at, username) = (args.at.parse()?, &args.username);
    found(at, &args.issuer, setup.trim(), username, &mut device)?;
    Ok(Driver {
        username: username.clone(),
        device,
    })
}
