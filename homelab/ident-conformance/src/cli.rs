use std::error::Error;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Mutex;

use crate::host::driver;
use crate::server::serve;

const USAGE: &str =
    "usage: oidf-host --issuer URL --at ADDR --listen ADDR --username NAME --setup PATH";

pub(crate) struct Args {
    pub(crate) issuer: String,
    pub(crate) at: String,
    pub(crate) listen: String,
    pub(crate) username: String,
    pub(crate) setup: PathBuf,
}

fn parse(mut args: impl Iterator<Item = String>) -> Result<Args, String> {
    let names = ["--issuer", "--at", "--listen", "--username", "--setup"];
    let mut given = [const { None }; 5];
    while let Some(flag) = args.next() {
        let slot = names
            .iter()
            .zip(&mut given)
            .find(|(name, _)| **name == flag);
        let (_, slot) = slot.ok_or_else(|| format!("unknown flag {flag}"))?;
        *slot = args.next();
    }
    let [
        Some(issuer),
        Some(at),
        Some(listen),
        Some(username),
        Some(setup),
    ] = given
    else {
        return Err("a flag or its value is missing".to_owned());
    };
    Ok(Args {
        issuer,
        at,
        listen,
        username,
        setup: setup.into(),
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "this binary is a shell: it is where sockets are opened"
)]
fn drive(args: &Args) -> Result<(), Box<dyn Error>> {
    let driver = driver(args)?;
    let listener = TcpListener::bind(&args.listen)?;
    Ok(serve(
        &listener,
        &Mutex::new(driver),
        &Mutex::new(io::stderr()),
    )?)
}

pub fn run(args: impl IntoIterator<Item = String>) -> ExitCode {
    let args = match parse(args.into_iter()) {
        Ok(args) => args,
        Err(e) => {
            let _ = writeln!(io::stderr(), "oidf-host: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match drive(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "oidf-host: {e}");
            ExitCode::FAILURE
        }
    }
}
