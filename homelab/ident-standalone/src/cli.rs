use std::error::Error;
use std::fs;
use std::io::{self, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;

use ident_accounts::ServiceName;
use ident_host::{Address, Bundle, OwnOrigin};
use ident_oidc_provider::IssuerUrl;
use ident_webauthn_rp::RpId;

use crate::host::{Config, Standalone};
use crate::server::{now, serve, serve_tls};

const USAGE: &str = "usage: ident-standalone --data <dir> [--bind <addr>] [--issuer <url>] [--rp <domain>] [--origin <url>] [--pages <dir>] [--service-name <name>] [--backdate-initial-keys] [--tls-cert <path> --tls-key <path>]";

struct Args {
    data_dir: PathBuf,
    bind: String,
    issuer: String,
    rp: String,
    origin: Option<String>,
    pages: Option<PathBuf>,
    service_name: String,
    backdate_initial_keys: bool,
    tls_cert: Option<PathBuf>,
    tls_key: Option<PathBuf>,
}

fn parse_args(args: impl IntoIterator<Item = String>) -> Result<Args, String> {
    let mut iter = args.into_iter();
    let mut data_dir = None;
    let mut bind = String::from("127.0.0.1:8080");
    let mut issuer = String::from("https://id.example");
    let mut rp = String::from("id.example");
    let mut origin = None;
    let mut pages = None;
    let mut service_name = String::from("Ident standalone");
    let mut backdate_initial_keys = false;
    let mut tls_cert = None;
    let mut tls_key = None;

    while let Some(flag) = iter.next() {
        let mut need_value = || {
            iter.next()
                .ok_or_else(|| format!("missing value for {flag}"))
        };
        match flag.as_str() {
            "--data" => data_dir = Some(PathBuf::from(need_value()?)),
            "--bind" => bind = need_value()?,
            "--issuer" => issuer = need_value()?,
            "--rp" => rp = need_value()?,
            "--origin" => origin = Some(need_value()?),
            "--pages" => pages = Some(PathBuf::from(need_value()?)),
            "--service-name" => service_name = need_value()?,
            "--backdate-initial-keys" => backdate_initial_keys = true,
            "--tls-cert" => tls_cert = Some(PathBuf::from(need_value()?)),
            "--tls-key" => tls_key = Some(PathBuf::from(need_value()?)),
            _ => return Err(format!("unknown argument: {flag}")),
        }
    }

    if tls_cert.is_some() != tls_key.is_some() {
        return Err(String::from(
            "--tls-cert and --tls-key must be set together",
        ));
    }

    let data_dir = data_dir.ok_or_else(|| String::from("--data is required"))?;
    Ok(Args {
        data_dir,
        bind,
        issuer,
        rp,
        origin,
        pages,
        service_name,
        backdate_initial_keys,
        tls_cert,
        tls_key,
    })
}

#[expect(
    clippy::disallowed_methods,
    reason = "this binary is a shell: it is where UI bundle files are read"
)]
fn read_asset(dir: &Path, name: &str) -> io::Result<Vec<u8>> {
    fs::read(dir.join(name))
}

fn load_bundle(built: Option<&Path>) -> Result<Bundle, Box<dyn Error>> {
    let read = |name: &str| built.and_then(|dir| read_asset(dir, name).ok());
    let manifest = match built {
        None => b"[]".to_vec(),
        Some(dir) => {
            read("manifest.json").ok_or_else(|| format!("{}: no manifest.json", dir.display()))?
        }
    };
    Ok(Bundle::read(&manifest, read).map_err(|e| format!("the pages: {e:?}"))?)
}

fn build_address(args: &Args) -> Result<Address, Box<dyn Error>> {
    let issuer = IssuerUrl::parse(&args.issuer)?;
    match &args.origin {
        Some(own) => {
            let own = OwnOrigin::parse(own).map_err(|e| format!("{e:?}"))?;
            Address::on_this_machine(issuer, own)
                .map_err(|e| format!("address mismatch: {e:?}").into())
        }
        None => {
            let own = OwnOrigin::parse(&args.issuer).map_err(|e| format!("{e:?}"))?;
            let rp = RpId::parse(&args.rp)?;
            Address::new(issuer, own, rp).map_err(|e| format!("address mismatch: {e:?}").into())
        }
    }
}

#[expect(
    clippy::disallowed_methods,
    reason = "this binary is a shell: it is where the listening socket is bound"
)]
fn run_inner(args: Args) -> Result<(), Box<dyn Error>> {
    let address = build_address(&args)?;
    let pages = load_bundle(args.pages.as_deref())?;
    let service_name = ServiceName::parse(&args.service_name)?;
    let config = Config {
        data_dir: args.data_dir,
        address,
        service_name,
        pages,
        backdate_initial_keys: args.backdate_initial_keys,
    };
    let (host, setup) = Standalone::open(config, now())?;
    let listener = TcpListener::bind(&args.bind)?;
    let local = listener.local_addr()?;
    let mut out = io::stdout();
    if let Some(token) = setup {
        writeln!(out, "setup token: {}", token.display())?;
    }
    if let (Some(cert), Some(key)) = (args.tls_cert.as_deref(), args.tls_key.as_deref()) {
        let tls = ident_tls::server_config_from_pem_files(cert, key)?;
        writeln!(out, "ident-standalone listening on https://{local}")?;
        out.flush()?;
        serve_tls(&listener, tls, &Mutex::new(host), &Mutex::new(io::stderr()))?;
    } else {
        writeln!(out, "ident-standalone listening on {local}")?;
        out.flush()?;
        serve(&listener, &Mutex::new(host), &Mutex::new(io::stderr()))?;
    }
    Ok(())
}

pub fn run(args: impl IntoIterator<Item = String>) -> ExitCode {
    let parsed = match parse_args(args) {
        Ok(parsed) => parsed,
        Err(msg) => {
            let _ = writeln!(io::stderr(), "{msg}\n{USAGE}");
            return ExitCode::from(2);
        }
    };
    match run_inner(parsed) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(io::stderr(), "ident-standalone: {e}");
            ExitCode::FAILURE
        }
    }
}
