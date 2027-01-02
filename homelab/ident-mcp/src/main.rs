use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

use ident_mcp::{Config, McpServer, run_stdio};

fn parse_config_path() -> Result<PathBuf, String> {
    let mut args = std::env::args().skip(1);
    match (args.next(), args.next()) {
        (Some(flag), Some(path)) if flag == "--config" => Ok(PathBuf::from(path)),
        _ => Err("usage: ident-mcp --config <path-to-config.json>".to_owned()),
    }
}

fn main() -> ExitCode {
    let path = match parse_config_path() {
        Ok(p) => p,
        Err(msg) => {
            let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("{msg}\n"));
            return ExitCode::FAILURE;
        }
    };
    let config = match Config::load(&path) {
        Ok(c) => c,
        Err(err) => {
            let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("ident-mcp: {err}\n"));
            return ExitCode::FAILURE;
        }
    };
    let server = McpServer::new(config);
    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(err) = run_stdio(&server, stdin.lock(), stdout.lock()) {
        let _ = io::Write::write_fmt(&mut io::stderr(), format_args!("ident-mcp: {err}\n"));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
