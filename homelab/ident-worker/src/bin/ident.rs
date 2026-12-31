use std::process::ExitCode;

fn main() -> ExitCode {
    ident_worker::command(std::env::args().skip(1))
}
