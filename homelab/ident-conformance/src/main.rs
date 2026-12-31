use std::process::ExitCode;

fn main() -> ExitCode {
    ident_conformance::run(std::env::args().skip(1))
}
