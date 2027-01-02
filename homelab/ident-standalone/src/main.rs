use std::process::ExitCode;

fn main() -> ExitCode {
    ident_standalone::run(std::env::args().skip(1))
}
