use std::process::ExitCode;

fn main() -> ExitCode {
    ident_conformance::demo(std::env::args().skip(1))
}
