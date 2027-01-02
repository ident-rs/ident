use std::process::ExitCode;

fn main() -> ExitCode {
    ident_directory::cli::run(std::env::args().skip(1))
}
