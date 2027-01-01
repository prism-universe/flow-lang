//! Flow CLI entry point (zero external dependencies by default, deny-by-default sandbox).

mod cli;

use std::process::ExitCode;

fn main() -> ExitCode {
    cli::run()
}
