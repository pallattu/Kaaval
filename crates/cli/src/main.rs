//! Offline entry point for the NetKaaval workspace.
use std::process::ExitCode;

const HELP: &str = "NetKaaval | Local network controls
Usage: netkaaval [--help | --version]

Development scaffold. No network services are started.";

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match (args.next(), args.next()) {
        (None, None) => println!("{HELP}"),
        (Some(flag), None) if flag == "--help" || flag == "-h" => println!("{HELP}"),
        (Some(flag), None) if flag == "--version" || flag == "-V" => {
            println!("netkaaval {}", env!("CARGO_PKG_VERSION"));
        }
        _ => {
            eprintln!("Unsupported arguments. Run netkaaval --help.");
            return ExitCode::from(2);
        }
    }
    ExitCode::SUCCESS
}
