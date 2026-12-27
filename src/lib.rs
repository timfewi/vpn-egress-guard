#![forbid(unsafe_code)]

pub mod files;
pub mod lease;
pub mod machine;
pub mod profile;
pub mod tls;

use std::process::ExitCode;

/// Handle informational requests before touching any runtime resource.
pub fn entry(name: &str, run: fn(&[String]) -> Result<(), &'static str>) -> ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string())
        .collect();
    let result = match args {
        Ok(args) if args == ["--version"] => {
            println!("{name} {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        Ok(args) => run(&args),
        Err(_) => Err("invalid arguments"),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{name}: {reason}");
            ExitCode::FAILURE
        }
    }
}
