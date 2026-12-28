#![forbid(unsafe_code)]

pub mod client;
pub mod controller;
pub mod domain;
pub mod enforcement;
pub mod platform;
pub mod protocol;
pub mod provider;

/// Handle informational requests before touching any runtime resource.
pub fn entry(name: &str, run: fn(&[String]) -> Result<(), &'static str>) -> std::process::ExitCode {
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
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(reason) => {
            eprintln!("{name}: {reason}");
            std::process::ExitCode::FAILURE
        }
    }
}
