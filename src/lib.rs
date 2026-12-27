#![forbid(unsafe_code)]

pub mod address;
pub mod catalog;
pub mod cli;
pub mod control;
pub mod daemon;
pub mod files;
pub mod lease;
pub mod local;
pub mod machine;
pub mod nft;
pub mod policy;
pub mod probe;
mod process;
pub mod profile;
pub mod provider;
pub mod render;
pub mod routes;
pub mod status;
mod strict;
pub mod tls;
pub mod watch;
pub mod wire;
pub mod worker;
pub mod writer_service;

use std::process::ExitCode;

/// A serde struct can also decode a positional sequence. Wire objects cannot.
pub(crate) fn object<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, &'static str> {
    serde_json::from_slice::<strict::Object<T>>(bytes)
        .map(|o| o.0)
        .map_err(|_| "invalid object")
}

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
