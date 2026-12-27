#![forbid(unsafe_code)]

use vpn_egress_guard::profile;

fn run(args: &[String]) -> Result<(), &'static str> {
    let args: Vec<_> = args.iter().map(String::as_str).collect();
    match args.as_slice() {
        ["profile", "validate", "--offline", path] => {
            profile::validate(path.as_ref())?;
            println!("valid");
            Ok(())
        }
        _ => Err("unavailable"),
    }
}

fn main() -> std::process::ExitCode {
    vpn_egress_guard::entry("vpnctl", run)
}
