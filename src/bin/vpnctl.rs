#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    vpn_egress_guard::entry("vpnctl", |_| Err("unavailable"))
}
