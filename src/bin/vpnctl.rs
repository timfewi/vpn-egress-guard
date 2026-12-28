#![forbid(unsafe_code)]
fn main() -> std::process::ExitCode {
    vpn_egress_guard::entry("vpnctl", vpn_egress_guard::client::run)
}
