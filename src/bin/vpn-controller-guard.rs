#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    vpn_egress_guard::entry("vpn-controller-guard", vpn_egress_guard::enforcement::guard)
}
