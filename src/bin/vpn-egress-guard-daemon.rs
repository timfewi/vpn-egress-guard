#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    vpn_egress_guard::entry("vpn-egress-guard-daemon", |args| {
        if args == ["--network-worker"] {
            vpn_egress_guard::enforcement::worker()
        } else if args.is_empty() {
            vpn_egress_guard::controller::run()
        } else {
            Err("unavailable")
        }
    })
}
