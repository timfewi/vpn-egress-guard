#![forbid(unsafe_code)]

fn main() -> std::process::ExitCode {
    vpn_egress_guard::entry("vpn-controllerd", |args| {
        if args == ["--network-worker"] {
            vpn_egress_guard::writer_service::worker()
        } else if args.is_empty() {
            vpn_egress_guard::daemon::run()
        } else {
            Err("unavailable")
        }
    })
}
