use vpn_egress_guard::{
    domain::policy::{CONTROLLER, OBSERVER, OPERATOR, WORKER},
    protocol::control::{Operation, Role, authorize},
};

const BASE: &str = include_str!("../systemd/vpn-egress-guard-base.service");
const GUARD: &str = include_str!("../systemd/vpn-egress-guard-init.service");
const WORK: &str = include_str!("../systemd/vpn-egress-guard-worker.service");
const DAEMON: &str = include_str!("../systemd/vpn-egress-guard.service");
const SOCKET: &str = include_str!("../systemd/vpn-egress-guard.socket");
fn directive<'a>(unit: &'a str, key: &str) -> &'a str {
    let mut matched = unit
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(k, _)| *k == key);
    let value = matched.next().unwrap().1;
    assert!(matched.next().is_none());
    value
}
fn includes(unit: &str, key: &str, value: &str) -> bool {
    directive(unit, key).split_whitespace().any(|v| v == value)
}

#[test]
fn no_guard_no_network_and_never_grant_on_boot() {
    for unit in [BASE, GUARD] {
        assert_eq!(directive(unit, "DefaultDependencies"), "no");
        assert_eq!(directive(unit, "Type"), "oneshot");
        assert!(includes(unit, "Before", "network-pre.target"));
        assert_eq!(
            directive(unit, "ExecStop"),
            "/run/current-system/sw/bin/vpn-egress-guard-init close"
        );
    }
    for unit in [BASE, GUARD] {
        // Dependents keep waiting during a retry, and boot ends without a
        // network after the last one.
        assert_eq!(directive(unit, "Restart"), "on-failure");
        assert_eq!(directive(unit, "RestartMode"), "direct");
        // The interval must outlast five attempts that use up every timeout of
        // a preflight, a start and both stop signals. Otherwise they never end.
        let seconds = |name| directive(unit, name).parse::<u32>().unwrap();
        let slowest = 2 * seconds("TimeoutStartSec") + 2 * seconds("TimeoutStopSec");
        assert_eq!(seconds("StartLimitBurst"), 5);
        assert!(seconds("StartLimitIntervalSec") > 5 * (slowest + seconds("RestartSec")));
    }
    assert!(includes(BASE, "After", "systemd-modules-load.service"));
    assert_eq!(directive(BASE, "ExecStart"), directive(BASE, "ExecStop"));
    assert!(!BASE.contains("Credential"));
    assert!(directive(GUARD, "ExecStart").ends_with("/vpn-egress-guard-init initialize"));
    assert!(includes(GUARD, "Requires", "vpn-egress-guard-base.service"));
    for unit in [
        include_str!("../systemd/tailscaled.service.d/egress.conf"),
        include_str!("../systemd/sshd.service.d/egress.conf"),
        include_str!("../systemd/systemd-networkd.service.d/egress.conf"),
        WORK,
        SOCKET,
        DAEMON,
    ] {
        assert!(includes(unit, "After", "vpn-egress-guard-init.service"));
        assert!(includes(unit, "Requires", "vpn-egress-guard-init.service"));
    }
}
#[test]
fn capability_and_socket_boundaries_do_not_overlap() {
    for unit in [WORK, DAEMON, BASE, GUARD] {
        assert_eq!(directive(unit, "NoNewPrivileges"), "yes");
        assert_eq!(directive(unit, "ProtectSystem"), "strict");
    }
    for unit in [WORK, BASE, GUARD] {
        assert_eq!(directive(unit, "CapabilityBoundingSet"), "CAP_NET_ADMIN");
        assert!(!directive(unit, "RestrictAddressFamilies").contains("AF_INET"));
    }
    assert_eq!(directive(DAEMON, "CapabilityBoundingSet"), "");
    assert_eq!(directive(DAEMON, "AmbientCapabilities"), "");
    assert!(includes(
        DAEMON,
        "BindsTo",
        "vpn-egress-guard-worker.service"
    ));
    assert!(includes(DAEMON, "After", "vpn-egress-guard-worker.service"));
    assert_ne!(directive(DAEMON, "User"), directive(WORK, "User"));
    assert_eq!(directive(WORK, "RuntimeDirectoryMode"), "0750");
    assert_eq!(directive(SOCKET, "SocketMode"), "0660");
    assert_eq!(directive(SOCKET, "SocketGroup"), "vpncontrol");
    assert_eq!(directive(DAEMON, "StateDirectoryMode"), "0700");
    // A name service daemon would send the verifier's lookups under its own UID.
    // The C library finds that daemon only through /var/run.
    assert_eq!(directive(DAEMON, "TemporaryFileSystem"), "/var:ro");
    assert_eq!(directive(DAEMON, "BindPaths"), "/var/lib/vpn-egress-guard");
}
#[test]
fn no_service_account_can_authorize_itself_as_an_operator() {
    for uid in [CONTROLLER, WORKER, 65534] {
        assert!(!authorize(Role::from_uid(uid), Operation::Status));
        assert!(!authorize(Role::from_uid(uid), Operation::Lock));
    }
    assert!(authorize(Role::from_uid(OBSERVER), Operation::Status));
    assert!(!authorize(Role::from_uid(OBSERVER), Operation::Lock));
    assert!(authorize(Role::from_uid(OPERATOR), Operation::Verify));
    assert!(!authorize(Role::from_uid(0), Operation::Direct));
}

#[test]
fn a_crashed_dependency_returns_without_stopping_the_controller() {
    let tunnel = include_str!("../systemd/tailscaled.service.d/egress.conf");
    for unit in [WORK, tunnel] {
        assert_eq!(directive(unit, "RestartMode"), "direct");
    }
    for unit in [WORK, DAEMON] {
        assert_eq!(directive(unit, "Restart"), "on-failure");
        assert_eq!(directive(unit, "StartLimitIntervalSec"), "0");
    }
}
