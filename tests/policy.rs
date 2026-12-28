use vpn_egress_guard::{
    domain::policy::{CONTROLLER, OBSERVER, OPERATOR, WORKER},
    protocol::control::{Operation, Role, authorize},
};

const BASE: &str = include_str!("../systemd/vpn-controller-base.service");
const GUARD: &str = include_str!("../systemd/vpn-controller-guard.service");
const WORK: &str = include_str!("../systemd/vpn-controller-worker.service");
const DAEMON: &str = include_str!("../systemd/vpn-controller.service");
const SOCKET: &str = include_str!("../systemd/vpn-controller.socket");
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
            "/run/current-system/sw/bin/vpn-controller-guard close"
        );
    }
    assert_eq!(directive(BASE, "ExecStart"), directive(BASE, "ExecStop"));
    assert!(!BASE.contains("Credential"));
    assert!(directive(GUARD, "ExecStart").ends_with("guard initialize"));
    assert!(includes(GUARD, "Requires", "vpn-controller-base.service"));
    for unit in [
        include_str!("../systemd/tailscaled.service.d/egress.conf"),
        include_str!("../systemd/sshd.service.d/egress.conf"),
        include_str!("../systemd/systemd-networkd.service.d/egress.conf"),
        WORK,
        SOCKET,
        DAEMON,
    ] {
        assert!(includes(unit, "After", "vpn-controller-guard.service"));
        assert!(includes(unit, "Requires", "vpn-controller-guard.service"));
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
    assert!(includes(DAEMON, "BindsTo", "vpn-controller-worker.service"));
    assert!(includes(DAEMON, "After", "vpn-controller-worker.service"));
    assert_ne!(directive(DAEMON, "User"), directive(WORK, "User"));
    assert_eq!(directive(WORK, "RuntimeDirectoryMode"), "0750");
    assert_eq!(directive(SOCKET, "SocketMode"), "0660");
    assert_eq!(directive(SOCKET, "SocketGroup"), "vpncontrol");
    assert_eq!(directive(DAEMON, "StateDirectoryMode"), "0700");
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
