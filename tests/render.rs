use vpn_egress_guard::domain::policy::Links;
use vpn_egress_guard::enforcement::render::{base, grant};

fn wiring() -> Links {
    Links {
        dhcp: None,
        recovery4: "100.64.1.2".parse().unwrap(),
        recovery6: "fd7a:115c:a1e0::2".parse().unwrap(),
        bootstrap4: "9.9.9.9".parse().unwrap(),
        bootstrap6: "2606:4700:4700::1111".parse().unwrap(),
        transport: vec!["2606:4700::4".parse().unwrap(), "8.8.4.4".parse().unwrap()],
    }
}

#[test]
fn no_wiring_replaces_only_guard_and_leaves_no_exceptions() {
    assert_eq!(
        base(None).unwrap(),
        "add table inet vpn_guard
delete table inet vpn_guard
add table inet vpn_guard
add chain inet vpn_guard output { type filter hook output priority 10; policy drop; }
add chain inet vpn_guard forward { type filter hook forward priority 10; policy drop; }
add set inet vpn_guard lease { type iface_index; flags timeout; }
"
    );
}

#[test]
fn inventory_matches_independent_dual_stack_fixture_in_order() {
    let batch = base(Some(&wiring())).unwrap();
    let closed = base(None).unwrap();
    let mut lines = batch.strip_prefix(closed.as_str()).unwrap().lines();
    let mut number = 0;
    let data = "meta l4proto { tcp, udp } th dport != { 53, 853 }";
    let tunnel = "meta oifname \"tailscale0\"";
    let transport =
        "meta oifname \"uplink0\" meta skuid 0 socket cgroupv2 level 1 \"vpntransport.slice\"";
    let global4 = concat!(
        "!= { 0.0.0.0/8, 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, ",
        "172.16.0.0/12, 192.0.0.0/24, 192.0.2.0/24, 192.88.99.0/24, 192.168.0.0/16, ",
        "198.18.0.0/15, 198.51.100.0/24, 203.0.113.0/24, 224.0.0.0/4, 240.0.0.0/4 }"
    );
    let global6 = "2000::/3 ip6 daddr != { 2001::/23, 2001:db8::/32, 2002::/16, 3fff::/20 }";
    for (family, local, recovery, bootstrap, dns, peer, global) in [
        (
            "ip",
            "127.0.0.0/8",
            "100.64.1.2",
            "9.9.9.9",
            "100.100.100.100",
            "8.8.4.4",
            global4,
        ),
        (
            "ip6",
            "::1",
            "fd7a:115c:a1e0::2",
            "2606:4700:4700::1111",
            "fd7a:115c:a1e0::53",
            "2606:4700::4",
            global6,
        ),
    ] {
        let mut check = |predicate: String| {
            let i = number;
            number += 1;
            let rule = if let Some(service) = predicate.strip_prefix(transport) {
                if i == 2 {
                    assert_eq!(lines.next(), Some("add chain inet vpn_guard transport"));
                    assert_eq!(
                        lines.next().unwrap(),
                        format!(
                            "add rule inet vpn_guard output {transport} jump transport comment \"guard-transport\""
                        )
                    );
                }
                format!("transport{service}")
            } else {
                format!("output {predicate}")
            };
            let line = lines.next().unwrap();
            assert_eq!(
                line,
                format!("add rule inet vpn_guard {rule} accept comment \"guard-{i}\"")
            );
        };
        let dst = format!("{family} daddr");
        check(format!("meta oifname \"lo\" {dst} {local} {data}"));
        if family == "ip6" {
            check("meta oifname \"uplink0\" ip6 daddr { fe80::/10, ff02::/16 } ip6 hoplimit 255 icmpv6 type { 135, 136 } icmpv6 code 0".into());
        }
        check(format!(
            "{tunnel} meta skuid 0 socket cgroupv2 level 1 \"vpnrecovery.slice\" {dst} {recovery} tcp sport 22 ct direction reply ct state established"
        ));
        for proto in ["tcp", "udp"] {
            check(format!("{transport} {dst} {bootstrap} {proto} dport 53"));
            check(format!(
                "{tunnel} meta skuid 39801 {dst} {dns} {proto} dport 53"
            ));
            check(format!(
                "{tunnel} meta oif @lease {dst} {dns} {proto} dport 53"
            ));
        }
        for flow in ["tcp dport 443", "udp dport 3478", "udp dport 41641"] {
            check(format!("{transport} {dst} {peer} {flow}"));
        }
        check(format!(
            "{tunnel} meta skuid 39801 {dst} {global} tcp dport 443"
        ));
        check(format!("{tunnel} meta oif @lease {dst} {global} {data}"));
    }
    assert_eq!(
        lines.next(),
        Some(
            "add chain inet vpn_guard recovery_observe { type filter hook input priority 10; policy accept; }"
        )
    );
    for (ip, family, peer) in [("ip", 4, "100.64.1.2"), ("ip6", 6, "fd7a:115c:a1e0::2")] {
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "add set inet vpn_guard recovery{family} {{ typeof {ip} daddr . tcp sport . ct id; flags dynamic,timeout; timeout 2s; size 128; }}"
            )
        );
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "add rule inet vpn_guard recovery_observe iifname \"tailscale0\" {ip} saddr {peer} tcp dport 22 tcp flags == syn ct direction original ct state new socket cgroupv2 level 1 \"vpnrecovery.slice\" add @recovery{family} {{ {ip} daddr . tcp sport . ct id }} comment \"guard-syn{family}\""
            )
        );
        assert_eq!(
            lines.next().unwrap(),
            format!(
                "add rule inet vpn_guard output oifname \"tailscale0\" meta skuid 0 {ip} daddr {peer} tcp sport 22 tcp flags == syn,ack ct direction reply ct state established {ip} saddr . tcp dport . ct id @recovery{family} accept comment \"guard-synack{family}\""
            )
        );
    }
    assert_eq!(lines.next(), None);
}

#[test]
fn invalid_wiring_returns_no_batch() {
    let mut links = wiring();
    links.transport.clear();
    assert!(base(Some(&links)).is_err());
    links.transport.push("10.0.0.1".parse().unwrap());
    assert!(base(Some(&links)).is_err());
    let mut links = wiring();
    links.recovery6 = "fd7a:115c:a1e0::53".parse().unwrap();
    assert!(base(Some(&links)).is_err());
}

#[test]
fn grant_replaces_one_index_without_rounding_or_extending() {
    for seconds in 1..=8 {
        assert_eq!(
            grant(2, seconds * 1000).unwrap(),
            format!(
                "flush set inet vpn_guard lease\nadd element inet vpn_guard lease {{ 2 timeout {seconds}s }}\n"
            )
        );
    }
    for ms in [0, 1, 999, 1001, 7999, 8001, 9000, 10000, u64::MAX] {
        assert!(grant(42, ms).is_err());
    }
    for index in [0, 1] {
        assert!(grant(index, 1000).is_err());
    }
}

fn dhcp() -> Links {
    let mut links = wiring();
    links.dhcp = Some(vpn_egress_guard::domain::policy::DhcpProfile {
        interface: "net0".into(),
        router: "192.168.42.1".parse().unwrap(),
        user: 1000,
    });
    links.transport.clear();
    links
}

#[test]
fn dhcp_grants_both_keys_in_one_batch() {
    use vpn_egress_guard::enforcement::render::grant_for;
    let links = dhcp();
    let rules = base(Some(&links)).unwrap();
    assert!(!rules.contains("uplink0") && !rules.contains("recovery"));
    assert_eq!(
        rules
            .matches("ip daddr @router rt ip nexthop 192.168.42.1")
            .count(),
        3
    );
    assert_eq!(rules.matches("udp sport 68 udp dport 67").count(), 2);
    assert_eq!(rules.matches("socket cgroupv2").count(), 4);
    for (chain, device) in [("transport", "net0"), ("upstream", "tailscale0")] {
        assert_eq!(rules.matches(&format!("jump {chain} ")).count(), 1);
        assert!(rules.contains(&format!("output meta oifname \"{device}\" meta skuid 0 socket cgroupv2 level 1 \"vpntransport.slice\" jump {chain} comment \"guard-{chain}\"")));
    }
    for leaf in [
        "transport ip daddr != { 0.0.0.0/8, 127.0.0.0/8, 224.0.0.0/3 } udp sport 41641 accept",
        "upstream ip daddr 10.64.0.1 udp dport 53 accept",
        "output meta oifname \"tailscale0\" meta oif @lease ip daddr 100.64.0.0/10 meta l4proto { tcp, udp } th dport != { 53, 853 } accept",
        "output meta oifname \"tailscale0\" meta oif @lease ip6 daddr fd7a:115c:a1e0::/48 meta l4proto { tcp, udp } th dport != { 53, 853 } accept",
    ] {
        assert!(
            rules.contains(&format!("add rule inet vpn_guard {leaf} comment ")),
            "{leaf}"
        );
    }
    assert_eq!(
        grant_for(&links, 2, links.dhcp.as_ref().unwrap().router, 3000).unwrap(),
        format!(
            "{}flush set inet vpn_guard router\nadd element inet vpn_guard router {{ 192.168.42.1 timeout 3s }}\n",
            grant(2, 3000).unwrap()
        )
    );
    let away = grant_for(&links, 2, "192.168.99.1".parse().unwrap(), 3000).unwrap();
    assert!(away.ends_with("flush set inet vpn_guard router\n"));
    assert!(!away.contains("add element inet vpn_guard router"));
    assert!(grant_for(&links, 2, links.dhcp.as_ref().unwrap().router, 3001).is_err());
}

/// Only the child, in fresh user and network namespaces, can run nft.
/// Stand-in cgroups exercise the kernel dialect, not real service membership.
#[test]
#[cfg(feature = "dhcp-probes")]
#[ignore = "requires unprivileged user namespaces, ip, nft and cgroup v2"]
fn dhcp_kernel() {
    use vpn_egress_guard::enforcement::{
        readback::{Identity, observe, observe_lease},
        render::grant_for,
    };
    let mut links = dhcp();
    links.bootstrap4 = "1.1.1.1".parse().unwrap();
    let rules = base(Some(&links))
        .unwrap()
        .replace("vpntransport.slice", "user.slice")
        .replace("vpnmanager.slice", "system.slice");
    let lease = grant_for(&links, 2, links.dhcp.as_ref().unwrap().router, 3000).unwrap();
    let result = std::process::Command::new("unshare")
        .args([
            "-Urn",
            "bash",
            "-euc",
            r#"
        ip link add tailscale0 index 2 type dummy
        ip link add net0 type dummy
        ip link set tailscale0 up
        ip link set net0 up
        ip addr add 192.168.42.2/24 dev net0
        ip route add default dev net0
        snapshot() {
            nft -a -n -j list table inet vpn_guard
            echo ---
            nft -a -n list table inet vpn_guard
            echo ---
            nft -a -n -j list table inet vpn_guard
            echo ---
        }
        # The tunnel socket reaches an exit and a local peer without a lease.
        # Any other source port, multicast and an unleased mesh peer do not.
        tunnel_socket() {
            python3 -c '
import socket
def sends(source, address, port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("", source))
        try:
            s.sendto(b"probe", (address, port))
        except PermissionError:
            return False
        return True
assert sends(41641, "20.1.2.3", 51820)
assert sends(41641, "192.168.42.9", 41641)
assert not sends(41642, "20.1.2.3", 51820)
assert not sends(41641, "224.0.0.9", 41641)
assert not sends(41642, "100.64.7.7", 8443)
'
        }
        mesh() {
            python3 -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"probe",("100.64.7.7",8443))'
        }
        permitted() {
            python3 -c 'import socket; socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"probe",("9.9.9.9",443))'
        }
        denied() {
            python3 -c '
import socket
for port in (53,443,853):
    try:
        socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b"probe",("9.9.9.9",port))
    except PermissionError:
        continue
    raise AssertionError("physical egress")
'
        }
        permitted
        nft -f - <<<"$1"
        snapshot
        denied
        tunnel_socket
        nft -f - <<<"$2"
        snapshot
        denied
        ip addr add 100.64.1.3/32 dev tailscale0
        ip route add 9.9.9.9/32 dev tailscale0
        ip route add 100.64.0.0/10 dev tailscale0
        permitted
        mesh
        ip link delete tailscale0
        denied
        nft -f - <<<"$1"
        snapshot
        denied
        ip link add tailscale0 index 2 type dummy
        nft -f - <<<"$2"
        ip link set tailscale0 up
        ip addr add 100.64.1.3/32 dev tailscale0
        ip route add 9.9.9.9/32 dev tailscale0
        permitted
        sleep 4
        snapshot
        denied
    "#,
            "test",
            &rules,
            &lease,
        ])
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    let out = String::from_utf8(result.stdout)
        .unwrap()
        .replace("user.slice", "vpntransport.slice")
        .replace("system.slice", "vpnmanager.slice");
    let data: Vec<_> = out.split("---\n").map(str::as_bytes).collect();
    assert_eq!(data.len(), 13);
    for i in [0, 6, 9] {
        assert!(
            observe(data[i], data[i + 1], data[i + 2], Some(&links), true).is_ok(),
            "closed snapshot {i}"
        );
    }
    let id = Identity {
        expected_index: 2,
        index_before: 2,
        index_after: 2,
    };
    assert!(observe_lease(data[3], data[4], data[5], &links, true, id, 100).is_ok());
    let bad = String::from_utf8_lossy(data[3]).replace("192.168.42.1", "192.168.42.2");
    assert!(observe_lease(bad.as_bytes(), data[4], data[5], &links, true, id, 100).is_err());
}

#[test]
fn only_validated_interface_names_reach_firewall_rules() {
    let mut links = dhcp();
    links.dhcp.as_mut().unwrap().interface = "link-test_3".into();
    let rules = base(Some(&links)).unwrap();
    assert!(rules.contains("oifname \"link-test_3\""));
    assert!(!rules.contains("net0"));
    for name in [
        "",
        "lo",
        "uplink0",
        "tailscale0",
        "net*",
        "a\"b",
        "a\\b",
        "a\nb",
        "abcdefghijklmnop",
    ] {
        links.dhcp.as_mut().unwrap().interface = name.into();
        assert!(base(Some(&links)).is_err());
    }
}
