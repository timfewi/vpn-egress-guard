use vpn_egress_guard::domain::policy::Links;
use vpn_egress_guard::enforcement::render::{base, grant};

fn wiring() -> Links {
    Links {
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
