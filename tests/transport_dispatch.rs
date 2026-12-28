//! Grouping must not turn a service exception into an uplink permission.
#[path = "support/nft.rs"]
mod nft;
use nft::{LISTING, fixture};
use serde_json::{Value, json};
use vpn_egress_guard::{
    domain::policy::{Link, Packet, Principal, Transport, rules},
    enforcement::{readback::observe, render::base},
};

fn matches(image: &Value, text: &str) -> bool {
    let (links, _) = fixture();
    let bytes = serde_json::to_vec(image).unwrap();
    observe(&bytes, text.as_bytes(), &bytes, Some(&links), true).is_ok()
}

#[test]
fn one_guard_for_all_sizes_including_bootstrap_services() {
    let (mut links, _) = fixture();
    for count in 0..=65 {
        links.transport = (1..=count)
            .map(|n| {
                format!("2606:ffff:ffff:ffff:ffff:ffff:ffff:{:x}", 0xf000 + n)
                    .parse()
                    .unwrap()
            })
            .collect();
        let result = base(Some(&links));
        if count == 0 || count == 65 {
            assert!(result.is_err());
            continue;
        }
        let batch = result.unwrap();
        assert!(batch.len() < 32 * 1024);
        assert_eq!(batch.matches("socket cgroupv2").count(), 5);
        assert_eq!(batch.matches("vpntransport.slice").count(), 1);
        assert_eq!(batch.matches("jump transport").count(), 1);
        assert!(batch.contains("output meta oifname \"uplink0\" meta skuid 0 socket cgroupv2 level 1 \"vpntransport.slice\" jump transport comment \"guard-transport\""));
        let children: Vec<_> = batch
            .lines()
            .filter_map(|s| s.strip_prefix("add rule inet vpn_guard transport "))
            .collect();
        assert_eq!(children.len(), count * 3 + 4);
        for (family, resolver) in [
            ("ip", links.bootstrap4.to_string()),
            ("ip6", links.bootstrap6.to_string()),
        ] {
            for proto in ["tcp", "udp"] {
                let expected =
                    format!("{family} daddr {resolver} {proto} dport 53 accept comment ");
                assert!(children.iter().any(|r| r.starts_with(&expected)));
            }
        }
        for addr in &links.transport {
            for service in ["tcp dport 443", "udp dport 3478", "udp dport 41641"] {
                let expected = format!("ip6 daddr {addr} {service} accept comment ");
                assert!(children.iter().any(|r| r.starts_with(&expected)));
            }
        }
    }
}

#[test]
fn a_miss_returns_to_normal_denial_not_a_blanket_accept() {
    let (links, _) = fixture();
    let policy = rules(&links);
    for &peer in &links.transport {
        let mut p = Packet {
            principal: Principal::Transport,
            link: Link::Physical,
            destination: peer,
            protocol: Transport::Udp,
            source_port: 443,
            destination_port: 3478,
            forwarded: false,
            reply: true,
            established: true,
        };
        let permits = |packet: &Packet, grant| policy.iter().any(|r| r.permits(packet, grant));
        assert!(permits(&p, false));
        for principal in [Principal::Any, Principal::Verifier, Principal::Recovery] {
            p.principal = principal;
            assert!(!permits(&p, true));
        }
        p.principal = Principal::Transport;
        for port in [53, 443, 853, 41642] {
            p.destination_port = port;
            assert!(!permits(&p, true));
        }
        p.destination_port = 41641;
        p.forwarded = true;
        assert!(!permits(&p, true));
        p.forwarded = false;
        p.destination = "1.0.0.77".parse().unwrap();
        assert!(!permits(&p, true));
    }
}

#[test]
fn no_alternative_entry_predicate_or_verdict() {
    let (_, image) = fixture();
    assert!(matches(&image, LISTING));
    for (field, value) in [
        ("/expr/0/match/right", json!("tailscale0")),
        ("/expr/1/match/right", json!(1)),
        ("/expr/2/match/op", json!("!=")),
        ("/expr/2/match/right", json!("vpnrecovery.slice")),
        ("/expr/3", json!({"goto":{"target":"transport"}})),
        ("/expr/3", json!({"jump":{"target":"forward"}})),
        ("/expr/3", json!({"accept":null})),
        ("/chain", json!("forward")),
    ] {
        let mut bad = image.clone();
        *nft::named(&mut bad, "rule", "guard-transport")
            .pointer_mut(field)
            .unwrap() = value;
        assert!(!matches(&bad, LISTING), "{field}");
    }
    let mut bad = image.clone();
    nft::named(&mut bad, "rule", "guard-2")["chain"] = json!("output");
    assert!(!matches(&bad, LISTING));
    let mut bad = image.clone();
    let mut extra = nft::named(&mut bad, "rule", "guard-transport").clone();
    extra["handle"] = json!(994);
    extra["comment"] = json!("bypass");
    extra["expr"] = json!([{"jump":{"target":"transport"}}]);
    let rows = bad["nftables"].as_array_mut().unwrap();
    let index = rows
        .iter()
        .position(|row| row["rule"]["chain"] == "output")
        .unwrap();
    rows.insert(index, json!({"rule":extra}));
    let text = LISTING.replace("hook output priority 10; policy drop;", "hook output priority 10; policy drop;\n        jump transport comment \"bypass\" # handle 994");
    assert_ne!(text, LISTING);
    assert!(!matches(&bad, &text));
}

#[test]
fn regular_chain_order_and_object_identity_are_binding() {
    let (_, image) = fixture();
    let mut bad = image.clone();
    nft::named(&mut bad, "chain", "transport")["hook"] = json!("output");
    assert!(!matches(&bad, LISTING));
    let mut bad = image.clone();
    let rows = bad["nftables"].as_array_mut().unwrap();
    let first = rows
        .iter()
        .position(|row| row["rule"]["chain"] == "transport")
        .unwrap();
    rows.swap(first, first + 1);
    let a = LISTING
        .lines()
        .find(|line| line.contains("\"guard-2\""))
        .unwrap();
    let b = LISTING
        .lines()
        .find(|line| line.contains("\"guard-5\""))
        .unwrap();
    let swapped = LISTING.replace(&format!("{a}\n{b}"), &format!("{b}\n{a}"));
    assert_ne!(swapped, LISTING);
    assert!(!matches(&bad, &swapped));
    let mut bad = image.clone();
    nft::named(&mut bad, "chain", "transport")["handle"] = json!(12);
    assert!(!matches(
        &bad,
        &LISTING.replace("handle 14\n", "handle 12\n")
    ));
}

#[test]
fn companion_requires_exact_chain_jump_level_and_leaf() {
    let (_, image) = fixture();
    for (from, to) in [
        ("jump transport", "goto transport"),
        (
            "level 1 \"vpntransport.slice\"",
            "level 2 \"vpntransport.slice\"",
        ),
        ("chain transport", "chain output"),
        (
            "chain transport { # handle 14",
            "chain transport { # handle 114",
        ),
        ("1.0.0.8 udp dport 3478", "1.0.0.8 tcp dport 3478"),
    ] {
        let text = LISTING.replacen(from, to, 1);
        assert_ne!(text, LISTING);
        assert!(!matches(&image, &text));
    }
}
