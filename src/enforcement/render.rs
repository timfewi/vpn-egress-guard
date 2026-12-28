//! Inert single-batch descriptions. Rendering does not authorize or apply changes.
use crate::domain::address::{ALLOW6, DENY4, DENY6};
use crate::domain::policy::{
    CONTROLLER, Flow, Link, Links, Principal, Rule, TUNNEL, Target, UPLINK, rules,
};
use std::fmt::Write;

const CLOSED: &str = "add table inet vpn_guard\n\
    delete table inet vpn_guard\n\
    add table inet vpn_guard\n\
    add chain inet vpn_guard output { type filter hook output priority 10; policy drop; }\n\
    add chain inet vpn_guard forward { type filter hook forward priority 10; policy drop; }\n\
    add set inet vpn_guard lease { type iface_index; flags timeout; }\n";

fn identity(row: Rule) -> String {
    let name = match row.link {
        Link::Local => "lo",
        Link::Physical => UPLINK,
        Link::Tunnel => TUNNEL,
    };
    let mut text = format!("meta oifname \"{name}\"");
    if row.leased {
        text.push_str(" meta oif @lease");
    }
    match row.who {
        Principal::Any => {}
        Principal::Verifier => write!(text, " meta skuid {CONTROLLER}").unwrap(),
        Principal::Transport => {
            text.push_str(" meta skuid 0 socket cgroupv2 level 1 \"vpntransport.slice\"")
        }
        Principal::Recovery => {
            text.push_str(" meta skuid 0 socket cgroupv2 level 1 \"vpnrecovery.slice\"")
        }
    }
    text
}

fn service(row: Rule) -> String {
    let mut text = String::from(if row.v6 { "ip6 daddr " } else { "ip daddr " });
    match row.target {
        Target::Loopback => text.push_str(if row.v6 { "::1" } else { "127.0.0.0/8" }),
        Target::Exact(ip) => write!(text, "{ip}").unwrap(),
        Target::Neighbour => text.push_str("{ fe80::/10, ff02::/16 }"),
        Target::Global => {
            let denied = if row.v6 {
                write!(text, "{ALLOW6} ip6 daddr ").unwrap();
                DENY6
            } else {
                DENY4
            };
            write!(text, "!= {{ {} }}", denied.join(", ")).unwrap();
        }
    }
    match row.flow {
        Flow::Tcp(port) => write!(text, " tcp dport {port}").unwrap(),
        Flow::Udp(port) => write!(text, " udp dport {port}").unwrap(),
        Flow::SshReply => text.push_str(" tcp sport 22 ct direction reply ct state established"),
        Flow::NeighbourDiscovery => {
            text.push_str(" ip6 hoplimit 255 icmpv6 type { 135, 136 } icmpv6 code 0")
        }
        Flow::Data => text.push_str(" meta l4proto { tcp, udp } th dport != { 53, 853 }"),
    }
    text
}

/// Replacing the table also removes every previous lease, even with valid wiring.
pub fn base(links: Option<&Links>) -> Result<String, &'static str> {
    let mut batch = CLOSED.to_owned();
    if let Some(links) = links {
        if !links.valid() {
            return Err("invalid links");
        }
        let mut dispatched = false;
        for (i, row) in rules(links).into_iter().enumerate() {
            let chain = if row.who == Principal::Transport {
                // Only these rows have an identical, unleased entry guard.
                if row.link != Link::Physical
                    || row.leased
                    || !matches!(row.target, Target::Exact(_))
                {
                    return Err("invalid transport rule");
                }
                if !dispatched {
                    batch.push_str("add chain inet vpn_guard transport\n");
                    writeln!(batch, "add rule inet vpn_guard output {} jump transport comment \"guard-transport\"", identity(row)).unwrap();
                    dispatched = true;
                }
                String::from("transport")
            } else {
                format!("output {}", identity(row))
            };
            writeln!(
                batch,
                "add rule inet vpn_guard {chain} {} accept comment \"guard-{i}\"",
                service(row)
            )
            .unwrap();
        }
    }
    Ok(batch)
}

/// The caller must already have budgeted and rounded down to whole seconds.
pub fn grant(index: u32, ttl_ms: u64) -> Result<String, &'static str> {
    if !(2..=i32::MAX as u32).contains(&index)
        || !(1000..=8000).contains(&ttl_ms)
        || !ttl_ms.is_multiple_of(1000)
    {
        return Err("invalid lease");
    }
    Ok(format!(
        "flush set inet vpn_guard lease\n\
         add element inet vpn_guard lease {{ {index} timeout {}s }}\n",
        ttl_ms / 1000
    ))
}
