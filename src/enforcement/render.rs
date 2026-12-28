//! Inert single-batch descriptions. Rendering does not authorize or apply changes.
use crate::domain::address::{ALLOW6, DENY4, DENY6, MESH4, MESH6, UNADDRESSED4};
use crate::domain::policy::{
    CONTROLLER, Flow, Handshake, Link, Links, Principal, Rule, TUNNEL, TUNNEL_PORT, Target, rules,
};
use std::fmt::Write;

const CLOSED: &str = "add table inet vpn_guard\n\
    delete table inet vpn_guard\n\
    add table inet vpn_guard\n\
    add chain inet vpn_guard output { type filter hook output priority 10; policy drop; }\n\
    add chain inet vpn_guard forward { type filter hook forward priority 10; policy drop; }\n\
    add set inet vpn_guard lease { type iface_index; flags timeout; }\n";

fn identity(row: Rule, links: &Links) -> String {
    let name = match row.link {
        Link::Local => "lo",
        Link::Physical => links.uplink(),
        Link::Tunnel => TUNNEL,
    };
    let mut text = format!("meta oifname \"{name}\"");
    if row.leased && row.link == Link::Tunnel {
        text.push_str(" meta oif @lease");
    }
    match row.who {
        Principal::Any => {}
        Principal::Manager => {
            text.push_str(" meta skuid 0 socket cgroupv2 level 1 \"vpnmanager.slice\"")
        }
        Principal::Router(uid) => write!(text, " meta skuid {uid}").unwrap(),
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
        Target::Mesh => text.push_str(if row.v6 { MESH6 } else { MESH4 }),
        Target::Host4 => write!(text, "!= {{ {} }}", UNADDRESSED4.join(", ")).unwrap(),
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
    if let Principal::Router(_) = row.who {
        let Target::Exact(ip) = row.target else {
            unreachable!()
        };
        write!(text, " ip daddr @router rt ip nexthop {ip}").unwrap();
    }
    match row.flow {
        Flow::Dhcp => text.push_str(" udp sport 68 udp dport 67"),
        Flow::Tcp(port) => write!(text, " tcp dport {port}").unwrap(),
        Flow::Udp(port) => write!(text, " udp dport {port}").unwrap(),
        Flow::TunnelPort => write!(text, " udp sport {TUNNEL_PORT}").unwrap(),
        Flow::SshReply => text.push_str(" tcp sport 22 ct direction reply ct state established"),
        Flow::NeighbourDiscovery => {
            text.push_str(" ip6 hoplimit 255 icmpv6 type { 135, 136 } icmpv6 code 0")
        }
        Flow::Data => text.push_str(" meta l4proto { tcp, udp } th dport != { 53, 853 }"),
    }
    text
}

fn handshakes(batch: &mut String, links: &Links) {
    // Observe at input without issuing an inbound verdict. `add` does not
    // refresh a live key. Only the exact inverse SYN-ACK gets this exception.
    batch.push_str("add chain inet vpn_guard recovery_observe { type filter hook input priority 10; policy accept; }\n");
    for pair in links.handshakes() {
        let (family, ip, peer) = (pair.family(), pair.protocol(), pair.peer);
        let key = format!("{ip} daddr . tcp sport . ct id");
        writeln!(batch, "add set inet vpn_guard recovery{family} {{ typeof {key}; flags dynamic,timeout; timeout {}s; size {}; }}", Handshake::SECONDS, Handshake::CAPACITY).unwrap();
        writeln!(
            batch,
            "add rule inet vpn_guard recovery_observe iifname \"{TUNNEL}\" {ip} saddr {peer} \
            tcp dport 22 tcp flags == syn ct direction original ct state new \
            socket cgroupv2 level 1 \"vpnrecovery.slice\" add @recovery{family} {{ {key} }} \
            comment \"guard-syn{family}\""
        )
        .unwrap();
        writeln!(batch, "add rule inet vpn_guard output oifname \"{TUNNEL}\" meta skuid 0 {ip} daddr {peer} \
            tcp sport 22 tcp flags == syn,ack ct direction reply ct state established \
            {ip} saddr . tcp dport . ct id @recovery{family} accept comment \"guard-synack{family}\"").unwrap();
    }
}

/// Replacing the table removes both leases and listener observations.
pub fn base(links: Option<&Links>) -> Result<String, &'static str> {
    let mut batch = CLOSED.to_owned();
    if let Some(links) = links {
        if !links.valid() {
            return Err("invalid links");
        }
        if links.dhcp.is_some() {
            batch.push_str("add set inet vpn_guard router { type ipv4_addr; flags timeout; }\n");
        }
        let mut dispatched = Vec::new();
        for (i, row) in rules(links).into_iter().enumerate() {
            let chain = if let Some(service) = row.dispatch() {
                // Only these rows have an identical, unleased entry guard.
                if row.leased {
                    return Err("invalid transport rule");
                }
                if !dispatched.contains(&service) {
                    writeln!(batch, "add chain inet vpn_guard {service}").unwrap();
                    writeln!(batch, "add rule inet vpn_guard output {} jump {service} comment \"guard-{service}\"", identity(row, links)).unwrap();
                    dispatched.push(service);
                }
                service.to_owned()
            } else {
                format!("output {}", identity(row, links))
            };
            writeln!(
                batch,
                "add rule inet vpn_guard {chain} {} accept comment \"guard-{i}\"",
                service(row)
            )
            .unwrap();
        }
        if links.dhcp.is_none() {
            handshakes(&mut batch, links);
        }
    }
    Ok(batch)
}

/// Both keys use the same transaction, lifetime and close path.
pub fn grant_for(
    links: &Links,
    index: u32,
    gateway: std::net::Ipv4Addr,
    ttl_ms: u64,
) -> Result<String, &'static str> {
    if !links.valid() {
        return Err("invalid links");
    }
    let mut batch = grant(index, ttl_ms)?;
    if let Some(dhcp) = &links.dhcp {
        batch.push_str("flush set inet vpn_guard router\n");
        if gateway == dhcp.router {
            writeln!(
                batch,
                "add element inet vpn_guard router {{ {} timeout {}s }}",
                dhcp.router,
                ttl_ms / 1000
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
