//! Accepted iproute2 JSON vocabulary. Additional routing decisions, including
//! apparently harmless fallbacks, require a new topology review.
use super::routes::BAD;
use crate::domain::{
    address::contains,
    policy::{DNS4, DNS6, TUNNEL, UPLINK},
};
use serde_json::Value;
use std::{collections::BTreeSet, net::IpAddr};

type Result<T> = std::result::Result<T, &'static str>;
fn require(condition: bool) -> Result<()> {
    condition.then_some(()).ok_or(BAD)
}
fn fields(row: &Value, known: &[&str]) -> Result<()> {
    require(
        row.as_object()
            .is_some_and(|obj| obj.keys().all(|k| known.contains(&k.as_str()))),
    )
}
fn optional(row: &Value, key: &str, values: &[&str]) -> bool {
    row.get(key)
        .is_none_or(|v| v.as_str().is_some_and(|s| values.contains(&s)))
}
fn ip(value: &Value, v6: bool) -> Result<IpAddr> {
    let addr: IpAddr = value.as_str().ok_or(BAD)?.parse().map_err(|_| BAD)?;
    require(addr.is_ipv6() == v6)?;
    Ok(addr)
}
fn table(row: &Value) -> Result<u32> {
    let v = &row["table"];
    for (number, name) in [(255, "local"), (254, "main"), (253, "default"), (52, "52")] {
        if v == name || v == number || v == &number.to_string() {
            return Ok(number);
        }
    }
    Err(BAD)
}

pub(super) fn links(rows: &[Value]) -> Result<(u32, u32)> {
    require(rows.len() == 3)?;
    let mut ids = BTreeSet::new();
    let mut device = |name: &str, kind: &str, flags: &[&str]| -> Result<u32> {
        let row = rows.iter().find(|r| r["ifname"] == name).ok_or(BAD)?;
        fields(
            row,
            &[
                "ifindex",
                "ifname",
                "link_type",
                "operstate",
                "flags",
                "linkinfo",
            ],
        )?;
        let index = u32::try_from(row["ifindex"].as_u64().ok_or(BAD)?).map_err(|_| BAD)?;
        let actual = row["flags"].as_array().ok_or(BAD)?;
        require(
            ids.insert(index)
                && (1..=i32::MAX as u32).contains(&index)
                && (index == 1) == (name == "lo")
                && row["link_type"] == kind
                && actual.len() == flags.len()
                && flags.iter().all(|f| actual.iter().any(|v| v == f))
                && (row["operstate"] == "UP" || name != UPLINK && row["operstate"] == "UNKNOWN"),
        )?;
        if name == TUNNEL {
            fields(&row["linkinfo"], &["info_kind", "info_data"])?;
            fields(&row["linkinfo"]["info_data"], &["type"])?;
            require(
                row["linkinfo"]["info_kind"] == "tun"
                    && row["linkinfo"]["info_data"]["type"] == "tun",
            )?;
        } else {
            require(row.get("linkinfo").is_none())?;
        }
        Ok(index)
    };
    device("lo", "loopback", &["LOOPBACK", "UP", "LOWER_UP"])?;
    let physical = device(
        UPLINK,
        "ether",
        &["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
    )?;
    let tunnel = device(
        TUNNEL,
        "none",
        &["POINTOPOINT", "MULTICAST", "NOARP", "UP", "LOWER_UP"],
    )?;
    Ok((tunnel, physical))
}

pub(super) fn rules(rows: &[Value], v6: bool) -> Result<()> {
    // Only the transport bypass mark may select main before table 52. Its
    // unreachable barrier must not accidentally apply to ordinary traffic.
    let expected = [
        (0, 255, false),
        (5210, 254, true),
        (5230, 253, true),
        (5250, 0, true),
        (5270, 52, false),
        (32766, 254, false),
        (32767, 253, false),
    ];
    require(rows.len() == expected.len() - usize::from(v6))?;
    for (row, (priority, dest, marked)) in rows.iter().zip(expected) {
        fields(
            row,
            &[
                "priority", "src", "dst", "table", "fwmark", "fwmask", "action", "type", "protocol",
            ],
        )?;
        require(
            row["priority"] == priority
                && row["src"] == "all"
                && optional(row, "dst", &["all"])
                && optional(row, "protocol", &["kernel", "static", "boot"]),
        )?;
        if marked {
            require(
                (row["fwmark"] == "0x80000" || row["fwmark"] == 524288)
                    && (row["fwmask"] == "0xff0000" || row["fwmask"] == 16711680),
            )?;
        } else {
            require(row.get("fwmark").is_none() && row.get("fwmask").is_none())?;
        }
        require(row.get("action").is_none() || row.get("type").is_none())?;
        let action = row.get("action").or_else(|| row.get("type"));
        if dest == 0 {
            require(row.get("table").is_none() && action.is_some_and(|a| a == "unreachable"))?;
        } else {
            require(table(row)? == dest && action.is_none_or(|a| a == "lookup" || a == "to_tbl"))?;
        }
    }
    Ok(())
}

fn prefix(s: &str, v6: bool) -> Result<(IpAddr, u32)> {
    let width = if v6 { 128 } else { 32 };
    let (address, len) = match s.split_once('/') {
        Some((addr, text)) => {
            let n = text.parse::<u32>().map_err(|_| BAD)?;
            require(n > 0 && n <= width && text == n.to_string())?;
            (addr, n)
        }
        None => (s, width),
    };
    let addr: IpAddr = address.parse().map_err(|_| BAD)?;
    let zeros = match addr {
        IpAddr::V4(a) => u32::from(a).trailing_zeros(),
        IpAddr::V6(a) => u128::from(a).trailing_zeros(),
    };
    require(addr.is_ipv6() == v6 && zeros >= width - len)?;
    Ok((addr, len))
}
fn mesh(addr: IpAddr) -> bool {
    contains("100.64.0.0/10", addr) || contains("fd7a:115c:a1e0::/48", addr)
}
fn link_host(addr: IpAddr) -> bool {
    contains("fe80::/64", addr) && !contains("fe80::/128", addr)
}
fn common(row: &Value) -> Result<()> {
    require(
        row.get("flags")
            .is_none_or(|f| f.as_array().is_some_and(Vec::is_empty))
            && row
                .get("metric")
                .is_none_or(|m| m.as_u64().is_some_and(|n| n <= u64::from(u32::MAX)))
            && optional(row, "protocol", &["kernel", "static", "boot"])
            && optional(row, "pref", &["medium"]),
    )
}

/// Valid only as part of the complete family proof in routes::family.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Lookup {
    pub source: IpAddr,
    metric: Option<u32>,
}
impl Lookup {
    fn agrees(self, row: &Value) -> bool {
        self.metric
            .is_none_or(|m| row["metric"] == m && row["pref"] == "medium")
    }
}

pub(super) fn routes(
    rows: &[Value],
    target: IpAddr,
    internet: Lookup,
    dns: Lookup,
    dhcp: bool,
) -> Result<IpAddr> {
    let v6 = target.is_ipv6();
    let source = internet.source;
    require(source == dns.source && source.is_ipv6() == v6)?;
    let resolver: IpAddr = if v6 { DNS6.into() } else { DNS4.into() };
    let mut managed_dns = false;
    let mut captured_lan = None;
    let mut link_prefixes = BTreeSet::new();
    let mut link_hosts = BTreeSet::new();
    let mut link_addresses = BTreeSet::new();
    let mut multicast = BTreeSet::new();
    let mut loop_range = false;
    let mut loop_broadcast = false;
    let mut seen = BTreeSet::new();
    let mut gateway = None;
    let mut dhcp_source = None;
    let mut managed = false;
    let mut local = BTreeSet::new();
    let mut connected = vec![];
    let mut physical = None;
    let mut broadcasts = Vec::new();
    for row in rows {
        fields(
            row,
            &[
                "type", "dst", "table", "dev", "gateway", "protocol", "scope", "prefsrc", "metric",
                "flags", "pref",
            ],
        )?;
        let dhcp_route = dhcp
            && !v6
            && row["dev"] == UPLINK
            && row["dst"] == "default"
            && row["protocol"] == "dhcp";
        if dhcp_route {
            let mut plain = row.clone();
            plain.as_object_mut().ok_or(BAD)?.remove("protocol");
            common(&plain)?;
        } else {
            common(row)?;
        }
        require(v6 || row.get("pref").is_none())?;
        let id = if row.get("table").is_some() {
            table(row)?
        } else {
            254
        };
        let dev = row["dev"].as_str().ok_or(BAD)?;
        let dst = row["dst"].as_str().ok_or(BAD)?;
        let kind = row.get("type").unwrap_or(&Value::Null);
        let unicast = optional(row, "type", &["unicast"]);
        let pref = row.get("prefsrc").map(|v| ip(v, v6)).transpose()?;
        if dst == "default" {
            require(unicast)?;
            match (id, dev) {
                (52, TUNNEL)
                    if !managed
                        && internet.agrees(row)
                        && (optional(row, "scope", &["global"])
                            || (!v6 && row["scope"] == "link"))
                        && row.get("gateway").is_none()
                        && pref.is_none_or(|ip| ip == source) =>
                {
                    managed = true
                }
                (254, UPLINK)
                    if gateway.is_none()
                        && optional(row, "scope", &["global"])
                        && (if dhcp {
                            dhcp_route
                        } else {
                            row["protocol"] == "static" && pref.is_none()
                        }) =>
                {
                    let gw = ip(&row["gateway"], v6)?;
                    require(
                        !gw.is_unspecified()
                            && !gw.is_loopback()
                            && !gw.is_multicast()
                            && !mesh(gw)
                            && (!v6 || link_host(gw)),
                    )?;
                    dhcp_source = pref;
                    gateway = Some(gw);
                }
                _ => return Err(BAD),
            }
            continue;
        }
        require(row.get("gateway").is_none())?;
        let (addr, bits) = prefix(dst, v6)?;
        let host = bits == if v6 { 128 } else { 32 };
        require(seen.insert((id, dev, addr, bits)) && !addr.is_unspecified())?;
        match (id, dev) {
            (52, TUNNEL)
                if dhcp
                    && unicast
                    && pref.is_none()
                    && optional(row, "scope", &["link", "global"])
                    && (if v6 {
                        dst == "fe80::/64"
                    } else {
                        bits == 24 && matches!(addr,IpAddr::V4(ip) if ip.is_private())
                    }) =>
            {
                if !v6 {
                    require(captured_lan.replace(dst).is_none())?;
                }
            }
            (52, TUNNEL) => {
                require(
                    unicast
                        && mesh(addr)
                        && bits >= if v6 { 48 } else { 10 }
                        && (!host || addr != source)
                        && pref.is_none_or(|a| a == source)
                        && optional(row, "scope", &["link", "global"]),
                )?;
                if host && addr == resolver {
                    require(dns.agrees(row))?;
                    managed_dns = true;
                }
            }
            (254, UPLINK)
                if row["protocol"] == "kernel"
                    && unicast
                    && optional(row, "scope", &["link", "global"]) =>
            {
                require(
                    !mesh(addr)
                        && !addr.is_multicast()
                        && !addr.is_loopback()
                        && bits == if v6 { 64 } else { 24 },
                )?;
                if v6 && contains("fe80::/10", addr) {
                    require(
                        dst == "fe80::/64" && pref.is_none() && optional(row, "scope", &["link"]),
                    )?;
                    link_prefixes.insert(dev);
                } else {
                    connected.push((format!("{addr}/{bits}"), pref));
                }
            }
            (254, TUNNEL)
                if dhcp
                    && v6
                    && host
                    && addr == source
                    && unicast
                    && pref.is_none()
                    && row["protocol"] == "kernel" => {}
            (254, TUNNEL)
                if v6
                    && dst == "fe80::/64"
                    && unicast
                    && pref.is_none()
                    && row["protocol"] == "kernel"
                    && optional(row, "scope", &["link"]) =>
            {
                link_prefixes.insert(dev);
            }
            (255, UPLINK | TUNNEL)
                if v6
                    && row["protocol"] == "kernel"
                    && kind == "multicast"
                    && dst == "ff00::/8"
                    && pref.is_none()
                    && optional(row, "scope", &["link"]) =>
            {
                multicast.insert(dev);
            }
            (255, "lo" | UPLINK)
                if !v6
                    && row["protocol"] == "kernel"
                    && kind == "broadcast"
                    && host
                    && optional(row, "scope", &["link"]) =>
            {
                if dev == "lo" {
                    loop_broadcast |= dst == "127.255.255.255";
                    require(
                        matches!(dst, "127.0.0.0" | "127.255.255.255")
                            && pref.is_none_or(|a| a == std::net::Ipv4Addr::LOCALHOST),
                    )?;
                } else {
                    broadcasts.push((addr, pref));
                }
            }
            (255, "lo" | UPLINK | TUNNEL)
                if row["protocol"] == "kernel"
                    && kind == "local"
                    && optional(row, "scope", &["host"]) =>
            {
                require(
                    !addr.is_multicast()
                        && pref.is_none_or(|a| {
                            if dev == "lo" && !v6 {
                                a == std::net::Ipv4Addr::LOCALHOST
                            } else {
                                a == addr
                            }
                        }),
                )?;
                if v6 && contains("fe80::/10", addr) && dev != "lo" && host {
                    require(
                        link_host(addr) && link_hosts.insert(dev) && link_addresses.insert(addr),
                    )?;
                    continue;
                }
                match dev {
                    "lo" if addr.is_loopback()
                        && ((host
                            && (addr == std::net::Ipv4Addr::LOCALHOST
                                || addr == std::net::Ipv6Addr::LOCALHOST))
                            || dst == "127.0.0.0/8") =>
                    {
                        loop_range |= !host;
                    }
                    TUNNEL if host && addr == source => (),
                    UPLINK if host && !addr.is_loopback() && !mesh(addr) && physical.is_none() => {
                        physical = Some(addr)
                    }
                    _ => return Err(BAD),
                }
                if host {
                    local.insert(dev);
                }
            }
            _ => return Err(BAD),
        }
    }
    // IPv4-only DHCP underlay. Both tunnel families still need full proofs.
    // The unspecified gateway is a sentinel, never a forwarding destination.
    if dhcp && v6 {
        let both = BTreeSet::from([TUNNEL, UPLINK]);
        require(
            gateway.is_none()
                && physical.is_none()
                && connected.is_empty()
                && local == BTreeSet::from(["lo", TUNNEL])
                && managed
                && managed_dns
                && link_prefixes == both
                && link_hosts == both
                && multicast == both,
        )?;
        return Ok(std::net::Ipv6Addr::UNSPECIFIED.into());
    }
    let gw = gateway.ok_or(BAD)?;
    let physical = physical.ok_or(BAD)?;
    // A public sentinel owned locally would hit priority 0 instead of 52.
    require(dhcp_source.is_none_or(|a| a == physical))?;
    require(physical != target && physical != gw && gw != target)?;
    require(managed && managed_dns && local.len() == 3 && connected.len() == 1)?;
    if v6 {
        let both = BTreeSet::from([TUNNEL, UPLINK]);
        require(
            link_prefixes == both
                && link_hosts == both
                && multicast == both
                && !link_addresses.contains(&gw),
        )?;
    } else {
        require(
            loop_range
                && loop_broadcast
                && broadcasts
                    .iter()
                    .any(|(addr, _)| matches!(addr,IpAddr::V4(a) if a.octets()[3] == 255)),
        )?;
    }
    let (range, pref) = &connected[0];
    require(captured_lan.is_none_or(|dst| dst == range))?;
    for (addr, src) in broadcasts {
        require(
            contains(range, addr)
                && matches!(addr,IpAddr::V4(a) if matches!(a.octets()[3],0|255))
                && src.is_none_or(|a| a == physical),
        )?;
    }
    for addr in [physical, gw] {
        require(!matches!(addr,IpAddr::V4(a) if matches!(a.octets()[3],0|255)))?;
    }
    require(
        contains(range, physical)
            && pref.is_none_or(|p| p == physical)
            && (v6 || contains(range, gw)),
    )?;
    Ok(gw)
}

pub(super) fn lookup(row: &Value, dst: IpAddr, uid: u32) -> Result<Lookup> {
    let metric = if dst.is_ipv6() {
        fields(
            row,
            &[
                "type", "dst", "from", "uid", "prefsrc", "table", "dev", "flags", "metric", "pref",
            ],
        )?;
        // iproute2 may omit the UID echo for an unspecified IPv6 source.
        // Never invent an echo. The actual command and RPDB remain mandatory.
        require(
            row["from"] == "::"
                && row["pref"] == "medium"
                && row.get("uid").is_none_or(|v| v == uid),
        )?;
        Some(u32::try_from(row["metric"].as_u64().ok_or(BAD)?).map_err(|_| BAD)?)
    } else {
        fields(
            row,
            &[
                "type", "dst", "uid", "prefsrc", "table", "dev", "flags", "cache",
            ],
        )?;
        require(row["uid"] == uid && row["cache"].as_array().is_some_and(Vec::is_empty))?;
        None
    };
    require(
        row["dev"] == TUNNEL
            && table(row)? == 52
            && row["flags"].as_array().is_some_and(Vec::is_empty)
            && ip(&row["dst"], dst.is_ipv6())? == dst
            && optional(row, "type", &["unicast"]),
    )?;
    let source = ip(&row["prefsrc"], dst.is_ipv6())?;
    require(mesh(source) && source != DNS4 && source != DNS6)?;
    Ok(Lookup { source, metric })
}

/// Adapt only the selected DHCP vocabulary. Reject both an alias collision
/// and extra policy rules before sharing the static profile's route proof.
pub(super) fn normalize_dhcp(
    rows: &mut Vec<Value>,
    query: super::routes::Query,
    dhcp: crate::domain::policy::DhcpProfile,
) -> Result<()> {
    use super::routes::Query;
    use serde_json::json;
    require(dhcp.valid())?;
    match query {
        Query::Rules(false) => {
            require(
                rows.get(1)
                    == Some(
                        &json!({"priority":5100,"src":"all","dst":dhcp.router,"table":"main","suppress_prefixlen":0}),
                    ),
            )?;
            rows.remove(1);
        }
        Query::Link => {
            for row in rows {
                require(row["ifname"] != UPLINK)?;
                if row["ifname"] == dhcp.interface {
                    row["ifname"] = json!(UPLINK);
                }
                // Only cosmetic, queue and hardware metadata. Never discard a
                // master, alternate link type, routing namespace or tunnel owner.
                let obj = row.as_object_mut().ok_or(BAD)?;
                for k in [
                    "address",
                    "broadcast",
                    "allmulti",
                    "altnames",
                    "gro_ipv4_max_size",
                    "gro_max_size",
                    "group",
                    "gso_ipv4_max_size",
                    "gso_max_segs",
                    "gso_max_size",
                    "inet6_addr_gen_mode",
                    "linkmode",
                    "max_mtu",
                    "min_mtu",
                    "mtu",
                    "netns-immutable",
                    "num_rx_queues",
                    "num_tx_queues",
                    "parentbus",
                    "parentdev",
                    "permaddr",
                    "qdisc",
                    "tso_max_segs",
                    "tso_max_size",
                    "txqlen",
                ] {
                    obj.remove(k);
                }
                require(obj.remove("promiscuity").is_none_or(|v| v == 0))?;
                if row["ifname"] == TUNNEL {
                    let info = row["linkinfo"]["info_data"].as_object_mut().ok_or(BAD)?;
                    for k in [
                        "multi_queue",
                        "numdisabled",
                        "numqueues",
                        "persist",
                        "pi",
                        "vnet_hdr",
                    ] {
                        info.remove(k);
                    }
                }
            }
        }
        Query::Table(v6) => {
            if !v6
                && let Some(i) = rows.iter().position(|r| {
                    r == &json!({"type":"throw","dst":"127.0.0.0/8","table":"52","flags":[]})
                })
            {
                rows.remove(i);
            }
            for row in rows {
                require(row["dev"] != UPLINK)?;
                if row["dev"] == dhcp.interface {
                    row["dev"] = json!(UPLINK);
                }
            }
        }
        _ => (),
    }
    Ok(())
}
