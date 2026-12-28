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
        let index = u32::try_from(row["ifindex"].as_u64().ok_or(BAD)?).map_err(|_| BAD)?;
        let actual = row["flags"].as_array().ok_or(BAD)?;
        require(
            ids.insert(index)
                && index > 0
                && (index == 1) == (name == "lo")
                && row["link_type"] == kind
                && actual.len() == flags.len()
                && flags.iter().all(|f| actual.iter().any(|v| v == f))
                && ["master", "link_netnsid", "link_index", "link"]
                    .iter()
                    .all(|k| row.get(*k).is_none())
                && (row["operstate"] == "UP" || name != UPLINK && row["operstate"] == "UNKNOWN"),
        )?;
        if name == TUNNEL {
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

pub(super) fn routes(rows: &[Value], v6: bool, source: IpAddr) -> Result<IpAddr> {
    let mut seen = BTreeSet::new();
    let mut gateway = None;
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
        common(row)?;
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
            require(unicast && optional(row, "scope", &["global"]))?;
            match (id, dev) {
                (52, TUNNEL)
                    if !managed
                        && row.get("gateway").is_none()
                        && pref.is_none_or(|ip| ip == source) =>
                {
                    managed = true
                }
                (254, UPLINK)
                    if gateway.is_none() && row["protocol"] == "static" && pref.is_none() =>
                {
                    let gw = ip(&row["gateway"], v6)?;
                    require(
                        !gw.is_unspecified()
                            && !gw.is_loopback()
                            && !gw.is_multicast()
                            && !mesh(gw)
                            && (!v6 || contains("fe80::/10", gw)),
                    )?;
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
            (52, TUNNEL) => require(
                unicast
                    && mesh(addr)
                    && bits >= if v6 { 48 } else { 10 }
                    && pref.is_none_or(|a| a == source)
                    && optional(row, "scope", &["link", "global"]),
            )?,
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
                    require(dst == "fe80::/64" && pref.is_none())?;
                } else {
                    connected.push((format!("{addr}/{bits}"), pref));
                }
            }
            (254, TUNNEL)
                if v6
                    && dst == "fe80::/64"
                    && unicast
                    && pref.is_none()
                    && row["protocol"] == "kernel"
                    && optional(row, "scope", &["link"]) => {}
            (255, "lo" | UPLINK | TUNNEL)
                if v6
                    && kind == "multicast"
                    && dst == "ff00::/8"
                    && pref.is_none()
                    && optional(row, "scope", &["link"]) => {}
            (255, "lo" | UPLINK)
                if !v6 && kind == "broadcast" && host && optional(row, "scope", &["link"]) =>
            {
                if dev == "lo" {
                    require(
                        matches!(dst, "127.0.0.0" | "127.255.255.255")
                            && pref.is_none_or(|a| a.is_loopback()),
                    )?;
                } else {
                    broadcasts.push((addr, pref));
                }
            }
            (255, "lo" | UPLINK | TUNNEL)
                if kind == "local" && optional(row, "scope", &["host"]) =>
            {
                require(
                    !addr.is_multicast()
                        && pref.is_none_or(|a| a == addr || (dev == "lo" && a.is_loopback())),
                )?;
                if v6 && contains("fe80::/10", addr) && dev != "lo" && host {
                    continue;
                }
                match dev {
                    "lo" if addr.is_loopback()
                        && ((host
                            && (addr == std::net::Ipv4Addr::LOCALHOST
                                || addr == std::net::Ipv6Addr::LOCALHOST))
                            || dst == "127.0.0.0/8") => {}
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
    let gw = gateway.ok_or(BAD)?;
    let physical = physical.ok_or(BAD)?;
    require(managed && local.len() == 3 && connected.len() == 1 && physical != gw)?;
    let (range, pref) = &connected[0];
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

pub(super) fn lookup(row: &Value, dst: IpAddr, uid: u32) -> Result<IpAddr> {
    fields(
        row,
        &[
            "type", "dst", "uid", "prefsrc", "table", "dev", "flags", "cache", "metric", "pref",
        ],
    )?;
    common(row)?;
    require(
        row["dev"] == TUNNEL
            && table(row)? == 52
            && row["uid"] == uid
            && ip(&row["dst"], dst.is_ipv6())? == dst
            && optional(row, "type", &["unicast"])
            && row
                .get("cache")
                .is_none_or(|v| v.as_array().is_some_and(Vec::is_empty)),
    )?;
    let source = ip(&row["prefsrc"], dst.is_ipv6())?;
    require(mesh(source) && source != DNS4 && source != DNS6)?;
    Ok(source)
}
