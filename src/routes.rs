//! Read-only path observations in the host network namespace. The notifier
//! brackets every sample so a transient change and return still invalidates it.
use crate::{
    address::contains,
    files,
    policy::{CONTROLLER, DNS4, DNS6, TUNNEL},
    process::{self, Tool},
    provider::Routes,
    watch::Monitor,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use uuid::Uuid;

const BAD: &str = "unqualified network path";
const SAMPLE_APP: u32 = 65534;
const RESOLVER: &[&str] = &["etc", "resolv.conf"];

#[derive(Clone, Copy)]
pub enum Query {
    Link,
    Table(bool),
    Rules(bool),
    Lookup(IpAddr, u32),
    Resolver,
}
pub trait Source: Sync {
    fn stamp(&self) -> Result<Uuid, &'static str>;
    fn read(&self, query: Query) -> impl Future<Output = Result<Vec<u8>, &'static str>> + Send;
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Path {
    pub index: u32,
    pub v4: Ipv4Addr,
    pub v6: Ipv6Addr,
    pub resolver: IpAddr,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Observed {
    pub path: Path,
    pub events: Uuid,
}

impl Source for Monitor {
    fn stamp(&self) -> Result<Uuid, &'static str> {
        Monitor::stamp(self)
    }
    async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
        let family = |v6: bool| if v6 { "-6" } else { "-4" };
        let (target, user);
        let args: &[&str] = match query {
            Query::Link => &["-j", "link", "show", "dev", TUNNEL],
            Query::Table(v6) => &["-j", family(v6), "route", "show", "table", "all"],
            Query::Rules(v6) => &["-j", family(v6), "rule", "show"],
            Query::Lookup(ip, uid) => {
                target = ip.to_string();
                user = uid.to_string();
                &[
                    "-j",
                    family(ip.is_ipv6()),
                    "route",
                    "get",
                    &target,
                    "uid",
                    &user,
                ]
            }
            Query::Resolver => {
                return files::system_file(RESOLVER, 4096)
                    .map(|p| p.0)
                    .map_err(|_| BAD);
            }
        };
        process::invoke(Tool::Ip, args, &[], Duration::from_millis(450)).await
    }
}

pub fn resolver(bytes: &[u8]) -> Result<IpAddr, &'static str> {
    if bytes.len() > 4096 {
        return Err(BAD);
    }
    let mut selected = None;
    for line in std::str::from_utf8(bytes).map_err(|_| BAD)?.lines() {
        let clean = line.split('#').next().unwrap_or_default();
        let parts: Vec<_> = clean.split_ascii_whitespace().collect();
        match &parts[..] {
            [] => (),
            ["nameserver", addr] if selected.is_none() => {
                let ip: IpAddr = addr.parse().map_err(|_| BAD)?;
                if ip != DNS4 && ip != DNS6 {
                    return Err(BAD);
                }
                selected = Some(ip);
            }
            _ => return Err(BAD),
        }
    }
    selected.ok_or(BAD)
}

async fn rows(s: &impl Source, q: Query) -> Result<Vec<Value>, &'static str> {
    let bytes = s.read(q).await?;
    if bytes.len() > 512 * 1024 {
        return Err(BAD);
    }
    let data: Vec<Value> = serde_json::from_slice(&bytes).map_err(|_| BAD)?;
    if data.is_empty() || data.len() > 4096 || data.iter().any(|r| !r.is_object()) {
        return Err(BAD);
    }
    Ok(data)
}

async fn link(s: &impl Source) -> Result<u32, &'static str> {
    let [item]: [Value; 1] = rows(s, Query::Link).await?.try_into().map_err(|_| BAD)?;
    let flags = item["flags"].as_array().ok_or(BAD)?;
    if item["ifname"] != TUNNEL
        || !["UP", "LOWER_UP"]
            .iter()
            .all(|f| flags.iter().any(|v| v == f))
    {
        return Err(BAD);
    }
    let index = u32::try_from(item["ifindex"].as_u64().ok_or(BAD)?).map_err(|_| BAD)?;
    if index <= 1 {
        return Err(BAD);
    }
    Ok(index)
}
fn managed(table: &Value) -> bool {
    table == 52 || table == "52"
}
fn check_tables(rows: Vec<Value>, v6: bool) -> Result<(), &'static str> {
    let mut found = false;
    for row in rows {
        if row.get("nexthops").is_some() || row.get("nhid").is_some() {
            return Err(BAD);
        }
        if row["dev"] != TUNNEL {
            continue;
        }
        let prefix = row["dst"].as_str().ok_or(BAD)?;
        if prefix == "default" {
            if found
                || !managed(&row["table"])
                || row.get("gateway").is_some()
                || row.get("type").is_some_and(|t| t != "unicast")
            {
                return Err(BAD);
            }
            found = true;
        } else {
            // No routed LAN or public subnets. Only host/mesh service prefixes
            // and link-local plumbing can coexist with the managed default.
            let (addr, bits) = prefix
                .split_once('/')
                .unwrap_or((prefix, if v6 { "128" } else { "32" }));
            let ip: IpAddr = addr.parse().map_err(|_| BAD)?;
            let bits: u32 = bits.parse().map_err(|_| BAD)?;
            let allowed = if v6 {
                (bits >= 48 && contains("fd7a:115c:a1e0::/48", ip))
                    || (bits >= 10 && contains("fe80::/10", ip))
                    || (bits >= 8 && contains("ff00::/8", ip))
            } else {
                bits >= 10 && contains("100.64.0.0/10", ip)
            };
            if !allowed || ip.is_ipv6() != v6 || bits > if v6 { 128 } else { 32 } {
                return Err(BAD);
            }
        }
    }
    found.then_some(()).ok_or(BAD)
}
fn check_rules(rows: Vec<Value>) -> Result<(), &'static str> {
    let mut lookup = false;
    for row in rows {
        // Reject UID, protocol, port, input/output device, goto, VRF and
        // destination-specific routing. Only unmarked paths are qualified.
        if row.as_object().ok_or(BAD)?.keys().any(|k| {
            !matches!(
                k.as_str(),
                "priority"
                    | "src"
                    | "dst"
                    | "table"
                    | "fwmark"
                    | "fwmask"
                    | "protocol"
                    | "action"
                    | "type"
            )
        }) || ["src", "dst"]
            .iter()
            .any(|k| row.get(*k).is_some_and(|v| v != "all"))
        {
            return Err(BAD);
        }
        if row.get("fwmark").is_some() {
            if !(row["fwmark"] == "0x80000" || row["fwmark"] == 524288)
                || !(row["fwmask"] == "0xff0000" || row["fwmask"] == 16711680)
            {
                return Err(BAD);
            }
        } else if managed(&row["table"]) {
            lookup = true;
        } else if !["local", "main", "default", "255", "254", "253"]
            .iter()
            .any(|t| row["table"] == *t)
            && !matches!(row["table"].as_u64(), Some(253..=255))
        {
            return Err(BAD);
        }
    }
    lookup.then_some(()).ok_or(BAD)
}

async fn lookup(s: &impl Source, ip: IpAddr, uid: u32) -> Result<IpAddr, &'static str> {
    let [row]: [Value; 1] = rows(s, Query::Lookup(ip, uid))
        .await?
        .try_into()
        .map_err(|_| BAD)?;
    if row["dev"] != TUNNEL
        || !managed(&row["table"])
        || row["uid"] != uid
        || row["dst"].as_str().and_then(|s| s.parse::<IpAddr>().ok()) != Some(ip)
        || row.get("gateway").is_some()
        || row.get("type").is_some_and(|v| v != "unicast")
    {
        return Err(BAD);
    }
    let source: IpAddr = row["prefsrc"]
        .as_str()
        .ok_or(BAD)?
        .parse()
        .map_err(|_| BAD)?;
    let range = if ip.is_ipv6() {
        "fd7a:115c:a1e0::/48"
    } else {
        "100.64.0.0/10"
    };
    if !contains(range, source) || source == DNS4 || source == DNS6 {
        return Err(BAD);
    }
    Ok(source)
}
async fn matching(s: &impl Source, ip: IpAddr) -> Result<IpAddr, &'static str> {
    let (a, b) = tokio::try_join!(lookup(s, ip, SAMPLE_APP), lookup(s, ip, CONTROLLER))?;
    (a == b).then_some(a).ok_or(BAD)
}
async fn family(s: &impl Source, v6: bool) -> Result<IpAddr, &'static str> {
    // Route lookups only. No packets are sent to these public sentinels.
    let target: IpAddr = if v6 { "2620:fe::fe" } else { "9.9.9.9" }
        .parse()
        .map_err(|_| BAD)?;
    let (tables, rules, source) = tokio::try_join!(
        rows(s, Query::Table(v6)),
        rows(s, Query::Rules(v6)),
        matching(s, target)
    )?;
    check_tables(tables, v6)?;
    check_rules(rules)?;
    Ok(source)
}

pub async fn sample(s: &impl Source) -> Result<Observed, &'static str> {
    let events = s.stamp()?;
    let resolver = resolver(&s.read(Query::Resolver).await?)?;
    let (index, v4, v6, dns) = tokio::try_join!(
        link(s),
        family(s, false),
        family(s, true),
        matching(s, resolver)
    )?;
    if events != s.stamp()? || dns != if resolver.is_ipv6() { v6 } else { v4 } {
        return Err(BAD);
    }
    let (IpAddr::V4(v4), IpAddr::V6(v6)) = (v4, v6) else {
        return Err(BAD);
    };
    Ok(Observed {
        path: Path {
            index,
            v4,
            v6,
            resolver,
        },
        events,
    })
}
impl Routes for Monitor {
    type Path = Observed;
    async fn sample(&self) -> Result<Observed, &'static str> {
        sample(self).await
    }
}
