//! Read-only path observations in the host network namespace. The notifier
//! brackets every sample so a transient change and return still invalidates it.
use crate::{
    domain::{
        identity::{Observed, Path, Stamp},
        policy::{CONTROLLER, DNS4, DNS6, DhcpProfile},
    },
    platform::{files, process, topology, watch::Monitor},
    protocol::unique_json,
};
use serde_json::Value;
use std::{future::Future, net::IpAddr, time::Duration};
use uuid::Uuid;

pub(super) const BAD: &str = "unqualified network path";
const SAMPLE_APP: u32 = 65534;
const RESOLVER: &[&str] = &["etc", "resolv.conf"];

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Query {
    Link,
    Table(bool),
    Rules(bool),
    Lookup(IpAddr, u32),
}
impl Query {
    /// Exact arguments of the read-only adapter, also observable offline.
    /// A response field never chooses the caller, family or destination.
    pub fn args(self) -> Vec<String> {
        let family = |v6: bool| if v6 { "-6" } else { "-4" };
        let (target, user);
        let args: &[&str] = match self {
            Query::Link => &["-j", "-d", "link", "show"],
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
        };
        args.iter().map(|arg| (*arg).to_owned()).collect()
    }
}

pub trait Source: Sync {
    fn dhcp(&self) -> Option<DhcpProfile> {
        None
    }
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str>;
    fn stamp(&self) -> Result<Uuid, &'static str>;
    fn read(&self, query: Query) -> impl Future<Output = Result<Vec<u8>, &'static str>> + Send;
}

impl Source for Monitor {
    fn dhcp(&self) -> Option<DhcpProfile> {
        self.dhcp.clone()
    }
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str> {
        files::system_file(RESOLVER, 4096).map_err(|_| BAD)
    }
    fn stamp(&self) -> Result<Uuid, &'static str> {
        Monitor::stamp(self)
    }
    async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
        let args = query.args();
        process::invoke(
            tokio::process::Command::new("/run/current-system/sw/bin/ip"),
            &args.iter().map(String::as_str).collect::<Vec<_>>(),
            &[],
            Duration::from_millis(450),
        )
        .await
        .map_err(|_| BAD)
    }
}

pub fn resolver(bytes: &[u8]) -> Result<IpAddr, &'static str> {
    if bytes.len() > 4096
        || bytes
            .iter()
            .any(|b| !b.is_ascii_graphic() && !matches!(*b, b' ' | b'\t' | b'\n'))
    {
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
    let Value::Array(mut data) = unique_json(&bytes).map_err(|_| BAD)? else {
        return Err(BAD);
    };
    if data.is_empty() || data.len() > 4096 || !data.iter().all(Value::is_object) {
        return Err(BAD);
    }
    if let Some(dhcp) = s.dhcp() {
        topology::normalize_dhcp(&mut data, q, dhcp)?;
    }
    Ok(data)
}

async fn lookup(s: &impl Source, ip: IpAddr, uid: u32) -> Result<topology::Lookup, &'static str> {
    let rows = rows(s, Query::Lookup(ip, uid)).await?;
    let [row] = rows.as_slice() else {
        return Err(BAD);
    };
    topology::lookup(row, ip, uid)
}
async fn matching(s: &impl Source, ip: IpAddr) -> Result<topology::Lookup, &'static str> {
    let (a, b) = tokio::try_join!(lookup(s, ip, SAMPLE_APP), lookup(s, ip, CONTROLLER))?;
    (a == b).then_some(a).ok_or(BAD)
}
async fn family(s: &impl Source, v6: bool) -> Result<(IpAddr, IpAddr), &'static str> {
    // Route lookups only. No packets are sent to these public sentinels.
    let target: IpAddr = if v6 { "2620:fe::fe" } else { "9.9.9.9" }
        .parse()
        .map_err(|_| BAD)?;
    let resolver: IpAddr = if v6 { DNS6.into() } else { DNS4.into() };
    let (tables, rules, internet, dns) = tokio::try_join!(
        rows(s, Query::Table(v6)),
        rows(s, Query::Rules(v6)),
        matching(s, target),
        matching(s, resolver)
    )?;
    // A missing IPv6 UID echo is only meaningful in this complete context:
    // both actual UID queries, both destinations and no UID-dependent policy.
    topology::rules(&rules, v6)?;
    let gateway = topology::routes(&tables, target, internet, dns, s.dhcp().is_some())?;
    Ok((internet.source, gateway))
}

pub async fn sample(s: &impl Source) -> Result<Observed, &'static str> {
    let events = s.stamp()?;
    let (bytes, resolver_stamp) = s.resolver_file()?;
    let resolver = resolver(&bytes)?;
    let (links, (v4, gateway4), (v6, gateway6)) =
        tokio::try_join!(rows(s, Query::Link), family(s, false), family(s, true))?;
    let (index, uplink) = topology::links(&links)?;
    if (bytes, resolver_stamp) != s.resolver_file()? || events.is_nil() || events != s.stamp()? {
        return Err(BAD);
    }
    let (IpAddr::V4(v4), IpAddr::V6(v6), IpAddr::V4(gateway4), IpAddr::V6(gateway6)) =
        (v4, v6, gateway4, gateway6)
    else {
        return Err(BAD);
    };
    Ok(Observed {
        path: Path {
            index,
            uplink,
            v4,
            v6,
            gateway4,
            gateway6,
            resolver,
            resolver_stamp,
        },
        events,
    })
}

pub(crate) fn same_resolver(path: &Path) -> bool {
    files::system_file(RESOLVER, 4096).is_ok_and(|(bytes, stamp)| {
        stamp == path.resolver_stamp && resolver(&bytes) == Ok(path.resolver)
    })
}
