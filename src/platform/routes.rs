//! Read-only path observations in the host network namespace. The notifier
//! brackets every sample so a transient change and return still invalidates it.
use crate::{
    domain::{
        identity::{Observed, Path, Stamp},
        policy::{CONTROLLER, DNS4, DNS6},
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

#[derive(Clone, Copy)]
pub enum Query {
    Link,
    Table(bool),
    Rules(bool),
    Lookup(IpAddr, u32),
}
pub trait Source: Sync {
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str>;
    fn stamp(&self) -> Result<Uuid, &'static str>;
    fn read(&self, query: Query) -> impl Future<Output = Result<Vec<u8>, &'static str>> + Send;
}

impl Source for Monitor {
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str> {
        files::system_file(RESOLVER, 4096).map_err(|_| BAD)
    }
    fn stamp(&self) -> Result<Uuid, &'static str> {
        Monitor::stamp(self)
    }
    async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
        let family = |v6: bool| if v6 { "-6" } else { "-4" };
        let (target, user);
        let args: &[&str] = match query {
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
        process::invoke(
            tokio::process::Command::new("/run/current-system/sw/bin/ip"),
            args,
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
    let Value::Array(data) = unique_json(&bytes).map_err(|_| BAD)? else {
        return Err(BAD);
    };
    if data.is_empty() || data.len() > 4096 || !data.iter().all(Value::is_object) {
        return Err(BAD);
    }
    Ok(data)
}

async fn lookup(s: &impl Source, ip: IpAddr, uid: u32) -> Result<IpAddr, &'static str> {
    let rows = rows(s, Query::Lookup(ip, uid)).await?;
    let [row] = rows.as_slice() else {
        return Err(BAD);
    };
    topology::lookup(row, ip, uid)
}
async fn matching(s: &impl Source, ip: IpAddr) -> Result<IpAddr, &'static str> {
    let (a, b) = tokio::try_join!(lookup(s, ip, SAMPLE_APP), lookup(s, ip, CONTROLLER))?;
    (a == b).then_some(a).ok_or(BAD)
}
async fn family(s: &impl Source, v6: bool) -> Result<(IpAddr, IpAddr), &'static str> {
    // Route lookups only. No packets are sent to these public sentinels.
    let target: IpAddr = if v6 { "2620:fe::fe" } else { "9.9.9.9" }
        .parse()
        .map_err(|_| BAD)?;
    let (tables, rules, source) = tokio::try_join!(
        rows(s, Query::Table(v6)),
        rows(s, Query::Rules(v6)),
        matching(s, target)
    )?;
    topology::rules(&rules, v6)?;
    let gateway = topology::routes(&tables, v6, source)?;
    Ok((source, gateway))
}

pub async fn sample(s: &impl Source) -> Result<Observed, &'static str> {
    let events = s.stamp()?;
    let (bytes, resolver_stamp) = s.resolver_file()?;
    let resolver = resolver(&bytes)?;
    let (links, (v4, gateway4), (v6, gateway6), dns4, dns6) = tokio::try_join!(
        rows(s, Query::Link),
        family(s, false),
        family(s, true),
        matching(s, DNS4.into()),
        matching(s, DNS6.into())
    )?;
    let (index, uplink) = topology::links(&links)?;
    if v4 != dns4
        || v6 != dns6
        || (bytes, resolver_stamp) != s.resolver_file()?
        || events.is_nil()
        || events != s.stamp()?
    {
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
