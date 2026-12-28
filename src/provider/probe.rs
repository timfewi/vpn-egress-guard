//! All destinations are fixed service names or scoped provider challenges.
use crate::{
    domain::{address::unicast, diagnosis::Check, identity::label},
    provider::{tls, trace::Trace},
};
use serde::Deserialize;
use std::{
    future::Future,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
use tokio::time::timeout;
use uuid::Uuid;

const CHECK: &str = "am.i.mullvad.net";
const ECHO: &str = "api64.ipify.org";
const LIMIT: usize = 16 * 1024;
const FAILED: &str = "incomplete observations";
/// Separate from other failures only to name the cause for the operator.
pub const LOOKUP: &str = "name lookup failed";

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Family {
    V4,
    V6,
}
impl Family {
    fn accepts(self, ip: IpAddr) -> bool {
        ip.is_ipv4() == (self == Self::V4) && unicast(ip)
    }
}

pub enum Query {
    Provider,
    Independent,
    Config,
    Dns(String),
}
pub struct Reply {
    pub status: u16,
    pub body: Vec<u8>,
}
pub trait Web: Sync {
    fn get(
        &self,
        family: Family,
        query: Query,
    ) -> impl Future<Output = Result<Reply, &'static str>> + Send;
}

pub(crate) struct Https {
    pub v4: Ipv4Addr,
    pub v6: Ipv6Addr,
}
impl Web for Https {
    async fn get(&self, family: Family, query: Query) -> Result<Reply, &'static str> {
        let source = match family {
            Family::V4 => IpAddr::V4(self.v4),
            Family::V6 => IpAddr::V6(self.v6),
        };
        let (host, path, accept) = match &query {
            Query::Provider => (CHECK, "/json", "application/json"),
            Query::Independent => (ECHO, "/", "text/plain"),
            Query::Config => (CHECK, "/config", "application/json"),
            Query::Dns(name) => {
                let (nonce, domain) = name.split_once('.').ok_or(FAILED)?;
                if nonce.len() != 32
                    || !nonce.bytes().all(|c| c.is_ascii_hexdigit())
                    || !challenge_domain(domain)
                {
                    return Err(FAILED);
                }
                (name.as_str(), "/", "application/json")
            }
        };
        // Use the same qualified resolver as applications. Refuse non-global
        // destinations and pin this exact address while retaining TLS SNI.
        let mut candidates = tokio::net::lookup_host((host, 443))
            .await
            .map_err(|_| LOOKUP)?
            .take(33)
            .collect::<Vec<_>>();
        if candidates.len() > 32
            || candidates
                .iter()
                .any(|a| a.port() != 443 || !unicast(a.ip()))
        {
            return Err(FAILED);
        }
        let target = candidates
            .drain(..)
            .find(|a| family.accepts(a.ip()))
            .ok_or(FAILED)?;
        let client = tls::https_client(source, host, target).map_err(|_| FAILED)?;
        let mut response = client
            .get(format!("https://{host}{path}"))
            .header("accept", accept)
            .send()
            .await
            .map_err(|_| FAILED)?;
        if response.remote_addr() != Some(target)
            || response.headers().contains_key("content-encoding")
            || response.status().as_u16() != 200
            || response
                .content_length()
                .is_some_and(|len| len > LIMIT as u64)
        {
            return Err(FAILED);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| FAILED)? {
            if chunk.len() > LIMIT - body.len() {
                return Err(FAILED);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(Reply {
            status: response.status().as_u16(),
            body,
        })
    }
}

async fn read(web: &impl Web, family: Family, query: Query) -> Result<Vec<u8>, &'static str> {
    let reply = timeout(Duration::from_secs(2), web.get(family, query))
        .await
        .map_err(|_| FAILED)??;
    if reply.status != 200 || reply.body.is_empty() || reply.body.len() > LIMIT {
        return Err(FAILED);
    }
    Ok(reply.body)
}

fn challenge_domain(s: &str) -> bool {
    s.len() <= 220
        && s.starts_with("dnsleak.")
        && s.ends_with(".mullvad.net")
        && s.split('.').all(label)
}

#[derive(Deserialize)]
struct Config {
    dns_leak_domain: String,
}
#[derive(Deserialize)]
struct Resolver {
    ip: IpAddr,
    mullvad_dns: bool,
    mullvad_dns_hostname: String,
}
#[derive(Deserialize)]
struct Connection {
    ip: IpAddr,
    mullvad_exit_ip: bool,
    mullvad_exit_ip_hostname: String,
}

async fn dns(web: &impl Web, family: Family, domain: &str) -> Result<String, &'static str> {
    let query = Query::Dns(format!("{}.{domain}", Uuid::new_v4().simple()));
    let bytes = read(web, family, query).await?;
    let records: Vec<crate::protocol::strict::Object<Resolver>> =
        serde_json::from_slice(&bytes).map_err(|_| FAILED)?;
    if !(1..=16).contains(&records.len())
        || records.iter().any(|crate::protocol::strict::Object(r)| {
            !r.mullvad_dns || !unicast(r.ip) || !label(&r.mullvad_dns_hostname)
        })
    {
        return Err(FAILED);
    }
    Ok(records[0].0.mullvad_dns_hostname.clone())
}

async fn attribution(web: &impl Web) -> Result<String, &'static str> {
    let bytes = read(web, Family::V4, Query::Config).await?;
    let config: Config = crate::protocol::object(&bytes)?;
    let domain = config.dns_leak_domain.to_ascii_lowercase();
    if !challenge_domain(&domain) {
        return Err(FAILED);
    }
    use Family::*;
    let (one, _, _, _, _, _) = tokio::try_join!(
        dns(web, V4, &domain),
        dns(web, V6, &domain),
        dns(web, V4, &domain),
        dns(web, V6, &domain),
        dns(web, V4, &domain),
        dns(web, V6, &domain)
    )?;
    Ok(one)
}

async fn addresses(web: &impl Web, family: Family) -> Result<(String, Vec<IpAddr>), &'static str> {
    let (first, second) = tokio::try_join!(
        read(web, family, Query::Provider),
        read(web, family, Query::Independent)
    )?;
    let primary: Connection = crate::protocol::object(&first)?;
    let other: IpAddr = std::str::from_utf8(&second)
        .map_err(|_| FAILED)?
        .trim()
        .parse()
        .map_err(|_| FAILED)?;
    if !primary.mullvad_exit_ip
        || !family.accepts(primary.ip)
        || !family.accepts(other)
        || !label(&primary.mullvad_exit_ip_hostname)
    {
        return Err(FAILED);
    }
    Ok((
        primary.mullvad_exit_ip_hostname.to_ascii_lowercase(),
        vec![primary.ip, other],
    ))
}

pub(crate) struct Readings {
    pub relay: String,
    pub resolver: String,
    pub v4: Vec<IpAddr>,
    pub v6: Vec<IpAddr>,
}
pub(crate) async fn collect(web: &impl Web, trace: &Trace) -> Result<Readings, &'static str> {
    timeout(Duration::from_millis(2700), async {
        let ((relay, v4), (cross_check, v6), resolver) = tokio::try_join!(
            trace.watch(Check::Ipv4, addresses(web, Family::V4)),
            trace.watch(Check::Ipv6, addresses(web, Family::V6)),
            trace.watch(Check::Dns, attribution(web))
        )?;
        if relay != cross_check {
            trace.note(Check::Exit, false);
            return Err(FAILED);
        }
        Ok(Readings {
            relay,
            resolver,
            v4,
            v6,
        })
    })
    .await
    .map_err(|_| FAILED)?
}
