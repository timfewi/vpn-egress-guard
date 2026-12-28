//! Boundary between authenticated observations and the pure evidence rule.
pub mod catalog;
pub mod local;
pub mod probe;
pub mod tls;
pub mod trace;
use crate::{
    domain::{
        diagnosis::Check,
        identity::{Observed, label},
        lease::Evidence,
        profile::Intent,
    },
    platform::{routes, watch::Monitor},
};
use catalog::{Local, Selected};
use probe::Web;
use serde::Deserialize;
use std::{future::Future, net::IpAddr};
use trace::Trace;

pub trait Routes: Sync {
    type Path: Eq + Send + Sync;
    /// A successful sample already requires both families, tunnel, resolver,
    /// event continuity and matching effective app/verifier paths.
    fn sample(&self) -> impl Future<Output = Result<Self::Path, &'static str>> + Send;
}

#[derive(Clone, PartialEq, Eq)]
pub struct Snapshot<P> {
    pub selected: Selected,
    pub path: P,
}

pub async fn snapshot<R: Routes>(
    api: &impl Local,
    routes: &R,
    intent: &Intent,
    trace: &Trace,
) -> Result<Snapshot<R::Path>, &'static str> {
    let (selected, path) = tokio::try_join!(
        trace.watch(Check::Exit, catalog::current(api, intent)),
        trace.watch(Check::Path, routes.sample())
    )?;
    Ok(Snapshot { selected, path })
}

/// Normalized facts are not authority. A live caller must authenticate both
/// transports and provide independently sampled snapshots around the probes.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Facts {
    selected: String,
    before: String,
    after: String,
    relay: String,
    eligible: bool,
    routes_stable: bool,
    reachable: bool,
    ipv4: Vec<IpAddr>,
    ipv6: Vec<IpAddr>,
    resolver: String,
    dns_attributed: bool,
    fallback: bool,
}

impl Facts {
    pub fn evidence(&self, generation: u64, observed_generation: u64, age_ms: u64) -> Evidence {
        let agrees = |pair: &[IpAddr], v4| matches!(pair, [a,b] if a == b && a.is_ipv4() == v4 && !a.is_unspecified() && !a.is_loopback() && !a.is_multicast());
        Evidence {
            ipv4: agrees(&self.ipv4, true),
            ipv6: agrees(&self.ipv6, false),
            dns: self.dns_attributed && label(&self.resolver) && !self.fallback,
            reachable: self.reachable,
            identity: self.eligible
                && label(&self.selected)
                && self.selected == self.before
                && self.before == self.after
                && self.relay.eq_ignore_ascii_case(&self.selected),
            routes: self.routes_stable,
            generation,
            observed_generation,
            age_ms,
        }
    }
}

pub async fn inspect<R: Routes>(
    api: &impl Local,
    routes: &R,
    intent: &Intent,
    web: &impl Web,
    before: &Snapshot<R::Path>,
    trace: &Trace,
) -> Result<(Snapshot<R::Path>, Facts), &'static str> {
    let observations = probe::collect(web, trace).await?;
    let after = snapshot(api, routes, intent, trace).await?;
    let facts = Facts {
        selected: before.selected.exit.relay.clone(),
        before: before.selected.exit.relay.clone(),
        after: after.selected.exit.relay.clone(),
        relay: observations.relay,
        eligible: before.selected == after.selected,
        routes_stable: before.path == after.path,
        reachable: true,
        ipv4: observations.v4,
        ipv6: observations.v6,
        resolver: observations.resolver,
        dns_attributed: true,
        fallback: false,
    };
    Ok((after, facts))
}
impl Routes for Monitor {
    type Path = Observed;
    async fn sample(&self) -> Result<Observed, &'static str> {
        routes::sample(self).await
    }
}
