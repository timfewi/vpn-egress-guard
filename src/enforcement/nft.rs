//! The only kernel adapter. A zero exit status alone is not an acknowledgement.
use crate::{
    domain::policy::Links,
    enforcement::{
        readback::{self, TABLE, View},
        render,
        service::Tunnel,
        worker::{Budget, Entry, Fence},
    },
    platform::{clock, process},
    protocol::worker::FAILED,
};
use std::time::Duration;
use tokio::process::Command;

const NFT: &str = "/run/current-system/sw/bin/nft";
const JSON: &[&str] = &["-a", "-j", "-n", "list", "table", "inet", TABLE];
const TEXT: &[&str] = &["-a", "-n", "list", "table", "inet", TABLE];
static HELPER: Fence = Fence::new();

// Never implement an aggregate timeout by dropping an in-flight child. The
// cleanup allowance is for reaping only and cannot rescue a late result.
async fn invoke(budget: &mut Budget, args: &[&str], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let allowance = budget.begin(clock::sample())?;
    let flight = HELPER.enter()?;
    let result = process::invoke(
        Command::new(NFT),
        args,
        input,
        Duration::from_millis(allowance),
    )
    .await;
    if !matches!(result, Err(process::Failure::Unconfirmed)) {
        flight.reaped();
    }
    let output = result.map_err(|_| FAILED)?;
    budget.complete(clock::sample())?;
    Ok(output)
}

pub(super) struct Filter {
    links: Option<Links>,
    closed: Option<View>,
}
impl Filter {
    pub(super) fn new(links: Option<Links>) -> Self {
        Self {
            links,
            closed: None,
        }
    }
    async fn observe(
        &self,
        budget: &mut Budget,
        tunnel: Option<Tunnel<'_>>,
    ) -> Result<View, &'static str> {
        let before = invoke(budget, JSON, &[]).await?;
        let listing = invoke(budget, TEXT, &[]).await?;
        let after = invoke(budget, JSON, &[]).await?;
        let identity = tunnel.map(Tunnel::finish).transpose()?;
        // Sample only after checking both sides of device/event continuity.
        let elapsed = budget.check(clock::sample())?;
        match identity {
            Some(id) => readback::observe_lease(
                &before,
                &listing,
                &after,
                self.links.as_ref().ok_or(FAILED)?,
                true,
                id,
                elapsed,
            ),
            None => readback::observe(&before, &listing, &after, self.links.as_ref(), true),
        }
    }
    pub(super) async fn reset(&mut self) -> Result<(), &'static str> {
        let mut budget = Budget::new(clock::sample(), true);
        self.closed = None;
        let batch = render::base(self.links.as_ref())?;
        invoke(&mut budget, &["-f", "-"], batch.as_bytes()).await?;
        let view = self.observe(&mut budget, None).await?;
        budget.check(clock::sample())?;
        self.closed = Some(view);
        Ok(())
    }
    pub(super) async fn checked(
        &self,
        mut budget: Budget,
        tunnel: Option<Tunnel<'_>>,
    ) -> Result<Option<Entry>, &'static str> {
        let router = self
            .links
            .as_ref()
            .and_then(|l| l.dhcp.as_ref())
            .map(|p| p.router)
            .filter(|router| {
                tunnel
                    .as_ref()
                    .is_some_and(|t| t.expected.gateway == *router)
            });
        let view = self.observe(&mut budget, tunnel).await?;
        if view.router != router {
            return Err(FAILED);
        }
        if !self.closed.as_ref().is_some_and(|v| v.same_base(&view)) {
            return Err(FAILED);
        }
        budget.check(clock::sample())?;
        Ok(view.entry)
    }
    pub(super) async fn install(
        &self,
        mut budget: Budget,
        tunnel: Tunnel<'_>,
        ttl: u64,
    ) -> Result<Option<Entry>, &'static str> {
        if self.links.is_none() || self.closed.is_none() {
            return Err(FAILED);
        }
        let batch = render::grant_for(
            self.links.as_ref().ok_or(FAILED)?,
            tunnel.expected.index,
            tunnel.expected.gateway,
            ttl,
        )?;
        invoke(&mut budget, &["-f", "-"], batch.as_bytes()).await?;
        self.checked(budget, Some(tunnel)).await
    }
}
