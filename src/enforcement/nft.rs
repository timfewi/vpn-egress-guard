//! The only kernel adapter. A zero exit status alone is not an acknowledgement.
use crate::{
    domain::{lease, policy::Links},
    enforcement::{
        readback::{self, TABLE, View},
        render,
        service::Tunnel,
        worker::{Entry, Fence},
    },
    platform::{clock, process},
    protocol::worker::FAILED,
};
use std::time::Duration;
use tokio::process::Command;

const NFT: &str = "/run/current-system/sw/bin/nft";
// One mutation and three observations, serialized. Failed commands may also
// spend 150 ms reaping. Never implement an aggregate timeout by dropping one.
const COMMAND: Duration = Duration::from_millis(150);
static HELPER: Fence = Fence::new();
async fn invoke(args: &[&str], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let flight = HELPER.enter()?;
    let result = process::invoke(Command::new(NFT), args, input, COMMAND).await;
    if !matches!(result, Err(process::Failure::Unconfirmed)) {
        flight.reaped();
    }
    result.map_err(|_| FAILED)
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
    async fn apply(&self, batch: String) -> Result<(), &'static str> {
        invoke(&["-f", "-"], batch.as_bytes()).await.map(|_| ())
    }
    async fn read(&self) -> Result<Vec<u8>, &'static str> {
        invoke(&["-a", "-j", "-n", "list", "table", "inet", TABLE], &[]).await
    }
    async fn observe(
        &self,
        start: (u64, u64),
        tunnel: Option<Tunnel<'_>>,
    ) -> Result<View, &'static str> {
        let before = self.read().await?;
        let listing = invoke(&["-a", "-n", "list", "table", "inet", TABLE], &[]).await?;
        let after = self.read().await?;
        let identity = tunnel.map(Tunnel::finish).transpose()?;
        let sampled = clock::sample();
        let continuous = lease::continuous(start, sampled);
        let view = match identity {
            Some(id) => readback::observe_lease(
                &before,
                &listing,
                &after,
                self.links.as_ref().ok_or(FAILED)?,
                continuous,
                id,
                sampled.0.checked_sub(start.0).ok_or(FAILED)?,
            )?,
            None => readback::observe(&before, &listing, &after, self.links.as_ref(), continuous)?,
        };
        let end = clock::sample();
        if !lease::continuous(start, end) || end.0 - start.0 >= lease::WRITE_BUDGET {
            return Err(FAILED);
        }
        Ok(view)
    }
    pub(super) async fn reset(&mut self) -> Result<(), &'static str> {
        self.closed = None;
        let start = clock::sample();
        self.apply(render::base(self.links.as_ref())?).await?;
        let view = self.observe(start, None).await?;
        self.closed = Some(view);
        Ok(())
    }
    pub(super) async fn inspect(
        &self,
        tunnel: Option<Tunnel<'_>>,
    ) -> Result<Option<Entry>, &'static str> {
        self.checked(clock::sample(), tunnel).await
    }
    async fn checked(
        &self,
        start: (u64, u64),
        tunnel: Option<Tunnel<'_>>,
    ) -> Result<Option<Entry>, &'static str> {
        let view = self.observe(start, tunnel).await?;
        if !self.closed.as_ref().is_some_and(|v| v.same_base(&view)) {
            return Err(FAILED);
        }
        Ok(view.entry)
    }
    pub(super) async fn install(
        &self,
        tunnel: Tunnel<'_>,
        ttl: u64,
    ) -> Result<Option<Entry>, &'static str> {
        if self.links.is_none() || self.closed.is_none() {
            return Err(FAILED);
        }
        let start = clock::sample();
        self.apply(render::grant(tunnel.expected.index, ttl)?)
            .await?;
        self.checked(start, Some(tunnel)).await
    }
}
