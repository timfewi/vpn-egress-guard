//! The only kernel adapter. A zero exit status alone is not an acknowledgement.
use crate::{
    domain::policy::Links,
    enforcement::{
        readback::{self, TABLE, View},
        render,
        worker::Entry,
    },
    platform::process,
    protocol::worker::FAILED,
};
use std::time::Duration;
use tokio::process::Command;

const NFT: &str = "/run/current-system/sw/bin/nft";
const COMMAND: Duration = Duration::from_millis(650);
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
        process::invoke(Command::new(NFT), &["-f", "-"], batch.as_bytes(), COMMAND)
            .await
            .map(|_| ())
    }
    async fn read(&self) -> Result<Vec<u8>, &'static str> {
        process::invoke(
            Command::new(NFT),
            &["-a", "-j", "-n", "list", "table", "inet", TABLE],
            &[],
            COMMAND,
        )
        .await
    }
    pub(super) async fn reset(&mut self) -> Result<(), &'static str> {
        self.closed = None;
        self.apply(render::base(self.links.as_ref())?).await?;
        let view = readback::closed(&self.read().await?, self.links.as_ref())?;
        self.closed = Some(view);
        Ok(())
    }
    pub(super) async fn inspect(&self) -> Result<Option<Entry>, &'static str> {
        let view = readback::parse(&self.read().await?, self.links.as_ref())?;
        if !self.closed.as_ref().is_some_and(|v| v.same_base(&view)) {
            return Err(FAILED);
        }
        Ok(view.entry)
    }
    pub(super) async fn install(
        &self,
        index: u32,
        ttl: u64,
    ) -> Result<Option<Entry>, &'static str> {
        if self.links.is_none() || self.closed.is_none() {
            return Err(FAILED);
        }
        self.apply(render::grant(index, ttl)?).await?;
        self.inspect().await
    }
}
