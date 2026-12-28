//! The only kernel adapter. A zero exit status alone is not an acknowledgement.
use crate::{
    domain::policy::{Links, rules},
    enforcement::{render, worker::Entry},
    platform::process,
    protocol::worker::FAILED,
};
use serde_json::Value;
use std::time::Duration;
use tokio::process::Command;

const NFT: &str = "/run/current-system/sw/bin/nft";
const COMMAND: Duration = Duration::from_millis(650);
const TABLE: &str = "vpn_guard";

pub struct View {
    base: Vec<Value>,
    pub entry: Option<Entry>,
}
impl View {
    pub fn same_base(&self, other: &Self) -> bool {
        self.base == other.base
    }
}

fn element(value: &Value) -> Result<Entry, &'static str> {
    let elem = &value["elem"];
    let index = elem["val"]
        .as_u64()
        .or_else(|| elem["val"].as_str()?.parse().ok())
        .and_then(|n| u32::try_from(n).ok())
        .filter(|n| *n > 1)
        .ok_or(FAILED)?;
    let timeout = elem["timeout"].as_u64().ok_or(FAILED)?;
    let expires = elem["expires"].as_u64().ok_or(FAILED)?;
    // Whole seconds are requested, so seconds and millisecond reports are
    // disjoint. Reject unknown units instead of guessing at fractional values.
    let (unit, rounding_ms) = match timeout {
        1..=8 => (1000, 1000),
        1000..=8000 if timeout.is_multiple_of(1000) => (1, 20),
        _ => return Err(FAILED),
    };
    if expires == 0 || expires > timeout {
        return Err(FAILED);
    }
    Ok(Entry {
        index,
        ttl_ms: timeout * unit,
        remaining_ms: expires * unit,
        rounding_ms,
    })
}

/// Record the whole freshly installed closed kernel image, including rule
/// expressions and handles. Only metadata and lease elements may vary later.
pub fn parse(bytes: &[u8], links: Option<&Links>) -> Result<View, &'static str> {
    if bytes.len() > 512 * 1024 || links.is_some_and(|l| !l.valid()) {
        return Err(FAILED);
    }
    let data: Value = serde_json::from_slice(bytes).map_err(|_| FAILED)?;
    let expected = links.map(rules).unwrap_or_default();
    let mut entry = None;
    let mut base = Vec::new();
    let (mut table, mut output, mut forward, mut set, mut count) = (false, false, false, false, 0);
    for row in data["nftables"].as_array().ok_or(FAILED)? {
        let fields = row.as_object().filter(|v| v.len() == 1).ok_or(FAILED)?;
        let (kind, record) = fields.iter().next().ok_or(FAILED)?;
        if kind == "metainfo" {
            continue;
        }
        if record["family"] != "inet" || (kind != "table" && record["table"] != TABLE) {
            return Err(FAILED);
        }
        let mut normalized = row.clone();
        match kind.as_str() {
            "table" if !table && record["name"] == TABLE => table = true,
            "chain"
                if record["type"] == "filter"
                    && record["policy"] == "drop"
                    && record["prio"] == 10
                    && record["hook"] == record["name"] =>
            {
                match record["name"].as_str() {
                    Some("output") if !output => output = true,
                    Some("forward") if !forward => forward = true,
                    _ => return Err(FAILED),
                }
            }
            "rule"
                if record["chain"] == "output" && record["comment"] == format!("guard-{count}") =>
            {
                let expressions = record["expr"].as_array().ok_or(FAILED)?;
                let leased = expected.get(count).ok_or(FAILED)?.leased;
                if expressions.len() < 3
                    || expressions.last().and_then(|v| v.get("accept")) != Some(&Value::Null)
                    || expressions.iter().any(|e| e["match"]["right"] == "@lease") != leased
                {
                    return Err(FAILED);
                }
                count += 1;
            }
            "set"
                if !set
                    && record["name"] == "lease"
                    && record["type"] == "iface_index"
                    && record["flags"] == serde_json::json!(["timeout"]) =>
            {
                set = true;
                if let Some(elements) = normalized["set"]
                    .as_object_mut()
                    .ok_or(FAILED)?
                    .remove("elem")
                {
                    match elements.as_array().ok_or(FAILED)?.as_slice() {
                        [] => (),
                        [one] => entry = Some(element(one)?),
                        _ => return Err(FAILED),
                    }
                }
            }
            _ => return Err(FAILED),
        }
        base.push(normalized);
    }
    if !(table && output && forward && set && count == expected.len()) {
        return Err(FAILED);
    }
    Ok(View { base, entry })
}

pub(super) struct Filter {
    pub(super) links: Option<Links>,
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
    async fn read(&self) -> Result<View, &'static str> {
        let data = process::invoke(
            Command::new(NFT),
            &["-j", "-n", "list", "table", "inet", TABLE],
            &[],
            COMMAND,
        )
        .await?;
        parse(&data, self.links.as_ref())
    }
    pub(super) async fn reset(&mut self) -> Result<(), &'static str> {
        self.closed = None;
        self.apply(render::base(self.links.as_ref())?).await?;
        let view = self.read().await?;
        if view.entry.is_some() {
            return Err(FAILED);
        }
        self.closed = Some(view);
        Ok(())
    }
    pub(super) async fn inspect(&self) -> Result<Option<Entry>, &'static str> {
        let view = self.read().await?;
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
