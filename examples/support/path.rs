//! Offline only. Supply each recorded row set once, keyed by the exact query.
//! No fallback to a live Source, no fabricated fields in the replies.
use serde_json::{Value, json};
use std::{collections::BTreeMap, net::IpAddr, sync::Mutex};
use uuid::Uuid;
use vpn_egress_guard::{
    domain::identity::{Observed, Stamp},
    platform::routes::{self, Query, Source},
    protocol::unique_json,
};

pub(super) struct Replay {
    resolver: Vec<u8>,
    stamp: Stamp,
    replies: Mutex<BTreeMap<Query, Vec<u8>>>,
}

impl Source for Replay {
    fn stamp(&self) -> Result<Uuid, &'static str> {
        Ok(Uuid::from_u128(1))
    }
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str> {
        Ok((self.resolver.clone(), self.stamp))
    }
    async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
        self.replies
            .lock()
            .map_err(|_| "poisoned replay")?
            .remove(&query)
            .ok_or("missing or repeated query")
    }
}

pub(super) fn decode(bytes: &[u8]) -> Option<Replay> {
    let input = unique_json(bytes).ok()?;
    if input.as_object()?.len() != 2 || input["kind"] != "path_observation" {
        return None;
    }
    let snapshot = input.get("snapshot")?.as_object()?;
    if snapshot.len() != 4 {
        return None;
    }
    let resolver = snapshot.get("resolver")?.as_str()?.as_bytes().to_vec();
    let stamp = serde_json::from_value(
        json!({"device":1,"inode":1,"length":resolver.len(),"change":[1,0],"modified":[1,0]}),
    )
    .ok()?;
    let mut replies = BTreeMap::new();
    let mut insert = |key, value: &Value| {
        let bytes = serde_json::to_vec(value).ok()?;
        replies.insert(key, bytes).is_none().then_some(())
    };
    insert(Query::Link, snapshot.get("links")?)?;
    for (name, v6) in [("4", false), ("6", true)] {
        let family = snapshot.get(name)?.as_object()?;
        if family.len() != 3 {
            return None;
        }
        insert(Query::Rules(v6), family.get("rules")?)?;
        insert(Query::Table(v6), family.get("routes")?)?;
        for entry in family.get("lookups")?.as_array()? {
            let query = entry.as_object()?;
            if query.len() != 3 {
                return None;
            }
            let dst: IpAddr = query.get("dst")?.as_str()?.parse().ok()?;
            if dst.is_ipv6() != v6 {
                return None;
            }
            let uid = u32::try_from(query.get("uid")?.as_u64()?).ok()?;
            insert(Query::Lookup(dst, uid), query.get("rows")?)?;
        }
    }
    Some(Replay {
        resolver,
        stamp,
        replies: Mutex::new(replies),
    })
}

pub async fn replay(bytes: &[u8]) -> Option<Observed> {
    let source = decode(bytes)?;
    let observation = routes::sample(&source).await.ok()?;
    source
        .replies
        .into_inner()
        .ok()?
        .is_empty()
        .then_some(observation)
}
