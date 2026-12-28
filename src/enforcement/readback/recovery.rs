//! Kernel handshake predicates and the only volatile fields besides the lease.
use super::{FAILED, Result, TABLE, TUNNEL, field, meta, row};
use crate::domain::policy::Handshake;
use serde_json::{Value, json};
use std::{collections::BTreeSet, net::IpAddr};

fn tuple(ip: &str, address: &str, port: &str) -> Value {
    json!({"concat":[field(ip,address),field("tcp",port),{"ct":{"key":"id"}}]})
}

pub(super) fn declaration(pair: Handshake) -> Value {
    json!({"set":{"family":"inet","table":TABLE,"name":format!("recovery{}",pair.family()),
        "type":{"typeof":tuple(pair.protocol(), "daddr", "sport")},
        "size":Handshake::CAPACITY,"flags":["timeout","dynamic"],"timeout":Handshake::SECONDS}})
}

fn eq(left: Value, right: Value) -> Value {
    json!({"match":{"op":"==","left":left,"right":right}})
}

pub(super) fn listener(pair: Handshake) -> Value {
    let (ip, family) = (pair.protocol(), pair.family());
    row(
        "recovery_observe",
        &format!("guard-syn{family}"),
        vec![
            eq(meta("iifname"), json!(TUNNEL)),
            eq(field(ip, "saddr"), json!(pair.peer)),
            eq(field("tcp", "dport"), json!(22)),
            eq(field("tcp", "flags"), json!(0x02)),
            eq(json!({"ct":{"key":"direction"}}), json!(0)),
            json!({"match":{"op":"in","left":{"ct":{"key":"state"}},"right":8}}),
            eq(
                json!({"socket":{"key":"cgroupv2"}}),
                json!("vpnrecovery.slice"),
            ),
            json!({"set":{"op":"add","elem":tuple(ip,"daddr","sport"),"set":format!("@recovery{family}")}}),
        ],
    )
}

pub(super) fn reply(pair: Handshake) -> Value {
    let (ip, family) = (pair.protocol(), pair.family());
    row(
        "output",
        &format!("guard-synack{family}"),
        vec![
            eq(meta("oifname"), json!(TUNNEL)),
            eq(meta("skuid"), json!(0)),
            eq(field(ip, "daddr"), json!(pair.peer)),
            eq(field("tcp", "sport"), json!(22)),
            eq(field("tcp", "flags"), json!(0x12)),
            eq(json!({"ct":{"key":"direction"}}), json!(1)),
            json!({"match":{"op":"in","left":{"ct":{"key":"state"}},"right":2}}),
            eq(
                tuple(ip, "saddr", "dport"),
                json!(format!("@recovery{family}")),
            ),
            json!({"accept":null}),
        ],
    )
}

// Do not retain, interpolate or use any observed tuple to authorize traffic.
// Typed equality catches duplicate keys with different IPv6 spellings.
struct Sample {
    v6: bool,
    limit: usize,
    seen: BTreeSet<(IpAddr, u16, u32)>,
}

impl Sample {
    fn new(name: &str, count: Option<u64>) -> Result<Self> {
        // The kernel can retain expired allocations after hiding their keys.
        // A sample's optional count bounds the visible keys in that sample
        // only. It never proves a handshake or changes the application timer.
        let limit = match count {
            None => Handshake::CAPACITY,
            Some(n) => usize::try_from(n).map_err(|_| FAILED)?,
        };
        if !(1..=Handshake::CAPACITY).contains(&limit) {
            return Err(FAILED);
        }
        let v6 = match name {
            "recovery4" => false,
            "recovery6" => true,
            _ => return Err(FAILED),
        };
        Ok(Self {
            v6,
            limit,
            seen: BTreeSet::new(),
        })
    }

    fn insert(&mut self, local: &str, port: u64, id: u64, expires: u64) -> Result<()> {
        let address: IpAddr = local.parse().map_err(|_| FAILED)?;
        let port = u16::try_from(port).map_err(|_| FAILED)?;
        let id = u32::try_from(id).map_err(|_| FAILED)?;
        if self.seen.len() >= self.limit
            || self.v6 != address.is_ipv6()
            || port == 0
            || expires > Handshake::SECONDS
            || !self.seen.insert((address, port, id))
        {
            return Err(FAILED);
        }
        Ok(())
    }
}

pub(super) fn elements(name: &str, items: &[Value], count: Option<Value>) -> Result<()> {
    let count = count.map(|n| n.as_u64().ok_or(FAILED)).transpose()?;
    let mut sample = Sample::new(name, count)?;
    for item in items {
        let elem = &item["elem"];
        let val = &elem["val"];
        let [address, port, id] = val["concat"].as_array().ok_or(FAILED)?.as_slice() else {
            return Err(FAILED);
        };
        let expires = elem["expires"].as_u64().ok_or(FAILED)?;
        // All required keys were accessed. No extensions at any level.
        if item.as_object().ok_or(FAILED)?.len() != 1
            || elem.as_object().ok_or(FAILED)?.len() != 2
            || val.as_object().ok_or(FAILED)?.len() != 1
        {
            return Err(FAILED);
        }
        sample.insert(
            address.as_str().ok_or(FAILED)?,
            port.as_u64().ok_or(FAILED)?,
            id.as_u64().ok_or(FAILED)?,
            expires,
        )?;
    }
    Ok(())
}

fn decimal(value: &str) -> Result<u64> {
    let n = value.parse::<u64>().map_err(|_| FAILED)?;
    (n.to_string() == value).then_some(n).ok_or(FAILED)
}

pub(super) fn size(line: &str) -> Result<Option<u64>> {
    let (size, count) = match line.split_once("\t# count ") {
        Some((size, n)) => (size, Some(decimal(n)?)),
        None => (line, None),
    };
    if size != format!("size {}", Handshake::CAPACITY) {
        return Err(FAILED);
    }
    Ok(count)
}

/// A wrapped line must break after a comma, never inside a tuple. Consume
/// both the optional element list and the set's closing brace.
pub(super) fn text<'a>(
    name: &str,
    lines: &mut impl Iterator<Item = &'a str>,
    count: Option<u64>,
) -> Result<()> {
    let mut sample = Sample::new(name, count)?;
    let mut line = lines.next().ok_or(FAILED)?;
    if line == "}" {
        return Ok(());
    }
    line = line.strip_prefix("elements = { ").ok_or(FAILED)?;
    loop {
        let end = line.strip_suffix(" }");
        let items = end.or_else(|| line.strip_suffix(',')).ok_or(FAILED)?;
        for item in items.split(", ") {
            let (key, expiry) = item.split_once(" expires ").ok_or(FAILED)?;
            let (local, rest) = key.split_once(" . ").ok_or(FAILED)?;
            let (port, id) = rest.split_once(" . ").ok_or(FAILED)?;
            sample.insert(
                local,
                decimal(port)?,
                decimal(id)?,
                decimal(expiry.strip_suffix('s').ok_or(FAILED)?)?,
            )?;
        }
        line = lines.next().ok_or(FAILED)?;
        if end.is_some() {
            return (line == "}").then_some(()).ok_or(FAILED);
        }
    }
}
