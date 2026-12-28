//! Pure nft readback. Derive a second, structural representation from the
//! typed policy. Neither the submitted text nor an earlier listing defines it.
mod listing;
mod recovery;
use crate::{
    domain::{
        address::{ALLOW6, DENY4, DENY6, MESH4, MESH6, UNADDRESSED4},
        lease::WRITE_BUDGET,
        policy::{
            CONTROLLER, Flow, Link, Links, Principal, Rule, TUNNEL, TUNNEL_PORT, Target, rules,
        },
    },
    enforcement::worker::Entry,
    protocol::{unique_json, worker::FAILED},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeSet;

type Result<T> = std::result::Result<T, &'static str>;
pub(super) const TABLE: &str = "vpn_guard";
const VERSION: &str = "1.1.7";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Dialect {
    Structural,
    Native,
}

pub struct View {
    // Preserve row and handle continuity after installation, not across resets.
    base: Vec<Value>,
    identified: bool,
    pub entry: Option<Entry>,
    pub(super) router: Option<std::net::Ipv4Addr>,
}
impl View {
    pub fn same_base(&self, other: &Self) -> bool {
        self.identified == other.identified && self.base == other.base
    }
}

fn prefix(cidr: &str) -> Value {
    let (addr, len) = cidr.split_once('/').expect("policy CIDR");
    json!({"prefix":{"addr":addr,"len":len.parse::<u8>().expect("policy length")}})
}
fn prefixes(list: &[&str]) -> Value {
    json!({"set":list.iter().map(|s|prefix(s)).collect::<Vec<_>>()})
}
fn denied(v6: bool, dialect: Dialect) -> Value {
    if v6 {
        return prefixes(DENY6);
    }
    // Exactly two aligned halves of 224/3. Never truncate a changed policy
    // or normalize arbitrary ranges, overlapping members or reordered sets.
    if dialect == Dialect::Native
        && let Some(rest) = DENY4.strip_suffix(&["224.0.0.0/4", "240.0.0.0/4"])
    {
        let mut merged = rest.to_vec();
        merged.push("224.0.0.0/3");
        return prefixes(&merged);
    }
    prefixes(DENY4)
}
fn meta(key: &str) -> Value {
    json!({"meta":{"key":key}})
}
fn field(protocol: &str, field: &str) -> Value {
    json!({"payload":{"protocol":protocol,"field":field}})
}

/// One exact encoding per selector, including comparison direction. Whole-tree
/// equality rejects unknown fields even inside nested operands and verdicts.
fn identity(rule: Rule, dialect: Dialect, links: &Links) -> Vec<Value> {
    let mut out = Vec::new();
    let mut test = |left: Value, op: &str, right: Value| {
        out.push(json!({"match":{"op":op,"left":left,"right":right}}));
    };
    let link = match rule.link {
        Link::Local => "lo",
        Link::Physical => links.uplink(),
        Link::Tunnel => TUNNEL,
    };
    test(meta("oifname"), "==", json!(link));
    if rule.leased && rule.link == Link::Tunnel {
        test(meta("oif"), "==", json!("@lease"));
    }
    match rule.who {
        Principal::Any => (),
        Principal::Verifier => test(meta("skuid"), "==", json!(CONTROLLER)),
        Principal::Router(uid) => test(meta("skuid"), "==", json!(uid)),
        Principal::Manager | Principal::Recovery | Principal::Transport => {
            let slice = if rule.who == Principal::Manager {
                "vpnmanager.slice"
            } else if rule.who == Principal::Recovery {
                "vpnrecovery.slice"
            } else {
                "vpntransport.slice"
            };
            test(meta("skuid"), "==", json!(0));
            let socket = match dialect {
                Dialect::Structural => json!({"socket":{"key":"cgroupv2","level":1}}),
                // Native JSON cannot prove the level. Only observe() can
                // return this image, after checking the exact text witness.
                Dialect::Native => json!({"socket":{"key":"cgroupv2"}}),
            };
            test(socket, "==", json!(slice));
        }
    }
    out
}

fn accept(rule: Rule, dialect: Dialect, mut out: Vec<Value>) -> Vec<Value> {
    let mut test = |left: Value, op: &str, right: Value| {
        out.push(json!({"match":{"op":op,"left":left,"right":right}}));
    };
    let destination = || field(if rule.v6 { "ip6" } else { "ip" }, "daddr");
    match rule.target {
        Target::Loopback => test(
            destination(),
            "==",
            if rule.v6 {
                json!("::1")
            } else {
                prefix("127.0.0.0/8")
            },
        ),
        Target::Exact(ip) => test(destination(), "==", json!(ip)),
        Target::Mesh => {
            let range = if rule.v6 { MESH6 } else { MESH4 };
            test(destination(), "==", prefix(range));
        }
        Target::Host4 => test(destination(), "!=", prefixes(UNADDRESSED4)),
        Target::Neighbour => test(destination(), "==", prefixes(&["fe80::/10", "ff02::/16"])),
        Target::Global => {
            if rule.v6 {
                test(destination(), "==", prefix(ALLOW6));
            }
            test(destination(), "!=", denied(rule.v6, dialect));
        }
    }
    if let Principal::Router(_) = rule.who {
        let Target::Exact(ip) = rule.target else {
            unreachable!()
        };
        test(destination(), "==", json!("@router"));
        test(
            json!({"rt":{"key":"nexthop","family":"ip"}}),
            "==",
            json!(ip),
        );
    }
    match rule.flow {
        Flow::Dhcp => {
            test(field("udp", "sport"), "==", json!(68));
            test(field("udp", "dport"), "==", json!(67));
        }
        Flow::Tcp(port) => test(field("tcp", "dport"), "==", json!(port)),
        Flow::Udp(port) => test(field("udp", "dport"), "==", json!(port)),
        Flow::TunnelPort => test(field("udp", "sport"), "==", json!(TUNNEL_PORT)),
        Flow::SshReply => {
            test(field("tcp", "sport"), "==", json!(22));
            let (reply, established) = match dialect {
                Dialect::Structural => (json!("reply"), json!("established")),
                Dialect::Native => (json!(1), json!(2)),
            };
            test(json!({"ct":{"key":"direction"}}), "==", reply);
            test(json!({"ct":{"key":"state"}}), "in", established);
        }
        Flow::NeighbourDiscovery => {
            test(field("ip6", "hoplimit"), "==", json!(255));
            test(field("icmpv6", "type"), "==", json!({"set":[135,136]}));
            test(field("icmpv6", "code"), "==", json!(0));
        }
        Flow::Data => {
            test(meta("l4proto"), "==", json!({"set":[6,17]}));
            test(field("th", "dport"), "!=", json!({"set":[53,853]}));
        }
    }
    out.push(json!({"accept":null}));
    out
}

fn row(chain: &str, comment: &str, expr: Vec<Value>) -> Value {
    json!({"rule":{"family":"inet","table":TABLE,"chain":chain,"comment":comment,"expr":expr}})
}

// Kernel JSON lists declarations first, then rules in chain order. The
// historical, ungrouped structural dialect is never used by the live adapter.
fn graph(links: Option<&Links>, dialect: Dialect) -> Result<Vec<Value>> {
    let grouped = dialect == Dialect::Native && links.is_some();
    let mut rows = vec![json!({"table":{"family":"inet","name":TABLE}})];
    for name in ["output", "forward"] {
        rows.push(json!({"chain":{"family":"inet","table":TABLE,"name":name,"type":"filter","hook":name,"prio":10,"policy":"drop"}}));
    }
    if grouped {
        rows.push(json!({"chain":{"family":"inet","table":TABLE,"name":"transport"}}));
    }
    if grouped && links.is_some_and(|l| l.dhcp.is_some()) {
        rows.push(json!({"chain":{"family":"inet","table":TABLE,"name":"upstream"}}));
    }
    if grouped && links.is_some_and(|l| l.dhcp.is_none()) {
        rows.push(
            json!({"chain":{"family":"inet","table":TABLE,"name":"recovery_observe",
            "type":"filter","hook":"input","prio":10,"policy":"accept"}}),
        );
    }
    rows.push(json!({"set":{"family":"inet","table":TABLE,"name":"lease","type":"iface_index","flags":["timeout"]}}));
    let Some(links) = links else { return Ok(rows) };
    if !links.valid() {
        return Err(FAILED);
    }
    if links.dhcp.is_some() {
        rows.push(json!({"set":{"family":"inet","table":TABLE,"name":"router","type":"ipv4_addr","flags":["timeout"]}}));
    }
    if grouped && links.dhcp.is_none() {
        rows.extend(links.handshakes().map(recovery::declaration));
    }
    let mut children: Vec<(&str, Vec<Value>)> = Vec::new();
    for (i, rule) in rules(links).into_iter().enumerate() {
        let label = format!("guard-{i}");
        if grouped && let Some(service) = rule.dispatch() {
            if rule.leased {
                return Err(FAILED);
            }
            let leaf = row(service, &label, accept(rule, dialect, vec![]));
            if let Some((_, leaves)) = children.iter_mut().find(|(name, _)| *name == service) {
                leaves.push(leaf);
                continue;
            }
            let mut jump = identity(rule, dialect, links);
            jump.push(json!({"jump":{"target":service}}));
            rows.push(row("output", &format!("guard-{service}"), jump));
            children.push((service, vec![leaf]));
        } else {
            rows.push(row(
                "output",
                &label,
                accept(rule, dialect, identity(rule, dialect, links)),
            ));
        }
    }
    if grouped && links.dhcp.is_none() {
        rows.extend(links.handshakes().map(recovery::reply));
    }
    rows.extend(children.into_iter().flat_map(|(_, leaves)| leaves));
    if grouped && links.dhcp.is_none() {
        rows.extend(links.handshakes().map(recovery::listener));
    }
    Ok(rows)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Timed {
    val: Value,
    timeout: u64,
    expires: u64,
}

fn element(value: &Value, dialect: Dialect, index: Option<u32>) -> Result<Entry> {
    let obj = value.as_object().filter(|v| v.len() == 1).ok_or(FAILED)?;
    let raw = obj.get("elem").filter(|v| v.is_object()).ok_or(FAILED)?;
    let Timed {
        val,
        timeout,
        expires,
    } = serde_json::from_value(raw.clone()).map_err(|_| FAILED)?;
    let index = match dialect {
        Dialect::Structural => u32::try_from(val.as_u64().ok_or(FAILED)?).map_err(|_| FAILED)?,
        // A decimal string is unresolved, not evidence for a numeric grant.
        Dialect::Native if val == TUNNEL => index.ok_or(FAILED)?,
        _ => return Err(FAILED),
    };
    // Installation only requests 1..8 whole seconds. The configured timeout,
    // never the decreasing expiry, must unambiguously identify both units.
    let (scale, rounding_ms) = match timeout {
        1..=8 => (1000, 1000),
        1000..=8000 if timeout.is_multiple_of(1000) => (1, 20),
        _ => return Err(FAILED),
    };
    if index <= 1 || expires == 0 || expires > timeout || (scale == 1 && expires <= rounding_ms) {
        return Err(FAILED);
    }
    Ok(Entry {
        index,
        ttl_ms: timeout * scale,
        remaining_ms: expires * scale,
        rounding_ms,
    })
}

/// Inert structural examples only, never a live baseline.
pub fn parse(bytes: &[u8], links: Option<&Links>) -> Result<View> {
    decode(bytes, links, Dialect::Structural, None)
}

fn decode(
    bytes: &[u8],
    links: Option<&Links>,
    dialect: Dialect,
    index: Option<u32>,
) -> Result<View> {
    let mut data = unique_json(bytes).map_err(|_| FAILED)?;
    let root = data
        .as_object_mut()
        .filter(|v| v.len() == 1)
        .ok_or(FAILED)?;
    let rows = root
        .get_mut("nftables")
        .and_then(Value::as_array_mut)
        .ok_or(FAILED)?;
    let mut expected = graph(links, dialect)?;
    let header = rows.first().is_some_and(|r| r.get("metainfo").is_some());
    if rows.len() != expected.len() + usize::from(header) {
        return Err(FAILED);
    }
    if header {
        let meta = &rows[0]["metainfo"];
        let release = meta["release_name"]
            .as_str()
            .filter(|s| s.len() <= 80)
            .ok_or(FAILED)?;
        if dialect == Dialect::Native
            && (release.is_empty() || release.chars().any(char::is_control))
        {
            return Err(FAILED);
        }
        if rows[0]
            != json!({"metainfo":{"version":VERSION,"release_name":release,"json_schema_version":1}})
        {
            return Err(FAILED);
        }
    }
    let mut base = Vec::with_capacity(rows.len());
    if header && dialect == Dialect::Native {
        // Never learn policy from metadata, but the same pinned tool must
        // produce both live samples. Legacy examples ignore the nickname.
        base.push(rows[0].take());
    }
    let rows = &mut rows[usize::from(header)..];
    if dialect == Dialect::Structural && rows[1].get("set").is_some() {
        // The original offline fixture declares the lease before both chains.
        expected[1..4].rotate_right(1);
    }
    let mut handles = BTreeSet::new();
    let mut identified = header;
    let mut entry = None;
    let mut router_key = None;
    for (row, required) in rows.iter_mut().zip(expected) {
        let fields = row.as_object_mut().filter(|v| v.len() == 1).ok_or(FAILED)?;
        let (kind, record) = fields.iter_mut().next().ok_or(FAILED)?;
        let obj = record.as_object_mut().ok_or(FAILED)?;
        let handle = obj.remove("handle");
        if let Some(ref h) = handle {
            let id = h.as_u64().filter(|id| *id > 0).ok_or(FAILED)?;
            if !handles.insert((kind.clone(), id)) {
                return Err(FAILED);
            }
        } else {
            identified = false;
        }
        if kind == "set" {
            // Only lease entries may influence the worker's application timer.
            // Check every other set independently before omitting its contents.
            let elements = obj.remove("elem");
            let items = match &elements {
                Some(Value::Array(entries)) => entries.as_slice(),
                Some(_) => return Err(FAILED),
                None => &[],
            };
            match required["set"]["name"].as_str() {
                Some("lease") => {
                    entry = match items {
                        [] => None,
                        [one] => Some(element(one, dialect, index)?),
                        _ => return Err(FAILED),
                    }
                }
                Some("router") => {
                    let router = links.and_then(|l| l.dhcp.as_ref()).ok_or(FAILED)?.router;
                    match (items, entry) {
                        ([], _) => (),
                        ([one], Some(lease)) if one["elem"]["val"] == json!(router) => {
                            router_key = Some(router);
                            let mut timer = one.clone();
                            timer["elem"]["val"] = json!(lease.index);
                            if element(&timer, Dialect::Structural, None)? != lease {
                                return Err(FAILED);
                            }
                        }
                        _ => return Err(FAILED),
                    }
                }
                Some(name) => recovery::elements(name, items, obj.remove("count"))?,
                None => return Err(FAILED),
            }
        }
        if required.get(kind) != Some(record) {
            return Err(FAILED);
        }
        if let Some(h) = handle {
            record["handle"] = h;
        }
        base.push(row.take());
    }
    Ok(View {
        router: router_key,
        base,
        identified,
        entry,
    })
}

/// Legacy, single-image structural comparison for offline callers only.
pub fn closed(bytes: &[u8], links: Option<&Links>) -> Result<View> {
    let view = parse(bytes, links)?;
    (view.identified && view.entry.is_none())
        .then_some(view)
        .ok_or(FAILED)
}

/// The live barrier. A full, ordered companion listing must be bracketed by
/// two independently valid JSON readings of the same identified closed base.
pub fn observe(
    before: &[u8],
    listing: &[u8],
    after: &[u8],
    links: Option<&Links>,
    continuity: bool,
) -> Result<View> {
    bracket(before, listing, after, links, continuity, None)
}

/// Local evidence, not a wire request. The kernel key remains an ifindex.
#[derive(Clone, Copy)]
pub struct Identity {
    pub expected_index: u32,
    pub index_before: u32,
    pub index_after: u32,
}

pub fn observe_lease(
    before: &[u8],
    listing: &[u8],
    after: &[u8],
    links: &Links,
    continuity: bool,
    identity: Identity,
    elapsed_ms: u64,
) -> Result<View> {
    let index = identity.expected_index;
    if !(2..=i32::MAX as u32).contains(&index)
        || identity.index_before != index
        || identity.index_after != index
        || elapsed_ms >= WRITE_BUDGET
    {
        return Err(FAILED);
    }
    bracket(
        before,
        listing,
        after,
        Some(links),
        continuity,
        Some((index, elapsed_ms)),
    )
}

fn bracket(
    before: &[u8],
    listing: &[u8],
    after: &[u8],
    links: Option<&Links>,
    continuity: bool,
    active: Option<(u32, u64)>,
) -> Result<View> {
    if !continuity {
        return Err(FAILED);
    }
    let index = active.map(|(index, _)| index);
    let first = decode(before, links, Dialect::Native, index)?;
    let last = decode(after, links, Dialect::Native, index)?;
    if !first.identified || first.router != last.router || !first.same_base(&last) {
        return Err(FAILED);
    }
    match (active, first.entry, last.entry) {
        (None, None, None) => (),
        (Some((_, elapsed)), Some(a), Some(b))
            if a.ttl_ms == b.ttl_ms
                && a.rounding_ms == b.rounding_ms
                && a.remaining_ms >= b.remaining_ms
                && a.remaining_ms - b.remaining_ms <= elapsed + b.rounding_ms => {}
        _ => return Err(FAILED),
    }
    listing::verify(listing, &last, first.entry)?;
    Ok(last)
}
