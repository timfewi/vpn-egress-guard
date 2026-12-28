//! Pure nft JSON readback. Derive a second, structural representation from the
//! typed policy. Neither the submitted text nor an earlier listing defines it.
use crate::{
    domain::{
        address::{ALLOW6, DENY4, DENY6},
        policy::{CONTROLLER, Flow, Link, Links, Principal, Rule, TUNNEL, Target, UPLINK, rules},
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

pub struct View {
    // Preserve row and handle continuity after installation, not across resets.
    base: Vec<Value>,
    identified: bool,
    pub entry: Option<Entry>,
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
fn meta(key: &str) -> Value {
    json!({"meta":{"key":key}})
}
fn field(protocol: &str, field: &str) -> Value {
    json!({"payload":{"protocol":protocol,"field":field}})
}

/// One exact encoding per selector, including comparison direction. Whole-tree
/// equality rejects unknown fields even inside nested operands and verdicts.
fn expressions(rule: Rule) -> Vec<Value> {
    let mut out = Vec::new();
    let mut test = |left: Value, op: &str, right: Value| {
        out.push(json!({"match":{"op":op,"left":left,"right":right}}));
    };
    let link = match rule.link {
        Link::Local => "lo",
        Link::Physical => UPLINK,
        Link::Tunnel => TUNNEL,
    };
    test(meta("oifname"), "==", json!(link));
    if rule.leased {
        test(meta("oif"), "==", json!("@lease"));
    }
    match rule.who {
        Principal::Any => (),
        Principal::Verifier => test(meta("skuid"), "==", json!(CONTROLLER)),
        Principal::Recovery | Principal::Transport => {
            let slice = if rule.who == Principal::Recovery {
                "vpnrecovery.slice"
            } else {
                "vpntransport.slice"
            };
            test(meta("skuid"), "==", json!(0));
            test(
                json!({"socket":{"key":"cgroupv2","level":1}}),
                "==",
                json!(slice),
            );
        }
    }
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
        Target::Neighbour => test(destination(), "==", prefixes(&["fe80::/10", "ff02::/16"])),
        Target::Global => {
            if rule.v6 {
                test(destination(), "==", prefix(ALLOW6));
            }
            test(
                destination(),
                "!=",
                prefixes(if rule.v6 { DENY6 } else { DENY4 }),
            );
        }
    }
    match rule.flow {
        Flow::Tcp(port) => test(field("tcp", "dport"), "==", json!(port)),
        Flow::Udp(port) => test(field("udp", "dport"), "==", json!(port)),
        Flow::SshReply => {
            test(field("tcp", "sport"), "==", json!(22));
            test(json!({"ct":{"key":"direction"}}), "==", json!("reply"));
            test(json!({"ct":{"key":"state"}}), "in", json!("established"));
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Timed {
    val: u32,
    timeout: u64,
    expires: u64,
}

fn element(value: &Value) -> Result<Entry> {
    let obj = value.as_object().filter(|v| v.len() == 1).ok_or(FAILED)?;
    let raw = obj.get("elem").filter(|v| v.is_object()).ok_or(FAILED)?;
    let Timed {
        val,
        timeout,
        expires,
    } = serde_json::from_value(raw.clone()).map_err(|_| FAILED)?;
    // Installation only requests 1..8 whole seconds. The configured timeout,
    // never the decreasing expiry, must unambiguously identify both units.
    let (scale, rounding_ms) = match timeout {
        1..=8 => (1000, 1000),
        1000..=8000 if timeout.is_multiple_of(1000) => (1, 20),
        _ => return Err(FAILED),
    };
    if val <= 1 || expires == 0 || expires > timeout || (scale == 1 && expires <= rounding_ms) {
        return Err(FAILED);
    }
    Ok(Entry {
        index: val,
        ttl_ms: timeout * scale,
        remaining_ms: expires * scale,
        rounding_ms,
    })
}

/// Read an inert image. Headerless images are useful for inspecting structural
/// fixtures, but cannot establish a live baseline (see `closed`).
pub fn parse(bytes: &[u8], links: Option<&Links>) -> Result<View> {
    let mut data = unique_json(bytes).map_err(|_| FAILED)?;
    let root = data
        .as_object_mut()
        .filter(|v| v.len() == 1)
        .ok_or(FAILED)?;
    let rows = root
        .get_mut("nftables")
        .and_then(Value::as_array_mut)
        .ok_or(FAILED)?;
    if links.is_some_and(|l| !l.valid()) {
        return Err(FAILED);
    }
    let expected = links.map(rules).unwrap_or_default();
    let header = rows.first().is_some_and(|r| r.get("metainfo").is_some());
    if rows.len() != expected.len() + 4 + usize::from(header) {
        return Err(FAILED);
    }
    if header {
        let meta = &rows[0]["metainfo"];
        let release = meta["release_name"]
            .as_str()
            .filter(|s| s.len() <= 80)
            .ok_or(FAILED)?;
        if rows[0]
            != json!({"metainfo":{"version":VERSION,"release_name":release,"json_schema_version":1}})
        {
            return Err(FAILED);
        }
    }
    let mut handles = BTreeSet::new();
    let mut identified = header;
    let (mut output, mut forward, mut set, mut count) = (false, false, false, 0);
    let mut entry = None;
    let mut base = Vec::new();
    for (i, row) in rows.iter_mut().skip(usize::from(header)).enumerate() {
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
        let required = match kind.as_str() {
            "table" if i == 0 => json!({"family":"inet","name":TABLE}),
            "chain" if i > 0 => {
                let name = match obj.get("name").and_then(Value::as_str) {
                    Some("output") if !output => {
                        output = true;
                        "output"
                    }
                    Some("forward") if !forward => {
                        forward = true;
                        "forward"
                    }
                    _ => return Err(FAILED),
                };
                json!({"family":"inet","table":TABLE,"name":name,"type":"filter","hook":name,"prio":10,"policy":"drop"})
            }
            "set" if i > 0 && !set => {
                set = true;
                if let Some(elements) = obj.remove("elem") {
                    entry = match elements.as_array().ok_or(FAILED)?.as_slice() {
                        [] => None,
                        [one] => Some(element(one)?),
                        _ => return Err(FAILED),
                    };
                }
                json!({"family":"inet","table":TABLE,"name":"lease","type":"iface_index","flags":["timeout"]})
            }
            "rule" if output && set => {
                let rule = *expected.get(count).ok_or(FAILED)?;
                let comment = format!("guard-{count}");
                count += 1;
                json!({"family":"inet","table":TABLE,"chain":"output","comment":comment,"expr":expressions(rule)})
            }
            _ => return Err(FAILED),
        };
        if *record != required {
            return Err(FAILED);
        }
        if let Some(h) = handle {
            record["handle"] = h;
        }
        base.push(row.take());
    }
    if !output || !forward || !set || count != expected.len() {
        return Err(FAILED);
    }
    Ok(View {
        base,
        identified,
        entry,
    })
}

/// The sole installation barrier for the guard, worker reset and offline oracle.
pub fn closed(bytes: &[u8], links: Option<&Links>) -> Result<View> {
    let view = parse(bytes, links)?;
    (view.identified && view.entry.is_none())
        .then_some(view)
        .ok_or(FAILED)
}
