//! LocalAPI wire validation and process-local operator selections.
use crate::{
    domain::profile::{Intent, valid_id},
    protocol::{control::Listing, strict::Object},
};
use serde::de::{DeserializeOwned, Error, MapAccess, Visitor};
use serde::{Deserialize, Deserializer};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

const DOMAIN: &str = ".mullvad.ts.net";
const INVALID: &str = "invalid local response";
const UNAVAILABLE: &str = "exit unavailable";

pub enum Action {
    Status,
    Prefs,
    Patch(Intent),
}

impl Action {
    pub fn body(&self) -> Vec<u8> {
        let Self::Patch(intent) = self else {
            return Vec::new();
        };
        let (target, mode) = match intent {
            Intent::Pinned(id) => (id.as_str(), ""),
            Intent::Auto => ("", "any"),
        };
        serde_json::json!({
            "CorpDNSSet": true, "CorpDNS": true,
            "ExitNodeAllowLANAccessSet": true, "ExitNodeAllowLANAccess": false,
            "ExitNodeIPSet": true, "ExitNodeIP": "",
            "ExitNodeIDSet": true, "ExitNodeID": target,
            "AutoExitNodeSet": matches!(intent, Intent::Auto), "AutoExitNode": mode,
        })
        .to_string()
        .into_bytes()
    }
}

pub trait Local: Sync {
    fn exchange(
        &self,
        action: Action,
    ) -> impl Future<Output = Result<Vec<u8>, &'static str>> + Send;
}

#[derive(Clone, Eq, PartialEq)]
pub struct Exit {
    pub id: String,
    pub relay: String,
    // A re-key invalidates both an issued handle and an in-flight sample.
    directory_key: String,
}

#[derive(Clone, Eq, PartialEq)]
pub struct Selected {
    pub exit: Exit,
    version: String,
    prefs: Preferences,
}

async fn fetch<T: DeserializeOwned>(api: &impl Local, action: Action) -> Result<T, &'static str> {
    let bytes = api.exchange(action).await?;
    if bytes.len() > 1024 * 1024 {
        return Err(INVALID);
    }
    serde_json::from_slice::<Object<T>>(&bytes)
        .map(|object| object.0)
        .map_err(|_| INVALID)
}

#[derive(Deserialize)]
struct Peer {
    #[serde(rename = "ID")]
    stable: String,
    #[serde(rename = "DNSName")]
    dns: String,
    #[serde(rename = "Online")]
    live: bool,
    #[serde(rename = "ExitNodeOption")]
    offered: bool,
    // Tailscale leaves this field out unless the key has expired.
    #[serde(rename = "Expired", default)]
    expired: bool,
}

fn normalize(name: &str) -> String {
    name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase()
}

fn approved(name: &str) -> Option<String> {
    let canonical = normalize(name);
    let short = canonical.strip_suffix(DOMAIN)?;
    let valid = (1..=63).contains(&short.len())
        && short.as_bytes()[0].is_ascii_alphanumeric()
        && short.as_bytes()[short.len() - 1].is_ascii_alphanumeric()
        && short
            .bytes()
            .all(|b| b == b'-' || b.is_ascii_alphanumeric());
    valid.then(|| short.to_owned())
}

struct Offers(Vec<Exit>);

impl<'de> Deserialize<'de> for Offers {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct Directory;
        impl<'de> Visitor<'de> for Directory {
            type Value = Offers;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a peer dictionary")
            }

            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Offers, M::Error> {
                let mut keys = BTreeSet::new();
                let mut ids = BTreeSet::new();
                let mut relays = BTreeSet::new();
                let mut exits = Vec::new();
                while let Some((key, Object(peer))) = map.next_entry::<String, Object<Peer>>()? {
                    if key.is_empty()
                        || key.len() > 128
                        || !key.bytes().all(|c| c.is_ascii_graphic())
                        || !keys.insert(key.clone())
                        || !valid_id(&peer.stable)
                        || !ids.insert(peer.stable.clone())
                    {
                        return Err(M::Error::custom(INVALID));
                    }
                    if peer.live
                        && !peer.expired
                        && peer.offered
                        && let Some(relay) = approved(&peer.dns)
                    {
                        if exits.len() >= 1024 || !relays.insert(relay.clone()) {
                            return Err(M::Error::custom(INVALID));
                        }
                        exits.push(Exit {
                            id: peer.stable,
                            relay,
                            directory_key: key,
                        });
                    }
                }
                exits.sort_unstable_by(|a, b| a.relay.cmp(&b.relay));
                Ok(Offers(exits))
            }
        }
        input.deserialize_map(Directory)
    }
}

#[derive(Deserialize)]
struct Active {
    #[serde(rename = "ID")]
    stable: String,
    #[serde(rename = "Online")]
    live: bool,
}

#[derive(Deserialize)]
struct Report {
    #[serde(rename = "Version")]
    version: String,
    #[serde(rename = "BackendState")]
    state: String,
    #[serde(rename = "Peer")]
    offers: Offers,
    // Tailscale leaves this field out while no exit node is in use. A null is
    // no known shape.
    #[serde(rename = "ExitNodeStatus", default, deserialize_with = "present")]
    active: Option<Object<Active>>,
}

fn present<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Object<Active>>, D::Error> {
    Object::deserialize(input).map(Some)
}

/// Shared with the NixOS module, which reports the same limit before a build.
const MINIMUM: &str = include_str!("minimum-tailscale-release");

/// A stable release has three plain numbers of up to nine digits and an even
/// minor number.
fn stable(version: &str) -> Option<[u32; 3]> {
    let mut parts = version.split('.').map(|part| {
        let number: u32 = part.parse().ok()?;
        (part.len() <= 9 && part == number.to_string()).then_some(number)
    });
    let release = [parts.next()??, parts.next()??, parts.next()??];
    (parts.next().is_none() && release[1].is_multiple_of(2)).then_some(release)
}

/// Updates pass from the minimum on. The response types, the packet policy and
/// the verification of every exit stay strict for each release.
fn supported(version: &str) -> bool {
    match (stable(version), stable(MINIMUM.trim_end())) {
        (Some(running), Some(minimum)) => running[0] == minimum[0] && running >= minimum,
        _ => false,
    }
}

async fn report(api: &impl Local) -> Result<Report, &'static str> {
    let data: Report = fetch(api, Action::Status).await?;
    if data.state != "Running" || !supported(&data.version) {
        return Err(UNAVAILABLE);
    }
    Ok(data)
}

#[derive(Clone, Eq, PartialEq, Deserialize)]
struct Preferences {
    #[serde(rename = "CorpDNS")]
    managed_dns: bool,
    #[serde(rename = "ExitNodeAllowLANAccess")]
    lan: bool,
    #[serde(rename = "ExitNodeIP")]
    address: String,
    #[serde(rename = "ExitNodeID")]
    target: String,
    #[serde(rename = "AutoExitNode", default)]
    mode: String,
}

impl Preferences {
    fn unresolved(&self) -> bool {
        matches!(self.target.as_str(), "" | "auto:any")
    }
}

#[derive(Clone, Copy)]
enum AutoTarget<'a> {
    // The preference change can precede automatic resolution. Neither
    // acknowledgement is evidence that the tunnel is ready.
    Selection(&'a [Exit]),
    // An active observation always needs the exact eligible, online ID.
    Active(&'a Exit),
}

async fn checked_prefs(
    api: &impl Local,
    action: Action,
    intent: &Intent,
    auto: AutoTarget<'_>,
) -> Result<Preferences, &'static str> {
    let prefs: Preferences = fetch(api, action).await?;
    let consistent = match intent {
        Intent::Pinned(id) => prefs.target == *id && prefs.mode.is_empty(),
        Intent::Auto => {
            prefs.mode == "any"
                && match auto {
                    AutoTarget::Selection(exits) => {
                        prefs.unresolved() || exits.iter().any(|e| e.id == prefs.target)
                    }
                    AutoTarget::Active(exit) => prefs.target == exit.id,
                }
        }
    };
    if !consistent || prefs.lan || !prefs.managed_dns || !prefs.address.is_empty() {
        return Err("unsafe exit preferences");
    }
    Ok(prefs)
}

pub async fn current(api: &impl Local, intent: &Intent) -> Result<Selected, &'static str> {
    let data = report(api).await?;
    let Object(active) = data.active.ok_or(UNAVAILABLE)?;
    if !active.live || matches!(intent, Intent::Pinned(id) if *id != active.stable) {
        return Err(UNAVAILABLE);
    }
    let exit = data
        .offers
        .0
        .into_iter()
        .find(|e| e.id == active.stable)
        .ok_or(UNAVAILABLE)?;
    let prefs = checked_prefs(api, Action::Prefs, intent, AutoTarget::Active(&exit)).await?;
    Ok(Selected {
        exit,
        version: data.version,
        prefs,
    })
}

/// The caller must confirm closure first. Readback is not verification of egress.
pub async fn apply(
    api: &impl Local,
    intent: &Intent,
    expected: Option<&Exit>,
) -> Result<(), &'static str> {
    apply_if(api, intent, expected, || true).await
}

pub async fn apply_if(
    api: &impl Local,
    intent: &Intent,
    expected: Option<&Exit>,
    still_authorized: impl FnOnce() -> bool,
) -> Result<(), &'static str> {
    let Offers(exits) = report(api).await?.offers;
    let eligible = match intent {
        Intent::Auto => expected.is_none() && !exits.is_empty(),
        Intent::Pinned(id) => exits
            .iter()
            .any(|e| e.id == *id && expected.is_none_or(|x| x == e)),
    };
    if !eligible || !still_authorized() {
        return Err(UNAVAILABLE);
    }
    let target = AutoTarget::Selection(&exits);
    let applied = checked_prefs(api, Action::Patch(intent.clone()), intent, target).await?;
    let confirmed = checked_prefs(api, Action::Prefs, intent, target).await?;
    if !applied.unresolved() && applied.target != confirmed.target {
        return Err(UNAVAILABLE);
    }
    Ok(())
}

/// The next eligible exit after the current one. Relay names sort by place,
/// so the neighbours of an exit usually share its location.
pub async fn successor(api: &impl Local) -> Result<Exit, &'static str> {
    let Report {
        offers: Offers(mut exits),
        active,
        ..
    } = report(api).await?;
    if exits.is_empty() {
        return Err(UNAVAILABLE);
    }
    let current = active.and_then(|Object(a)| exits.iter().position(|e| e.id == a.stable));
    let next = current.map_or(0, |index| index + 1) % exits.len();
    Ok(exits.swap_remove(next))
}

#[derive(Default)]
pub struct Catalog {
    issued: u32,
    live: BTreeMap<u32, Exit>,
}

impl Catalog {
    pub async fn refresh(&mut self, api: &impl Local) -> Result<Vec<Listing>, &'static str> {
        // Revoke before yielding so cancellation cannot preserve the old authority.
        let old = std::mem::take(&mut self.live);
        let Offers(exits) = report(api).await?.offers;
        let previous: BTreeMap<_, _> = old.iter().map(|(&h, e)| (e.id.as_str(), (h, e))).collect();
        let mut next = BTreeMap::new();
        for exit in exits {
            let handle = match previous.get(exit.id.as_str()) {
                Some(&(handle, prior)) if prior == &exit => handle,
                _ => {
                    self.issued = self.issued.checked_add(1).ok_or(UNAVAILABLE)?;
                    self.issued
                }
            };
            next.insert(handle, exit);
        }
        let list: Vec<_> = next
            .iter()
            .map(|(&handle, exit)| Listing {
                handle,
                name: format!("{}{DOMAIN}", exit.relay),
            })
            .collect();
        // Leave room for framing and the enclosing response.
        if serde_json::to_vec(&list).map_err(|_| INVALID)?.len() > 63 * 1024 {
            return Err(UNAVAILABLE);
        }
        self.live = next;
        Ok(list)
    }

    pub fn by_handle(&self, handle: u32) -> Option<Exit> {
        self.live.get(&handle).cloned()
    }

    pub fn by_name(&self, name: &str) -> Option<Exit> {
        let name = normalize(name);
        let short = name.strip_suffix(DOMAIN).unwrap_or(&name);
        self.live.values().find(|e| e.relay == short).cloned()
    }
}
