//! Finite exception inventory. Packets that match no complete row are denied.
use crate::domain::address::{contains, unicast};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CONTROLLER: u32 = 39801;
pub const WORKER: u32 = 39802;
pub const OBSERVER: u32 = 39803;
pub const OPERATOR: u32 = 39804;
pub const TUNNEL: &str = "tailscale0";
pub const UPLINK: &str = "uplink0";
pub const DNS4: Ipv4Addr = Ipv4Addr::new(100, 100, 100, 100);
pub const DNS6: Ipv6Addr = Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0x53);

/// A separate, kernel-only listener observation. It is not a stateless Rule:
/// neither a Packet nor a client-supplied key can assert set membership.
#[derive(Clone, Copy)]
pub(crate) struct Handshake {
    pub peer: IpAddr,
}

impl Handshake {
    pub const CAPACITY: usize = 128;
    pub const SECONDS: u64 = 2;

    pub fn protocol(self) -> &'static str {
        if self.peer.is_ipv4() { "ip" } else { "ip6" }
    }

    pub fn family(self) -> u8 {
        if self.peer.is_ipv4() { 4 } else { 6 }
    }
}

/// Host wiring, not a way to add application exceptions. Bound by the service
/// manager for the two privileged roles. No URLs, commands or filter text.
#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Links {
    pub recovery4: Ipv4Addr,
    pub recovery6: Ipv6Addr,
    pub bootstrap4: Ipv4Addr,
    pub bootstrap6: Ipv6Addr,
    pub transport: Vec<IpAddr>,
}
impl Links {
    pub(crate) fn handshakes(&self) -> [Handshake; 2] {
        [
            Handshake {
                peer: self.recovery4.into(),
            },
            Handshake {
                peer: self.recovery6.into(),
            },
        ]
    }

    pub fn valid(&self) -> bool {
        contains("100.64.0.0/10", self.recovery4.into())
            && self.recovery4 != DNS4
            && contains("fd7a:115c:a1e0::/48", self.recovery6.into())
            && self.recovery6 != DNS6
            && unicast(self.bootstrap4.into())
            && unicast(self.bootstrap6.into())
            && (1..=64).contains(&self.transport.len())
            && self.transport.iter().copied().all(unicast)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Principal {
    Any,
    Verifier,
    Transport,
    Recovery,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Local,
    Physical,
    Tunnel,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Loopback,
    Global,
    Neighbour,
    Exact(IpAddr),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Tcp(u16),
    Udp(u16),
    SshReply,
    NeighbourDiscovery,
    Data,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    pub who: Principal,
    pub link: Link,
    pub v6: bool,
    pub target: Target,
    pub flow: Flow,
    pub leased: bool,
}

pub fn rules(links: &Links) -> Vec<Rule> {
    use {Flow::*, Link::*, Principal::*, Target::*};
    if !links.valid() {
        return Vec::new();
    }
    let mut list = Vec::new();
    for v6 in [false, true] {
        let mut allow = |who, link, target, flow, leased| {
            list.push(Rule {
                who,
                link,
                v6,
                target,
                flow,
                leased,
            })
        };
        allow(Any, Local, Loopback, Data, false);
        if v6 {
            // ND has no reliable socket UID. Untrusted raw sockets are outside
            // the supported host model. Check the actual packet shape instead.
            allow(Any, Physical, Neighbour, NeighbourDiscovery, false);
        }
        let management = Exact(if v6 {
            links.recovery6.into()
        } else {
            links.recovery4.into()
        });
        allow(Recovery, Tunnel, management, SshReply, false);
        let bootstrap = Exact(if v6 {
            links.bootstrap6.into()
        } else {
            links.bootstrap4.into()
        });
        let resolver = Exact(if v6 { DNS6.into() } else { DNS4.into() });
        for protocol in [Tcp(53), Udp(53)] {
            allow(Transport, Physical, bootstrap, protocol, false);
            allow(Verifier, Tunnel, resolver, protocol, false);
            allow(Any, Tunnel, resolver, protocol, true);
        }
        for &peer in links.transport.iter().filter(|ip| ip.is_ipv6() == v6) {
            for protocol in [Tcp(443), Udp(3478), Udp(41641)] {
                allow(Transport, Physical, Exact(peer), protocol, false);
            }
        }
        allow(Verifier, Tunnel, Global, Tcp(443), false);
        allow(Any, Tunnel, Global, Data, true);
    }
    list
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Udp,
    Icmpv6 { kind: u8, code: u8, hop_limit: u8 },
    Other,
}
pub struct Packet {
    pub principal: Principal,
    pub link: Link,
    pub destination: IpAddr,
    pub protocol: Transport,
    pub source_port: u16,
    pub destination_port: u16,
    pub forwarded: bool,
    pub reply: bool,
    pub established: bool,
}
impl Rule {
    pub fn permits(&self, p: &Packet, grant: bool) -> bool {
        if p.forwarded
            || self.link != p.link
            || self.v6 != p.destination.is_ipv6()
            || self.leased && !grant
            || self.who != Principal::Any && self.who != p.principal
        {
            return false;
        }
        let scope = match self.target {
            Target::Loopback => p.destination.is_loopback(),
            Target::Global => unicast(p.destination),
            Target::Exact(ip) => ip == p.destination,
            Target::Neighbour => {
                contains("fe80::/10", p.destination) || contains("ff02::/16", p.destination)
            }
        };
        let service = match self.flow {
            Flow::Tcp(port) => p.protocol == Transport::Tcp && p.destination_port == port,
            Flow::Udp(port) => p.protocol == Transport::Udp && p.destination_port == port,
            Flow::SshReply => {
                p.protocol == Transport::Tcp && p.reply && p.established && p.source_port == 22
            }
            Flow::NeighbourDiscovery => matches!(
                p.protocol,
                Transport::Icmpv6 {
                    kind: 135 | 136,
                    code: 0,
                    hop_limit: 255
                }
            ),
            Flow::Data => {
                matches!(p.protocol, Transport::Tcp | Transport::Udp)
                    && !matches!(p.destination_port, 53 | 853)
            }
        };
        scope && service
    }
}
