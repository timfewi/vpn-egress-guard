//! Finite exception inventory. Packets that match no complete row are denied.
use crate::domain::address::{MESH4, MESH6, UNADDRESSED4, contains, unicast};
use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const CONTROLLER: u32 = 39801;
pub const WORKER: u32 = 39802;
pub const OBSERVER: u32 = 39803;
pub const OPERATOR: u32 = 39804;
pub const TUNNEL: &str = "tailscale0";
pub const UPLINK: &str = "uplink0";
/// The fixed socket of the tunnel service for WireGuard, STUN and discovery.
pub const TUNNEL_PORT: u16 = 41641;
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

/// This profile has a single network interface. Never learn exceptions from DHCP.
#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DhcpProfile {
    pub interface: String,
    pub router: Ipv4Addr,
    pub user: u32,
}
impl DhcpProfile {
    pub fn valid(&self) -> bool {
        // Only literal device names may enter the quoted nft selector.
        (1..=15).contains(&self.interface.len())
            && self.interface.as_bytes()[0].is_ascii_alphabetic()
            && self
                .interface
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            && !matches!(self.interface.as_str(), "lo" | TUNNEL | UPLINK)
            && self.router.is_private()
            && !matches!(self.router.octets()[3], 0 | 255)
            && (1000..=59999).contains(&self.user)
            && !(CONTROLLER..=OPERATOR).contains(&self.user)
    }
}

/// Host wiring, not a way to add application exceptions. Bound by the service
/// manager for the two privileged roles. No URLs, commands or filter text.
#[derive(Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Links {
    pub dhcp: Option<DhcpProfile>,
    pub recovery4: Ipv4Addr,
    pub recovery6: Ipv6Addr,
    pub bootstrap4: Ipv4Addr,
    pub bootstrap6: Ipv6Addr,
    pub transport: Vec<IpAddr>,
}
impl Links {
    pub(crate) fn uplink(&self) -> &str {
        self.dhcp.as_ref().map_or(UPLINK, |l| l.interface.as_str())
    }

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
        self.dhcp.as_ref().is_none_or(DhcpProfile::valid)
            && contains(MESH4, self.recovery4.into())
            && self.recovery4 != DNS4
            && contains(MESH6, self.recovery6.into())
            && self.recovery6 != DNS6
            && unicast(self.bootstrap4.into())
            && unicast(self.bootstrap6.into())
            && self.reviewed_transport()
    }

    /// A roaming device meets exits, relays and peers that no fixed list can
    /// name. Reject a list there instead of ignoring it.
    fn reviewed_transport(&self) -> bool {
        if self.dhcp.is_some() {
            return self.transport.is_empty();
        }
        (1..=64).contains(&self.transport.len()) && self.transport.iter().copied().all(unicast)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Principal {
    Any,
    Verifier,
    Transport,
    Recovery,
    Manager,
    Router(u32),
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
    Mesh,
    Host4,
    Neighbour,
    Exact(IpAddr),
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    Tcp(u16),
    Udp(u16),
    TunnelPort,
    SshReply,
    Dhcp,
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
        if !v6 && let Some(dhcp) = &links.dhcp {
            for addr in [Ipv4Addr::BROADCAST, dhcp.router] {
                allow(Manager, Physical, Exact(addr.into()), Dhcp, false);
            }
            // Encrypted tunnel traffic also reaches peers on the local network.
            allow(Transport, Physical, Host4, TunnelPort, false);
            allow(Transport, Physical, Global, Tcp(443), false);
            for port in [80, 443, 8080] {
                allow(
                    Router(dhcp.user),
                    Physical,
                    Exact(dhcp.router.into()),
                    Tcp(port),
                    true,
                );
            }
        }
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
        if links.dhcp.is_none() {
            allow(Recovery, Tunnel, management, SshReply, false);
        }
        let bootstrap = Exact(if v6 {
            links.bootstrap6.into()
        } else {
            links.bootstrap4.into()
        });
        let resolver = Exact(if v6 { DNS6.into() } else { DNS4.into() });
        for protocol in [Tcp(53), Udp(53)] {
            allow(Transport, Physical, bootstrap, protocol, false);
            if links.dhcp.is_some() {
                // Only tailscaled may contact the provider DNS upstreams.
                // Keep these private upstreams off the physical dispatch chain.
                let upstream = if v6 {
                    Ipv6Addr::new(0xfc00, 0xbbbb, 0xbbbb, 0xbb01, 0, 0, 0, 1).into()
                } else {
                    Ipv4Addr::new(10, 64, 0, 1).into()
                };
                allow(Transport, Tunnel, Exact(upstream), protocol, false);
            }
            allow(Verifier, Tunnel, resolver, protocol, false);
            allow(Any, Tunnel, resolver, protocol, true);
        }
        for &peer in links.transport.iter().filter(|ip| ip.is_ipv6() == v6) {
            for protocol in [Tcp(443), Udp(3478), Udp(TUNNEL_PORT)] {
                allow(Transport, Physical, Exact(peer), protocol, false);
            }
        }
        allow(Verifier, Tunnel, Global, Tcp(443), false);
        allow(Any, Tunnel, Global, Data, true);
        if links.dhcp.is_some() {
            allow(Any, Tunnel, Mesh, Data, true);
            // The kernel delivers the device's own tailnet address locally.
            allow(Any, Local, Mesh, Data, false);
        }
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
    /// Resolving a cgroup is slow for every listed rule. All rules of the
    /// tunnel service on one link share a single entry with that selector.
    pub fn dispatch(&self) -> Option<&'static str> {
        match (self.who, self.link) {
            (Principal::Transport, Link::Physical) => Some("transport"),
            (Principal::Transport, Link::Tunnel) => Some("upstream"),
            _ => None,
        }
    }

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
            Target::Mesh => contains(MESH4, p.destination) || contains(MESH6, p.destination),
            Target::Host4 => !UNADDRESSED4.iter().any(|n| contains(n, p.destination)),
            Target::Exact(ip) => ip == p.destination,
            Target::Neighbour => {
                contains("fe80::/10", p.destination) || contains("ff02::/16", p.destination)
            }
        };
        let service = match self.flow {
            Flow::Tcp(port) => p.protocol == Transport::Tcp && p.destination_port == port,
            Flow::Udp(port) => p.protocol == Transport::Udp && p.destination_port == port,
            Flow::TunnelPort => p.protocol == Transport::Udp && p.source_port == TUNNEL_PORT,
            Flow::Dhcp => {
                p.protocol == Transport::Udp && p.source_port == 68 && p.destination_port == 67
            }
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
