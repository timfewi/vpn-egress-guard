use serde::Deserialize;
use std::net::IpAddr;
use vpn_egress_guard::domain::policy::{Link, Links, Packet, Principal, Transport, rules};

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Actor {
    App,
    Transport,
    Sshd,
    Forward,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Destination {
    TunnelInternet,
    Uplink,
    UplinkDns,
    BootstrapDns,
    MeshPeer,
    Lan,
    Subnet,
    ManagementReply,
}

pub fn decide(
    family: u8,
    actor: Actor,
    destination: Destination,
    granted: bool,
    established: bool,
) -> Result<bool, ()> {
    let v6 = match family {
        4 => false,
        6 => true,
        _ => return Err(()),
    };
    let choose = |a: &str, b: &str| -> IpAddr { (if v6 { b } else { a }).parse().unwrap() };
    let links = Links {
        dhcp: None,
        recovery4: "100.70.1.1".parse().unwrap(),
        recovery6: "fd7a:115c:a1e0::1".parse().unwrap(),
        bootstrap4: "9.9.9.9".parse().unwrap(),
        bootstrap6: "2620:fe::fe".parse().unwrap(),
        transport: vec![choose("20.30.40.50", "2600:1:2::3")],
    };
    let mut p = Packet {
        principal: match actor {
            Actor::App | Actor::Forward => Principal::Any,
            Actor::Transport => Principal::Transport,
            Actor::Sshd => Principal::Recovery,
        },
        link: Link::Tunnel,
        destination: choose("30.40.50.60", "2600:3:4::5"),
        protocol: Transport::Tcp,
        source_port: 34216,
        destination_port: 443,
        forwarded: matches!(actor, Actor::Forward),
        reply: false,
        established,
    };
    use Destination::*;
    match destination {
        TunnelInternet => (),
        Uplink => p.link = Link::Physical,
        BootstrapDns | UplinkDns => {
            p.link = Link::Physical;
            p.protocol = Transport::Udp;
            p.destination_port = 53;
            if matches!(destination, BootstrapDns) {
                p.destination = if v6 {
                    links.bootstrap6.into()
                } else {
                    links.bootstrap4.into()
                };
            }
        }
        MeshPeer => p.destination = choose("100.70.1.3", "fd7a:115c:a1e0::3"),
        Lan => {
            p.link = Link::Physical;
            p.destination = choose("192.168.10.1", "fe80::2");
        }
        Subnet => p.destination = choose("10.12.34.56", "fd00:1:2::3"),
        ManagementReply => {
            p.destination = if v6 {
                links.recovery6.into()
            } else {
                links.recovery4.into()
            };
            // The first outbound SYN-ACK already has a conntrack reply entry.
            p.source_port = 22;
            p.destination_port = 44117;
            p.reply = true;
            p.established = true;
        }
    }
    Ok(rules(&links).iter().any(|r| r.permits(&p, granted)))
}
