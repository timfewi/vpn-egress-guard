use serde_json::json;
use std::{
    net::IpAddr,
    sync::atomic::{AtomicU8, Ordering},
};
use uuid::Uuid;
use vpn_egress_guard::{
    domain::policy::*,
    platform::routes::{self, Query, Source},
};

fn links() -> Links {
    Links {
        dhcp: None,
        recovery4: "100.77.1.1".parse().unwrap(),
        recovery6: "fd7a:115c:a1e0::17".parse().unwrap(),
        bootstrap4: "9.9.9.9".parse().unwrap(),
        bootstrap6: "2620:fe::fe".parse().unwrap(),
        transport: vec!["30.1.2.3".parse().unwrap(), "2a00:1:2::3".parse().unwrap()],
    }
}
fn dhcp_links() -> Links {
    Links {
        dhcp: Some(DhcpProfile {
            interface: "net0".into(),
            router: "192.168.42.1".parse().unwrap(),
            user: 1000,
        }),
        transport: vec![],
        ..links()
    }
}
fn packet(v6: bool) -> Packet {
    Packet {
        principal: Principal::Any,
        link: Link::Tunnel,
        destination: if v6 { "2600:1:2::3" } else { "20.1.2.3" }.parse().unwrap(),
        protocol: Transport::Tcp,
        source_port: 45000,
        destination_port: 443,
        forwarded: false,
        reply: false,
        established: false,
    }
}
fn accepts(p: &Packet, grant: bool) -> bool {
    rules(&links()).iter().any(|r| r.permits(p, grant))
}

#[test]
fn new_and_existing_packets_require_a_live_tunnel_grant() {
    for v6 in [true, false] {
        for existing in [false, true] {
            for grant in [false, true] {
                let mut p = packet(v6);
                p.established = existing;
                assert_eq!(accepts(&p, grant), grant);
                p.forwarded = true;
                assert!(!accepts(&p, grant));
                p.forwarded = false;
                p.link = Link::Physical;
                assert!(!accepts(&p, grant));
                p.link = Link::Tunnel;
                for dest in [
                    "100.77.1.1",
                    "172.16.0.15",
                    "10.10.1.2",
                    "192.168.3.8",
                    "fd7a:115c:a1e0::17",
                    "fe80::12",
                    "ff02::1",
                    "fd00:1::2",
                    "::ffff:10.0.0.2",
                    "2002::1",
                ] {
                    p.destination = dest.parse().unwrap();
                    assert!(!accepts(&p, grant));
                }
            }
        }
    }
}

#[test]
fn dns_exceptions_bind_to_service_address_interface_and_port() {
    let l = links();
    for v6 in [true, false] {
        for protocol in [Transport::Udp, Transport::Tcp] {
            let mut p = packet(v6);
            p.destination_port = 53;
            p.protocol = protocol;
            assert!(!accepts(&p, true));
            p.destination = if v6 { DNS6.into() } else { DNS4.into() };
            assert!(accepts(&p, true));
            assert!(!accepts(&p, false));
            p.principal = Principal::Verifier;
            assert!(accepts(&p, false));
            p.link = Link::Physical;
            p.destination = if v6 {
                l.bootstrap6.into()
            } else {
                l.bootstrap4.into()
            };
            assert!(!accepts(&p, true));
            p.principal = Principal::Transport;
            assert!(accepts(&p, false));
            p.destination_port = 853;
            assert!(!accepts(&p, true));
            p.destination_port = 53;
            p.destination = packet(v6).destination;
            assert!(!accepts(&p, true));
        }
    }
}

#[test]
fn ssh_requires_authenticated_service_and_exact_reply_tuple_even_when_locked() {
    for v6 in [false, true] {
        for client_port in [50000, 50001] {
            let mut p = packet(v6);
            p.destination = if v6 {
                links().recovery6.into()
            } else {
                links().recovery4.into()
            };
            p.principal = Principal::Recovery;
            p.source_port = 22;
            p.destination_port = client_port;
            p.reply = true;
            p.established = true;
            assert!(accepts(&p, false));
            p.reply = false;
            assert!(!accepts(&p, true));
            p.reply = true;
            p.source_port = 23;
            assert!(!accepts(&p, true));
            p.source_port = 22;
            p.principal = Principal::Any;
            assert!(!accepts(&p, true));
            p.principal = Principal::Recovery;
            p.destination = if v6 {
                "fd7a:115c:a1e0::19"
            } else {
                "100.77.1.9"
            }
            .parse()
            .unwrap();
            assert!(!accepts(&p, true));
        }
    }
}

#[test]
fn service_can_only_bootstrap_to_scoped_targets() {
    let mut l = links();
    for addr in &l.transport {
        let mut p = packet(addr.is_ipv6());
        p.destination = *addr;
        p.link = Link::Physical;
        p.principal = Principal::Transport;
        assert!(accepts(&p, false));
        p.destination_port = 80;
        assert!(!accepts(&p, true));
        p.destination_port = 41641;
        p.protocol = Transport::Udp;
        assert!(accepts(&p, false));
        p.destination = packet(addr.is_ipv6()).destination;
        assert!(!accepts(&p, true));
    }
    l.transport.push("127.0.0.1".parse().unwrap());
    assert!(rules(&l).is_empty());
}

#[test]
fn no_resolver_fallback_even_if_first_server_is_safe() {
    for value in [
        "",
        "search bad.test\nnameserver 100.100.100.100",
        "nameserver 127.0.0.53",
        "nameserver 100.100.100.100\nnameserver 9.9.9.9",
        "nameserver 100.100.100.100 extra",
        "options rotate",
    ] {
        assert!(routes::resolver(value.as_bytes()).is_err());
    }
    for ip in [IpAddr::V4(DNS4), IpAddr::V6(DNS6)] {
        assert_eq!(
            routes::resolver(format!("# managed\nnameserver {ip}\n").as_bytes()),
            Ok(ip)
        );
    }
}

struct Kernel(&'static str, AtomicU8);
impl Source for Kernel {
    fn resolver_file(
        &self,
    ) -> Result<(Vec<u8>, vpn_egress_guard::domain::identity::Stamp), &'static str> {
        Ok((
            b"nameserver 100.100.100.100".to_vec(),
            serde_json::from_str(
                r#"{"device":1,"inode":2,"length":25,"change":[1,1],"modified":[1,1]}"#,
            )
            .unwrap(),
        ))
    }
    fn stamp(&self) -> Result<Uuid, &'static str> {
        if self.0 == "loss" {
            return Err("lost monitor");
        }
        Ok(Uuid::from_u128(if self.0 == "changed" {
            self.1.fetch_add(1, Ordering::SeqCst).into()
        } else {
            1
        }))
    }
    async fn read(&self, q: Query) -> Result<Vec<u8>, &'static str> {
        let mut fixture: serde_json::Value =
            serde_json::from_str(include_str!("fixtures/topology.json")).unwrap();
        let rows = match q {
            Query::Link => {
                if self.0 == "down" {
                    fixture["links"][2]["flags"][3] = json!("DOWN");
                }
                fixture["links"].take()
            }
            Query::Table(v6) => {
                let mut routes = fixture[if v6 { "6" } else { "4" }]["routes"].take();
                if self.0 == "subnet" && !v6 {
                    routes
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"dev":"tailscale0","dst":"21.4.0.0/16","table":52}));
                }
                if self.0 == "missing" && v6 {
                    routes = json!([]);
                }
                routes
            }
            Query::Lookup(ip, uid) => {
                let mut src = if ip.is_ipv6() {
                    "fd7a:115c:a1e0::4"
                } else {
                    "100.77.1.4"
                };
                if self.0 == "split" && uid != CONTROLLER && ip.is_ipv4() {
                    src = "100.77.1.5";
                }
                let dev =
                    if (self.0 == "app" && uid != CONTROLLER) || (self.0 == "dns" && ip == DNS4) {
                        "uplink0"
                    } else {
                        "tailscale0"
                    };
                if ip.is_ipv6() {
                    json!([{"dst":ip,"from":"::","prefsrc":src,"table":52,"dev":dev,"flags":[],"metric":1024,"pref":"medium"}])
                } else {
                    json!([{"dst":ip,"uid":uid,"prefsrc":src,"table":52,"dev":dev,"flags":[],"cache":[]}])
                }
            }
            Query::Rules(v6) => {
                let mut rules = fixture[if v6 { "6" } else { "4" }]["rules"].take();
                if self.0 == "uid" {
                    rules[4]["uidrange"] = json!("1-100");
                }
                rules
            }
        };
        Ok(rows.to_string().into_bytes())
    }
}
#[tokio::test]
async fn effective_app_verifier_and_dns_paths_must_agree_without_event_loss() {
    for case in [
        "ok", "subnet", "missing", "down", "uid", "split", "app", "dns", "loss", "changed",
    ] {
        assert_eq!(
            routes::sample(&Kernel(case, AtomicU8::default()))
                .await
                .is_ok(),
            case == "ok",
            "{case}"
        );
    }
}

#[test]
fn dhcp_restricts_bootstrap_and_leased_router_access() {
    let mut wiring = dhcp_links();
    let router = wiring.dhcp.as_ref().unwrap().router;
    let rows = rules(&wiring);
    let allowed = |p: &Packet, grant| rows.iter().any(|r| r.permits(p, grant));
    let mut p = packet(false);
    p.link = Link::Physical;
    p.destination = router.into();
    for principal in [
        Principal::Any,
        Principal::Router(1000),
        Principal::Router(1001),
        Principal::Manager,
        Principal::Transport,
    ] {
        p.principal = principal;
        for grant in [false, true] {
            for port in [22, 53, 80, 443, 8080, 8443] {
                p.destination_port = port;
                assert_eq!(
                    allowed(&p, grant),
                    principal == Principal::Router(1000)
                        && grant
                        && matches!(port, 80 | 443 | 8080)
                );
            }
        }
    }
    p.protocol = Transport::Udp;
    p.source_port = 68;
    p.destination_port = 67;
    p.principal = Principal::Manager;
    assert!(allowed(&p, false));
    p.destination = "255.255.255.255".parse().unwrap();
    assert!(allowed(&p, false));
    p.source_port = 69;
    assert!(!allowed(&p, true));
    p.source_port = 68;
    p.destination = "8.8.8.8".parse().unwrap();
    assert!(!allowed(&p, true));
    p.destination = router.into();
    p.principal = Principal::Any;
    assert!(!allowed(&p, true));
    wiring.dhcp.as_mut().unwrap().user = 0;
    assert!(rules(&wiring).is_empty());
}

#[test]
fn dhcp_upstream_dns_is_transport_only_inside_the_tunnel() {
    let wiring = dhcp_links();
    for addr in ["10.64.0.1", "fc00:bbbb:bbbb:bb01::1"] {
        let mut p = packet(addr.contains(':'));
        p.destination = addr.parse().unwrap();
        p.destination_port = 53;
        for protocol in [Transport::Udp, Transport::Tcp] {
            p.protocol = protocol;
            for user in [Principal::Any, Principal::Verifier, Principal::Transport] {
                p.principal = user;
                for link in [Link::Physical, Link::Tunnel] {
                    p.link = link;
                    for grant in [false, true] {
                        assert_eq!(
                            rules(&wiring).iter().any(|r| r.permits(&p, grant)),
                            user == Principal::Transport && link == Link::Tunnel
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn dhcp_tunnel_service_reaches_every_exit_relay_and_local_peer() {
    let rows = rules(&dhcp_links());
    let allowed = |p: &Packet| rows.iter().any(|r| r.permits(p, true));
    let mut p = packet(false);
    p.link = Link::Physical;
    for principal in [
        Principal::Transport,
        Principal::Any,
        Principal::Verifier,
        Principal::Manager,
    ] {
        p.principal = principal;
        let tunnel = principal == Principal::Transport;
        for (address, relay, peer) in [
            ("20.1.2.3", true, true),
            ("192.168.42.9", false, true),
            ("10.1.2.3", false, true),
            ("127.0.0.1", false, false),
            ("224.0.0.1", false, false),
            ("255.255.255.255", false, false),
        ] {
            p.destination = address.parse().unwrap();
            p.protocol = Transport::Tcp;
            p.source_port = 45000;
            p.destination_port = 443;
            assert_eq!(allowed(&p), tunnel && relay, "{address}");
            p.destination_port = 80;
            assert!(!allowed(&p));
            p.protocol = Transport::Udp;
            for port in [3478, 41641, 51820] {
                p.destination_port = port;
                p.source_port = 41641;
                assert_eq!(allowed(&p), tunnel && peer, "{address}");
                p.source_port = 45000;
                assert!(!allowed(&p));
            }
        }
    }
    let mut fixed = dhcp_links();
    fixed.transport = links().transport;
    assert!(rules(&fixed).is_empty());
}

#[test]
fn dhcp_opens_mesh_peers_only_locally_or_inside_a_leased_tunnel() {
    let rows = rules(&dhcp_links());
    for address in ["100.77.1.9", "fd7a:115c:a1e0::19"] {
        let mut p = packet(address.contains(':'));
        p.destination = address.parse().unwrap();
        for protocol in [Transport::Tcp, Transport::Udp] {
            p.protocol = protocol;
            for port in [22, 53, 443, 853, 8443] {
                p.destination_port = port;
                for link in [Link::Physical, Link::Tunnel, Link::Local] {
                    p.link = link;
                    for grant in [false, true] {
                        let open = match link {
                            Link::Physical => false,
                            Link::Tunnel => grant,
                            Link::Local => true,
                        };
                        assert_eq!(
                            rows.iter().any(|r| r.permits(&p, grant)),
                            open && !matches!(port, 53 | 853)
                        );
                    }
                }
            }
        }
    }
}
