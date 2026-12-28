//! Sanitized data only. No shell, interface, DNS or provider connections.
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use uuid::Uuid;
use vpn_egress_guard::{
    domain::{
        identity::Stamp,
        policy::{CONTROLLER, DNS4, DNS6},
        profile::Intent,
    },
    platform::routes::{self, Query, Source},
    provider::catalog::{self, Action, Local},
};

struct Kernel {
    data: Value,
    resolver: &'static str,
    reads: AtomicUsize,
    fault: &'static str,
}
fn host() -> Kernel {
    Kernel {
        data: serde_json::from_str(include_str!("fixtures/topology.json")).unwrap(),
        resolver: "100.100.100.100",
        reads: AtomicUsize::new(0),
        fault: "",
    }
}
fn family(v6: bool) -> &'static str {
    if v6 { "6" } else { "4" }
}
impl Source for Kernel {
    fn stamp(&self) -> Result<Uuid, &'static str> {
        Ok(Uuid::from_u128(1))
    }
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str> {
        let late = self.reads.fetch_add(1, Ordering::SeqCst) > 0;
        let address = if late && self.fault == "change" {
            "fd7a:115c:a1e0::53"
        } else {
            self.resolver
        };
        let data = format!("nameserver {address}\n").into_bytes();
        let stamp = json!({"device":1,"inode":if late && self.fault=="replace"{3}else{2},"length":data.len(),"change":[1,1],"modified":[1,1]});
        Ok((data, serde_json::from_value(stamp).unwrap()))
    }
    async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
        let rows = match query {
            Query::Link => self.data["links"].clone(),
            Query::Rules(v6) => self.data[family(v6)]["rules"].clone(),
            Query::Table(v6) => self.data[family(v6)]["routes"].clone(),
            Query::Lookup(ip, uid) => {
                assert!(matches!(uid, 65534 | CONTROLLER));
                let mut row = json!({"dst":ip,"table":52,"dev":"tailscale0","prefsrc":self.data[family(ip.is_ipv6())]["source"],"flags":[]});
                // The query carries the UID even though IPv6 omits the echo.
                if ip.is_ipv6() {
                    row["from"] = json!("::");
                    row["metric"] = json!(1024);
                    row["pref"] = json!("medium");
                } else {
                    row["uid"] = json!(uid);
                    row["cache"] = json!([]);
                }
                match self.fault {
                    "alternate" if ip == DNS6 && uid != CONTROLLER => row["dev"] = json!("uplink0"),
                    "wrong family" if ip == DNS4 => row["prefsrc"] = json!("fd7a:115c:a1e0::4"),
                    "wrong uid" if uid == CONTROLLER => row["uid"] = json!(65534),
                    "nested multipath" => row["nexthops"] = json!([]),
                    "gateway" => row["gateway"] = json!("192.0.2.1"),
                    "incomplete" if ip.is_ipv6() => return Err("no IPv6"),
                    "malformed" => return Ok(b"[null]".to_vec()),
                    "extra" => return Ok(json!([row, row]).to_string().into_bytes()),
                    "oversize" => return Ok(vec![b' '; 524289]),
                    _ => (),
                }
                json!([row])
            }
        };
        let text = rows.to_string();
        let text = if self.fault == "duplicate" {
            text.replacen("\"priority\":", r#""\u0070riority":33,"priority":"#, 1)
        } else {
            text
        };
        Ok(text.into_bytes())
    }
}

#[tokio::test]
async fn local_transport_and_both_dns_families_coexist_with_one_tunnel() {
    for resolver in ["100.100.100.100", "fd7a:115c:a1e0::53"] {
        let mut k = host();
        k.resolver = resolver;
        let before = routes::sample(&k).await.unwrap();
        assert_eq!(before.path.resolver.to_string(), resolver);
        assert_eq!((before.path.index, before.path.uplink), (6, 2));
        assert_eq!(before.path.gateway4.to_string(), "192.0.2.1");
        assert_eq!(before.path.gateway6.to_string(), "fe80::1");
        assert_eq!(k.reads.load(Ordering::SeqCst), 2);
        k.data["links"][2]["ifindex"] = json!(7);
        assert!(routes::sample(&k).await.unwrap() != before);
        k.data["links"][2]["ifindex"] = json!(6);
        k.data["6"]["routes"][2]["gateway"] = json!("fe80::2");
        assert!(routes::sample(&k).await.unwrap() != before);
    }
}
#[tokio::test]
async fn reject_changed_precedence_actions_and_partial_mark_matches() {
    for f in ["4", "6"] {
        for (i, key, value) in [
            (0, "priority", json!(1)),
            (0, "src", json!("default")),
            (1, "table", json!(52)),
            (2, "fwmask", json!(0)),
            (2, "fwmark", json!("0x40000")),
            (3, "table", json!("local")),
            (3, "action", json!("blackhole")),
            (3, "type", json!("lookup")),
            (4, "priority", json!("5270")),
            (4, "uidrange", json!("1000-1500")),
            (4, "fwmask", json!(1)),
            (4, "action", json!("goto")),
            (4, "type", json!("unreachable")),
            (4, "dst", json!("10.0.0.0/8")),
            (4, "ipproto", json!("tcp")),
            (4, "not", json!(true)),
            (5, "table", json!(52)),
            (5, "protocol", Value::Null),
        ] {
            let mut k = host();
            k.data[f]["rules"][i][key] = value;
            assert!(routes::sample(&k).await.is_err(), "{f} {i} {key}");
        }
        for fault in ["swap", "extra", "missing", "partial"] {
            let mut k = host();
            let rules = k.data[f]["rules"].as_array_mut().unwrap();
            match fault {
                "swap" => rules.swap(2, 4),
                "extra" => rules.insert(1, json!({"priority":1,"src":"all","table":"main"})),
                "missing" => {
                    rules.remove(3);
                }
                _ => {
                    rules[1].as_object_mut().unwrap().remove("fwmark");
                }
            }
            assert!(routes::sample(&k).await.is_err(), "{f} {fault}");
        }
    }
}
#[tokio::test]
async fn reject_hidden_routes_conflicting_local_and_alternate_links() {
    for f in ["4", "6"] {
        for (i, key, value) in [
            (0, "nhid", json!(7)),
            (0, "metric", json!(-1)),
            (0, "protocol", json!("dhcp")),
            (0, "nexthops", json!([])),
            (0, "flags", json!(["linkdown"])),
            (0, "type", json!("throw")),
            (0, "table", json!("main")),
            (0, "gateway", Value::Null),
            (1, "dst", json!("192.168.0.0/16")),
            (1, "dst", json!("100.77.1.1/9")),
            (1, "dst", json!("fd7a:115c:a1e0::/129")),
            (2, "dev", json!("foreign")),
            (2, "gateway", json!("127.0.0.1")),
            (3, "via", json!("10.0.0.1")),
            (4, "type", json!("unicast")),
            (6, "dst", json!("100.64.0.40")),
        ] {
            let mut k = host();
            k.data[f]["routes"][i][key] = value;
            assert!(routes::sample(&k).await.is_err(), "{f} {i} {key}");
        }
        for extra in [
            json!({"table":52,"dev":"uplink0","dst":"default"}),
            json!({"table":77,"dev":"uplink0","dst":"default"}),
            json!({"table":52,"dst":"default","dev":"tailscale0"}),
            json!({"dst":"8.0.0.0/8","dev":"uplink0","protocol":"kernel"}),
            json!({"table":"local","dst":"8.8.8.8","type":"broadcast","dev":"uplink0"}),
            json!({"table":"local","dst":"2606:4700::4","type":"local","dev":"uplink0"}),
        ] {
            let mut k = host();
            k.data[f]["routes"].as_array_mut().unwrap().push(extra);
            assert!(routes::sample(&k).await.is_err());
        }
        for i in [0, 2, 3, 4, 5, 6] {
            let mut k = host();
            k.data[f]["routes"].as_array_mut().unwrap().remove(i);
            assert!(routes::sample(&k).await.is_err(), "missing row {i}");
        }
    }
    for (field, v) in [
        ("ifindex", json!(2)),
        ("master", json!("vrf")),
        ("operstate", json!("DOWN")),
        ("flags", json!(["LOWER_UP", "UP"])),
        (
            "linkinfo",
            json!({"info_kind":"tun","info_data":{"type":"tap"}}),
        ),
        ("link_type", json!("ether")),
        ("ifname", json!("other")),
    ] {
        let mut k = host();
        k.data["links"][2][field] = v;
        assert!(routes::sample(&k).await.is_err(), "{field}");
    }
    let mut k = host();
    k.data["links"]
        .as_array_mut()
        .unwrap()
        .push(json!({"ifname":"eth0"}));
    assert!(routes::sample(&k).await.is_err());
}
#[tokio::test]
async fn mismatched_route_get_resolver_and_duplicate_keys_invalidate_samples() {
    for fault in [
        "change",
        "replace",
        "alternate",
        "wrong family",
        "wrong uid",
        "gateway",
        "nested multipath",
        "incomplete",
        "malformed",
        "extra",
        "oversize",
        "duplicate",
    ] {
        let mut k = host();
        k.fault = fault;
        assert!(routes::sample(&k).await.is_err(), "{fault}");
    }
    assert!(routes::resolver(b"nameserver 100.100.100.100 #\0").is_err());
}

struct Service(Value);
impl Local for Service {
    async fn exchange(&self, a: Action) -> Result<Vec<u8>, &'static str> {
        let data = match a {
            Action::Status => self.0.clone(),
            Action::Prefs => {
                json!({"ExitNodeID":"peer","ExitNodeIP":"","ExitNodeAllowLANAccess":false,"CorpDNS":true})
            }
            Action::Patch(_) => panic!("read-only"),
        };
        Ok(data.to_string().into_bytes())
    }
}
#[tokio::test]
async fn expired_rekeyed_and_unreviewed_provider_identities_fail_closed() {
    let report = json!({"Version":"1.106.5","BackendState":"Running","Peer":{"key1":{"ID":"peer","DNSName":"lake.mullvad.ts.net.","Online":true,"ExitNodeOption":true}},"ExitNodeStatus":{"ID":"peer","Online":true}});
    let intent = Intent::Pinned("peer".into());
    let selected = catalog::current(&Service(report.clone()), &intent)
        .await
        .unwrap();
    let mut updated = report.clone();
    updated["Peer"] = json!({"key2":report["Peer"]["key1"]});
    assert!(selected != catalog::current(&Service(updated), &intent).await.unwrap());
    for version in [
        "1.106.05",
        "1.106.5-rc.1",
        "1.106.5-other",
        "1.106.500",
        "1.108.0",
        "1.104.3",
    ] {
        let mut bad = report.clone();
        bad["Version"] = json!(version);
        assert!(catalog::current(&Service(bad), &intent).await.is_err());
    }
    for (key, value) in [
        ("Expired", json!(true)),
        ("Online", json!(false)),
        ("ID", json!("newpeer")),
        ("ExitNodeOption", json!(false)),
    ] {
        let mut bad = report.clone();
        bad["Peer"]["key1"][key] = value;
        assert!(catalog::current(&Service(bad), &intent).await.is_err());
    }
}

struct Transition {
    kernel: std::sync::Mutex<Kernel>,
    report: std::sync::Mutex<Value>,
}
impl vpn_egress_guard::provider::Routes for Transition {
    type Path = vpn_egress_guard::domain::identity::Observed;
    async fn sample(&self) -> Result<Self::Path, &'static str> {
        let mut sample = host();
        {
            let k = self.kernel.lock().unwrap();
            sample.data = k.data.clone();
            sample.resolver = k.resolver;
        }
        routes::sample(&sample).await
    }
}
impl Local for Transition {
    async fn exchange(&self, a: Action) -> Result<Vec<u8>, &'static str> {
        let report = self.report.lock().unwrap().clone();
        Service(report).exchange(a).await
    }
}
impl vpn_egress_guard::provider::probe::Web for Transition {
    async fn get(
        &self,
        family: vpn_egress_guard::provider::probe::Family,
        query: vpn_egress_guard::provider::probe::Query,
    ) -> Result<vpn_egress_guard::provider::probe::Reply, &'static str> {
        use vpn_egress_guard::provider::probe::{Family, Query, Reply};
        let ip = if family == Family::V4 {
            "51.251.251.253"
        } else {
            "2a00:100:100::123"
        };
        let body = match query {
            Query::Independent => ip.into(),
            Query::Config => json!({"dns_leak_domain":"dnsleak.test.mullvad.net"}).to_string(),
            Query::Dns(_) => {
                json!([{"ip":ip,"mullvad_dns":true,"mullvad_dns_hostname":"bridge"}]).to_string()
            }
            Query::Provider => {
                json!({"ip":ip,"mullvad_exit_ip":true,"mullvad_exit_ip_hostname":"lake"})
                    .to_string()
            }
        };
        Ok(Reply {
            status: 200,
            body: body.into_bytes(),
        })
    }
}
#[tokio::test]
async fn valid_but_different_paths_or_identities_cannot_straddle_a_probe() {
    use vpn_egress_guard::provider::{inspect, snapshot, trace::Trace};
    for change in ["none", "resolver", "recreate", "rekey", "stale"] {
        let fixture = Transition {
            kernel: std::sync::Mutex::new(host()),
            report: std::sync::Mutex::new(
                json!({"Version":"1.106.5","BackendState":"Running","Peer":{"key1":{"ID":"peer","DNSName":"lake.mullvad.ts.net.","ExitNodeOption":true,"Online":true}},"ExitNodeStatus":{"ID":"peer","Online":true}}),
            ),
        };
        let intent = Intent::Pinned("peer".into());
        let trace = Trace::default();
        let before = snapshot(&fixture, &fixture, &intent, &trace).await.unwrap();
        match change {
            "resolver" => fixture.kernel.lock().unwrap().resolver = "fd7a:115c:a1e0::53",
            "recreate" => fixture.kernel.lock().unwrap().data["links"][2]["ifindex"] = json!(9),
            "rekey" => {
                let mut status = fixture.report.lock().unwrap();
                status["Peer"] = json!({"key2":status["Peer"]["key1"]});
            }
            "stale" => fixture.report.lock().unwrap()["ExitNodeStatus"]["Online"] = json!(false),
            _ => (),
        }
        let accepted = inspect(&fixture, &fixture, &intent, &fixture, &before, &trace)
            .await
            .is_ok_and(|(after, facts)| after == before && facts.evidence(1, 1, 100).agrees());
        assert_eq!(accepted, change == "none", "{change}");
    }
}
