//! Independent synthetic snapshot, never a kernel or resolver invocation.
#[path = "../examples/support/path.rs"]
mod path;
use serde_json::{Value, json};
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use uuid::Uuid;
use vpn_egress_guard::{
    domain::identity::Stamp,
    platform::routes::{self, Query, Source},
};

const SAMPLE: &[u8] = include_bytes!("fixtures/path.json");
fn request() -> Value {
    serde_json::from_slice(SAMPLE).unwrap()
}
async fn passes(input: &Value) -> bool {
    path::replay(&serde_json::to_vec(input).unwrap())
        .await
        .is_some()
}

struct Calls {
    kernel: path::Replay,
    trace: Mutex<Vec<Vec<String>>>,
    samples: AtomicUsize,
    event: &'static str,
}
impl Source for Calls {
    fn stamp(&self) -> Result<Uuid, &'static str> {
        let count = self.samples.fetch_add(1, Ordering::SeqCst);
        match (self.event, count) {
            ("nil", _) => Ok(Uuid::nil()),
            ("lost", 1) => Err("no events"),
            ("transient", 1) => Ok(Uuid::from_u128(2)),
            _ => self.kernel.stamp(),
        }
    }
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str> {
        self.kernel.resolver_file()
    }
    async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
        self.trace.lock().unwrap().push(query.args());
        self.kernel.read(query).await
    }
}
fn calls(event: &'static str) -> Calls {
    Calls {
        kernel: path::decode(SAMPLE).unwrap(),
        trace: Mutex::default(),
        samples: AtomicUsize::new(0),
        event,
    }
}

#[tokio::test]
async fn each_family_destination_and_uid_drives_a_distinct_fixed_invocation() {
    let source = calls("stable");
    let observed = routes::sample(&source).await.unwrap();
    assert_eq!(source.samples.load(Ordering::SeqCst), 2);
    assert_eq!(observed.events, Uuid::from_u128(1));
    assert_eq!((observed.path.index, observed.path.uplink), (73, 11));
    assert_eq!(observed.path.v4.to_string(), "100.72.4.5");
    assert_eq!(observed.path.v6.to_string(), "fd7a:115c:a1e0::45");
    let mut trace = source.trace.into_inner().unwrap();
    trace.sort();
    let mut expected = vec!["-j -d link show".to_owned()];
    for (flag, destinations) in [
        ("-4", ["9.9.9.9", "100.100.100.100"]),
        ("-6", ["2620:fe::fe", "fd7a:115c:a1e0::53"]),
    ] {
        expected.push(format!("-j {flag} route show table all"));
        expected.push(format!("-j {flag} rule show"));
        for dst in destinations {
            for uid in [65534, 39801] {
                expected.push(format!("-j {flag} route get {dst} uid {uid}"));
            }
        }
    }
    let mut arguments: Vec<Vec<_>> = expected
        .iter()
        .map(|line| line.split_ascii_whitespace().collect())
        .collect();
    arguments.sort();
    assert_eq!(trace, arguments);
}

#[tokio::test]
async fn replay_is_keyed_by_context_not_by_position_or_echo() {
    let first = path::replay(SAMPLE).await.unwrap();
    let mut body = request();
    let snap = &mut body["snapshot"];
    for family in ["4", "6"] {
        snap[family]["lookups"]
            .as_array_mut()
            .unwrap()
            .rotate_left(1);
        snap[family]["routes"].as_array_mut().unwrap().reverse();
    }
    snap["links"].as_array_mut().unwrap().reverse();
    assert!(
        path::replay(&serde_json::to_vec(&body).unwrap())
            .await
            .unwrap()
            == first
    );
    body["snapshot"]["links"][0]["ifindex"] = json!(37);
    assert!(
        path::replay(&serde_json::to_vec(&body).unwrap())
            .await
            .unwrap()
            != first
    );
    for event in ["lost", "nil", "transient"] {
        assert!(routes::sample(&calls(event)).await.is_err());
    }
}

#[tokio::test]
async fn missing_repeated_unrelated_and_cross_family_queries_are_not_substitutes() {
    for family in ["4", "6"] {
        for i in 0..4 {
            for fault in [
                "missing",
                "duplicate",
                "extra",
                "uid",
                "no uid",
                "family",
                "target",
                "rows",
                "empty",
                "multipath",
            ] {
                let mut body = request();
                let entries = body["snapshot"][family]["lookups"].as_array_mut().unwrap();
                match fault {
                    "missing" => {
                        entries.remove(i);
                    }
                    "duplicate" => entries.push(entries[i].clone()),
                    "extra" => {
                        let mut other = entries[i].clone();
                        other["uid"] = json!(999);
                        entries.push(other);
                    }
                    "uid" => entries[i]["uid"] = json!("39801"),
                    "no uid" => {
                        entries[i].as_object_mut().unwrap().remove("uid");
                    }
                    "family" => {
                        entries[i]["dst"] = json!(if family == "4" {
                            "2620:fe::fe"
                        } else {
                            "9.9.9.9"
                        })
                    }
                    "target" => {
                        entries[i]["dst"] = json!(if family == "4" {
                            "8.8.8.8"
                        } else {
                            "2606:4700:4700::1111"
                        })
                    }
                    "rows" => entries[i]["rows"] = entries[i]["rows"][0].clone(),
                    "empty" => entries[i]["rows"] = json!([]),
                    _ => {
                        let row = entries[i]["rows"][0].clone();
                        entries[i]["rows"] = json!([row, row]);
                    }
                }
                assert!(!passes(&body).await, "{family} {i} {fault}");
            }
        }
    }
}

#[tokio::test]
async fn only_ipv6_may_omit_the_uid_echo_and_only_with_unspecified_from() {
    for family in ["4", "6"] {
        for i in 0..4 {
            let mut original = request();
            let uid = original["snapshot"][family]["lookups"][i]["uid"].clone();
            original["snapshot"][family]["lookups"][i]["rows"][0]["uid"] = uid.clone();
            assert!(passes(&original).await);
            for bad in [
                Value::Null,
                json!(false),
                json!(uid.to_string()),
                json!(if uid == 65534 { 39801 } else { 65534 }),
            ] {
                let mut body = original.clone();
                body["snapshot"][family]["lookups"][i]["rows"][0]["uid"] = bad;
                assert!(!passes(&body).await);
            }
            for key in if family == "4" {
                vec!["uid", "flags", "cache"]
            } else {
                vec!["from", "flags", "metric", "pref"]
            } {
                let mut body = request();
                body["snapshot"][family]["lookups"][i]["rows"][0]
                    .as_object_mut()
                    .unwrap()
                    .remove(key);
                assert!(!passes(&body).await, "{family} {key}");
            }
        }
    }
    for (family, key, value) in [
        ("4", "from", json!("::")),
        ("4", "cache", json!(["dead"])),
        ("4", "pref", json!("medium")),
        ("4", "metric", json!(0)),
        ("6", "from", json!("::1")),
        ("6", "from", Value::Null),
        ("6", "pref", json!("high")),
        ("6", "cache", json!([])),
        ("6", "metric", json!(1025)),
    ] {
        let mut body = request();
        body["snapshot"][family]["lookups"][0]["rows"][0][key] = value;
        assert!(!passes(&body).await);
    }
}

#[tokio::test]
async fn no_direct_dns_fallback_or_alternate_source_for_either_uid() {
    for (family, alternate) in [("4", "100.72.4.9"), ("6", "fd7a:115c:a1e0::49")] {
        for i in 0..4 {
            for (key, value) in [
                ("dst", json!(alternate)),
                ("prefsrc", json!(alternate)),
                ("dev", json!("uplink0")),
                ("table", json!(254)),
                ("flags", json!(["linkdown"])),
                ("type", json!("throw")),
                ("via", Value::Null),
            ] {
                let mut body = request();
                body["snapshot"][family]["lookups"][i]["rows"][0][key] = value;
                assert!(!passes(&body).await, "{family} {i} {key}");
            }
        }
        // Both identities agree with each other, not with the local source.
        for ids in [&[1, 3][..], &[0, 1, 2, 3][..]] {
            let mut body = request();
            for i in ids {
                body["snapshot"][family]["lookups"][*i]["rows"][0]["prefsrc"] = json!(alternate);
            }
            assert!(!passes(&body).await);
        }
    }
    for resolver in [
        "",
        "nameserver 127.0.0.53\n",
        "nameserver 100.100.100.100\nnameserver 1.1.1.1\n",
    ] {
        let mut body = request();
        body["snapshot"]["resolver"] = json!(resolver);
        assert!(!passes(&body).await);
    }
}

#[tokio::test]
async fn an_echo_cannot_excuse_uid_or_other_policy_selectors() {
    for family in ["4", "6"] {
        let mut original = request();
        for q in original["snapshot"][family]["lookups"]
            .as_array_mut()
            .unwrap()
        {
            q["rows"][0]["uid"] = q["uid"].clone();
        }
        for i in 0..original["snapshot"][family]["rules"]
            .as_array()
            .unwrap()
            .len()
        {
            for selector in [
                "uidrange",
                "oif",
                "sport",
                "ipproto",
                "suppress_prefixlength",
                "not",
            ] {
                let mut body = original.clone();
                body["snapshot"][family]["rules"][i][selector] = json!("0-65535");
                assert!(!passes(&body).await);
            }
            let mut body = original.clone();
            body["snapshot"][family]["rules"]
                .as_array_mut()
                .unwrap()
                .remove(i);
            assert!(!passes(&body).await);
        }
    }
}

#[tokio::test]
async fn every_native_route_has_a_role_and_must_be_unique() {
    for family in ["4", "6"] {
        for i in 0..request()["snapshot"][family]["routes"]
            .as_array()
            .unwrap()
            .len()
        {
            for fault in ["missing", "duplicate", "extra field"] {
                let mut body = request();
                let rows = body["snapshot"][family]["routes"].as_array_mut().unwrap();
                match fault {
                    "missing" => {
                        rows.remove(i);
                    }
                    "duplicate" => rows.push(rows[i].clone()),
                    _ => rows[i]["nexthops"] = json!([]),
                }
                assert!(!passes(&body).await, "{family} {i} {fault}");
            }
        }
    }
}

#[tokio::test]
async fn tun_host_is_local_not_an_extra_main_route_and_each_link_needs_its_own_plumbing() {
    let mut host = request();
    host["snapshot"]["6"]["routes"][8]["dst"] = json!("fd7a:115c:a1e0::45/128");
    assert!(passes(&host).await);
    for (i, key, value) in [
        (8, "table", json!("main")),
        (8, "protocol", json!("static")),
        (8, "dst", json!("fd7a:115c:a1e0::/64")),
        (4, "scope", json!("global")),
        (5, "dev", json!("uplink0")),
        (5, "protocol", json!("static")),
        (9, "dst", json!("fe80::9")),
        (10, "dst", json!("fe80::11")),
        (10, "dst", json!("fe81::1")),
        (11, "type", json!("local")),
        (0, "scope", json!("link")),
        (1, "metric", json!(77)),
    ] {
        let mut body = request();
        body["snapshot"]["6"]["routes"][i][key] = value;
        assert!(!passes(&body).await, "{i} {key}");
    }
    let mut body = request();
    body["snapshot"]["6"]["routes"]
        .as_array_mut()
        .unwrap()
        .push(json!({"dev":"tailscale0","dst":"fd7a:115c:a1e0::45/128","protocol":"kernel"}));
    assert!(!passes(&body).await);
    // A contradictory local-table source would preempt the unmarked rule.
    let mut collision = request();
    let rows = &mut collision["snapshot"]["6"]["routes"];
    rows[3]["dst"] = json!("2620:fe::/64");
    rows[7]["dst"] = json!("2620:fe::fe");
    assert!(!passes(&collision).await);
    let mut body = request();
    body["snapshot"]["4"]["routes"][2]["scope"] = json!("link");
    assert!(!passes(&body).await);
}

#[tokio::test]
async fn unknown_malformed_or_duplicate_fields_are_not_normalized_away() {
    for pointer in [
        "",
        "/snapshot",
        "/snapshot/4",
        "/snapshot/6/lookups/0",
        "/snapshot/links/0",
        "/snapshot/links/2/linkinfo",
        "/snapshot/links/2/linkinfo/info_data",
        "/snapshot/6/lookups/3/rows/0",
    ] {
        let mut body = request();
        body.pointer_mut(pointer).unwrap()["unexpected"] = Value::Null;
        assert!(!passes(&body).await, "{pointer}");
    }
    for pointer in [
        "/snapshot/4/lookups/1",
        "/snapshot/6/lookups/0/rows/0",
        "/snapshot/links/2",
        "/snapshot/4/routes/0",
    ] {
        let mut body = request();
        *body.pointer_mut(pointer).unwrap() = json!([]);
        assert!(!passes(&body).await);
    }
    let raw = std::str::from_utf8(SAMPLE).unwrap();
    let duplicate = raw.replacen(r#""uid":"#, r#""\u0075id":0,"uid":"#, 1);
    assert_ne!(raw, duplicate);
    assert!(path::replay(duplicate.as_bytes()).await.is_none());
    assert!(path::replay(&vec![b' '; 524289]).await.is_none());
}

use vpn_egress_guard::domain::policy::DhcpProfile;
struct DynamicSource(Calls);
impl Source for DynamicSource {
    fn dhcp(&self) -> Option<DhcpProfile> {
        Some(DhcpProfile {
            interface: "net0".into(),
            router: "192.168.42.1".parse().unwrap(),
            user: 1000,
        })
    }
    fn stamp(&self) -> Result<Uuid, &'static str> {
        self.0.stamp()
    }
    fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str> {
        self.0.resolver_file()
    }
    async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
        self.0.read(query).await
    }
}
fn dynamic_source(mut input: Value, event: &'static str) -> DynamicSource {
    let v = &mut input["snapshot"];
    v["4"]["rules"].as_array_mut().unwrap().insert(1,json!({"priority":5100,"src":"all","dst":"192.168.42.1","table":"main","suppress_prefixlen":0}));
    for row in v["4"]["routes"].as_array_mut().unwrap() {
        if row["dev"] == "uplink0" && row["dst"] == "default" {
            row["protocol"] = json!("dhcp");
            row["prefsrc"] = json!("198.51.100.10");
        }
    }
    v["6"]["routes"]
        .as_array_mut()
        .unwrap()
        .retain(|r| r["dev"] != "uplink0" || r["dst"].as_str().unwrap().starts_with('f'));
    let mut source = calls(event);
    source.kernel = path::decode(input.to_string().replace("uplink0", "net0").as_bytes()).unwrap();
    DynamicSource(source)
}

#[tokio::test]
async fn dhcp_requires_stable_dhcp_and_both_tunnel_families() {
    let observation = routes::sample(&dynamic_source(request(), "stable"))
        .await
        .unwrap();
    assert!(observation.path.gateway6.is_unspecified());
    assert!(!observation.path.v6.is_unspecified());
    assert!(
        routes::sample(&dynamic_source(request(), "transient"))
            .await
            .is_err()
    );
    assert!(
        routes::sample(&dynamic_source(request(), "lost"))
            .await
            .is_err()
    );
    assert!(
        routes::sample(&dynamic_source(request(), "stable").0)
            .await
            .is_err()
    );
    for case in 0..7 {
        let mut input = request();
        let s = &mut input["snapshot"];
        match case {
            0 => s["links"][1]["operstate"] = json!("DOWN"),
            1 => s["4"]["rules"]
                .as_array_mut()
                .unwrap()
                .push(json!({"priority":1,"table":"main"})),
            2 => s["6"]["lookups"][0]["rows"][0]["dev"] = json!("uplink0"),
            3 => s["resolver"] = json!("nameserver 192.168.42.1\n"),
            4 => s["links"][1]["master"] = json!("bridge"),
            5 => s["4"]["routes"].as_array_mut().unwrap().push(
                json!({"dst":"default","protocol":"dhcp","dev":"uplink0","gateway":"192.168.42.1"}),
            ),
            _ => s["4"]["routes"]
                .as_array_mut()
                .unwrap()
                .retain(|r| r["dst"] != "198.51.100.10"),
        }
        assert!(
            routes::sample(&dynamic_source(input, "stable"))
                .await
                .is_err(),
            "case {case}"
        );
    }
}

/// Optional read-only compatibility probe. The resolver and clock are fixtures.
/// Never print or save a route, interface address or peer list.
#[tokio::test]
#[cfg(feature = "dhcp-probes")]
#[ignore = "requires an enrolled dhcp with GUARD_TEST_INTERFACE and GUARD_TEST_ROUTER"]
async fn dhcp_route_vocabulary() {
    struct Live(Calls);
    impl Source for Live {
        fn dhcp(&self) -> Option<DhcpProfile> {
            Some(DhcpProfile {
                interface: std::env::var("GUARD_TEST_INTERFACE").unwrap(),
                router: std::env::var("GUARD_TEST_ROUTER").unwrap().parse().unwrap(),
                user: 1000,
            })
        }
        fn stamp(&self) -> Result<Uuid, &'static str> {
            self.0.stamp()
        }
        fn resolver_file(&self) -> Result<(Vec<u8>, Stamp), &'static str> {
            self.0.resolver_file()
        }
        async fn read(&self, query: Query) -> Result<Vec<u8>, &'static str> {
            let response = std::process::Command::new("/run/current-system/sw/bin/ip")
                .args(query.args())
                .output()
                .unwrap();
            assert!(response.status.success());
            Ok(response.stdout)
        }
    }
    assert!(routes::sample(&Live(calls("stable"))).await.is_ok());
}
