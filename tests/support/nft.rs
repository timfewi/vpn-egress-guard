//! Derive a second synthetic wiring from the old structural example, not from
//! either production renderer. The accompanying text is a separate expectation.
use serde_json::{Value, json};
use vpn_egress_guard::domain::policy::Links;

pub const LISTING: &str = include_str!("../fixtures/native.nft");

pub fn fixture() -> (Links, Value) {
    let raw = include_str!("../fixtures/closed.json")
        .replace("100.64.1.2", "100.72.4.5")
        .replace("fd7a:115c:a1e0::2", "fd7a:115c:a1e0::45")
        .replace("9.9.9.9", "1.1.1.1")
        .replace("2606:4700:4700::1111", "2620:fe::9")
        .replace("8.8.4.4", "1.0.0.8")
        .replace("2606:4700::4", "2606:4700::8");
    let mut request: Value = serde_json::from_str(&raw).unwrap();
    let mut image = request["image"].take();
    for row in image["nftables"].as_array_mut().unwrap() {
        let Some(rule) = row.get_mut("rule") else {
            continue;
        };
        for expr in rule["expr"].as_array_mut().unwrap() {
            let Some(m) = expr.get_mut("match") else {
                continue;
            };
            if m["left"].get("socket").is_some() {
                m["left"] = json!({"socket":{"key":"cgroupv2"}});
            }
            match m["left"]["ct"]["key"].as_str() {
                Some("direction") => m["right"] = json!(1),
                Some("state") => m["right"] = json!(2),
                _ => (),
            }
            if m["left"]["payload"]["protocol"] == "ip" && m["op"] == "!=" {
                let denied = m["right"]["set"].as_array_mut().unwrap();
                denied.truncate(denied.len() - 2);
                denied.push(json!({"prefix":{"addr":"224.0.0.0","len":3}}));
            }
        }
    }
    (
        serde_json::from_value(request["links"].take()).unwrap(),
        image,
    )
}
