//! The fixture is independent of both the nft renderer and the JSON comparator.
use serde_json::{Value, json};
use vpn_egress_guard::{
    domain::policy::{Link, Links, Packet, Principal, Transport, rules},
    enforcement::readback::{closed, parse},
};

fn fixture() -> (Links, Value) {
    let mut request: Value = serde_json::from_str(include_str!("fixtures/closed.json")).unwrap();
    (
        serde_json::from_value(request["links"].take()).unwrap(),
        request["image"].take(),
    )
}
fn bytes(image: &Value) -> Vec<u8> {
    serde_json::to_vec(image).unwrap()
}

#[test]
fn first_listing_is_not_an_authority() {
    let (mut links, mut image) = fixture();
    let base = closed(&bytes(&image), Some(&links)).unwrap();
    assert!(closed(&bytes(&image), None).is_err());
    image["nftables"][0]["metainfo"]["release_name"] = json!("other");
    assert!(base.same_base(&closed(&bytes(&image), Some(&links)).unwrap()));
    image["nftables"][9]["rule"]["handle"] = json!(700);
    assert!(!base.same_base(&closed(&bytes(&image), Some(&links)).unwrap()));
    links.bootstrap4 = "1.1.1.1".parse().unwrap();
    assert!(closed(&bytes(&image), Some(&links)).is_err());
    image["nftables"].as_array_mut().unwrap().truncate(5);
    closed(&bytes(&image), None).unwrap();
    assert!(closed(&bytes(&image), Some(&links)).is_err());
    links.transport.clear();
    assert!(closed(&bytes(&image), Some(&links)).is_err());
}

#[test]
fn reject_changed_table_set_chain_metadata_and_extra_rows() {
    let (links, image) = fixture();
    for (field, wrong) in [
        ("0/metainfo/version", json!("1.1.6")),
        ("0/metainfo/json_schema_version", json!(2)),
        ("1/table/family", json!("ip")),
        ("1/table/name", json!("other")),
        ("1/table/handle", json!(0)),
        ("2/set/type", json!("mark")),
        ("2/set/flags", json!(["timeout", "interval"])),
        ("2/set/elem", Value::Null),
        ("3/chain/hook", json!("input")),
        ("3/chain/prio", json!(9)),
        ("4/chain/policy", json!("accept")),
        ("4/chain/type", json!("nat")),
        ("4/chain/handle", json!(12)),
        ("5/rule/chain", json!("forward")),
        ("5/rule/table", json!("foreign")),
        ("5/rule/comment", json!("guard-1")),
    ] {
        let mut bad = image.clone();
        *bad.pointer_mut(&format!("/nftables/{field}")).unwrap() = wrong;
        assert!(closed(&bytes(&bad), Some(&links)).is_err(), "{field}");
    }
    for i in 0..image["nftables"].as_array().unwrap().len() {
        let mut bad = image.clone();
        let rows = bad["nftables"].as_array_mut().unwrap();
        rows.insert(i, rows[i].clone());
        assert!(closed(&bytes(&bad), Some(&links)).is_err(), "extra {i}");
        bad["nftables"].as_array_mut().unwrap().drain(i..i + 2);
        assert!(closed(&bytes(&bad), Some(&links)).is_err(), "missing {i}");
    }
}

#[test]
fn every_operand_order_and_verdict_is_binding() {
    let (links, mut image) = fixture();
    let n = image["nftables"].as_array().unwrap().len();
    for i in 5..n {
        let original = image["nftables"][i]["rule"]["expr"].clone();
        let last = original.as_array().unwrap().len() - 1;
        let mut reject = |expr: Value, what: &str| {
            image["nftables"][i]["rule"]["expr"] = expr;
            assert!(
                parse(&bytes(&image), Some(&links)).is_err(),
                "row {i}: {what}"
            );
        };
        for j in 0..last {
            let mut changed = original.clone();
            changed[j]["match"]["op"] = json!(if original[j]["match"]["op"] == "==" {
                "!="
            } else {
                "=="
            });
            reject(changed, "direction");
            let mut changed = original.clone();
            changed[j]["match"]["left"] = json!({"meta":{"key":"iifname"}});
            reject(changed, "selector");
            let mut changed = original.clone();
            let right = &mut changed[j]["match"]["right"];
            *right = match right {
                Value::Number(v) => json!(v.as_u64().unwrap() + 1),
                Value::String(v) => json!(format!("{v}x")),
                _ => json!({"set":[0]}),
            };
            reject(changed, "value");
        }
        let mut changed = original.clone();
        changed[0]["match"]["left"]["meta"]["unknown"] = json!(true);
        reject(changed, "nested field");
        let mut changed = original.clone();
        changed[last] = json!({"drop":null});
        reject(changed, "verdict");
        let mut changed = original.clone();
        changed.as_array_mut().unwrap().swap(0, 1);
        reject(changed, "reordered");
        let mut changed = original.clone();
        changed
            .as_array_mut()
            .unwrap()
            .insert(0, json!({"accept":null}));
        reject(changed, "early accept");
        image["nftables"][i]["rule"]["expr"] = original;
    }
}

#[test]
fn duplicates_hidden_by_json_projection_and_oversize_are_invalid() {
    let (links, image) = fixture();
    for field in [
        "nftables", "table", "prio", "key", "left", "level", "accept", "len",
    ] {
        let encoded = image.to_string();
        let bad = encoded.replacen(
            &format!("\"{field}\":"),
            &format!(
                "\"\\u{:04x}{}\":0,\"{field}\":",
                field.as_bytes()[0],
                &field[1..]
            ),
            1,
        );
        assert_ne!(bad, encoded);
        assert!(parse(bad.as_bytes(), Some(&links)).is_err(), "{field}");
    }
    let mut raw = bytes(&image);
    raw.resize(512 * 1024 + 1, b' ');
    assert!(parse(&raw, Some(&links)).is_err());
}

#[test]
fn only_one_live_element_with_unambiguous_units() {
    let (links, mut image) = fixture();
    let base = closed(&bytes(&image), Some(&links)).unwrap();
    for (timeout, expires, margin) in [(6, 5, 1000), (6000, 5000, 20)] {
        image["nftables"][2]["set"]["elem"] =
            json!([{"elem":{"val":9,"timeout":timeout,"expires":expires}}]);
        let active = parse(&bytes(&image), Some(&links)).unwrap();
        assert!(base.same_base(&active));
        assert!(closed(&bytes(&image), Some(&links)).is_err());
        let entry = active.entry.unwrap();
        assert_eq!(
            (
                entry.index,
                entry.ttl_ms,
                entry.remaining_ms,
                entry.rounding_ms
            ),
            (9, 6000, 5000, margin)
        );
    }
    for (timeout, expires) in [
        (0, 0),
        (6, 0),
        (6, 7),
        (9, 8),
        (6000, 5),
        (6, 5000),
        (9000, 5000),
        (6500, 5000),
    ] {
        image["nftables"][2]["set"]["elem"] =
            json!([{"elem":{"val":9,"timeout":timeout,"expires":expires}}]);
        assert!(parse(&bytes(&image), Some(&links)).is_err());
    }
    let element = json!({"elem":{"val":9,"timeout":6,"expires":5}});
    for bad in [
        json!([element, element]),
        json!([9]),
        json!([{"elem":{"val":1,"timeout":6,"expires":5}}]),
        json!([{"elem":{"val":9,"timeout":"6","expires":5}}]),
        json!([{"elem":{"val":9,"timeout":6,"expires":5,"extra":0}}]),
    ] {
        image["nftables"][2]["set"]["elem"] = bad;
        assert!(parse(&bytes(&image), Some(&links)).is_err());
    }
}

#[test]
fn neighbour_discovery_requires_the_wire_shape_not_a_fictitious_uid() {
    let policy = rules(&fixture().0);
    let permits = |p: &Packet| policy.iter().any(|r| r.permits(p, false));
    let nd = |kind, code, hop_limit| Transport::Icmpv6 {
        kind,
        code,
        hop_limit,
    };
    let mut p = Packet {
        principal: Principal::Any,
        link: Link::Physical,
        destination: "ff02::1:ff00:1".parse().unwrap(),
        protocol: nd(135, 0, 255),
        source_port: 0,
        destination_port: 0,
        forwarded: false,
        reply: false,
        established: false,
    };
    assert!(permits(&p));
    for protocol in [
        nd(133, 0, 255),
        nd(134, 0, 255),
        nd(135, 1, 255),
        nd(136, 0, 254),
        Transport::Other,
    ] {
        p.protocol = protocol;
        assert!(!permits(&p));
    }
    p.protocol = nd(136, 0, 255);
    p.destination = "fe80::2".parse().unwrap();
    assert!(permits(&p));
    p.forwarded = true;
    assert!(!permits(&p));
    p.forwarded = false;
    p.link = Link::Tunnel;
    assert!(!permits(&p));
    p.link = Link::Physical;
    p.destination = "ff05::2".parse().unwrap();
    assert!(!permits(&p));
}
