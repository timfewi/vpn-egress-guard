//! Scale the independent numeric fixture, without consulting the policy renderer.
use crate::nft::{LISTING, fixture, named};
use serde_json::{Value, json, to_vec};
use vpn_egress_guard::{
    domain::policy::Links,
    enforcement::readback::{Identity, observe, observe_lease},
};

const LIMIT: usize = 512 * 1024;

pub(super) fn scaled(count: usize) -> (Links, Value, String) {
    assert!((1..=64).contains(&count));
    let (mut links, mut image) = fixture();
    links.transport.retain(|ip| ip.is_ipv4());
    assert_eq!(links.transport.len(), 1);

    // Keep the IPv4 triplet. Replace the single IPv6 triplet with zero or
    // more copies and move the two subsequent global rule labels with it.
    let mut listing = LISTING.to_owned();
    for offset in 0..2 {
        let old = format!("guard-{}", 25 + offset);
        let new = format!("guard-{}", 22 + 3 * (count - 1) + offset);
        named(&mut image, "rule", &old)["comment"] = json!(new);
        listing = listing.replace(&old, &new);
    }
    let rows = image["nftables"].as_array_mut().unwrap();
    let start = rows
        .iter()
        .position(|r| r["rule"]["comment"] == "guard-22" && r["rule"]["chain"] == "transport")
        .unwrap();
    let templates: Vec<_> = rows.drain(start..start + 3).collect();
    let mut peers = Vec::new();
    let mut lines = String::new();
    for i in 1..count {
        let address = format!("2606:4700:abcd:aaaa:bbbb:cccc:dddd:{:x}", 0x1000 + i);
        assert_eq!(address.len(), 39);
        links.transport.push(address.parse().unwrap());
        for (template, service) in
            templates
                .iter()
                .zip(["tcp dport 443", "udp dport 3478", "udp dport 41641"])
        {
            let label = 22 + peers.len();
            let handle = 1000 + label;
            let mut row = template.clone();
            row["rule"]["comment"] = json!(format!("guard-{label}"));
            row["rule"]["handle"] = json!(handle);
            row["rule"]["expr"][0]["match"]["right"] = json!(address);
            peers.push(row);
            lines.push_str(&format!("        ip6 daddr {address} {service} accept comment \"guard-{label}\" # handle {handle}\n"));
        }
    }
    rows.splice(start..start, peers);
    let first = listing.find("        ip6 daddr 2606:4700::8").unwrap();
    let end = listing.find("# handle 124\n").unwrap() + "# handle 124\n".len();
    listing.replace_range(first..end, &lines);
    (links, image, listing)
}

fn samples(count: usize) -> (Links, Value, String, Value) {
    let (links, mut before, mut text) = scaled(count);
    let mut after = before.clone();
    let mut offset = 0;
    for (name, local, width) in [
        ("recovery4", "100.100.101.102", 15),
        ("recovery6", "fd7a:115c:a1e0:aaaa:bbbb:cccc:dddd:eeee", 39),
    ] {
        assert_eq!(local.len(), width);
        let mut first = Vec::new();
        let mut middle = Vec::new();
        let mut last = Vec::new();
        for i in 0..2 * count {
            let port = 65535 - i;
            let id = u32::MAX - 3 * i as u32;
            let entry = |key| json!({"elem":{"val":{"concat":[local,port,key]},"expires":i % 3}});
            first.push(entry(id));
            middle.push(format!("{local} . {port} . {} expires {}s", id - 1, i % 3));
            last.push(entry(id - 2));
        }
        named(&mut before, "set", name)["elem"] = Value::Array(first);
        named(&mut after, "set", name)["elem"] = Value::Array(last);
        let timer = "timeout 2s";
        offset += text[offset..].find(timer).unwrap() + timer.len();
        let elements = format!(
            "\n        elements = {{ {} }}",
            middle.join(",\n            ")
        );
        text.insert_str(offset, &elements);
        offset += elements.len();
    }
    (links, before, text, after)
}

#[test]
fn changing_witnesses_fit_closed_and_active_at_every_inventory_size() {
    for count in 1..=64 {
        let (links, mut before, mut text, mut after) = samples(count);
        assert_eq!(links.transport.len(), count);
        let first = to_vec(&before).unwrap();
        let last = to_vec(&after).unwrap();
        assert!(first.len() <= LIMIT && text.len() <= LIMIT && last.len() <= LIMIT);
        let closed = observe(&first, text.as_bytes(), &last, Some(&links), true).unwrap();
        for (image, left) in [(&mut before, 7), (&mut after, 6)] {
            named(image, "set", "lease")["elem"] =
                json!([{"elem":{"val":"tailscale0","timeout":7,"expires":left}}]);
        }
        text = text.replace(
            "flags timeout",
            "flags timeout\n        elements = { \"tailscale0\" timeout 7s expires 6s }",
        );
        let first = to_vec(&before).unwrap();
        let last = to_vec(&after).unwrap();
        assert!(first.len() < 172 * 1024 && text.len() < 172 * 1024 && last.len() < 172 * 1024);
        let active = observe_lease(
            &first,
            text.as_bytes(),
            &last,
            &links,
            true,
            Identity {
                expected_index: 41,
                index_before: 41,
                index_after: 41,
            },
            20,
        )
        .unwrap();
        assert!(closed.same_base(&active));
    }
}

#[test]
fn maximum_inventory_rejects_late_corruption_and_static_drift() {
    let (links, before, text, mut after) = samples(64);
    let first = to_vec(&before).unwrap();
    let check = |listing: &str, image: &Value| {
        observe(
            &first,
            listing.as_bytes(),
            &to_vec(image).unwrap(),
            Some(&links),
            true,
        )
        .is_ok()
    };
    assert!(check(&text, &after));
    assert!(!check(
        &text.replace("# handle 1210\n", "# handle 9210\n"),
        &after
    ));
    named(&mut after, "rule", "guard-210")["handle"] = json!(9210);
    assert!(!check(&text, &after));
    named(&mut after, "rule", "guard-210")["handle"] = json!(1210);
    named(&mut after, "set", "recovery6")["elem"][127]["elem"]["expires"] = json!(3);
    assert!(!check(&text, &after));
}

#[test]
fn each_maximum_inventory_read_has_its_own_byte_ceiling() {
    let (links, before, text, after) = samples(64);
    let mut reads = [
        to_vec(&before).unwrap(),
        text.into_bytes(),
        to_vec(&after).unwrap(),
    ];
    for read in &mut reads {
        assert!(read.len() <= LIMIT);
        read.resize(LIMIT, b' ');
    }
    let valid =
        |reads: &[Vec<u8>; 3]| observe(&reads[0], &reads[1], &reads[2], Some(&links), true).is_ok();
    assert!(valid(&reads));
    for index in 0..3 {
        reads[index].push(b' ');
        assert!(!valid(&reads));
        reads[index].pop();
    }
}
